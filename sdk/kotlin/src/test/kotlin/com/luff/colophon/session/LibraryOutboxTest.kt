package com.luff.colophon.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The outbox and the one library on Kotlin (foundation entries `foundation.outbox`, `foundation.one-library`): a write
 * is kept before the library is known, survives a restart sealed, goes in once the library opens, coalesces by key, and
 * is refused for another library; every caller of `ready` shares one open.
 */
class LibraryOutboxTest {
    private fun note(id: String) = DomainCommand("notes", "note.put", Json.write(mapOf("id" to id, "text" to id)))

    @Test(timeout = 120_000)
    fun aWriteIsKeptSealedAndGoesInOnceTheLibraryOpens() = runBlocking<Unit> {
        val folder = Files.createTempDirectory("colophon-outbox-").toFile()
        val secrets = MemoryDeviceSecrets()
        val device = Device()
        try {
            val first = LibraryOutbox(folder, secrets)
            val kept = first.add(note("before"))
            assertEquals(OutboxFate.Waiting, kept.fate)
            assertTrue(first.file.isFile, "kept on disk before add returns")
            assertFalse(String(first.file.readBytes(), Charsets.ISO_8859_1).contains("before"), "sealed, not plain")

            // A later run reads it back, with the same device key, and a position replaces the waiting one.
            val outbox = LibraryOutbox(folder, secrets)
            assertEquals(1, outbox.waitingCount())
            val older = outbox.add(note("position-1"), coalescing = "position:e")
            val newer = outbox.add(note("position-2"), coalescing = "position:e")
            assertEquals(OutboxFate.Replaced(newer.id), outbox.fate(older.id))
            assertEquals(2, outbox.waitingCount())

            device.session.create()
            assertTrue(device.session.hasUsableContent, device.describe())
            outbox.drain(device.session)
            assertEquals(0, outbox.waitingCount())
            assertIs<OutboxFate.Applied>(outbox.fate(kept.id))
            assertIs<OutboxFate.Applied>(outbox.settled(newer.id))
            assertEquals(2, admitted(device.session))
            assertFalse(outbox.file.exists(), "nothing waits, nothing kept")

            // A change made for another library is refused, never applied here.
            val elsewhere = outbox.add(note("elsewhere"), library = "another-library")
            outbox.drain(device.session)
            val refused = assertIs<OutboxFate.Refused>(outbox.fate(elsewhere.id))
            assertEquals("forAnotherLibrary", refused.reason.code)
            assertEquals(2, admitted(device.session))

            // Synced: what was applied before is sent.
            outbox.synced(System.currentTimeMillis())
            assertIs<OutboxFate.Sent>(outbox.fate(newer.id))
        } finally {
            device.close()
            folder.deleteRecursively()
        }
    }

    @Test(timeout = 120_000)
    fun everyCallerSharesOneOpenAndWritesWaitForIt() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-library-").toFile()
        val notes = FileDeviceNote(File(dir, "note.json"))
        val device = DeviceApp(appName = "Reader", deviceLabel = "Test phone", namespaces = listOf("notes"), medium = MemoryMedium(),
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = notes,
            siblings = { listOf() })
        val settings = LibraryFlowSettings(appName = "Reader", relyingParty = "example.org", homeFor = { "https://home.example/" },
            homeLabel = "Test home", homeRequest = { _, _ -> error("no home in this test") })
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable): Boolean = false
        }
        val flow = DeviceLibraryFlow(device, settings, passkeys, SoftwareKeys())
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val library = Library(flow, LibraryOutbox(File(dir, "outbox"), MemoryDeviceSecrets()), scope)
        try {
            // Before any library: the write is kept, and ready says what the person must answer.
            val early = library.write(note("early"))
            assertEquals(OutboxFate.Waiting, early.fate)
            try {
                library.ready()
                fail("no library yet")
            } catch (e: LibraryNotReady) {
                assertEquals(LibraryFlowState.FirstOpen, e.state)
            }
            assertEquals(OutboxFate.Waiting, library.settled(early, limitMs = 50))

            flow.startNewLibrary()
            val opened = (1..8).map { async { library.ready() } }.awaitAll()
            opened.forEach { assertSame(opened.first(), it, "one open, shared") }
            assertIs<OutboxFate.Applied>(library.outbox.fate(early.id))
            assertIs<OutboxFate.Applied>(library.write(note("now"), waitingAtMostMs = 10_000))
            assertEquals(2, admitted(opened.first()))
        } finally {
            scope.cancel()
            flow.session?.shutdown()
            dir.deleteRecursively()
        }
    }
}

package com.luff.colophon.session

import kotlinx.coroutines.CoroutineExceptionHandler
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

            // One made while the library it was for was brought into this one goes in here.
            val moved = outbox.add(note("moved"), library = "earlier-library")
            outbox.drain(device.session, from = { "earlier-library" }, cameIn = { false })
            assertIs<OutboxFate.Applied>(outbox.fate(moved.id))
            assertEquals(3, admitted(device.session))

            // Leaving a library ends what waits for it, and nothing else.
            val left = outbox.add(note("left"), library = "left-library")
            val stays = outbox.add(note("stays"), library = device.session.libraryId)
            outbox.removeAll("left-library")
            assertEquals("forAnotherLibrary", assertIs<OutboxFate.Refused>(outbox.fate(left.id)).reason.code)
            assertEquals(listOf(stays.id), outbox.status.value.items.map { it.id })
        } finally {
            device.close()
            folder.deleteRecursively()
        }
    }

    @Test(timeout = 60_000)
    fun followingStartsOnlyOnceTheLibraryIsMade() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-library-").toFile()
        val scheduler = LibraryScheduler()
        val device = DeviceApp(appName = "Reader", deviceLabel = "Test phone", namespaces = listOf("notes"), medium = MemoryMedium(),
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(),
            notes = FileDeviceNote(File(dir, "note.json")), siblings = { listOf() }, scheduler = scheduler)
        val settings = LibraryFlowSettings(appName = "Reader", relyingParty = "example.org", homeFor = { "https://home.example/" },
            homeLabel = "Test home", homeRequest = { _, _ -> error("no home in this test") })
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable): Boolean = false
        }
        // Unconfined runs what the initializer launches at once, as a quick thread may.
        val failures = mutableListOf<Throwable>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined + CoroutineExceptionHandler { _, e -> synchronized(failures) { failures.add(e) } })
        try {
            Library(device, DeviceLibraryFlow(device, settings, passkeys, SoftwareKeys()), scope)
            assertEquals(listOf<Throwable>(), synchronized(failures) { failures.toList() })
        } finally {
            scope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test(timeout = 120_000)
    fun everyCallerSharesOneOpenAndWritesWaitForIt() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-library-").toFile()
        val notes = FileDeviceNote(File(dir, "note.json"))
        val device = DeviceApp(appName = "Reader", deviceLabel = "Test phone", namespaces = listOf("notes"), medium = MemoryMedium(),
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = notes,
            siblings = { listOf() }, scheduler = LibraryScheduler())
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
        val library = Library(device, flow, scope)
        try {
            // Before any library: the write is kept, and ready says what the person must answer.
            val early = library.write(note("early"))
            assertEquals(OutboxFate.Waiting, early.fate)
            try {
                library.ready()
                fail("no library yet")
            } catch (e: LibraryUnavailable) {
                assertEquals(LibraryFlowState.Starting, e.state, "a background entry never starts the first choice")
            }
            try {
                library.ready(LibraryEntry.SCREEN)
                fail("no library yet")
            } catch (e: LibraryUnavailable) {
                assertEquals(LibraryFlowState.FirstOpen, e.state)
            }
            assertSame(library, Library.shared)
            assertEquals(OutboxFate.Waiting, library.settled(early, limitMs = 50))

            flow.startNewLibrary()
            val opened = (1..8).map { async { library.ready() } }.awaitAll()
            opened.forEach { assertSame(opened.first(), it, "one open, shared") }
            assertIs<OutboxFate.Applied>(library.outbox.fate(early.id))
            assertIs<OutboxFate.Applied>(library.write(note("now"), waitingAtMostMs = 10_000))
            assertEquals(2, admitted(opened.first()))

            // Leaving the library ends what waits for it, so nothing asks for background work any more.
            library.outbox.add(note("late"), library = opened.first().libraryId)
            flow.leave()
            assertTrue(library.outbox.status.value.items.isEmpty())
        } finally {
            scope.cancel()
            flow.session?.shutdown()
            dir.deleteRecursively()
        }
    }

    /**
     * A write whose run stopped between signing it and hearing that the library stored it goes in once: the next run
     * finds it in the library. One that can't be kept on the device is refused, never held in memory only.
     */
    @Test(timeout = 120_000)
    fun aStoppedRunNeverMakesAChangeTwiceAndAFailedSaveIsSaid() = runBlocking<Unit> {
        val folder = Files.createTempDirectory("colophon-outbox-").toFile()
        val secrets = MemoryDeviceSecrets()
        val sealed = File(folder, "outbox.sealed")
        // Stores the batch and stops: what the outbox had on disk then is what a killed process leaves.
        var stopAfterStoring = false
        var left = ByteArray(0)
        val medium = MemoryMedium()
        val stopping = object : RecordMedium by medium {
            override fun write(writes: List<MediumWrite>) {
                medium.write(writes)
                if (stopAfterStoring && writes.any { it.path.startsWith("ops/") }) {
                    stopAfterStoring = false; left = sealed.readBytes(); error("stopped here")
                }
            }
        }
        val device = Device(medium = medium, storage = stopping)
        try {
            device.session.create()
            val before = admitted(device.session)
            val first = LibraryOutbox(folder, secrets)
            val ticket = first.add(note("once"))
            stopAfterStoring = true
            first.drain(device.session)
            assertIs<OutboxFate.Applied>(first.fate(ticket.id), "the library says it is in")

            sealed.writeBytes(left)
            val next = LibraryOutbox(folder, secrets)
            assertEquals(1, next.waitingCount(), "the next run still has it")
            device.session.refresh()
            next.drain(device.session)
            assertIs<OutboxFate.Applied>(next.fate(ticket.id))
            assertEquals(before + 1, admitted(device.session), "in the library once")

            // A folder that can't be written: refused with the reason, and what waited before still waits.
            val blocked = File(folder, "file").apply { writeText("not a folder") }
            val refused = LibraryOutbox(File(blocked, "inside"), secrets).add(note("nowhere"))
            assertEquals("storageUnavailable", assertIs<OutboxFate.Refused>(refused.fate).reason.code)
        } finally {
            device.close()
            folder.deleteRecursively()
        }
    }
}

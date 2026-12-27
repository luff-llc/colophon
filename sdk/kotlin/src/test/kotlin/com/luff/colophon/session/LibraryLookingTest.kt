package com.luff.colophon.session

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * [DeviceLibraryFlow.look]: one read of a part of the library the app doesn't open, beside the open session and through
 * the real relay. A look never widens access; nothing of the part is among the
 * app's own records; leaving the library takes it all away.
 */
class LibraryLookingTest {
    private val base = "https://home-look.test/v1/accounts/kotlin"
    private val noPasskeys = object : LibraryPasskeys {
        override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
        override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
        override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
        override fun isCancellation(error: Throwable): Boolean = false
    }

    private inner class Reader(transport: HomeTransport?) {
        val medium = MemoryMedium()
        val dir: File = Files.createTempDirectory("colophon-looking-").toFile()
        val notes = FileDeviceNote(File(dir, "note.json"))
        var clock = 0L
        val app = DeviceApp(appName = "Sepia", deviceLabel = "Test phone", namespaces = listOf("notes"), medium = medium,
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = notes,
            homeTransport = transport, now = { System.currentTimeMillis() + clock })
        val owner = SoftwareKeys()
        val flow = DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Sepia", relyingParty = "example.org", homeFor = { "$base/" },
            homeLabel = "Test home", homeRequest = { _, _ -> error("Unexpected home request") }), noPasskeys, owner)
        val looking get() = LibraryLooking.folder(app)
        suspend fun close() { flow.session?.shutdown(); dir.deleteRecursively() }
    }

    private suspend fun names(session: ColophonSession): List<String> =
        Json.obj(session.query("journal", "list", """{"kind":"journal"}"""))!!.list("items")!!
            .map { ((it as Map<*, *>)["value"] as Map<*, *>)["name"] as String }

    private suspend fun settle(session: ColophonSession) {
        repeat(40) { if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return; delay(150) }
        fail("the app did not settle: ${session.phase} ${session.lastError} ${session.homeIssues}")
    }

    @Test(timeout = 240_000)
    fun oneReadBesideTheOpenLibrary() = runBlocking<Unit> {
        val relay = RelayHome(base)
        var online = true
        val wire = relay.transport()
        val reader = Reader { request -> if (online) wire.send(request) else throw HomeTransportException.Offline("no network") }
        // Another app of the person's made the library and keeps the journal in it; this app's own key is a key of it too.
        val writer = Device(namespaces = listOf("journal", "notes"), additional = listOf(AdditionalController(reader.owner, "Test phone")),
            homes = listOf(HomeConfiguration("$base/", "Test home", request = { a -> relay.start(a); relay.memberRequest(a) }, transport = relay.transport())))
        try {
            writer.session.create()
            assertEquals(SessionPhase.Ready, writer.session.phase, writer.describe())
            val library = writer.session.libraryId!!
            writer.session.perform(DomainCommand("journal", "journal", """{"id":"j1","name":"Mornings"}"""), writer.session.observedRevision)
            settle(writer.session)
            val asked = writer.session.scanRequest(ColophonDevice.askToJoin(reader.app, LibraryAddress(library, "$base/")))
            writer.session.approve(asked.request, asked.pairing)
            settle(writer.session)
            var tries = 0
            do { reader.flow.start(); if (reader.flow.session == null) delay(200) } while (reader.flow.session == null && ++tries < 40)
            val open = assertIs<LibraryFlowState.Open>(reader.flow.state.value).session
            settle(open)

            // Not let in: said as it is, with nothing opened or changed. A part the library doesn't keep is not a question of access.
            var ran = false
            assertEquals(LookOutcome.NeedsAccess, reader.flow.look("journal") { ran = true })
            assertEquals(LookOutcome.Unavailable, reader.flow.look("games.chess") { ran = true })
            assertTrue(!ran && !reader.looking.exists())
            assertTrue("journal" !in grant(open).namespaces, "asking changes nothing")
            // The app's own part is read where it is open.
            assertEquals(LookOutcome.Looked(true), reader.flow.look("notes") { it === open })

            // The person let this app read the part, on the device that has the library's key. The reader's key may have
            // declared what the library lacked in the meantime, so the writer catches up first.
            settle(writer.session)
            writer.session.performAct("member.access", """{"member":"${open.memberId}","records":[{"access":"read","namespace":"journal"}]}""")
            settle(writer.session); settle(open)
            assertEquals(LookOutcome.Looked(listOf("Mornings")), reader.flow.look("journal", read = ::names))
            assertTrue("journal" in grant(open).readable && "journal" !in grant(open).writable, "${grant(open)}")

            // Two at once take turns, in sessions of their own that refuse writes and close.
            var running = 0; var most = 0
            val seen = ArrayList<ColophonSession>()
            val both = (1..2).map { async { reader.flow.look("journal") { s ->
                seen.add(s); most = maxOf(most, ++running)
                try { names(s) } finally { running-- }
            } } }.awaitAll()
            assertEquals(List(2) { LookOutcome.Looked(listOf("Mornings")) }, both)
            assertEquals(1, most)
            assertTrue(seen.none { it === open })
            for (closed in seen) assertFails { names(closed) }
            assertEquals(LookOutcome.Failed, reader.flow.look("journal") { s ->
                s.perform(DomainCommand("journal", "journal", """{"id":"j2","name":"No"}"""), s.observedRevision)
            })
            assertTrue(reader.medium.listing().none { it.path.startsWith("ops/") && "/journal/" in it.path }, "nothing of the part among the app's own records")
            assertTrue(open.hasUsableContent && reader.flow.session === open)

            // Without the home an earlier look answers; one that never had the part says so rather than "nothing there".
            online = false
            reader.clock = 600_000
            assertEquals(LookOutcome.Looked(listOf("Mornings")), reader.flow.look("journal", read = ::names))
            assertTrue(reader.looking.deleteRecursively())
            assertEquals(LookOutcome.Failed, reader.flow.look("journal", read = ::names))
            assertTrue(reader.looking.exists())

            reader.flow.leave()
            assertTrue(!reader.looking.exists(), "leaving takes the side copies away")
            assertEquals(LookOutcome.Unavailable, reader.flow.look("journal", read = ::names))
        } finally { reader.close(); writer.close(); relay.stop() }
    }

    @Test(timeout = 60_000)
    fun aLibraryWithoutAHomeHasNothingOfAnotherPartHere() = runBlocking<Unit> {
        val reader = Reader(null)
        try {
            reader.flow.start()
            reader.flow.startNewLibrary()
            val open = assertIs<LibraryFlowState.Open>(reader.flow.state.value).session
            assertEquals(LookOutcome.Unavailable, reader.flow.look("journal", read = ::names))
            assertTrue(!reader.looking.exists())
            assertEquals(LookOutcome.Looked(true), reader.flow.look("notes") { it === open })
        } finally { reader.close() }
    }

    private fun grant(session: ColophonSession) = session.state.value.members.first { it.id == session.memberId }.grant!!
}

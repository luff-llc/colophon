package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** An app whose copy of its library no longer checks out: nothing opens it, nothing deletes it, and the person has a way on. */
class DamagedCopyTest {
    private val words = LibraryFlowWords(appName = "Taupe", items = "notes", device = "phone")
    private val genesis = "authority/00000001.json"

    private fun put(id: String) = DomainCommand("notes", "note.put", Json.write(mapOf("id" to id, "text" to id)))
    private suspend fun ColophonSession.note(id: String) = perform(put(id), observedRevision)
    private fun File.all(): Map<String, String> = walkTopDown().filter { it.isFile }.associate {
        it.relativeTo(this).path to java.util.Base64.getEncoder().encodeToString(it.readBytes()) }
    private fun PhonesAtAHome.Phone.asides() = dir.listFiles()!!.filter { it.name.startsWith("records set aside ") }

    /** The app stopped, and its library's first record is [text] now. What was there. */
    private suspend fun PhonesAtAHome.Phone.damage(text: String): Map<String, String> {
        flow.session?.shutdown()
        File(dir, "records/$genesis").writeText(text)
        return File(dir, "records").all()
    }

    private fun PhonesAtAHome.Phone.saysItIsDamaged(ways: List<LibraryFlowWords.WayOn>) {
        assertIs<LibraryFlowState.Unavailable>(flow.state.value, "${flow.notice.value}")
        val reason = flow.reason.value
        assertEquals("copyDamaged", reason?.code)
        assertEquals(ways, words.cannotOpenWays(flow.state.value, reason))
        assertEquals("The copy of your library on this phone is damaged", words.screen(flow.state.value, reason = reason)?.title)
    }

    @Test(timeout = 240_000)
    fun aFreshCopyComesFromTheHomeAndTheDamagedOneIsKept() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged")
        val folder = Files.createTempDirectory("colophon-outbox-").toFile()
        try {
            val maker = test.Phone("Phone")
            val address = test.library(maker)
            val library = maker.session.libraryId
            maker.session.note("sent")
            test.pass(1000); assertTrue(maker.session.syncNow())
            // Let in by the passkey, as another phone is.
            val other = test.Phone("Other phone")
            other.flow.start(); other.flow.signInWithPasskey(address)
            assertEquals(library, other.session.libraryId)
            test.pass(1000); assertTrue(other.session.syncNow())

            for ((phone, text) in listOf(maker to "{}", other to "not a record")) {
                // One change the home never heard of, in the library here and followed by the outbox.
                phone.online = false
                val outbox = LibraryOutbox(File(folder, phone.name), MemoryDeviceSecrets())
                val ticket = outbox.add(put("unsent on ${phone.name}"))
                outbox.drain(phone.session)
                assertIs<OutboxFate.Applied>(outbox.fate(ticket.id))
                val had = phone.damage(text)

                phone.launch().start()
                phone.saysItIsDamaged(listOf(LibraryFlowWords.WayOn.FRESH_COPY, LibraryFlowWords.WayOn.TRY_AGAIN))
                // Trying again, or coming back to the app, changes nothing here.
                phone.flow.start(); phone.flow.foreground()
                phone.saysItIsDamaged(listOf(LibraryFlowWords.WayOn.FRESH_COPY, LibraryFlowWords.WayOn.TRY_AGAIN))
                assertEquals(had, File(phone.dir, "records").all())
                assertEquals(listOf(), phone.asides())

                // While the home can't be reached: the damaged copy is aside, and the app goes on asking.
                phone.flow.onSetAside = { outbox.copySetAside(it) }
                phone.flow.getFreshCopy()
                assertIs<LibraryFlowState.Unreachable>(phone.flow.state.value, "${phone.flow.notice.value}")
                assertEquals(had, phone.asides().single().all())
                val refused = assertIs<OutboxFate.Refused>(outbox.fate(ticket.id))
                assertEquals("copyDamaged", refused.reason.code)
                // Once only: there is no damaged copy any more.
                phone.flow.getFreshCopy()
                assertEquals(1, phone.asides().size)

                phone.online = true
                phone.flow.start()
                assertEquals(library, phone.session.libraryId, "${phone.flow.notice.value}")
                test.pass(1000); assertTrue(phone.session.syncNow(), "${phone.session.lastError}")
                assertEquals(1, admitted(phone.session), "what the home has, and no more")
                assertNull(phone.flow.notice.value)
                assertEquals(had, phone.asides().single().all(), "kept as it was")
                phone.flow.session?.shutdown()
                phone.launch().start()
                assertEquals(1, admitted(phone.session))
            }

            // Both still write, and the other gets it.
            maker.session.note("later")
            test.pass(1000); assertTrue(maker.session.syncNow(), "${maker.session.lastError}")
            other.session.note("later there")
            test.pass(1000); assertTrue(other.session.syncNow()); assertTrue(maker.session.syncNow())
            assertEquals(3, admitted(other.session)); assertEquals(3, admitted(maker.session))
        } finally { test.close(); folder.deleteRecursively() }
    }

    @Test(timeout = 120_000)
    fun withoutAHomeThePersonLeavesAndTheCopyIsKept() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-alone")
        try {
            val phone = test.Phone("Phone")
            phone.flow.start(); phone.flow.startNewLibrary()
            val library = phone.session.libraryId
            phone.session.note("only here")
            val had = phone.damage("{}")
            phone.launch().start()
            phone.saysItIsDamaged(listOf(LibraryFlowWords.WayOn.LEAVE, LibraryFlowWords.WayOn.TRY_AGAIN))
            assertTrue("can’t be opened again" in words.reason(phone.flow.reason.value!!).line)
            // No home to get one from: nothing happens.
            phone.flow.getFreshCopy()
            assertEquals(had, File(phone.dir, "records").all())

            phone.flow.leave()
            assertIs<LibraryFlowState.FirstOpen>(phone.flow.state.value, "${phone.flow.notice.value}")
            assertEquals(had, phone.asides().single().all())
            assertNull(phone.app.notes.read())
            phone.flow.startNewLibrary()
            assertNotEquals(library, phone.session.libraryId)
            assertTrue(phone.session.hasUsableContent)
            assertEquals(had, phone.asides().single().all())
            assertFalse(DeviceAuthority.isDamaged(phone.app.medium, test.now.get()))
        } finally { test.close() }
    }

    /** The damaged copy is the earlier of two libraries here: it is kept, and the one this phone's note names opens. */
    @Test(timeout = 180_000)
    fun besideAnotherLibraryThatOneOpens() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-beside")
        try {
            val old = test.Phone("Old phone")
            val address = test.library(old)
            for (decided in listOf(false, true)) {
                val phone = test.Phone("Phone $decided")
                phone.flow.start(); phone.flow.startNewLibrary()
                phone.session.note("only here")
                repeat(2) { test.pass(1000); old.session.syncNow(); test.relay.tick() }
                phone.flow.useExistingLibrary(address)
                assertIs<LibraryFlowState.OtherLibrary>(phone.flow.state.value, "${phone.flow.notice.value}")
                if (decided) phone.flow.continueWithoutCombining()
                val had = phone.damage("{}")
                phone.launch().start()
                phone.saysItIsDamaged(listOf(LibraryFlowWords.WayOn.FRESH_COPY, LibraryFlowWords.WayOn.TRY_AGAIN))
                phone.flow.getFreshCopy()
                assertEquals(old.session.libraryId, phone.session.libraryId, "${phone.flow.state.value} ${phone.flow.notice.value}")
                assertTrue(phone.session.hasUsableContent)
                assertEquals(had, phone.asides().single().all())
                phone.session.shutdown()
                phone.launch().start()
                assertEquals(old.session.libraryId, phone.session.libraryId, "${phone.flow.state.value} ${phone.flow.notice.value}")
            }
        } finally { test.close() }
    }
}

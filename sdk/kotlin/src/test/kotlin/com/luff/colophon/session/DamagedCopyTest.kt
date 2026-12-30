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
                val secrets = MemoryDeviceSecrets()
                var outbox = LibraryOutbox(File(folder, phone.name), secrets)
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
                // Storage that can't move it changes nothing, and nothing is said of the change in it.
                phone.flow.onSetAside = { library, at -> outbox.copySetAside(library, at) }
                phone.cannotMove = true
                phone.flow.getFreshCopy()
                phone.cannotMove = false
                assertEquals(had, File(phone.dir, "records").all())
                assertIs<OutboxFate.Applied>(outbox.fate(ticket.id))
                phone.launch().start()
                // The app is stopped once the copy is aside, before the outbox heard of it.
                phone.flow.onSetAside = { _, _ -> false }
                phone.flow.getFreshCopy()
                assertIs<LibraryFlowState.Unreachable>(phone.flow.state.value, "${phone.flow.notice.value}")
                assertEquals(had, phone.asides().single().all())
                assertIs<OutboxFate.Applied>(outbox.fate(ticket.id))
                phone.launch().onSetAside = { library, at -> outbox.copySetAside(library, at) }
                phone.flow.start()
                // It says so until the person knows, also after the app starts again.
                repeat(2) {
                    assertEquals("copyDamaged", assertIs<OutboxFate.Refused>(outbox.fate(ticket.id)).reason.code)
                    val left = outbox.status.value.leftBehind.single()
                    assertEquals(ticket.id to "note.put", left.id to left.kind)
                    outbox = LibraryOutbox(File(folder, phone.name), secrets)
                    outbox.restore()
                }
                outbox.forgetLeftBehind(listOf(ticket.id))
                assertEquals(OutboxStatus(), outbox.status.value)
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

    /** What this phone knew of the library stays when its copy goes: a home that shows less of the history isn't believed. */
    @Test(timeout = 240_000)
    fun aHomeThatWentBackGivesNothingOlder() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-back")
        try {
            val maker = test.Phone("Phone")
            val address = test.library(maker)
            val other = test.Phone("Other phone")
            other.flow.start(); other.flow.signInWithPasskey(address)
            val lost = checkNotNull(other.session.memberId)
            val library = checkNotNull(maker.session.libraryId)
            test.pass(1000); assertTrue(other.session.syncNow()); assertTrue(maker.session.syncNow())
            maker.session.note("sent"); assertTrue(maker.session.syncNow())
            // What the home answers now is what it answers again, once it went back.
            val then = HashMap<String, com.luff.colophon.HttpAnswer>()
            fun of(request: com.luff.colophon.HttpRequest) = request.url.removePrefix(test.base).takeIf { request.method == com.luff.colophon.HttpMethod.GET && (it == "/head" || it.startsWith("/authority")) }
            maker.damage("{}"); maker.launch().start()
            maker.answered = { request, answer -> of(request)?.let { then.putIfAbsent(it.substringBefore('?'), answer) }; answer }
            maker.flow.getFreshCopy()
            assertEquals(setOf("/head", "/authority"), then.keys, "${maker.flow.notice.value}")
            val had = (Json.obj(then.getValue("/authority").body.toString(Charsets.UTF_8))!!["entries"] as List<*>).size.toLong()
            maker.answered = { _, answer -> answer }
            test.pass(1000); assertTrue(maker.session.syncNow())
            fun ended() = maker.session.state.value.members.single { it.id == lost }.revokedAt != null
            assertFalse(ended())
            maker.session.revoke(lost)
            test.pass(1000); assertTrue(maker.session.syncNow(), "${maker.session.lastError}")
            assertTrue(ended())
            maker.session.saveForNextOpen()
            // A save that fails, as on a full disk, is only noted: without it there is nothing to set aside below.
            assertTrue(File(maker.dir, "session").listFiles()!!.any { File(it, "checkpoint").isFile && it.name.startsWith("saved-") },
                "nothing was saved: ${maker.session.lastError} ${maker.session.phase}")

            maker.damage("{}"); maker.launch().start()
            maker.answered = { request, answer -> of(request)?.let { path ->
                // As a home does: it answers no read at an entry it doesn't hold.
                if (path != "/head" && checkNotNull(asOf(request)) > had) HOLDS_LESS else then[path.substringBefore('?')]
            } ?: answer }
            val known = File(maker.dir, "session/history-$library.json")
            maker.flow.getFreshCopy()
            assertNull(maker.flow.session, "the home had more")
            fun saysTheHomeShowsLess() {
                assertEquals("homeShowsLess", maker.flow.reason.value?.code, "${maker.flow.notice.value}")
                assertEquals(listOf(LibraryFlowWords.WayOn.TRY_AGAIN), words.cannotOpenWays(maker.flow.state.value, maker.flow.reason.value))
                val said = checkNotNull(words.screen(maker.flow.state.value, reason = maker.flow.reason.value))
                assertEquals("Your library’s home shows an older version of it", said.title)
                assertTrue("The home is missing changes your library already had, so Taupe doesn’t open the older one." in said.lines.single(), "$said")
            }
            saysTheHomeShowsLess()
            assertFalse(File(maker.dir, "records/$genesis").exists(), "nothing older is kept")
            // Also after the app was stopped.
            maker.launch().start()
            assertNull(maker.flow.session)
            saysTheHomeShowsLess()
            // Without the note of how far the home had it, what the engine had verified still holds.
            assertTrue(known.delete())
            maker.flow.start()
            assertTrue(ended(), "the removed phone stays out")
            assertFalse(maker.session.syncNow())
            assertTrue(ended())
            // The home has all of it again.
            maker.answered = { _, answer -> answer }
            test.pass(60_000)
            assertTrue(maker.session.syncNow(), "${maker.session.lastError} ${maker.session.homeFaults}")
            assertTrue(ended())
            assertEquals(1, admitted(maker.session))
            assertEquals(2, maker.asides().size)
            // Nothing of what the engine had read is deleted either.
            assertEquals(2, File(maker.dir, "session").listFiles()!!.count { it.name.startsWith("engine set aside ") })
        } finally { test.close() }
    }

    /**
     * The home itself holds less than this phone knows it had. It is asked again by itself, and another address that had it all
     * serves it meanwhile. A note of that which was changed counts as none.
     */
    @Test(timeout = 240_000)
    fun aHomeThatHoldsLessIsSaidAndAskedAgain() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-less")
        try {
            val maker = test.Phone("Phone")
            test.library(maker)
            maker.session.note("sent"); assertTrue(maker.session.syncNow())
            val library = checkNotNull(maker.session.libraryId)
            val marks = maker.app.historyMarks
            val had = checkNotNull(marks.read(library))
            assertEquals(listOf(test.base), had.homes.map { it.trimEnd('/') })
            val file = File(maker.dir, "session/history-$library.json")
            val whole = file.readText()
            // Changed by one digit it says nothing, and the next sync writes it anew.
            file.writeText(whole.replace("\"seq\":\"${had.head.seq}\"", "\"seq\":\"${had.head.seq + 1}\""))
            assertTrue(file.readText() != whole)
            assertNull(marks.read(library))
            file.writeText(whole)
            assertEquals(had, marks.read(library))

            marks.raise(library, KnownHead(had.head.seq + 1, had.head.digest), listOf(test.base))
            maker.damage("{}"); maker.launch().start(); maker.flow.getFreshCopy()
            assertNull(maker.flow.session)
            assertEquals("homeShowsLess", maker.flow.reason.value?.code, "${maker.flow.notice.value}")
            maker.flow.foreground()
            assertEquals("homeShowsLess", maker.flow.reason.value?.code, "${maker.flow.notice.value}")
            assertFalse(File(maker.dir, "records/$genesis").exists(), "nothing older is kept")
            // The home has it again: the return to the app is enough.
            file.writeText(whole)
            maker.flow.foreground()
            assertEquals(library, maker.flow.session?.libraryId, "${maker.flow.reason.value?.code} ${maker.flow.notice.value}")
        } finally { test.close() }
    }

    /** The library moved: where its new home is behind, the one that had it all is read. */
    @Test(timeout = 240_000)
    fun aNewHomeThatIsBehindLeavesTheOneBefore() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-moved")
        try {
            val maker = test.Phone("Phone")
            test.library(maker)
            maker.session.note("sent"); assertTrue(maker.session.syncNow())
            val library = checkNotNull(maker.session.libraryId)
            maker.session.flushCheckpoint()
            val note = checkNotNull(maker.app.notes.read())
            val moved = "https://moved.test/v1/accounts/moved"
            maker.app.notes.write(note.copy(home = moved))
            maker.damage("{}")
            // Refused for another cause, with a head as far as before, it isn't said to show less, and nobody else is asked.
            val had = checkNotNull(maker.app.historyMarks.read(library)).head.seq
            var ends = had
            var of = library
            maker.heard = { request -> if (!request.url.startsWith(moved)) null else if (request.url.endsWith("/head")) headAt(of, ends) else HOLDS_LESS }
            maker.launch().start(); maker.flow.getFreshCopy()
            assertNull(maker.flow.session)
            assertEquals("unexpected", maker.flow.reason.value?.code)
            assertTrue(LibraryFlowWords.WayOn.LEAVE in words.cannotOpenWays(maker.flow.state.value, maker.flow.reason.value))
            // Nor with a shorter head of another library that is at that address now.
            ends = had - 1; of = "0".repeat(64)
            maker.launch().start()
            assertEquals("unexpected", maker.flow.reason.value?.code, "${maker.flow.notice.value}")
            of = library
            maker.launch().start()
            assertEquals(library, maker.flow.session?.libraryId, "${maker.flow.reason.value?.code} ${maker.flow.notice.value}")
            assertTrue(maker.sent.any { "moved.test" in it })
        } finally { test.close() }
    }

    /** With what this phone knew gone too, a fresh copy can't be checked: the library opens, and the person is told until they answer. */
    @Test(timeout = 240_000)
    fun aFreshCopyThatCannotBeCheckedSaysSo() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-unchecked")
        try {
            val maker = test.Phone("Phone")
            test.library(maker)
            maker.session.note("sent"); assertTrue(maker.session.syncNow())
            val mark = File(maker.dir, "session/history-${maker.session.libraryId}.json")
            for (gone in listOf(true, false)) {
                maker.session.flushCheckpoint()
                maker.damage("{}")
                if (gone) assertTrue(mark.delete()) else mark.writeText("{")
                val known = File(maker.dir, "session").listFiles()!!.single { it.name.startsWith("saved-") }.let { File(it, "verifier") }
                if (gone) assertTrue(known.delete()) else known.writeBytes(known.readBytes().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() })
                maker.launch().start(); maker.flow.getFreshCopy()
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.FreshCopyUnchecked, maker.flow.notice.value)
                assertTrue("couldn’t check" in words.notice(LibraryFlowNotice.FreshCopyUnchecked))
                // Also after coming back to the app, and after it was stopped.
                maker.flow.foreground()
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.FreshCopyUnchecked, maker.flow.notice.value)
                maker.flow.session?.shutdown(); maker.launch().start()
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.FreshCopyUnchecked, maker.flow.notice.value)
                maker.flow.dismissNotice()
                assertNull(maker.flow.notice.value)
                maker.flow.session?.shutdown(); maker.launch().start()
                assertNull(maker.flow.notice.value)
                test.pass(1000); assertTrue(maker.session.syncNow(), "${maker.session.lastError}")
                assertEquals(1, admitted(maker.session))
            }
            // Either of the two can be read: nothing to say.
            for (left in listOf("mark", "verifier")) {
                maker.session.flushCheckpoint()
                maker.damage("{}")
                if (left == "verifier") assertTrue(mark.delete())
                else assertTrue(File(maker.dir, "session").listFiles()!!.single { it.name.startsWith("saved-") }.let { File(it, "verifier") }.delete())
                maker.launch().start(); maker.flow.getFreshCopy()
                assertIs<LibraryFlowState.Open>(maker.flow.state.value)
                assertNull(maker.flow.notice.value)
                assertTrue(maker.session.syncNow(), "${maker.session.lastError}")
                assertTrue(mark.isFile)
            }
        } finally { test.close() }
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

    /** Records without a note, as files of an earlier installation are: leaving puts them aside. */
    @Test(timeout = 120_000)
    fun withoutANoteThePersonLeavesToo() = runBlocking<Unit> {
        val test = PhonesAtAHome("damaged-unknown")
        try {
            val phone = test.Phone("Phone")
            phone.flow.start(); phone.flow.startNewLibrary()
            phone.app.notes.clear()
            val had = phone.damage("{}")
            phone.launch().start()
            phone.saysItIsDamaged(listOf(LibraryFlowWords.WayOn.LEAVE, LibraryFlowWords.WayOn.TRY_AGAIN))
            phone.flow.leave()
            assertIs<LibraryFlowState.FirstOpen>(phone.flow.state.value, "${phone.flow.notice.value}")
            assertEquals(had, phone.asides().single().all())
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

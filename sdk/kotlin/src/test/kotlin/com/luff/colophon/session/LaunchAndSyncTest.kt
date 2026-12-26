package com.luff.colophon.session

import com.luff.colophon.ExchangeFault
import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a person sees while a library opens, while this phone waits to be let in, and of its sync. At the real relay. */
class LaunchAndSyncTest {
    private val words = LibraryFlowWords("Taupe", "notes")

    @Test(timeout = 300_000)
    fun theSyncStatusSaysWhatIsWrongAndSinceWhen() = runBlocking<Unit> {
        val test = PhonesAtAHome("sync-status")
        try {
            val phone = test.Phone("Phone")
            phone.flow.start(); phone.flow.startNewLibrary()
            fun page() = phone.flow.facts(phone.session.state.value)
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.DeviceOnly, page().sync)
            phone.flow.addPasskey()
            test.relay.tick(); test.pass(1000)
            assertTrue(phone.session.syncNow())
            phone.session.stopSync()
            val last = test.now.get()
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.Synced(last), page().sync)
            assertEquals("Kept at Home", words.rowStatus(page().sync, page().homes.first()))
            suspend fun sync(): LibrarySyncStatus { test.pass(60_000); phone.session.syncNow(); return page().sync }

            // The home refuses what this phone writes: it still answers, and nothing was synced.
            phone.session.perform(DomainCommand("notes", "note.put", """{"id":"a","text":"a"}"""), phone.session.observedRevision)
            phone.heard = { if (it.method == HttpMethod.GET) null else
                HttpAnswer(507u, listOf(Header("Content-Type", "application/json")), """{"result":"refused:overQuota"}""".toByteArray()) }
            val full = sync()
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.Refused(LibraryRefusal.HOME_FULL, last), full)
            assertEquals("Home full", words.rowStatus(full, page().homes.first()))
            assertTrue(words.syncLine(full, last)!!.let { it.startsWith("Not synced since ") && "Your home is full" in it })
            // A home with a fault of its own answers: it is not "offline", nor is it a refusal.
            for (status in listOf(500u, 503u)) {
                phone.heard = { HttpAnswer(status, listOf(), if (status == 503u) """{"result":"unavailable"}""".toByteArray() else ByteArray(0)) }
                assertEquals<LibrarySyncStatus>(LibrarySyncStatus.HomeBusy(last), sync(), "$status")
            }
            phone.heard = { null }
            phone.online = false
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.Offline(last), sync())
            val offline = phone.session.state.value
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.Offline(last), offline.copy(syncState = HomeSyncState.Syncing).syncStatus, "not while the next try runs")
            phone.online = true
            assertEquals<LibrarySyncStatus>(LibrarySyncStatus.Synced(test.now.get() + 60_000), sync())

            // A change this version can't read: the update is what helps.
            val unread = HomeFault("home", ExchangeFault(ExchangeFaultKind.NO_PROGRESS, "home", null, "authority", "newerFormat", null, null, null, null, listOf(), null))
            val stuck = phone.session.state.value.let { it.copy(settledSyncState = HomeSyncState.Error("x"), homeFaults = listOf(unread)) }
            assertIs<LibrarySyncStatus.UpdateNeeded>(stuck.syncStatus)
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun theFirstOpenNeverStartsASecondLibraryByItself() = runBlocking<Unit> {
        val test = PhonesAtAHome("first-open")
        try {
            val address = test.library(test.Phone("Old phone"))
            val phone = test.Phone("Phone")
            phone.flow.start()
            test.closesPrompt = true
            phone.flow.signInWithPasskey(address)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyCancelled, phone.flow.notice.value)
            phone.online = false
            phone.flow.signInWithPasskey(address)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyLibraryNotReached, phone.flow.notice.value)
            assertEquals<LibraryFlowState>(LibraryFlowState.FirstOpen, phone.flow.state.value)
            phone.flow.startNewLibrary()
            val made = phone.session.libraryId

            // Stopped after the library was made and before the app noted which one it is: the next open finishes that.
            phone.session.shutdown()
            assertTrue(File(phone.dir, "note.json").delete())
            phone.launch().start()
            assertEquals(made, phone.session.libraryId)
            assertEquals(made, assertNotNull(FileDeviceNote(File(phone.dir, "note.json")).read()).account)
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun aWaitingPhoneKeepsItsCodeAndALibraryThatIsGoneSaysSo() = runBlocking<Unit> {
        val test = PhonesAtAHome("waiting-check")
        try {
            val old = test.Phone("Old phone")
            val address = test.library(old)
            val phone = test.Phone("Phone"); val other = test.Phone("Other phone")
            phone.flow.start(); phone.flow.askAnotherDevice(address)
            other.flow.start(); other.flow.startNewLibrary(); other.flow.askForExistingLibrary(address)
            val code = phone.waiting.code
            assertNull(phone.waiting.checkedAtMs)
            test.pass(5_000)
            val checked = test.now.get()
            phone.flow.checkWaiting(); other.flow.checkWaiting()
            assertEquals<Long?>(checked, phone.waiting.checkedAtMs)
            assertEquals<Long?>(checked, other.flow.existingLibraryRequest.value?.checkedAtMs)
            assertTrue("Checked just now" in words.screen(phone.waiting, checked)!!.lines)

            // Out of reach, or a home with a fault: the code and the last check's time stay, with no notice over them.
            for (away in listOf<() -> Unit>({ phone.online = false; other.online = false },
                { phone.online = true; phone.heard = { HttpAnswer(500u, listOf(), ByteArray(0)) } })) {
                away()
                test.pass(120_000)
                phone.flow.checkWaiting(); other.flow.checkWaiting()
                assertEquals(code, phone.waiting.code)
                assertTrue(phone.waiting.cannotReachHome && phone.waiting.checkedAtMs == checked)
                assertTrue(words.waitingOffline in words.screen(phone.waiting, test.now.get())!!.lines)
                assertTrue(other.flow.existingLibraryRequest.value!!.let { it.cannotReachHome && it.checkedAtMs == checked })
                assertTrue(phone.flow.notice.value == null && other.flow.notice.value == null)
            }

            // The home no longer has the library: waiting can't help, leaving can.
            phone.heard = { HttpAnswer(410u, listOf(), ByteArray(0)) }
            phone.flow.checkWaiting()
            val state = phone.flow.state.value
            val reason = assertNotNull(phone.flow.reason.value)
            assertEquals("Your library’s home no longer has it", words.screen(state, reason = reason)!!.title)
            assertEquals(LibraryFlowWords.WayOn.LEAVE, words.cannotOpenWays(state, reason).first())
            phone.flow.leave()
            assertEquals<LibraryFlowState>(LibraryFlowState.FirstOpen, phone.flow.state.value)
            phone.heard = { null }

            // Let in: the screen that watches opens the library by itself.
            phone.flow.askAnotherDevice(address)
            val watching = launch { phone.flow.watchWaiting(everyMs = 100) }
            old.flow.allow(assertNotNull(old.flow.read(phone.waiting.code, RequestSource.CAMERA)))
            phone.flow.state.first { it is LibraryFlowState.Open }
            watching.cancel()
        } finally { test.close() }
    }
}

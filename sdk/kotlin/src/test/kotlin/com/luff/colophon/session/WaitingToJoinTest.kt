package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A phone that asked to join: its request says when it ends, stays up offline, and is asked anew after its end. */
class WaitingToJoinTest {
    private val words = LibraryFlowWords("Taupe", "books")

    @Test(timeout = 300_000) fun aRequestStaysUpOfflineAndEndsWithAskAgain() = runBlocking<Unit> {
        val phones = PhonesAtAHome("waiting")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.askAnotherDevice(address)
            val first = new.waiting
            assertEquals(DeviceLibraryFlow.requestEnd(DeviceLibraryFlow.requestEnvelope(first.code)!!), first.endsMs)

            // Not online: the code stays, also after the app was stopped, and the screen says it keeps asking.
            new.online = false
            new.flow.checkAgain()
            assertEquals(first.code, new.waiting.code)
            assertTrue(new.waiting.cannotReachHome)
            new.launch().start()
            assertEquals(first.code, new.waiting.code)
            assertTrue(words.screen(new.waiting, phones.now.get())!!.lines.contains(words.waitingOffline))
            new.online = true
            new.flow.checkAgain()
            assertTrue(!new.waiting.cannotReachHome)
            assertEquals(LibraryFlowNotice.NotLetInYet, new.flow.notice.value)
            // Ask Again is for a request that ended: this one still waits.
            new.flow.askAgain()
            assertEquals(LibraryFlowNotice.CouldNotFinish, new.flow.notice.value)
            assertEquals(first.code, new.waiting.code)

            phones.pass(DeviceLibraryFlow.REQUEST_LIFETIME_MS)
            assertNull(old.flow.read(first.code, RequestSource.CAMERA))
            assertEquals(LetInProblem.Ended(first.endsMs), old.flow.letInProblem.value)
            new.sent.clear()
            new.flow.checkAgain()
            assertEquals(listOf(), new.sent.toList(), "a request past its end is not checked")
            assertTrue(new.waiting.hasEnded(phones.now.get()))
            assertEquals("Your other device didn’t let this phone in", words.screen(new.waiting, phones.now.get())!!.title)

            new.flow.askAgain()
            val second = new.waiting
            assertNotEquals(first.code, second.code)
            assertTrue(!second.hasEnded(phones.now.get()))
            old.flow.allow(assertNotNull(old.flow.read(second.code, RequestSource.CAMERA), "${old.flow.letInProblem.value}"))
            assertNull(old.flow.notice.value)
            new.flow.checkAgain()
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")

            // Stop Asking forgets the request, so another library can be asked.
            val third = phones.Phone("Third phone")
            third.flow.start()
            third.flow.askAnotherDevice(address)
            third.flow.stopAsking()
            assertEquals(LibraryFlowState.FirstOpen, third.flow.state.value)
            third.flow.askAnotherDevice("${"cd".repeat(32)} https://phones.test/v1/accounts/waiting/")
            assertEquals("cd".repeat(32), third.waiting.address.libraryId)

            // The same for a library asked for beside the one this phone has.
            third.flow.stopAsking()
            third.flow.startNewLibrary()
            third.flow.askForExistingLibrary(address)
            val beside = assertNotNull(third.flow.existingLibraryRequest.value, "${third.flow.notice.value}")
            phones.pass(DeviceLibraryFlow.REQUEST_LIFETIME_MS)
            third.sent.clear()
            third.flow.checkExistingLibrary()
            assertEquals(listOf(), third.sent.toList())
            assertNull(third.flow.notice.value)
            third.flow.askAgainForExistingLibrary()
            val anew = assertNotNull(third.flow.existingLibraryRequest.value)
            assertNotEquals(beside.code, anew.code)
            assertNotNull(old.flow.read(anew.code, RequestSource.CAMERA), "${old.flow.letInProblem.value}")
        } finally { phones.close() }
    }
}

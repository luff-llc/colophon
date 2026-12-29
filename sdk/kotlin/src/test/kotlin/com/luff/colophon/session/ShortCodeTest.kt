package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** From Another Device: two phones meet by a short code at the home, and the check still decides who is let in. */
class ShortCodeTest {
    /** The core's rule for a typed code (`inbox::meeting_id`): case, dashes, spaces and look-alikes do not matter. */
    @Test fun aTypedCodeFindsTheMeetingOfTheShownOne() {
        assertEquals("b11a5838f29805775244817e69ae2ef92d3e29bf6df785508878904151163279", HomeInbox.meetingId("K7Q4-MP2X"))
        assertEquals(HomeInbox.meetingId("K0Q4-1P2X"), HomeInbox.meetingId("koq4 lp2x"))
        assertNull(HomeInbox.meetingId("K7Q4-MP2"))
        assertNull(HomeInbox.meetingId("K7Q4-MP2U"))
        repeat(50) { assertNotNull(HomeInbox.meetingId(HomeInbox.newCode())) }
        assertEquals("https://home.example:8443/v1/meetings", HomeInbox.meetingPlace("https://home.example:8443/v1/libraries/x/"))
    }

    @Test(timeout = 300_000) fun aPhoneIsLetInByAShortCodeAndItsCheck() = runBlocking<Unit> {
        val phones = PhonesAtAHome("code")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            assertNull(old.flow.letInByShortCode("K7Q4-MP2X"))
            assertEquals(LetInProblem.CodeNotFound, old.flow.letInProblem.value)

            // A code nobody typed ends, and another is shown.
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.askAnotherDevice()
            val unused = assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}")
            phones.pass(11 * 60_000)
            new.flow.watchAnotherDevice(1_000)
            assertTrue(new.flow.anotherDevice.value!!.hasEnded)
            assertNull(old.flow.letInByShortCode(unused.code))
            new.flow.askAnotherDevice()
            val code = assertNotNull(new.flow.anotherDevice.value).code

            // The screen that shows the code goes away as soon as the waiting one shows; the join goes on.
            val watch = launch { new.flow.watchAnotherDevice(1_000) }
            val typed = async { old.flow.letInByShortCode(code.lowercase()) }
            new.flow.state.first { it is LibraryFlowState.Waiting }
            watch.cancelAndJoin()
            val asking = assertNotNull(typed.await(), "${old.flow.letInProblem.value}")
            assertNull(new.flow.anotherDevice.value)
            assertEquals("Old phone", new.waiting.answeredBy)
            assertTrue(new.waiting.atHome)
            assertEquals("“Old phone” answered this phone’s code.", LibraryFlowWords("Taupe", "books").screen(new.waiting, phones.now.get())!!.lines.first())
            assertEquals("Taupe on New phone", asking.name)

            // The code found the device; only the check says whose request came back.
            assertTrue(asking.comparesCheck)
            assertEquals(new.waiting.check, asking.check)
            old.flow.allow(asking)
            assertEquals(LibraryFlowNotice.CompareCheckFirst(asking.name), old.flow.notice.value)
            assertTrue(old.flow.confirmCheck(asking))
            old.flow.allow(asking)
            assertNull(old.flow.notice.value)
            new.flow.joiningCheckMatches(new.waiting)
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")
        } finally { phones.close() }
    }

    /** While a passkey sign-in waits, a device of the library also answers the app's code, after a relaunch too. */
    @Test(timeout = 300_000) fun whileASignInWaitsACodeAsksForTheSameLibrary() = runBlocking<Unit> {
        val phones = PhonesAtAHome("waits")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            old.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${old.session.libraryKeys.first().id}"}}""")
            repeat(20) { if (!old.session.syncNow()) phones.pass(1_000) }
            assertTrue(old.session.syncNow(), "${old.session.homeFaults}")
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.signInWithPasskey(address)
            assertIs<LibraryFlowNotice.WaitsToBeLetIn>(new.flow.notice.value)
            new.launch().start()
            assertIs<LibraryFlowState.FoundRecords>(new.flow.state.value)
            new.flow.askAnotherDevice()
            val code = assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}").code
            val watch = launch { new.flow.watchAnotherDevice(1_000) }
            val asking = assertNotNull(old.flow.letInByShortCode(code), "${old.flow.letInProblem.value}")
            watch.join()
            assertEquals(new.waiting.check, asking.check)
            assertTrue(new.waiting.comparesCheck)
            assertNull(new.flow.existingLibraryRequest.value)
        } finally { phones.close() }
    }

    /** A phone with a library of its own asks for the other one beside it; the code is answered once. */
    /** The place comes from the library's records and the home's answer, not from a person: it is asked as it stands. */
    @Test(timeout = 300_000) fun aLibraryAtAnUnusualPlaceIsJoinedAndOpensAgain() = runBlocking<Unit> {
        val phones = PhonesAtAHome("unusual", base = "https://phones.test/v1/accounts/Not_Plain~1")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(11 * 60_000) // its first syncs behind it, as in the test above
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.askAnotherDevice()
            val code = assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}").code
            val watch = launch { new.flow.watchAnotherDevice(1_000) }
            val asking = assertNotNull(old.flow.letInByShortCode(code), "${old.flow.letInProblem.value}")
            watch.join()
            assertTrue(old.flow.confirmCheck(asking))
            old.flow.allow(asking)
            assertNull(old.flow.notice.value)
            new.flow.joiningCheckMatches(new.waiting)
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")
            val again = old.launch()
            again.start()
            assertIs<LibraryFlowState.Open>(again.state.value, "${again.notice.value}")
        } finally { phones.close() }
    }

    /**
     * A library may be at a number that no home could be added at: the code stays good and the join is tried. Java reads
     * no host in such an address, so the home isn't reached from here, and the person is told that.
     */
    @Test(timeout = 300_000) fun aLibraryAtANumberIsTriedAndItsHomeNotReached() = runBlocking<Unit> {
        val phones = PhonesAtAHome("number")
        try {
            for ((home, notice) in listOf("https://10.1" to LibraryFlowNotice.JoinFailed(JoinProblem.HOME_UNREACHABLE), "https://my_home.example" to null)) {
                val new = phones.Phone("New phone")
                val opened = """"label":"New phone","endsMs":${phones.now.get() + 600_000}"""
                val answer = """"answer":{"account":"${"ab".repeat(32)}","home":"$home","from":"Old phone"}"""
                new.heard = {
                    if ("/v1/meetings/" !in it.url) null
                    else if (it.method == HttpMethod.PUT) HttpAnswer(201u, listOf(), "{$opened}".toByteArray())
                    else HttpAnswer(200u, listOf(), "{$opened,$answer}".toByteArray())
                }
                new.flow.start()
                new.flow.askAnotherDevice()
                assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}")
                new.flow.watchAnotherDevice(1_000)
                // Only an answer that no home can have ends the code.
                assertEquals(notice == null, new.flow.anotherDevice.value?.hasEnded == true, home)
                assertEquals<Any?>(notice, new.flow.notice.value, home)
                assertIs<LibraryFlowState.FirstOpen>(new.flow.state.value)
            }
        } finally { phones.close() }
    }

    @Test(timeout = 300_000) fun aCodeIsAnsweredOnceAlsoByAPhoneWithALibrary() = runBlocking<Unit> {
        val phones = PhonesAtAHome("answered")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            val new = phones.Phone("New phone")
            new.flow.start(); new.flow.startNewLibrary()
            new.flow.askAnotherDevice()
            val code = assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}").code
            // Out of reach for a while: the code stays up.
            new.online = false
            val watch = launch { new.flow.watchAnotherDevice(1_000) }
            new.flow.anotherDevice.first { it?.cannotReachHome == true }
            new.online = true
            val typed = async { old.flow.letInByShortCode(code) }
            old.flow.awaitingCodeFrom.first { it != null }
            assertEquals("New phone", old.flow.awaitingCodeFrom.value)
            assertNull(old.flow.letInByShortCode(code))
            assertEquals(LetInProblem.CodeNotFound, old.flow.letInProblem.value)
            watch.join()
            val asking = assertNotNull(typed.await(), "${old.flow.letInProblem.value}")
            val asked = assertNotNull(new.flow.existingLibraryRequest.value, "${new.flow.notice.value}")
            assertEquals("Old phone", asked.answeredBy)
            assertIs<LibraryFlowState.Open>(new.flow.state.value)
            old.flow.refuse(asking)
            new.flow.checkExistingLibrary()
            assertNotNull(new.flow.existingLibraryRequest.value?.declinedAtMs)
            // Cancel closes the code: it finds nobody any more.
            new.flow.stopAskingForExistingLibrary()
            new.flow.askAnotherDevice()
            val closed = assertNotNull(new.flow.anotherDevice.value).code
            new.flow.stopAskingAnotherDevice()
            assertNull(new.flow.anotherDevice.value)
            assertNull(old.flow.letInByShortCode(closed))
            assertFalse(old.flow.letInProblem.value == null)
        } finally { phones.close() }
    }
}

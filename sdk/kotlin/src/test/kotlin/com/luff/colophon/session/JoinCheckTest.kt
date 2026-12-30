package com.luff.colophon.session

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A phone that asked by a short code opens the library only once the person said that both devices show the same. */
class JoinCheckTest {
    private val words = LibraryFlowWords("Taupe", "books")

    /** [new] shows a short code and [old] types it; the request to check on [old]. */
    private suspend fun CoroutineScope.meet(new: PhonesAtAHome.Phone, old: PhonesAtAHome.Phone): DeviceAsking {
        new.flow.askAnotherDevice()
        val code = assertNotNull(new.flow.anotherDevice.value, "${new.flow.notice.value}").code
        val typed = async { old.flow.letInByShortCode(code) }
        new.flow.watchAnotherDevice(500)
        return assertNotNull(typed.await(), "${old.flow.letInProblem.value}")
    }
    private suspend fun PhonesAtAHome.Phone.allow(asking: DeviceAsking) {
        assertTrue(flow.confirmCheck(asking))
        flow.allow(asking)
        assertNull(flow.notice.value)
    }
    /** What a phone holds of a library that isn't its own request. */
    private fun kept(medium: RecordMedium) = medium.listing().map { it.path }.filter { !it.startsWith("requests/") }

    @Test(timeout = 300_000) fun aPhoneLetInUnderRulesThatWaitIsToldAsWaiting() = runBlocking<Unit> {
        val phones = PhonesAtAHome("waits")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(2_000)
            val own = old.flow.facts(old.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            old.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"$own"}}""")
            repeat(3) { phones.pass(1_000); old.session.syncNow(); phones.relay.tick() }
            val new = phones.Phone("New phone")
            new.flow.start()
            val asking = meet(new, old)
            assertTrue(old.flow.confirmCheck(asking))
            old.flow.allow(asking)
            val notice = assertIs<LibraryFlowNotice.LetInWaits>(old.flow.notice.value)
            assertTrue(assertNotNull(notice.untilMs) > phones.now.get() + 3_500_000)
            assertTrue("isn’t in yet" in words.notice(notice), words.notice(notice))
            val waiting = old.flow.facts(old.session.state.value).waitingChanges
            assertEquals(1, waiting.size)
            // It can be stopped, as the notice says.
            old.flow.stopChanges(waiting)
            assertEquals(listOf(), old.flow.facts(old.session.state.value).waitingChanges)
        } finally { phones.close() }
    }

    @Test(timeout = 300_000) fun theLibraryOpensOnlyOnceBothDevicesShowTheSame() = runBlocking<Unit> {
        val phones = PhonesAtAHome("compare")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(2_000)
            val new = phones.Phone("New phone")
            new.flow.start()
            val asking = meet(new, old)
            assertTrue(new.waiting.comparesCheck && !new.waiting.wasLetIn)
            assertEquals(asking.check, new.waiting.check)
            assertTrue(words.screen(new.waiting, phones.now.get())!!.lines.any { asking.check!! in it && "They Match" in it })
            old.allow(asking)

            // Let in, and nothing of the library is here, however this app gets going again.
            suspend fun asksStill(cannotReachHome: Boolean = false) {
                assertTrue(new.waiting.comparesCheck, "${new.flow.notice.value}")
                assertEquals(!cannotReachHome, new.waiting.wasLetIn)
                assertEquals(cannotReachHome, new.waiting.cannotReachHome)
                assertNull(new.flow.session)
                assertEquals(listOf(), kept(new.medium()))
                // Another LUFF app on the phone hears of no library.
                val answers = DeviceSiblingAnswers(new.app.notes, new.medium(), phones.now::get)
                assertNull(answers.note())
                assertEquals(mapOf(), answers.authority(asked(new).first))
            }
            new.flow.checkAgain()
            asksStill()
            assertEquals("Do both devices show this?", words.screen(new.waiting, phones.now.get())!!.title)
            new.launch().start()
            asksStill()
            // Nor by a passkey that library calls its own, or through a home that answers wrongly.
            new.flow.letIn()
            asksStill()
            new.heard = { HttpAnswer500 }
            new.launch().start()
            asksStill(cannotReachHome = true)
            new.heard = { null }
            new.flow.checkWaiting()
            asksStill()
            // A request let in has no end to wait for.
            phones.pass(DeviceLibraryFlow.REQUEST_LIFETIME_MS)
            assertFalse(new.waiting.hasEnded(phones.now.get()))
            phones.pass(-DeviceLibraryFlow.REQUEST_LIFETIME_MS)

            new.flow.joiningCheckMatches(new.waiting)
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")
            assertNull(new.app.notes.read()?.asked)
        } finally { phones.close() }
    }
    private val HttpAnswer500 = com.luff.colophon.HttpAnswer(500u, listOf(), ByteArray(0))
    private fun asked(phone: PhonesAtAHome.Phone) = phone.waiting.address.libraryId to phone.waiting.code

    /** An answer counts for the request it was given to: early, and never for the next one. */
    @Test(timeout = 300_000) fun anAnswerCountsForItsRequestOnly() = runBlocking<Unit> {
        val phones = PhonesAtAHome("early")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(2_000)
            val new = phones.Phone("New phone")
            new.flow.start()
            val asking = meet(new, old)
            val first = new.waiting
            new.flow.joiningCheckMatches(first)
            assertFalse(new.waiting.comparesCheck)
            old.flow.refuse(asking)
            new.flow.checkAgain()
            assertNotNull(new.waiting.declinedAtMs)
            phones.pass(2_000)
            new.flow.askAgain()
            val second = new.waiting
            assertNotEquals(first.check, second.check)
            assertTrue(second.comparesCheck)
            // The screen that is gone answers nothing.
            new.flow.joiningCheckMatches(first)
            assertTrue(new.waiting.comparesCheck)
            new.flow.joiningCheckDiffers(first)
            assertEquals(second.code, new.waiting.code)
            new.flow.joiningCheckMatches(second)
            old.allow(assertNotNull(old.flow.read(second.code, RequestSource.RELAYED)))
            new.flow.checkAgain()
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")
        } finally { phones.close() }
    }

    @Test(timeout = 300_000) fun theyDontMatchLeavesNothingBehind() = runBlocking<Unit> {
        val phones = PhonesAtAHome("differ")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(2_000)
            for (letIn in listOf(false, true)) {
                val new = phones.Phone("New phone $letIn")
                new.flow.start()
                val asking = meet(new, old)
                if (letIn) { old.allow(asking); new.flow.checkAgain() }
                val shown = new.waiting
                assertEquals(letIn, shown.wasLetIn)
                new.flow.joiningCheckDiffers(shown)
                assertEquals(LibraryFlowState.FirstOpen, new.flow.state.value)
                assertEquals(LibraryFlowNotice.JoiningCheckDiffered(keptLibrary = false), new.flow.notice.value)
                assertNull(new.app.notes.read())
                assertEquals(listOf(), new.medium().listing())
                new.flow.joiningCheckMatches(shown)
                new.launch().start()
                assertEquals(LibraryFlowState.FirstOpen, new.flow.state.value)
            }
        } finally { phones.close() }
    }

    /** The same for a library asked for beside the one this phone has, which stays open. */
    @Test(timeout = 300_000) fun aSecondLibraryIsComparedToo() = runBlocking<Unit> {
        val phones = PhonesAtAHome("besidecompare")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            phones.pass(2_000)
            val new = phones.Phone("New phone")
            new.flow.start(); new.flow.startNewLibrary()
            val own = new.session.libraryId
            fun request() = assertNotNull(new.flow.existingLibraryRequest.value, "${new.flow.notice.value}")
            fun keptOfIt() = kept(new.app.otherLibraryMedium(request().address.libraryId))
            meet(new, old)
            assertTrue(request().comparesCheck)
            new.flow.joiningCheckDiffers(request())
            assertNull(new.flow.existingLibraryRequest.value)
            assertEquals(LibraryFlowNotice.JoiningCheckDiffered(keptLibrary = true), new.flow.notice.value)
            assertEquals(own, new.session.libraryId)

            phones.pass(2_000)
            old.allow(meet(new, old))
            new.flow.checkExistingLibrary()
            assertTrue(request().comparesCheck && request().wasLetIn)
            assertEquals(listOf(), keptOfIt())
            // A sign-in with the passkey that didn't get through leaves the question where it was, also after a restart.
            new.online = false
            new.flow.useExistingLibrary(address)
            new.online = true
            // Stopped by the system in the middle of the next one, as by a crash: nothing runs that could put the note back.
            class Stopped : Error()
            var stopped = false
            new.before = { stopped = true; throw Stopped() }
            try { new.flow.useExistingLibrary(address) } catch (_: Stopped) {}
            new.before = {}
            assertTrue(stopped)
            new.launch().start()
            new.flow.checkWaiting()
            assertTrue(request().comparesCheck && request().wasLetIn)
            assertEquals(listOf(), keptOfIt())
            assertNull(new.flow.journey.value)

            // Matched, the two libraries meet.
            new.flow.joiningCheckMatches(request())
            assertNull(new.flow.existingLibraryRequest.value)
            assertEquals(own, assertNotNull(new.flow.journey.value).pair.source)
        } finally { phones.close() }
    }

    /** Cancel while the code still shows stops what its answer started, and a home can't keep a code up longer than it lasts. */
    @Test(timeout = 300_000) fun cancelStopsAJoinThatTheAnswerStarted() = runBlocking<Unit> {
        val phones = PhonesAtAHome("cancel")
        try {
            val old = phones.Phone("Old phone")
            phones.library(old)
            phones.pass(2_000)
            for (hasOwn in listOf(false, true)) {
                val new = phones.Phone("New phone $hasOwn")
                new.flow.start()
                if (hasOwn) new.flow.startNewLibrary()
                val reached = CompletableDeferred<Unit>()
                new.before = { if (it.url.endsWith("/requests")) { reached.complete(Unit); CompletableDeferred<Unit>().await() } }
                new.flow.askAnotherDevice()
                val typed = async { old.flow.letInByShortCode(new.flow.anotherDevice.value!!.code) }
                val watch = launch { new.flow.watchAnotherDevice(500) }
                reached.await()
                new.flow.stopAskingAnotherDevice()
                watch.join()
                new.before = {}
                assertNull(new.flow.anotherDevice.value)
                assertNull(new.flow.existingLibraryRequest.value)
                if (hasOwn) assertIs<LibraryFlowState.Open>(new.flow.state.value) else assertNull(new.app.notes.read())
                new.launch().start()
                assertNull(new.flow.existingLibraryRequest.value)
                if (!hasOwn) assertEquals(LibraryFlowState.FirstOpen, new.flow.state.value)
                // The device that typed the code hears nothing to let in.
                assertNull(typed.await())
            }
            val last = phones.Phone("Last phone")
            last.flow.start()
            last.heard = { r -> if ("/v1/meetings/" !in r.url) null else com.luff.colophon.HttpAnswer(201u, listOf(),
                Json.write(mapOf("label" to "x", "endsMs" to Long.MAX_VALUE)).toByteArray()) }
            last.flow.askAnotherDevice()
            assertEquals(phones.now.get() + 10 * 60_000, last.flow.anotherDevice.value!!.endsMs)
        } finally { phones.close() }
    }
}

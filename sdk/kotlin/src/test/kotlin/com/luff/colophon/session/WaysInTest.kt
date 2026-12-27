package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Ways to a library a person already has: their order, what each asks, and the library here, which stays as it was. */
class WaysInTest {
    private val words = LibraryFlowWords("Taupe", "notes")
    @Volatile private var answer: Pair<Int, String> = 404 to "{}"
    private val asked = java.util.Collections.synchronizedList(ArrayList<String>())
    private val service = HomeTransport { r ->
        asked.add("${r.url} ${r.body.decodeToString()}")
        HttpAnswer(answer.first.toUInt(), listOf(), answer.second.toByteArray())
    }
    private fun found(library: String, vararg homes: String) = 200 to Json.write(mapOf("found" to true, "library" to library, "homes" to homes.toList()))

    @Test(timeout = 300_000)
    fun everyWayInLeavesTheLibraryHereAsItWas() = runBlocking<Unit> {
        val test = PhonesAtAHome("ways-in", service)
        try {
            val old = test.Phone("Old phone")
            test.library(old)
            val library = old.session.libraryId!!
            val phone = test.Phone("Phone")
            phone.flow.start()
            assertEquals(listOf(LibraryWayIn.PASSKEY, LibraryWayIn.FIND_MY_LIBRARY, LibraryWayIn.ANOTHER_DEVICE, LibraryWayIn.ADDRESS), phone.flow.waysIn)
            phone.flow.startNewLibrary()
            phone.session.perform(DomainCommand("notes", "note.put", """{"id":"mine","text":"mine"}"""), phone.session.observedRevision)
            val own = phone.session.libraryId!!
            val contents = assertNotNull(phone.flow.contentsBeforeAnother())
            assertEquals(mapOf("notes" to 1), contents.parts)
            assertTrue("notes (1 saved change)" in words.confirmUseAnother(contents).lines.first())
            fun unchanged(said: LibraryFlowNotice) {
                assertEquals<LibraryFlowNotice?>(said, phone.flow.notice.value)
                assertEquals(own, phone.session.libraryId)
                assertTrue(phone.session.hasUsableContent && phone.flow.canUseAnotherLibrary)
                assertNull(phone.flow.existingLibraryRequest.value)
            }

            // A passkey that is no library's, and a wrong answer to where the library lives.
            test.passkey.userHandle = "someone".toByteArray()
            phone.flow.signInWithPasskey()
            unchanged(LibraryFlowNotice.PasskeyNotForLibrary)
            assertEquals(listOf(), asked.toList())
            test.passkey.userHandle = library.toByteArray()
            answer = found(library, "https://elsewhere.test/v1/libraries/$library")
            phone.before = { if ("elsewhere.test" in it.url) throw HomeTransportException.InvalidRequest("not this home") }
            phone.flow.signInWithPasskey()
            unchanged(LibraryFlowNotice.JoinFailed(JoinProblem.HOME_UNREACHABLE))
            assertEquals("https://service.test/v1/locate {\"library\":\"$library\"}", asked.single())

            // A home that doesn't hold the library, and no way to it.
            val nowhere = "${"cd".repeat(32)} ${test.base}/"
            phone.flow.askForExistingLibrary(nowhere)
            unchanged(LibraryFlowNotice.JoinFailed(JoinProblem.HOME_UNREACHABLE))
            phone.online = false
            phone.flow.askForExistingLibrary(nowhere)
            unchanged(LibraryFlowNotice.JoinFailed(JoinProblem.OFFLINE))
            phone.online = true

            // Find My Library, given up while it waits.
            answer = 404 to "{}"
            phone.flow.findHostedLibrary()
            unchanged(LibraryFlowNotice.HostedLibraryNotFound(HomeLookupFailure.NOT_FOUND))
            answer = found(library, test.base)
            phone.flow.askAnotherDevice()
            assertNotNull(phone.flow.anotherDevice.value, "${phone.flow.notice.value}")
            phone.flow.findHostedLibrary(" code ")
            assertNull(phone.flow.anotherDevice.value, "one way at a time")
            assertTrue("\"siteGrant\":\"code\"" in asked.last())
            assertEquals(library, assertNotNull(phone.flow.existingLibraryRequest.value, "${phone.flow.notice.value}").address.libraryId)
            phone.flow.stopAskingForExistingLibrary()
            unchanged(LibraryFlowNotice.JoinStopped)

            suspend fun settle() = repeat(2) { test.pass(1000); old.session.syncNow(); test.relay.tick() }
            settle()

            // The passkey opens its library; what was here is still here, and the app asks what to do with it.
            phone.flow.signInWithPasskey()
            assertNull(phone.flow.notice.value)
            assertEquals(LibraryPair(own, library), assertNotNull(phone.flow.journey.value).pair)
            assertFalse(phone.flow.canUseAnotherLibrary)

            // The same from the first choice.
            settle()
            val new = test.Phone("New phone")
            new.flow.start()
            new.flow.signInWithPasskey()
            assertEquals(library, new.session.libraryId)
            assertTrue(assertIs<LibraryFlowState.Open>(new.flow.state.value).hasPasskey)
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun aPhoneThatOnlyUsesTheLibraryAddsNoKeys() = runBlocking<Unit> {
        val test = PhonesAtAHome("uses-only")
        try {
            val old = test.Phone("Old phone")
            val address = test.library(old)
            val phone = test.Phone("Phone")
            phone.flow.start(); phone.flow.askAnotherDevice(address)
            test.pass(1000); old.session.syncNow(); test.relay.tick(); test.pass(1000)
            old.flow.allow(assertNotNull(old.flow.read(phone.waiting.code, RequestSource.CAMERA)))
            assertNull(old.flow.notice.value)
            phone.flow.checkAgain()
            assertFalse(phone.flow.facts(phone.session.state.value).canChangeKeys)
            assertTrue(old.flow.facts(old.session.state.value).canChangeKeys)
            assertFalse(phone.flow.passkeyNudgeDue())
            test.passkey.userHandle = null
            phone.flow.addPasskey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OwnerChangesKeys, phone.flow.notice.value)
            phone.flow.addSecurityKey("Blue key")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OwnerChangesKeys, phone.flow.notice.value)
            assertTrue(test.passkey.userHandle == null && phone.registered == 0, "no key was made")
        } finally { test.close() }
    }

    @Test(timeout = 60_000)
    fun aLocateAnswerGivesOnlyThisLibrarysHttpsHome() = runBlocking<Unit> {
        val library = "ab".repeat(32)
        val locator = HomeLocator("https://service.test/", service) { null }
        answer = found(library, "http://plain.test/x", "https://home.test/v1/libraries/$library")
        assertEquals("https://home.test/v1/libraries/$library", locator.locate(library))
        assertNull(locator.locate("cd".repeat(32)), "another library's answer")
        assertEquals(library, assertIs<HostedLookup.Found>(locator.find("code")).address.libraryId)
        assertEquals(HostedLookup.Failed(HomeLookupFailure.NO_PURCHASE), locator.find(null))
        answer = 200 to """{"found":false}"""
        assertNull(locator.locate(library))
        for ((said, why) in listOf(answer to HomeLookupFailure.NOT_FOUND, (410 to "{}") to HomeLookupFailure.CODE_USED,
            (409 to """{"result":"refused:used"}""") to HomeLookupFailure.CODE_USED, (503 to "{}") to HomeLookupFailure.UNREACHABLE)) {
            answer = said
            assertEquals(HostedLookup.Failed(why), locator.find("code"))
        }
    }
}

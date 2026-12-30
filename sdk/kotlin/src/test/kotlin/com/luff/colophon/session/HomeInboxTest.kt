package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.HttpAnswer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.util.Base64
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A home's inbox as an Android app reads it, and both sides of a request that waits there. */
class HomeInboxTest {
    private val home = "https://home.example/v1/libraries/a"
    private val words = LibraryFlowWords("Taupe", "books")

    private fun answer(status: Int, vararg fields: Pair<String, Any?>) =
        HttpAnswer(status.toUInt(), listOf(), Json.write(mapOf(*fields)).toByteArray())

    @Test fun answersAreReadAsTheHomeWritesThem() = runBlocking<Unit> {
        val row = mapOf("id" to "a", "request" to Base64.getEncoder().encodeToString("{}".toByteArray()), "askedMs" to 1, "endsMs" to 2)
        val rows = HomeInbox.list("$home/", "Colophon x") { request ->
            assertEquals("$home/requests", request.url)
            assertEquals("Colophon x", request.headers.single { it.name == "Authorization" }.value)
            answer(200, "requests" to listOf(row, mapOf("id" to "no request")))
        }
        assertContentEquals("{}".toByteArray(), rows.single().request)
        // An answer without a list doesn't say that nobody waits, and a plain address is asked nothing.
        assertFailsWith<HomeInbox.Failure.Unreadable> { HomeInbox.list(home, "Colophon x") { answer(200) } }
        assertFailsWith<HomeTransportException.InsecureEndpoint> { HomeInbox.list("http://127.0.0.1:1/a", "Colophon x") { answer(200, "requests" to listOf<Any>()) } }
        assertFailsWith<HomeInbox.Failure.NotFound> { HomeInbox.status("a", home) { answer(404) } }
        val refused = assertFailsWith<HomeInbox.Failure.Refused> { HomeInbox.post(ByteArray(0), home) { answer(409, "result" to "stale") } }
        assertEquals(409 to "stale", refused.status to refused.code)
        assertEquals(HomeInbox.Status(1, 2, 3), HomeInbox.decline("a", home, "Colophon x") { answer(200, "askedMs" to 1, "endsMs" to 2, "declinedMs" to 3) })
    }

    /** What this app reads goes with its request, to its library's home and to the device that answered its code. */
    @Test fun aRequestSaysWhatTheAppReads() = runBlocking<Unit> {
        val said = ArrayList<String?>()
        val taken: HomeTransport = HomeTransport { request ->
            said.add(request.headers.firstOrNull { it.name == "Colophon-Reads" }?.value)
            answer(200, "askedMs" to 1, "endsMs" to 2)
        }
        HomeInbox.post(ByteArray(0), home, reads = "6; Taupe/1.4", transport = taken)
        HomeInbox.deliverMeeting("a", ByteArray(0), "https://home.example/v1/meetings", reads = "6; Taupe/1.4", transport = taken)
        HomeInbox.post(ByteArray(0), home, transport = taken)
        assertEquals(listOf("6; Taupe/1.4", "6; Taupe/1.4", null), said)
    }

    /** Whatever the home lists, a row is a device's own signed request for this library that has not ended. */
    @Test fun aRowIsCheckedAgainOnThisDevice() = runBlocking<Unit> {
        val keys = SoftwareKeys()
        val id = KeyCustody.keyId(keys)
        val library = "ab".repeat(32)
        val now = System.currentTimeMillis()
        suspend fun entry(kind: AccountMemberKind = AccountMemberKind.DEVICE, account: String = library, named: String = id): HomeInbox.Entry {
            val asks = SessionConfiguration(memberLabel = "New phone", memberKind = kind, namespaces = listOf("notes"), medium = MemoryMedium(),
                privateDirectory = java.io.File("unused"), keys = keys, ownerController = keys, homes = listOf(), createWithoutHome = true, deviceSecrets = MemoryDeviceSecrets())
            val request = OwnRequest.make(asks, keys, account, now)
            return HomeInbox.Entry(named, request, now, now + 1)
        }
        val row = assertNotNull(DeviceLibraryRequests.joinRequest(entry(), library, now))
        assertEquals(id, row.id)
        assertEquals("notes", (row.reads + row.changes).distinct().single())
        assertNull(DeviceLibraryRequests.joinRequest(entry(named = "cd".repeat(16)), library, now), "another key's name on it")
        assertNull(DeviceLibraryRequests.joinRequest(entry(account = "cd".repeat(32)), library, now), "for another library")
        assertNull(DeviceLibraryRequests.joinRequest(entry(kind = AccountMemberKind.AGENT), library, now), "an agent waits nowhere")
        assertNull(DeviceLibraryRequests.joinRequest(entry(), library, now + DeviceLibraryFlow.REQUEST_LIFETIME_MS), "ended")
    }

    @Test(timeout = 300_000) fun aWaitingDeviceIsListedHearsDontAllowAndIsLetInByItsCheck() = runBlocking<Unit> {
        val phones = PhonesAtAHome("inbox")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            fun devices() = old.session.state.value.members.count { it.kind == AccountMemberKind.DEVICE }
            old.flow.refreshRequests()
            assertEquals(listOf(), old.flow.joinRequests.value)
            assertEquals(JoinRequestList.READ, old.flow.joinRequestList.value)
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.askAnotherDevice(address)
            assertTrue(new.waiting.atHome)
            assertTrue("is listed there" in words.screen(new.waiting, phones.now.get())!!.lines.first())

            // Listed with what it asks for, and carried by the home: its check is compared before it is let in.
            old.flow.refreshRequests()
            val first = old.flow.joinRequests.value.single()
            assertEquals("Taupe on New phone", first.name)
            assertEquals(new.waiting.code, first.code)
            assertEquals(new.waiting.endsMs, first.endsMs)
            // A read that fails says so and leaves the row.
            old.online = false
            old.flow.refreshRequests()
            old.online = true
            assertEquals(JoinRequestList.FAILED to first, old.flow.joinRequestList.value to old.flow.joinRequests.value.single())
            // The Library page's row is the same request, read the same way.
            val listed = old.flow.facts(old.session.state.value).devicesAsking.single()
            assertTrue(assertNotNull(old.flow.read(listed)).comparesCheck)
            val asking = assertNotNull(old.flow.read(first), "${old.flow.letInProblem.value}")
            assertEquals(new.waiting.check, asking.check)
            old.flow.allow(asking)
            assertEquals(LibraryFlowNotice.CompareCheckFirst(first.name), old.flow.notice.value)
            old.flow.refuse(asking)
            assertEquals(listOf(), old.flow.joinRequests.value)

            // Heard, and kept: not undone by the network, a restart or the same request sent again.
            new.flow.checkAgain()
            val declined = assertNotNull(new.waiting.declinedAtMs)
            assertNull(new.flow.notice.value)
            // The day is the home's word: never shown as before the request was made, or as later than now.
            val made = new.waiting.endsMs - DeviceLibraryFlow.REQUEST_LIFETIME_MS
            for ((said, shown) in listOf(1L to made, Long.MAX_VALUE to phones.now.get())) {
                new.heard = { if ("/requests/" in it.url) answer(200, "askedMs" to made, "endsMs" to new.waiting.endsMs, "declinedMs" to said) else null }
                new.flow.checkAgain()
                assertEquals(shown, new.waiting.declinedAtMs)
            }
            new.heard = { null }
            new.flow.checkAgain()
            assertEquals(declined, new.waiting.declinedAtMs)
            // The no holds for this request, also on a device that hasn't heard it and reads it with its camera.
            old.launch().start()
            assertNull(old.flow.read(new.waiting.code, RequestSource.CAMERA))
            assertEquals(LetInProblem.TurnedDown, old.flow.letInProblem.value)
            assertEquals("Not let in today", words.screen(new.waiting, phones.now.get())!!.title)
            new.online = false
            new.flow.checkAgain()
            assertEquals(declined, new.waiting.declinedAtMs)
            new.online = true
            new.launch().start()
            assertEquals(declined, new.waiting.declinedAtMs)

            phones.pass(2_000)
            new.flow.askAgain()
            assertNull(new.waiting.declinedAtMs)
            assertNotEquals(first.code, new.waiting.code)
            // A no to the earlier request, from its row or its review, leaves the one that took its place waiting.
            old.flow.refreshRequests()
            val earlier = old.flow.joinRequests.value.single()
            val review = assertNotNull(old.flow.read(earlier))
            phones.pass(2_000)
            assertTrue(ColophonDevice.askAgain(new.app, new.waiting.code))
            new.launch().start()
            old.flow.checksDiffer(review)
            new.flow.checkAgain()
            assertNull(new.waiting.declinedAtMs)
            old.flow.dontAllow(earlier)
            assertEquals(LibraryFlowNotice.AskedAnew(earlier.name), old.flow.notice.value)
            assertEquals(new.waiting.code, old.flow.joinRequests.value.single().code)
            new.flow.checkAgain()
            assertNull(new.waiting.declinedAtMs)
            old.flow.dontAllow(old.flow.joinRequests.value.single())
            assertNull(old.flow.notice.value)
            new.flow.checkAgain()
            assertNotNull(new.waiting.declinedAtMs)

            // An answer more than ten minutes after the request was read lets nobody in.
            phones.pass(2_000)
            new.flow.askAgain()
            old.flow.refreshRequests()
            val row = old.flow.joinRequests.value.single()
            val late = assertNotNull(old.flow.read(row))
            assertTrue(old.flow.confirmCheck(late))
            phones.pass(10 * 60_000)
            old.flow.allow(late)
            assertEquals(LibraryFlowNotice.CheckTooLate(row.name), old.flow.notice.value)
            assertEquals(1, devices())

            val right = assertNotNull(old.flow.read(row), "${old.flow.letInProblem.value}")
            assertTrue(old.flow.confirmCheck(right))
            // A home signs its next head at a later moment than its last.
            phones.pass(1_000)
            old.flow.allow(right)
            assertNull(old.flow.notice.value)
            assertEquals(2, devices())
            old.flow.refreshRequests()
            assertEquals(listOf(), old.flow.joinRequests.value)
            new.flow.checkAgain()
            assertIs<LibraryFlowState.Open>(new.flow.state.value, "${new.flow.notice.value}")
        } finally { phones.close() }
    }

    /** Don't Allow counts from when it is chosen, not from when the flow gets to it. */
    @Test(timeout = 300_000) fun aNoGivenWhileTheFlowIsBusyStopsTheConfirmation() = runBlocking<Unit> {
        val phones = PhonesAtAHome("busy")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            val others = listOf("New phone", "Other phone").map { name -> phones.Phone(name).also { it.flow.start(); it.flow.askAnotherDevice(address) } }
            old.flow.refreshRequests()
            val (new, other) = others.map { phone -> old.flow.joinRequests.value.single { it.code == phone.waiting.code } }
            val asking = assertNotNull(old.flow.read(new))
            val reached = CompletableDeferred<Unit>()
            val goOn = CompletableDeferred<Unit>()
            old.before = { if (it.url.endsWith("/requests/${other.id}/decline")) { reached.complete(Unit); goOn.await() } }
            val busy = launch { old.flow.dontAllow(other) }
            reached.await()
            val confirmed = async(start = CoroutineStart.UNDISPATCHED) { old.flow.confirmCheck(asking) }
            val no = launch(start = CoroutineStart.UNDISPATCHED) { old.flow.dontAllow(new) }
            goOn.complete(Unit)
            assertFalse(confirmed.await())
            busy.join(); no.join()
            assertEquals(listOf(), old.flow.joinRequests.value)
            others.first().flow.checkAgain()
            assertNotNull(others.first().waiting.declinedAtMs)

            // The same while the key that lets the device in is asked: nothing is signed after the no.
            val late = phones.Phone("Late phone")
            late.flow.start(); late.flow.askAnotherDevice(address)
            old.flow.refreshRequests()
            val last = assertNotNull(old.flow.read(old.flow.joinRequests.value.single()))
            assertTrue(old.flow.confirmCheck(last))
            var refused: kotlinx.coroutines.Job? = null
            old.signing = { if (refused == null) refused = launch(start = CoroutineStart.UNDISPATCHED) { old.flow.refuse(last) } }
            old.flow.allow(last)
            assertNotNull(refused).join()
            assertEquals(1, old.session.state.value.members.count { it.kind == AccountMemberKind.DEVICE })
            late.flow.checkAgain()
            assertNotNull(late.waiting.declinedAtMs)
            // A home that keeps no list is its own answer.
            old.heard = { if ("/requests" in it.url) answer(404) else null }
            old.flow.refreshRequests()
            assertEquals(JoinRequestList.NO_LIST, old.flow.joinRequestList.value)
        } finally { phones.close() }
    }

    /** A library asked for beside the one here waits at its home too, and hears the same answer. */
    @Test(timeout = 300_000) fun aSecondLibraryAskedForHearsDontAllow() = runBlocking<Unit> {
        val phones = PhonesAtAHome("beside")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            val new = phones.Phone("New phone")
            new.flow.start(); new.flow.startNewLibrary()
            new.flow.askForExistingLibrary(address)
            val asked = assertNotNull(new.flow.existingLibraryRequest.value, "${new.flow.notice.value}")
            assertTrue(asked.atHome)
            old.flow.refreshRequests()
            old.flow.dontAllow(old.flow.joinRequests.value.single())
            new.flow.checkExistingLibrary()
            assertNotNull(new.flow.existingLibraryRequest.value?.declinedAtMs)
            assertNull(new.flow.notice.value)
            phones.pass(2_000)
            new.flow.askAgainForExistingLibrary()
            val again = assertNotNull(new.flow.existingLibraryRequest.value)
            assertNull(again.declinedAtMs)
            assertNotEquals(asked.code, again.code)
        } finally { phones.close() }
    }
}

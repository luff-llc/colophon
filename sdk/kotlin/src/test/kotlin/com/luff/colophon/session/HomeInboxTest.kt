package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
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

/** A home's inbox and meeting place as an Android app reads them, and the asking app's side of Don't Allow and a short code. */
class HomeInboxTest {
    private val library = "ab".repeat(32)
    private val home = "https://home.example/v1/libraries/$library"

    private fun answer(status: Int, vararg fields: Pair<String, Any?>) =
        HttpAnswer(status.toUInt(), listOf(), Json.write(mapOf(*fields)).toByteArray())

    /** A home that has not let this app in, with an inbox and a meeting place that answer what the test sets. */
    private inner class FakeHome : HomeTransport {
        @Volatile var keepsInbox = true
        @Volatile var online = true
        @Volatile var declinedMs: Long? = null
        @Volatile var answered = false
        val posted = ArrayList<ByteArray>()
        val delivered = ArrayList<ByteArray>()
        val seen = ArrayList<String>()
        private val now = System.currentTimeMillis()

        override suspend fun send(request: HttpRequest): HttpAnswer {
            if (!online) throw HomeTransportException.Offline("offline")
            val path = request.url.removePrefix("https://home.example")
            synchronized(seen) { seen.add("${request.method} $path") }
            return when {
                path.startsWith("/v1/meetings/") -> when {
                    request.method == HttpMethod.PUT -> answer(201, "label" to "x", "endsMs" to now + 600_000)
                    path.endsWith("/request") -> { delivered.add(request.body); answer(200) }
                    path.endsWith("/close") -> answer(200)
                    else -> answer(200, "label" to "x", "endsMs" to now + 600_000, "answer" to if (!answered) null else
                        mapOf("account" to library, "home" to home, "from" to "Sam’s phone"))
                }
                !path.contains("/requests") -> answer(403, "result" to "refused:revoked")
                !keepsInbox -> answer(404)
                else -> {
                    if (request.method == HttpMethod.POST && posted.none { it.contentEquals(request.body) }) { posted.add(request.body); declinedMs = null }
                    answer(200, "state" to "waiting", "askedMs" to now, "endsMs" to now + 1000, "declinedMs" to declinedMs)
                }
            }
        }
    }

    private fun flow(home: HomeTransport, dir: File): DeviceLibraryFlow {
        val app = DeviceApp(appName = "Taupe", deviceLabel = "Test phone", namespaces = listOf("notes"), medium = FolderMedium(File(dir, "records")),
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(),
            notes = FileDeviceNote(File(dir, "note.json")), homeTransport = home)
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = throw UnsupportedOperationException()
            override fun authenticator() = throw UnsupportedOperationException()
            override fun restore(descriptor: ByteArray) = throw UnsupportedOperationException()
            override fun isCancellation(error: Throwable) = false
        }
        return DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Taupe", relyingParty = "example.org",
            homeFor = { "https://home.example/v1/libraries/$it" }, homeLabel = "Home", homeRequest = { _, _ -> ByteArray(0) }), passkeys, SoftwareKeys())
    }

    private fun withFlow(home: FakeHome, body: suspend (DeviceLibraryFlow) -> Unit) = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-inbox-").toFile()
        try { body(flow(home, dir).also { it.start() }) } finally { dir.deleteRecursively() }
    }

    private fun waiting(flow: DeviceLibraryFlow) = assertIs<LibraryFlowState.Waiting>(flow.state.value, "${flow.notice.value}")

    @Test fun answersAreReadAsTheHomeWritesThem() = runBlocking<Unit> {
        // The core's rule for a typed code (`inbox::meeting_id`): case, dashes, spaces and look-alikes do not matter.
        assertEquals(HomeInbox.meetingId("K0Q4-1P2X"), HomeInbox.meetingId("koq4 lp2x"))
        assertNull(HomeInbox.meetingId("K7Q4-MP2"))
        assertNull(HomeInbox.meetingId("K7Q4-MP2U"))
        assertNotNull(HomeInbox.meetingId(HomeInbox.newCode()))
        assertEquals("https://home.example:8443/v1/meetings", HomeInbox.meetingPlace("https://home.example:8443/v1/libraries/x/"))

        val row = mapOf("id" to "a", "request" to Base64.getEncoder().encodeToString("{}".toByteArray()), "askedMs" to 1, "endsMs" to 2)
        val rows = HomeInbox.list("$home/", "Colophon x") { request ->
            assertEquals("$home/requests", request.url)
            assertEquals("Colophon x", request.headers.single { it.name == "Authorization" }.value)
            answer(200, "requests" to listOf(row, mapOf("id" to "no request")))
        }
        assertContentEquals("{}".toByteArray(), rows.single().request)
        assertFailsWith<HomeInbox.Failure.NotFound> { HomeInbox.status("a", home) { answer(404) } }
        val refused = assertFailsWith<HomeInbox.Failure.Refused> { HomeInbox.post(ByteArray(0), home) { answer(409, "result" to "stale") } }
        assertEquals(409 to "stale", refused.status to refused.code)
        assertEquals(HomeInbox.Status(1, 2, 3), HomeInbox.decline("a", home, "Colophon x") { answer(200, "askedMs" to 1, "endsMs" to 2, "declinedMs" to 3) })
    }

    @Test(timeout = 60_000) fun aDeclinedRequestIsShownAndAskedAgainAsANewOne() {
        val fake = FakeHome()
        withFlow(fake) { flow ->
            flow.askAnotherDevice("$library https://home.example")
            assertTrue(waiting(flow).atHome)
            assertNull(waiting(flow).declinedAtMs)
            val first = fake.posted.single()

            fake.declinedMs = 5
            flow.checkAgain()
            assertEquals(5L, waiting(flow).declinedAtMs)
            assertNull(flow.notice.value)
            // The home can't be reached: the answer already read stays.
            fake.online = false
            flow.checkAgain()
            assertEquals(5L, waiting(flow).declinedAtMs)
            fake.online = true

            flow.askAgain()
            assertNull(waiting(flow).declinedAtMs)
            assertEquals(2, fake.posted.size)
            assertNotEquals(first.toList(), fake.posted.last().toList())

            // Stopping forgets the request, so another library can be asked.
            flow.stopAsking()
            assertEquals(LibraryFlowState.FirstOpen, flow.state.value)
            flow.askAnotherDevice("${"cd".repeat(32)} https://home.example")
            assertEquals("cd".repeat(32), waiting(flow).address.libraryId)
        }
    }

    @Test(timeout = 60_000) fun aHomeWithoutAnInboxLeavesTheCode() {
        withFlow(FakeHome().apply { keepsInbox = false }) { flow ->
            flow.askAnotherDevice("$library https://home.example")
            assertFalse(waiting(flow).atHome)
            assertNull(flow.notice.value)
        }
    }

    @Test(timeout = 60_000) fun anAnsweredShortCodeAsksThatLibraryEvenWhenTheWatchIsCancelled() {
        val fake = FakeHome()
        withFlow(fake) { flow ->
            flow.askAnotherDevice()
            assertEquals(9, flow.anotherDevice.value?.code?.length)
            fake.answered = true
            kotlinx.coroutines.coroutineScope {
                val watch = launch { flow.watchAnotherDevice(10) }
                // The screen that watches goes away as soon as the waiting screen shows.
                flow.state.first { it is LibraryFlowState.Waiting }
                watch.cancelAndJoin()
            }
            val shown = waiting(flow)
            assertEquals("Sam’s phone", shown.answeredBy)
            assertTrue(shown.atHome)
            assertContentEquals(fake.posted.single(), fake.delivered.single())
            assertNull(flow.anotherDevice.value)
        }
    }

    /**
     * Two phones at the REAL relay: one shows a short code, the other types it and turns the request down, by the code and
     * then from the list; the asking phone hears both answers, asks again each time, and is let in at last.
     */
    @Test(timeout = 300_000) fun twoPhonesAtARealHome() = runBlocking<Unit> {
        val base = "https://home-inbox.test/v1/accounts/kotlin"
        val relay = RelayHome(base)
        val home = relay.transport()
        val plain = HttpHomeTransport(allowingLoopbackHttp = true)
        // The meeting place is the home's own, beside its libraries.
        val transport = HomeTransport { r ->
            if (!r.url.startsWith("https://home-inbox.test/v1/meetings/")) home.send(r)
            else plain.send(HttpRequest(r.ticket, r.home, r.method, r.url.replace("https://home-inbox.test", "http://127.0.0.1:${relay.port}"), r.headers, r.body))
        }
        val passkey = TestPasskey()
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
            override fun authenticator(): PasskeyAuthenticator = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        var ahead = 0L
        val dirs = ArrayList<File>()
        fun phone(name: String, now: () -> Long): DeviceLibraryFlow {
            val dir = Files.createTempDirectory("colophon-inbox-").toFile().also { dirs.add(it) }
            val app = DeviceApp(appName = "Taupe", deviceLabel = name, namespaces = listOf("notes"), medium = FolderMedium(File(dir, "records")),
                privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(),
                notes = FileDeviceNote(File(dir, "note.json")), homeTransport = transport, now = now)
            return DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Home",
                homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }), passkeys, SoftwareKeys())
        }
        val old = phone("Old phone") { System.currentTimeMillis() }
        val new = phone("New phone") { System.currentTimeMillis() + ahead }
        try {
            old.start(); old.startNewLibrary(); old.addPasskey()
            val session = assertNotNull(old.session, "${old.notice.value}")
            old.refreshRequests()
            assertEquals(listOf(), old.joinRequests.value)
            new.start()
            assertNull(old.letInByShortCode("K7Q4-MP2X"))
            assertEquals(LetInProblem.CodeNotFound, old.letInProblem.value)

            new.askAnotherDevice()
            val code = assertNotNull(new.anotherDevice.value, "${new.notice.value}").code
            val watch = launch { new.watchAnotherDevice(50) }
            val asking = assertNotNull(old.letInByShortCode(code.lowercase()), "${old.letInProblem.value}")
            watch.join()
            assertEquals("Taupe on New phone", asking.name)
            assertEquals("Old phone", waiting(new).answeredBy)
            old.refreshRequests()
            assertEquals(listOf(asking.id), old.joinRequests.value.map { it.id })
            assertEquals(listOf(asking.id), old.facts(session.state.value).devicesAsking.map { it.id })
            old.refuse(asking)
            assertEquals(listOf(), old.joinRequests.value)
            new.checkAgain()
            assertNotNull(waiting(new).declinedAtMs)

            // A new request has a later `created`, to the second: the new phone's clock moves on.
            ahead = 2_000
            new.askAgain()
            assertNull(waiting(new).declinedAtMs)
            old.refreshRequests()
            old.dontAllow(old.joinRequests.value.single())
            assertNull(old.notice.value)
            new.checkAgain()
            assertNotNull(waiting(new).declinedAtMs)

            ahead = 4_000
            new.askAgain()
            old.refreshRequests()
            old.allow(assertNotNull(old.read(old.joinRequests.value.single().code)))
            assertNull(old.notice.value)
            new.checkAgain()
            assertIs<LibraryFlowState.Open>(new.state.value, "${new.notice.value}")
        } finally {
            old.session?.shutdown(); new.session?.shutdown()
            relay.stop()
            dirs.forEach { it.deleteRecursively() }
        }
    }
}

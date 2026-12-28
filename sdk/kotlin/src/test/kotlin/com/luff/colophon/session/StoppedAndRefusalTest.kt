package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountKeyId
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECPrivateKeySpec
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.*

private fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

/**
 * **Test-only, below the 0.5 builders**: a transition raising the account's layout to [layout] (spec §20 "The upgrade
 * door"), signed by the owner controller and written to the device's store. 0.5's write side deliberately builds no
 * `layout` component, so this helper writes the canonical body itself (every value is plain ASCII, keys in order): the
 * account, the anchor (the verified head), the owner as `by` and only signer, the change, the clock. The session's own
 * refresh then records the `activate` (`record_due`), final at once in an account with no home: the device is stopped.
 */
suspend fun raiseLayout(device: Device, layout: Int = 3, nowMs: Long = System.currentTimeMillis()) {
    val account = assertNotNull(device.session.libraryId)
    val last = device.medium.listing().map { it.path }.filter { it.startsWith("authority/") }.sorted().last()
    val envelope = assertNotNull(Json.obj(device.medium.read(last).toString(Charsets.UTF_8)))
    val headBody = Base64.getDecoder().decode(assertNotNull(envelope.string("body")))
    val seq = last.removePrefix("authority/").take(8).toInt()
    val key = assertNotNull(device.configuration.ownerController)
    val owner = accountKeyId(key.publicKeys().signing)
    val issued = accountFormatDate(nowMs)
    val body = ("{\"account\":\"$account\",\"anchor\":{\"digest\":\"${sha256Hex(headBody)}\",\"seq\":$seq},\"by\":\"$owner\"," +
        "\"change\":{\"layout\":$layout},\"issued\":\"$issued\",\"protocol\":\"colophon/transition/5\",\"signers\":[\"$owner\"]}").toByteArray()
    val signature = key.sign(body)
    val b64 = Base64.getEncoder()
    val transition = "{\"body\":\"${b64.encodeToString(body)}\",\"signature\":\"${b64.encodeToString(signature)}\"}".toByteArray()
    device.medium.write(listOf(MediumWrite("transitions/${sha256Hex(body)}.json", transition)))
}

/** A home's error body: the result, and bytes a session must never echo. */
fun refusalBody(result: String): ByteArray = "{\"result\":\"$result\",\"detail\":\"SECRET-BODY-BYTES\"}".toByteArray()

/** Keys a fixture holds, which is all that tells them from [SoftwareKeys]. */
private class FixtureKeys(fixture: Map<String, Any?>) : AsyncKeyProvider {
    private val signing = key(assertNotNull(fixture.obj("signing")))
    private val agreement = key(assertNotNull(fixture.obj("agreement")))
    override suspend fun publicKeys() = KeyPublicPoints(signing.second.copyOf(), agreement.second.copyOf())
    override suspend fun sign(body: ByteArray): ByteArray = P256.sign(signing.first, body)
    override suspend fun sharedSecret(peer: ByteArray): SecretBytes = SecretBytes.adopt(P256.agree(agreement.first, peer))
    private fun key(pair: Map<String, Any?>): Pair<PrivateKey, ByteArray> {
        fun bytes(name: String) = Base64.getDecoder().decode(assertNotNull(pair.string(name)))
        return KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, bytes("private")), P256.parameters)) to bytes("public")
    }
}

/**
 * A device of the library from before 1.0 that `crates/colophon-ffi/tests/v05_stopped.rs` writes: only such a library
 * can be stopped. Its member may write `notes`.
 */
private fun earlier(homes: List<HomeConfiguration> = listOf(), files: Map<String, ByteArray>? = null): Device {
    val fixture = assertNotNull(Json.obj(File(System.getProperty("colophon.repo") ?: "../..", "crates/colophon-ffi/tests/host-library.json").readText()))
    val records = assertNotNull(fixture.obj("records")).mapValues { Base64.getDecoder().decode(it.value as String) }
    return Device(medium = MemoryMedium(files ?: records), homes = homes, keys = FixtureKeys(assertNotNull(fixture.obj("member"))),
        ownerKey = FixtureKeys(assertNotNull(fixture.obj("owner"))))
}

class StoppedAccountTest {
    private suspend fun items(session: ColophonSession): Int = admitted(session)

    /**
     * A final layout raise this device verified stops the account (spec §1 "A stop"): the phase says to update the app,
     * what the device holds stays readable, nothing is written, no exchange runs, and it persists across relaunch; lock
     * and sign-out still work.
     */
    @Test fun aFinalRaiseStopsTheAccountReadablyAndForGood() = runBlocking<Unit> {
        // A home is configured (so a sync loop exists) but not appointed: the raise is final at once. Any request fails.
        val sent = AtomicInteger()
        val home = HomeConfiguration("https://home.example/", transport = HomeTransport { sent.incrementAndGet(); HttpAnswer(500u, listOf(), ByteArray(0)) })
        val device = earlier(listOf(home))
        var relaunched: ColophonSession? = null
        try {
            device.session.restore()
            assertEquals(SessionPhase.Ready, device.session.phase, device.describe())
            note(device.session, "before")
            assertEquals(1, items(device.session))
            val head = device.medium.listing().count { it.path.startsWith("authority/") }

            raiseLayout(device)
            device.session.flushExternalChanges()
            val phase = device.session.phase
            assertTrue(phase is SessionPhase.Stopped, device.describe())
            assertEquals(SessionPhase.Stopped(head + 1L, 3L), phase)
            assertNull(device.session.lastError, "no fault is shown")
            // Reads go on, as of the stop.
            assertTrue(device.session.hasUsableContent)
            assertEquals(1, items(device.session))
            // A write is refused, and the phase stays.
            val refusal = assertFails { note(device.session, "after") }
            assertEquals("Update to a newer Colophon to keep writing to this library. What this device holds stays readable.", refusal.message)
            assertTrue(device.session.phase.isStopped, device.describe())
            assertEquals(1, device.medium.listing().count { it.path.startsWith("ops/") }, "nothing new was written")
            // No exchange runs: not a failure, and no home is contacted.
            assertTrue(device.session.syncNow())
            assertEquals(HomeSyncState.Disabled, device.session.state.value.syncState)
            assertEquals(0, sent.get())
            // Lock and unlock: back to stopped.
            device.session.lock()
            assertEquals(SessionPhase.Locked, device.session.phase)
            val locked = device.session.state.value
            assertFalse(device.session.syncNow())
            assertEquals(locked, device.session.state.value)
            assertEquals(0, sent.get())
            device.session.unlock()
            assertTrue(device.session.phase.isStopped, device.describe())
            device.session.shutdown()
            // Relaunch: still stopped, still readable.
            relaunched = ColophonSession(SessionConfiguration(memberLabel = "Test device", namespaces = listOf("notes"), medium = device.medium,
                privateDirectory = device.dir, keys = device.configuration.keys, ownerController = device.configuration.ownerController, homes = listOf(home), deviceSecrets = device.secrets))
            relaunched.restore()
            relaunched.stopSync()
            assertEquals(SessionPhase.Stopped(head + 1L, 3L), relaunched.phase)
            assertEquals(1, items(relaunched))
            // Sign-out works.
            relaunched.leave()
            assertEquals(SessionPhase.NoLibrary, relaunched.phase)
        } finally { relaunched?.shutdown(); device.close() }
    }

    private fun relaunch(device: Device, medium: MemoryMedium) = ColophonSession(SessionConfiguration(memberLabel = "Test device",
        namespaces = listOf("notes"), medium = medium, privateDirectory = device.dir, keys = device.configuration.keys, ownerController = device.configuration.ownerController,
        deviceSecrets = device.secrets))

    /** A stop once verified survives its evidence going missing: a store without the raise relaunches stopped and writes nothing. */
    @Test fun aStopSurvivesItsEvidenceGoingMissing() = runBlocking<Unit> {
        val device = earlier()
        var relaunched: ColophonSession? = null
        try {
            device.session.restore()
            note(device.session, "kept")
            val before = device.medium.listing().map { it.path }.toSet()
            raiseLayout(device)
            device.session.flushExternalChanges()
            assertTrue(device.session.phase.isStopped, device.describe())
            device.session.shutdown()
            // A hostile store: every authority and pending file the raise added is gone.
            val kept = device.medium.listing().map { it.path }
                .filter { it in before || !(it.startsWith("authority/") || it.startsWith("transitions/")) }
                .associateWith { device.medium.read(it) }
            relaunched = relaunch(device, MemoryMedium(kept))
            relaunched.restore()
            relaunched.stopSync()
            assertTrue(relaunched.phase.isStopped, "${relaunched.phase} ${relaunched.lastError}")
            assertFails { note(relaunched, "after") }
            assertEquals(1, admitted(relaunched))
        } finally { relaunched?.shutdown(); device.close() }
    }

    /** A record written elsewhere under the old authority and put into the store after the stop is not admitted. */
    @Test fun aRecordThatArrivesAfterTheStopIsNotAdmitted() = runBlocking<Unit> {
        val device = earlier()
        val files = HashMap<String, ByteArray>()
        var copy: Device? = null
        try {
            device.session.restore()
            note(device.session, "one")
            for (e in device.medium.listing()) files[e.path] = device.medium.read(e.path)
            copy = earlier(files = files)
            copy.session.restore()
            assertEquals(SessionPhase.Ready, copy.session.phase, copy.describe())
            note(copy.session, "late")
            val late = copy.medium.listing().map { it.path }.filter { it.startsWith("ops/") && it !in files }
            assertEquals(1, late.size)
            raiseLayout(device)
            device.session.flushExternalChanges()
            assertTrue(device.session.phase.isStopped, device.describe())
            val shown = admitted(device.session)
            device.medium.write(late.map { MediumWrite(it, copy.medium.read(it)) })
            device.session.flushExternalChanges()
            assertEquals(shown, admitted(device.session), "a record that arrived after the stop is not admitted")
        } finally { copy?.close(); device.close() }
    }

    /** A raise that is only held (not yet due) changes nothing. */
    @Test fun aRaiseThatIsNotYetRecordedStopsNothing() = runBlocking<Unit> {
        val device = earlier()
        try {
            device.session.restore()
            raiseLayout(device, nowMs = System.currentTimeMillis() + 3_600_000)
            device.session.flushExternalChanges()
            assertFalse(device.session.phase.isStopped, device.describe())
        } finally { device.close() }
    }
}

/**
 * A home's refusals, shown raw (spec §14, §19): an unknown `refused:` name, and the four reserved ones, refuse only that
 * request and are surfaced with their name as given, validated and bounded, never echoing the body; `Retry-After` is
 * honoured; `503 {"result":"unavailable"}` is the home being unavailable; none of them is a verified state of the account.
 */
class HomeRefusalTest {
    @Test fun theResultGrammarIsBoundedAndNothingElseIsRead() {
        for (good in listOf("refused:overQuota", "refused:noEntitlement", "refused:closed", "refused:notProvisioned", "refused:subscriptionLapsed", "refused:somethingNew2", "unavailable")) {
            assertTrue(HomeRefusal.isValid(good), good)
        }
        for (bad in listOf("refused:", "refused:Upper", "refused:a-b", "refused:<script>", "refused:" + "a".repeat(49), "nope", "refused:é")) {
            assertFalse(HomeRefusal.isValid(bad), bad)
        }
        val r = assertNotNull(HomeRefusal.of(410, listOf(Header("Retry-After", "30")), refusalBody("refused:closed")))
        assertEquals("refused:closed", r.code); assertEquals(30, r.retryAfterSeconds)
        assertNull(HomeRefusal.of(410, listOf(), refusalBody("refused:<x>")), "an invalid result is not read")
        assertNull(HomeRefusal.of(200, listOf(), refusalBody("refused:closed")))
        fun waits(status: Int, value: String) = HomeRefusal.of(status, listOf(Header("Retry-After", value)), ByteArray(0))?.retryAfterSeconds
        assertEquals(listOf<Int?>(1, 30, 3_600, 3_600, 3_600), listOf("0", "30", "3600", "172800", "999999999999999999999").map { waits(403, it) })
        assertEquals(listOf(null, 5, 5), listOf(403, 429, 503).map { waits(it, "Sun, 27 Dec 2026 12:00:00 GMT") })
    }

    /** One relay-backed device whose transport the test can make answer instead of the home. */
    private class World {
        val relay = RelayHome("https://refusal.test/v1/accounts/kotlin")
        @Volatile var answer: ((com.luff.colophon.HttpRequest) -> HttpAnswer?)? = null
        val sent = AtomicInteger()
        private val inner = relay.transport()
        val transport = HomeTransport { request -> sent.incrementAndGet(); answer?.invoke(request) ?: inner.send(request) }
        val creatorHome = HomeConfiguration("${relay.base}/", request = { account -> relay.start(account); relay.memberRequest(account) }, transport = transport)
        val home = HomeConfiguration("${relay.base}/", transport = transport)
    }

    @Test fun unknownAndReservedRefusalsRetryAfterAndAnUnavailableHome() = runBlocking<Unit> {
        val w = World()
        val offset = AtomicLong()
        val device = Device(homes = listOf(w.creatorHome), createWithoutHome = false, history = HistoryAccess.EVERYONE,
            now = { System.currentTimeMillis() + offset.get() })
        try {
            device.session.create()
            device.session.stopSync()
            assertTrue(device.session.syncNow(), device.describe())
            // Each reserved name, and one no version defines, refuses one request (a record write); the account stays ready.
            for ((code, status) in listOf("refused:overQuota" to 507, "refused:noEntitlement" to 402, "refused:closed" to 410, "refused:somethingNew" to 409)) {
                w.answer = { r -> if (r.method == HttpMethod.PUT && "/records/ops/" in r.url) HttpAnswer(status.toUInt(), listOf(), refusalBody(code)) else null }
                note(device.session, "n-$status")
                device.session.syncNow()
                assertTrue(device.session.homeIssues.any { it.problem == HomeProblem.RemoteCallRefused(code) }, "$code: ${device.describe()}")
                assertFalse("SECRET" in device.session.homeIssues.toString(), "the body is never echoed")
                assertEquals(SessionPhase.Ready, device.session.phase, "$code is not a state of the account")
            }
            // The same signed 403 refuses only the PUT but denies the challenged read. Keep each verdict until retry.
            note(device.session, "signed-put")
            for (method in listOf(HttpMethod.PUT, HttpMethod.GET)) {
                val path = if (method == HttpMethod.PUT) "/records/ops/" else "/pending?"
                val code = "refused:noEntitlement"
                val last = device.session.state.value.lastSyncedMs
                val expected = if (method == HttpMethod.PUT) HomeSyncState.Offline(HomeWords.UNAVAILABLE) else HomeSyncState.Unauthorized
                w.answer = { r ->
                    when {
                        r.method != method || path !in r.url -> null
                        r.headers.none { it.name.equals("authorization", true) && it.value.startsWith("Colophon ") } ->
                            HttpAnswer(401u, listOf(), ByteArray(0))
                        else -> HttpAnswer(403u, listOf(Header("Retry-After", "5")), refusalBody(code))
                    }
                }
                var count = 0
                repeat(2) { attempt ->
                    assertFalse(device.session.syncNow(), device.describe())
                    if (attempt == 0) count = w.sent.get()
                    assertEquals(expected, device.session.state.value.syncState, "$method: ${device.describe()}")
                    assertEquals(listOf(HomeIssue(w.relay.id, HomeProblem.RemoteCallRefused(code, 5))), device.session.homeIssues)
                    assertEquals(last, device.session.state.value.lastSyncedMs)
                    assertEquals(count, w.sent.get())
                }
                offset.addAndGet(5_000)
                w.answer = null
                assertTrue(device.session.syncNow(), device.describe())
                assertTrue(device.session.homeIssues.isEmpty(), device.describe())
            }
            // A 403 without a call is still only the home's word.
            w.answer = { r -> if (r.url.endsWith("/head")) null else HttpAnswer(403u, listOf(), refusalBody("refused:notProvisioned")) }
            device.session.syncNow()
            assertTrue(device.session.homeIssues.any { it.problem == HomeProblem.RemoteCallRefused("refused:notProvisioned") }, device.describe())
            // A refusal by name to a request that carried no call is not retried with a call.
            assertFalse(device.session.homeIssues.any { it.problem is HomeProblem.CallRefused }, device.describe())
            assertEquals(SessionPhase.Ready, device.session.phase)
            // `503 {"result":"unavailable"}`: the home is not available, retried with backoff; never the device being stopped.
            w.answer = { HttpAnswer(503u, listOf(), refusalBody("unavailable")) }
            assertFalse(device.session.syncNow(), "a failure, so the loop backs off")
            assertEquals(HomeSyncState.Offline(HomeWords.UNAVAILABLE), device.session.state.value.syncState)
            assertTrue(device.session.homeIssues.any { it.problem == HomeProblem.HomeUnavailable(null) }, device.describe())
            assertFalse(device.session.phase.isStopped)
            assertTrue(device.session.hasUsableContent)
            // The relay's per-address 429 has no result. A delayed 401 must wait before asking for a call.
            val last = assertNotNull(device.session.state.value.lastSyncedMs)
            for ((status, code) in listOf(429u to null, 401u to "refused:window", 429u to "refused:window", 503u to null)) {
                val body = code?.let { refusalBody(it) } ?: ByteArray(0)
                val problem = if (code == null) HomeProblem.HomeUnavailable(60) else HomeProblem.RemoteCallRefused(code, 60)
                w.answer = { HttpAnswer(status, listOf(Header("Retry-After", "60")), body) }
                val count = w.sent.get()
                repeat(2) {
                    assertFalse(device.session.syncNow(), device.describe())
                    assertEquals(listOf(HomeIssue(w.relay.id, problem)), device.session.homeIssues)
                    assertEquals(HomeSyncState.Offline(HomeWords.UNAVAILABLE), device.session.state.value.syncState)
                    assertEquals(last, device.session.state.value.lastSyncedMs)
                    assertEquals(count + 1, w.sent.get(), "one request, no further contact before the retry deadline")
                }
                // A busy answer is waited out with up to a quarter more, spread per device.
                offset.addAndGet(75_001)
            }
        } finally { device.close(); w.relay.stop() }
    }

    /** A home that is full for one writer is not a busy home: the pass goes on, and the next one asks at once. */
    @Test fun aHomeThatIsFullForOneWriterStillTakesTheRest() = runBlocking<Unit> {
        val w = World()
        val device = Device(homes = listOf(w.creatorHome), createWithoutHome = false, history = HistoryAccess.EVERYONE)
        try {
            device.session.create()
            device.session.stopSync()
            assertTrue(device.session.syncNow(), device.describe())
            note(device.session, "refused")
            note(device.session, "after")
            var refused: String? = null
            val others = mutableSetOf<String>()
            w.answer = { r ->
                if (r.method != HttpMethod.PUT || "/records/ops/" !in r.url) null else synchronized(others) {
                    if (refused == null) refused = r.url
                    if (r.url != refused) { others.add(r.url); null }
                    else HttpAnswer(429u, listOf(Header("Retry-After", "3600")), refusalBody("refused:overQuota"))
                }
            }
            device.session.syncNow()
            assertEquals(1, others.size, device.describe())
            assertEquals(setOf(HomeIssue(w.relay.id, HomeProblem.RemoteCallRefused("refused:overQuota", 3600))), device.session.homeIssues.toSet())
            w.answer = null
            assertTrue(device.session.syncNow(), device.describe())
            assertTrue(device.session.homeIssues.isEmpty(), device.describe())
        } finally { device.close(); w.relay.stop() }
    }

    /** The exchange after a busy answer waits for the time the home named, and asks nothing before it. */
    @Test fun aBusyHomeNamesTheTimeOfTheNextExchange() = runBlocking<Unit> {
        val w = World()
        val offset = AtomicLong()
        val device = Device(homes = listOf(w.creatorHome), createWithoutHome = false, history = HistoryAccess.EVERYONE,
            now = { System.currentTimeMillis() + offset.get() })
        try {
            device.session.create()
            assertTrue(device.session.syncNow(), device.describe())
            // The sync itself lasts longer than the wait, which counts from the answer.
            w.answer = { offset.addAndGet(300_000); HttpAnswer(503u, listOf(Header("Retry-After", "120")), ByteArray(0)) }
            val first = device.session.syncPass() as JobNext.After
            assertTrue(first.delayMs in 110_000..150_000, "$first")
            val asked = w.sent.get()
            repeat(3) {
                val next = device.session.syncPass() as JobNext.After
                assertTrue(next.delayMs in 110_000..150_000, "$next")
            }
            assertEquals(asked, w.sent.get())
            // The engine alone knows it now. A pass that may ask nothing is no sync.
            device.session.worker.forgetWaits()
            assertFalse(device.session.syncNow(), device.describe())
            assertEquals(asked, w.sent.get())
            // A clock set back by a day doesn't make the wait a day longer.
            offset.set(-86_400_000)
            assertFalse(device.session.syncNow(), device.describe())
            assertEquals(asked + 1, w.sent.get())
        } finally { device.close(); w.relay.stop() }
    }

    /** One busy home does not slow the exchange with another: only a home that was asked and failed counts. */
    @Test fun aHealthyHomeKeepsItsPaceBesideABusyOne() = runBlocking<Unit> {
        val relays = listOf("one", "two").map { RelayHome("https://$it.test/v1/accounts/kotlin-busy") }
        val sent = relays.map { AtomicInteger() }
        var busy = false
        val homes = relays.mapIndexed { i, relay ->
            val inner = relay.transport()
            HomeConfiguration("${relay.base}/", request = { account -> relay.start(account, relays - relay); relay.memberRequest(account) },
                transport = HomeTransport { request ->
                    sent[i].incrementAndGet()
                    if (busy && i == 0) HttpAnswer(503u, listOf(Header("Retry-After", "3600")), ByteArray(0)) else inner.send(request)
                })
        }
        val device = Device(homes = homes, createWithoutHome = false, history = HistoryAccess.EVERYONE, headQuorum = 1)
        try {
            device.session.create()
            assertTrue((1..40).any { device.session.syncNow().also { ok -> if (!ok) delay(150) } }, device.describe())
            busy = true
            device.session.syncPass()
            assertEquals(1, device.session.syncFailures)
            repeat(3) {
                val before = sent.map { it.get() }
                val next = device.session.syncPass() as JobNext.After
                assertEquals(before[0], sent[0].get())
                assertTrue(sent[1].get() > before[1])
                assertEquals(1, device.session.syncFailures)
                assertTrue(next.delayMs <= device.session.duties.pollIntervalMs, "$next")
            }
        } finally { device.close(); relays.forEach { it.stop() } }
    }

    @Test fun theWaitAfterAFailureKeepsTheBackoffABusyHomesTimeAndTheOtherHomesPoll() {
        fun wait(failures: Int, inMs: Long?, everyHome: Boolean = true, pollMs: Long = 60_000) =
            ColophonSession.retrySync(failures, 1.0, inMs?.let { SessionWorker.HomeWait(1_000 + it, everyHome, true) }, 1_000, pollMs)
        assertEquals(1_000, wait(1, null))
        assertEquals(60_000, wait(20, null))
        assertEquals(120_000, wait(1, 120_000))
        assertEquals(60_000, wait(1, 120_000, everyHome = false))
        assertEquals(32_000, wait(6, 2_000))
        // However often the busy one failed, the other is asked at its poll.
        assertEquals(20_000, wait(6, 2_000, everyHome = false, pollMs = 20_000))
        assertEquals(20_000, wait(20, 2_000, everyHome = false, pollMs = 20_000))
        assertEquals(2_000, wait(0, 2_000, everyHome = false))
    }

    /**
     * A device that asked to join and holds no grant for itself is waiting for approval, not revoked, when a home answers
     * `refused:revoked` (the 0.5 result for a member no grant names). A member the account does name is shown the home's
     * refusal as received.
     */
    @Test fun aJoiningDeviceIsWaitingForApprovalNotRevoked() = runBlocking<Unit> {
        val w = World()
        val first = Device(homes = listOf(w.creatorHome), createWithoutHome = false, history = HistoryAccess.EVERYONE)
        val joining = Device(medium = first.medium, homes = listOf(w.home), createWithoutHome = false)
        try {
            first.session.create()
            first.session.stopSync()
            joining.session.restore()
            joining.session.stopSync()
            assertEquals(SessionPhase.WaitingForApproval, joining.session.phase, joining.describe())
            w.answer = { r -> if (r.url.endsWith("/head")) null else HttpAnswer(403u, listOf(), refusalBody("refused:revoked")) }
            joining.session.syncNow()
            assertTrue(joining.session.homeIssues.any { it.problem == HomeProblem.WaitingForApproval }, joining.describe())
            assertFalse(joining.session.homeIssues.any { it.problem == HomeProblem.RemoteCallRefused("refused:revoked") })
            assertEquals(SessionPhase.WaitingForApproval, joining.session.phase)
            first.session.syncNow()
            assertTrue(first.session.homeIssues.any { it.problem == HomeProblem.RemoteCallRefused("refused:revoked") }, first.describe())
            // Watching may start another pass at any moment: usable, not denied, is what counts.
            assertTrue(first.session.phase in setOf(SessionPhase.Ready, SessionPhase.Refreshing), first.describe())
            // A delayed 401 cannot turn a pending join into a denied signed call, even on the cached attempt.
            w.answer = { r -> if (r.url.endsWith("/head")) null else
                HttpAnswer(401u, listOf(Header("Retry-After", "60")), refusalBody("refused:revoked")) }
            repeat(2) {
                assertFalse(joining.session.syncNow(), joining.describe())
                assertEquals(SessionPhase.WaitingForApproval, joining.session.phase)
                assertEquals(listOf(HomeIssue(w.relay.id, HomeProblem.WaitingForApproval)), joining.session.homeIssues)
                assertEquals(HomeSyncState.Offline(HomeWords.UNAVAILABLE), joining.session.state.value.syncState)
            }
        } finally { joining.close(); first.close(); w.relay.stop() }
    }
}

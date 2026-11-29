package org.luff.colophon.hosts

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.luff.colophon.Header
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import com.luff.colophon.hosts.CellEvent
import com.luff.colophon.hosts.CellHostOptions
import com.luff.colophon.hosts.CellSession
import com.luff.colophon.hosts.ColophonWebSocketFactory
import com.luff.colophon.hosts.HomeStreamHost
import com.luff.colophon.hosts.HostAccess
import com.luff.colophon.hosts.SessionCellHost
import com.luff.colophon.hosts.SocketFactory
import com.luff.colophon.hosts.StreamHostOptions
import com.luff.colophon.hosts.carrier
import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.HistoryAccess
import com.luff.colophon.session.HomeConfiguration
import com.luff.colophon.session.HomeTransport
import com.luff.colophon.session.HttpHomeTransport
import com.luff.colophon.session.Json
import com.luff.colophon.session.MemoryDeviceSecrets
import com.luff.colophon.session.MemoryMedium
import com.luff.colophon.session.SessionConfiguration
import com.luff.colophon.session.SessionPhase
import com.luff.colophon.session.SoftwareKeys
import com.luff.colophon.sessionDefaultPolicy
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.Collections
import java.util.UUID

/**
 * The 0.6 handoff end to end on a device: two members of one account, each with its own `ColophonSession`, a
 * [HomeStreamHost] over the SDK's WebSocket client, a `now-playing` cell whose claims are in [SqliteClaimStore], and
 * [AndroidHostClock], against the reference relay running on the host machine (`scripts/test-android-hosts.sh` starts
 * it with an open provisioning door and maps its port into the device with `adb reverse`, so the device reaches it as
 * `127.0.0.1`). The account names its home `https://home-0.test/...`; the test's transports send that to the relay on
 * loopback in plain HTTP, through the testing options (`HttpHomeTransport`'s loopback HTTP, the WebSocket client's
 * tests-only loopback `ws`). Everything else is the release code: the sessions, engines and native library for this
 * device's ABI, the stream and cell hosts, the store and the clock.
 *
 * Journey: A takes and publishes; B follows; B asks, A's application passes its position and B holds with it, A yields
 * and sends no holder frame after; then B restarts from its stored claim (a new endpoint and key), is gated, and retakes.
 */
@RunWith(AndroidJUnit4::class)
class HandoffOnDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val port: String = InstrumentationRegistry.getArguments().getString("relayPort")
        ?: "".also { fail("no relay: run scripts/test-android-hosts.sh, which starts one and passes its port as relayPort") }
    private val local = "http://127.0.0.1:$port"
    private val prefix = "https://home-0.test/v1/libraries/"
    private val slot = "android-" + UUID.randomUUID().toString().take(8)
    private val base = prefix + slot
    private val ns = "listening.podcasts"
    private val cellName = "now-playing"
    private val holderFrames = setOf("state", "beat", "msg", "refuse", "pass", "decline")

    /** The account's `https` name to the relay on loopback (plain HTTP, the session's testing option). */
    private val transport = run {
        val inner = HttpHomeTransport(allowingLoopbackHttp = true)
        HomeTransport { r ->
            check(r.url.startsWith(base)) { "a request for another host" }
            inner.send(HttpRequest(r.ticket, r.home, r.method, "$local/v1/libraries/$slot" + r.url.substring(base.length), r.headers, r.body))
        }
    }
    /** The relay's open door makes the slot and answers its signed member request. */
    private suspend fun provision(account: String): ByteArray {
        val body = Json.write(mapOf("account" to account, "base" to base, "slot" to slot)).toByteArray()
        val answer = HttpHomeTransport(allowingLoopbackHttp = true).send(HttpRequest(0uL, "", HttpMethod.POST, "$local/v1/provision",
            listOf(Header("Content-Type", "application/json"), Header("Content-Length", body.size.toString())), body))
        check(answer.status == 200u) { "the door answered ${answer.status}: ${String(answer.body)}" }
        return answer.body
    }
    /** Stream URLs (`wss://home-0.test/...`) to the relay on loopback, through the WebSocket client's tests-only `ws`. */
    private val sockets = run {
        val client = ColophonWebSocketFactory.allowingLoopbackForTests()
        SocketFactory { url, handlers -> client.open(url.replaceFirst("wss://home-0.test/", "ws://127.0.0.1:$port/"), handlers) }
    }

    private inner class Member(val label: String, medium: MemoryMedium, owner: SoftwareKeys, create: Boolean) {
        val dir = File(context.cacheDir, "handoff-$label-${UUID.randomUUID()}").apply { mkdirs() }
        val claims = File(context.noBackupFilesDir, "handoff-$label-${UUID.randomUUID()}.db")
        val medium = medium
        val session = ColophonSession(SessionConfiguration(
            memberLabel = "Device $label", namespaces = listOf(ns), medium = medium, privateDirectory = dir, keys = SoftwareKeys(), ownerController = owner,
            homes = listOf(HomeConfiguration("$base/", label = "Relay", request = if (create) ({ a -> provision(a) }) else null, transport = transport)),
            createWithoutHome = false, deviceSecrets = MemoryDeviceSecrets(), history = if (create) HistoryAccess.EVERYONE else null))
        lateinit var stream: HomeStreamHost
        lateinit var cell: CellSession
        lateinit var store: SqliteClaimStore
        val events: MutableList<Pair<Long, CellEvent>> = Collections.synchronizedList(ArrayList())
        val sent: MutableList<Pair<Long, String>> = Collections.synchronizedList(ArrayList())
        /** The host's events (for a failure's report). */
        val hostLog: MutableList<String> = Collections.synchronizedList(ArrayList())
        @Volatile var appState: ByteArray? = null
        val id: String get() = session.memberId!!

        suspend fun startStream() {
            val home = session.worker.requireEngine().run { it.exchangeHomes() }.first().id
            stream = HomeStreamHost(StreamHostOptions(HostAccess.of(session), home, sockets, transport, AndroidHostClock))
            stream.start()
        }
        suspend fun join(policy: String) {
            if (!::store.isInitialized) store = SqliteClaimStore.open(claims, "$ns/$cellName")
            cell = CellSession.join(CellHostOptions(HostAccess.of(session), stream.carrier(), ns, cellName, store, policy, AndroidHostClock, state = { appState }))
            cell.host.on { e ->
                if (e is com.luff.colophon.hosts.CellHostEvent.Sent) sent.add(AndroidHostClock.monoMs() to e.kind)
                if (e !is com.luff.colophon.hosts.CellHostEvent.Queued) hostLog.add(e.toString().take(160))
            }
            cell.events { events.add(AndroidHostClock.monoMs() to it) }
        }
        inline fun <reified T : CellEvent> until(since: Long = 0, ms: Long = 15_000, crossinline match: (T) -> Boolean = { true }): Pair<Long, T> {
            val end = System.currentTimeMillis() + ms
            while (true) {
                val found = synchronized(events) { events.firstOrNull { it.first >= since && it.second is T && match(it.second as T) } }
                @Suppress("UNCHECKED_CAST") if (found != null) return found as Pair<Long, T>
                check(System.currentTimeMillis() < end) {
                    "$label: no ${T::class.simpleName} within $ms ms; events ${synchronized(events) { events.map { it.second.javaClass.simpleName } }}; host ${synchronized(hostLog) { hostLog.takeLast(30) }}"
                }
                Thread.sleep(5)
            }
        }
        fun whenTrue(what: String, ms: Long = 20_000, condition: () -> Boolean) {
            val end = System.currentTimeMillis() + ms
            while (!condition()) { check(System.currentTimeMillis() < end) { "$label: $what did not happen within $ms ms" }; Thread.sleep(10) }
        }
        suspend fun close() {
            runCatching { cell.close() }; runCatching { stream.stop() }; runCatching { if (::store.isInitialized) store.close() }
            session.shutdown(); dir.deleteRecursively(); android.database.sqlite.SQLiteDatabase.deleteDatabase(claims)
        }
    }

    private suspend fun settle(m: Member) {
        repeat(40) {
            if (m.session.syncNow() && m.session.homeIssues.isEmpty() && m.session.homeFaults.isEmpty()) return
            Thread.sleep(250)
        }
        fail("${m.label} did not settle: ${m.session.state.value.phase} ${m.session.homeIssues} ${m.session.homeFaults}")
    }

    private fun fastPolicy(): String {
        @Suppress("UNCHECKED_CAST") val p = Json.parse(sessionDefaultPolicy()) as Map<String, Any?>
        return Json.write(p + mapOf("beatMs" to 400, "holderTimeoutMs" to 1500, "askTimeoutMs" to 300, "presenceTimeoutMs" to 1500))
    }
    private fun anchor(position: Long, playing: Boolean) = Json.write(mapOf("episode" to "ep-1", "positionMs" to position, "playing" to playing, "at" to System.currentTimeMillis())).toByteArray()
    private fun position(bytes: ByteArray?) = ((Json.obj(String(bytes!!))!!["positionMs"]) as Number).toLong()

    @Test(timeout = 240_000) fun handoffAndRestartOverTheRelayOnTheHost() = runBlocking {
        val owner = SoftwareKeys()
        val a = Member("A", MemoryMedium(), owner, create = true)
        var b: Member? = null
        try {
            a.session.create()
            a.session.stopSync()
            assertEquals(SessionPhase.Ready, a.session.phase)
            settle(a)
            val bm = Member("B", MemoryMedium(a.medium.snapshot().filterKeys { it.startsWith("authority/") }), owner, create = false)
            b = bm
            bm.session.restore()
            bm.session.stopSync()
            val scanned = a.session.scanRequest(bm.session.exportRequest())
            a.session.approve(scanned.request, scanned.pairing)
            settle(a)
            repeat(40) { bm.session.syncNow(); bm.session.refresh(); if (bm.session.phase == SessionPhase.Ready) return@repeat; Thread.sleep(200) }
            assertEquals(SessionPhase.Ready, bm.session.phase)
            settle(bm)

            val policy = fastPolicy()
            a.startStream(); bm.startStream()
            a.whenTrue("A's stream is live") { a.stream.live }
            bm.whenTrue("B's stream is live") { bm.stream.live }
            a.join(policy); bm.join(policy)
            // Both are subscribed (each has sent its hello) before A plays, so B hears every frame.
            a.whenTrue("A is subscribed") { synchronized(a.sent) { a.sent.any { it.second == "hello" } } }
            bm.whenTrue("B is subscribed") { synchronized(bm.sent) { bm.sent.any { it.second == "hello" } } }

            // A plays and publishes; B follows.
            a.appState = anchor(60_000, true)
            a.cell.take(a.appState).await()
            a.until<CellEvent.BecameHolder>()
            bm.until<CellEvent.HolderChanged> { it.claim?.holder == a.id }
            a.appState = anchor(61_000, true)
            a.cell.publish(a.appState!!).await()
            bm.until<CellEvent.Message> { position(it.payload) == 61_000L }

            // B asks; A's application passes its stopped position.
            a.cell.events { e ->
                if (e is CellEvent.AskReceived && a.cell.state.isHolder) { a.appState = anchor(61_500, false); a.cell.pass(e.from, a.appState!!) }
            }
            val pressed = AndroidHostClock.monoMs()
            bm.cell.ask().await()
            val held = bm.until<CellEvent.BecameHolder>(pressed)
            val yielded = a.until<CellEvent.Yielded>(pressed)
            assertEquals(61_500L, position(held.second.snapshot))
            assertTrue(bm.cell.state.isHolder && !a.cell.state.isHolder)
            Thread.sleep(1_200)
            // No holder frame after it passed, other than its pass (sent, and possibly resent, as it yields).
            val after = synchronized(a.sent) { a.sent.filter { it.first > yielded.first && it.second in holderFrames && it.second != "pass" } }
            assertEquals("A sends no holder frame after it passed", listOf<Pair<Long, String>>(), after)
            println("on-device handoff: B's ask -> A yielded ${yielded.first - pressed} ms, B holding ${held.first - pressed} ms")

            // B restarts from its stored claim: gated, then retakes after askTimeoutMs with its application's state.
            bm.appState = held.second.snapshot
            bm.cell.close()
            bm.whenTrue("B's first cell closed") { bm.cell.host.phase == SessionCellHost.Phase.CLOSED }
            val restarted = AndroidHostClock.monoMs()
            bm.join(policy)
            assertTrue("a restarted holder is gated", bm.cell.state.gated)
            val retook = bm.until<CellEvent.BecameHolder>(restarted)
            assertEquals("take", retook.second.via)
            assertFalse(bm.cell.state.gated)
            assertTrue(retook.first - restarted >= 300)
            assertEquals(61_500L, position(retook.second.snapshot))
            a.until<CellEvent.HolderChanged>(restarted) { it.claim?.holder == bm.id }
            println("on-device restart: B retook from its SQLite claim after ${retook.first - restarted} ms (askTimeoutMs 300)")
        } catch (t: Throwable) {
            throw AssertionError("${t.message}\nA's events ${synchronized(a.events) { a.events.map { it.second.javaClass.simpleName } }}\nA's host ${synchronized(a.hostLog) { a.hostLog.takeLast(40) }}", t)
        } finally {
            b?.close()
            a.close()
        }
    }
}

package com.luff.colophon.hosts

import com.luff.colophon.hosts.PeerConnection.Companion.text
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicIntegerArray
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The adapter's deadlines run on the clock it is given (on Android the sleep-counting one), not on `System.nanoTime()`:
 * with a clock that only moves when the test jumps it, a connection stalled at each stage stays up in real time and ends
 * as soon as the clock passes the core's deadline. And name lookups are bounded: a resolver that never returns cannot
 * leave a blocked thread behind per attempt.
 */
class WebSocketDeadlineTest {
    /** A monotonic clock that moves only when [jump] is called; due timers fire on the jumping thread. */
    private class JumpClock : HostClock {
        @Volatile private var now = 1_000_000L
        private class T(val at: Long, val run: () -> Unit)
        private val timers = ArrayList<T>()
        override fun monoMs() = now
        override fun wallMs() = System.currentTimeMillis()
        override fun setTimer(ms: Long, run: () -> Unit): () -> Unit {
            val t = T(now + ms.coerceAtLeast(0), run)
            synchronized(timers) { timers.add(t) }
            return { synchronized(timers) { timers.remove(t) } }
        }
        fun jump(ms: Long) {
            now += ms
            while (true) {
                val due = synchronized(timers) { timers.filter { it.at <= now }.minByOrNull { it.at }?.also { timers.remove(it) } } ?: return
                due.run()
            }
        }
    }

    private val cfg = com.luff.colophon.websocketDefaultConfig()

    /** Opens a socket to a server that runs `script`, waits until `stalled`, checks nothing ends in real time, then jumps. */
    private fun stall(stage: String, jumpMs: Long, secure: Boolean = false, act: (HostSocket, Reports) -> Unit = { _, _ -> }, script: (PeerConnection, CountDownLatch) -> Unit): Reports {
        val clock = JumpClock()
        val stalled = CountDownLatch(1)
        val release = CountDownLatch(1)
        val reports = Reports()
        ScriptedPeer { c -> script(c, stalled); release.await(30, TimeUnit.SECONDS) }.use { peer ->
            val factory = if (secure) ColophonWebSocketFactory.resolvingForTests({ _, _, _ -> listOf(InetAddress.getByName("127.0.0.1")) }, clock)
                else ColophonWebSocketFactory.allowingLoopbackForTests(connectTimeoutMs = 2_000, clock = clock)
            val url = if (secure) "wss://home.test:${peer.port}/stream" else peer.url()
            val socket = factory.open(url, reports)
            assertTrue(stalled.await(10, TimeUnit.SECONDS), "$stage: the server reached its stall")
            act(socket, reports)
            assertFalse(reports.awaitEnd(400), "$stage: nothing ends while the clock stands still (${reports.snapshot()})")
            clock.jump(jumpMs)
            release.countDown()
        }
        return reports
    }

    @Test(timeout = 60_000) fun aStallEndsAtTheInjectedClocksDeadlineAtEachStage() {
        // TCP accepted, then nothing.
        val accepted = stall("accepted and silent", cfg.upgradeMs) { _, stalled -> stalled.countDown() }
        assertTrue(accepted.awaitEnd(5_000)); assertEquals(listOf("closed:null"), accepted.snapshot())
        // TLS: the server never answers the client's hello.
        val tls = stall("TLS stalled", cfg.upgradeMs, secure = true) { c, stalled -> c.input.read(); stalled.countDown() }
        assertTrue(tls.awaitEnd(5_000)); assertEquals(listOf("closed:null"), tls.snapshot())
        // The response head stops half way.
        val head = stall("headers stalled", cfg.upgradeMs) { c, stalled -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\nUpgr"); stalled.countDown() }
        assertTrue(head.awaitEnd(5_000)); assertEquals(listOf("closed:null"), head.snapshot())
        // Open, then silent.
        val idle = stall("idle", cfg.idleMs) { c, stalled -> c.readRequest(); c.accept(); stalled.countDown() }
        assertTrue(idle.awaitEnd(5_000)); assertEquals(listOf("open", "closed:null"), idle.snapshot())
    }

    @Test(timeout = 60_000) fun aBlockedWriteEndsAtTheWriteDeadlineAndEverySendEndsOnce() {
        val outcomes = AtomicIntegerArray(400)
        var sent = 0
        val r = stall("write blocked", cfg.writeMs, act = { socket, reports ->
            assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
            // The server reads nothing: its window fills and a write blocks.
            for (i in 0 until 400) {
                try { socket.send("w".repeat(20_000)) { outcomes.incrementAndGet(i) }; sent++ } catch (_: IllegalStateException) { outcomes.incrementAndGet(i) }
            }
            Thread.sleep(300)
        }) { c, stalled -> c.socket.receiveBufferSize = 4096; c.readRequest(); c.accept(); stalled.countDown() }
        assertTrue(r.awaitEnd(5_000)); assertEquals(listOf("open", "closed:null"), r.snapshot())
        val end = System.currentTimeMillis() + 5_000
        while ((0 until 400).any { outcomes.get(it) == 0 }) { check(System.currentTimeMillis() < end) { "a send has no outcome" }; Thread.sleep(5) }
        assertEquals(listOf(), (0 until 400).filter { outcomes.get(it) != 1 })
        assertTrue(sent > 0)
    }

    @Test(timeout = 60_000) fun anUnansweredCloseDropsTheSocketAtTheCloseDeadline() {
        val clock = JumpClock()
        val sawEnd = CountDownLatch(1)
        val gotClose = CountDownLatch(1)
        ScriptedPeer { c ->
            c.readRequest(); c.accept()
            c.readFrame().also { check(it.opcode == 8) }
            gotClose.countDown()
            // No answer; wait for the client to drop the connection.
            if (c.input.read() < 0) sawEnd.countDown()
        }.use { peer ->
            val reports = Reports()
            val socket = ColophonWebSocketFactory.allowingLoopbackForTests(clock = clock).open(peer.url(), reports)
            assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
            socket.close(1000)
            assertTrue(gotClose.await(5, TimeUnit.SECONDS))
            assertFalse(sawEnd.await(400, TimeUnit.MILLISECONDS), "not dropped while the clock stands still")
            clock.jump(cfg.closeMs)
            assertTrue(sawEnd.await(5, TimeUnit.SECONDS), "dropped at the close deadline")
            assertEquals(listOf("open"), reports.snapshot())
        }
    }

    @Test(timeout = 60_000) fun aResolverThatNeverReturnsHoldsABoundedNumberOfThreadsAndTheFactoryRecovers() {
        val inside = AtomicInteger()
        val forever = CountDownLatch(1)
        // Ignores interruption, as the JVM's resolver does on a stalled DNS server.
        val stuck = HostResolver { _, _, _ ->
            inside.incrementAndGet()
            while (true) try { forever.await(); break } catch (_: InterruptedException) {}
            listOf(InetAddress.getByName("127.0.0.1"))
        }
        val factory = ColophonWebSocketFactory.resolvingForTests(stuck)
        val bound = BoundedLookup.MAX_OUTSTANDING
        fun stuckThreads() = Thread.getAllStackTraces().count { (t, stack) -> t.isAlive && stack.any { it.className.contains("aResolverThatNeverReturns") } }
        try {
            repeat(20) { i ->
                val socket = factory.open("wss://stuck.test/stream?ticket=T", Reports())
                if (i < bound) { val end = System.currentTimeMillis() + 5_000; while (inside.get() < i + 1) { check(System.currentTimeMillis() < end) { "attempt $i reached the resolver" }; Thread.sleep(5) } }
                val t0 = System.nanoTime()
                socket.close(1000)
                assertTrue((System.nanoTime() - t0) / 1_000_000 < 500, "close returns at once")
            }
            Thread.sleep(300)
            assertEquals(bound, inside.get(), "the resolver was entered only until the bound was reached")
            assertTrue(stuckThreads() <= bound, "${stuckThreads()} threads are stuck in the resolver")
            assertEquals(0, Thread.getAllStackTraces().keys.count { it.name == "colophon-websocket" && it.isAlive }, "no reading thread is left waiting")
        } finally { forever.countDown() }
        // The stuck calls return: the same factory recovers and reaches the resolver again.
        val end = System.currentTimeMillis() + 5_000
        while (stuckThreads() > 0) { check(System.currentTimeMillis() < end) { "the stuck calls returned" }; Thread.sleep(5) }
        factory.open("wss://stuck.test/stream?ticket=T", Reports()).also { val e2 = System.currentTimeMillis() + 5_000; while (inside.get() == bound) { check(System.currentTimeMillis() < e2) { "a new attempt reached the resolver" }; Thread.sleep(5) } }.close(1000)
        assertEquals(bound + 1, inside.get())
    }

    @Test(timeout = 30_000) fun aLookupCancelledBeforeItsWorkerRunsFreesItsPlace() {
        val entered = AtomicInteger()
        val lookup = BoundedLookup({ _, _, _ -> entered.incrementAndGet(); listOf(InetAddress.getByName("127.0.0.1")) }, maxOutstanding = 1)
        // Cancelled before it starts: refused at once, and nothing is held.
        val cancelled = ResolveCancellation().apply { cancel() }
        assertFailsWith<java.io.IOException> { lookup.resolve("a.test", 1_000, cancelled) }
        assertEquals(0, lookup.inFlight)
        // Cancelled while the worker may still be starting: the wait ends, and the place is freed when the call returns.
        repeat(200) {
            val c = ResolveCancellation()
            val t = Thread { Thread.yield(); c.cancel() }.apply { start() }
            try { lookup.resolve("a.test", 1_000, c) } catch (_: java.io.IOException) {}
            t.join()
            val end = System.currentTimeMillis() + 2_000
            while (lookup.inFlight != 0) { check(System.currentTimeMillis() < end) { "round $it: the place was not freed" }; Thread.sleep(1) }
        }
        assertEquals(listOf(InetAddress.getByName("127.0.0.1")), lookup.resolve("a.test", 1_000, ResolveCancellation()))
        assertTrue(entered.get() >= 1)
    }

    @Test(timeout = 60_000) fun anUnreachableFirstAddressFallsBackToTheNextWithinTheDeadline() {
        val ca = TestCertificates.authority("Colophon Test CA")
        val original = javax.net.ssl.SSLContext.getDefault()
        javax.net.ssl.SSLContext.setDefault(TestCertificates.trusting(ca.certificate))
        try {
            for ((label, first) in listOf("refused" to InetAddress.getByName("::1"), "silent" to InetAddress.getByName("192.0.2.1"))) {
                TlsPeer(TestCertificates.serverContext(TestCertificates.leaf(ca, listOf("home.test")), ca.certificate)).use { peer ->
                    val order = HostResolver { _, _, _ -> listOf(first, InetAddress.getByName("127.0.0.1")) }
                    val reports = Reports()
                    val t0 = System.nanoTime()
                    val socket = ColophonWebSocketFactory.resolvingForTests(order, connectTimeoutMs = 2_000).open("wss://home.test:${peer.port}/stream", reports)
                    assertTrue(reports.opened.await(15, TimeUnit.SECONDS), "$label first address: the second one opened (${reports.snapshot()})")
                    val ms = (System.nanoTime() - t0) / 1_000_000
                    assertTrue(ms < 10_000, "$label first address: opened after $ms ms")
                    assertEquals(listOf("home.test"), peer.sni, "TLS ran once, on the address that connected")
                    socket.close(1000)
                }
            }
        } finally { javax.net.ssl.SSLContext.setDefault(original) }
    }

    @Test(timeout = 30_000) fun hungLookupsHoldTheirPlacesOnlyForTheQuarantine() {
        val clock = JumpClock()
        val forever = CountDownLatch(1)
        val resolver = HostResolver { host, _, _ ->
            if (host == "stuck.test") while (true) try { forever.await(); break } catch (_: InterruptedException) {}
            listOf(InetAddress.getByName("127.0.0.1"))
        }
        val lookup = BoundedLookup(resolver, clock)
        try {
            repeat(BoundedLookup.MAX_OUTSTANDING) { assertFailsWith<java.io.IOException> { lookup.resolve("stuck.test", 50, ResolveCancellation()) } }
            assertEquals(BoundedLookup.MAX_OUTSTANDING, lookup.inFlight)
            val refused = assertFailsWith<java.io.IOException> { lookup.resolve("ok.test", 1_000, ResolveCancellation()) }
            assertTrue(refused.message!!.contains("outstanding"), refused.message)
            clock.jump(BoundedLookup.QUARANTINE_MS - 1)
            assertFailsWith<java.io.IOException> { lookup.resolve("ok.test", 1_000, ResolveCancellation()) }
            // Past the quarantine the hung calls no longer hold their places, though they never returned.
            clock.jump(1)
            assertEquals(0, lookup.inFlight)
            assertEquals(listOf(InetAddress.getByName("127.0.0.1")), lookup.resolve("ok.test", 1_000, ResolveCancellation()))
        } finally { forever.countDown() }
    }

    private fun withTestTrust(body: (TestCertificates.Issued) -> Unit) {
        val ca = TestCertificates.authority("Colophon Test CA")
        val original = javax.net.ssl.SSLContext.getDefault()
        javax.net.ssl.SSLContext.setDefault(TestCertificates.trusting(ca.certificate))
        try { body(ca) } finally { javax.net.ssl.SSLContext.setDefault(original) }
    }

    @Test(timeout = 60_000) fun theAddressListIsCappedAndALiveAddressInsideTheCapIsReached() = withTestTrust { ca ->
        val dead = InetAddress.getByName("::1") // nothing listens there: refused at once
        val live = InetAddress.getByName("127.0.0.1")
        for ((position, opens) in listOf(7 to true, 8 to false)) {
            TlsPeer(TestCertificates.serverContext(TestCertificates.leaf(ca, listOf("home.test")), ca.certificate)).use { peer ->
                val list = List(20) { if (it == position) live else dead }
                val reports = Reports()
                val socket = ColophonWebSocketFactory.resolvingForTests({ _, _, _ -> list }, connectTimeoutMs = 2_000).open("wss://home.test:${peer.port}/stream", reports)
                if (opens) assertTrue(reports.opened.await(15, TimeUnit.SECONDS), "the live address at $position was reached: ${reports.snapshot()}")
                else { assertTrue(reports.awaitEnd(15_000)); assertEquals(listOf("closed:null"), reports.snapshot(), "an address past the cap of 8 is not tried") }
                socket.close(1000)
            }
        }
    }

    @Test(timeout = 30_000) fun literalsAreNeverResolved() = withTestTrust { ca ->
        val calls = AtomicInteger()
        val counting = HostResolver { _, _, _ -> calls.incrementAndGet(); listOf(InetAddress.getByName("127.0.0.1")) }
        TlsPeer(TestCertificates.serverContext(TestCertificates.leaf(ca, listOf(), listOf(byteArrayOf(127, 0, 0, 1))), ca.certificate)).use { peer ->
            val reports = Reports()
            val s = ColophonWebSocketFactory.resolvingForTests(counting).open("wss://127.0.0.1:${peer.port}/stream", reports)
            assertTrue(reports.opened.await(10, TimeUnit.SECONDS), "${reports.snapshot()}")
            s.close(1000)
        }
        val v6 = Reports()
        ColophonWebSocketFactory.resolvingForTests(counting).open("wss://[::1]:1/stream", v6)
        assertTrue(v6.awaitEnd(10_000))
        assertEquals(0, calls.get(), "an IPv4 or bracketed IPv6 literal reached the resolver")
    }

    @Test(timeout = 30_000) fun aCloseDuringTheAddressLoopStopsIt() {
        fun readers() = Thread.getAllStackTraces().keys.count { it.name == "colophon-websocket" && it.isAlive }
        val before = readers()
        val silent = HostResolver { _, _, _ -> List(8) { InetAddress.getByName("192.0.2.${it + 1}") } }
        val socket = ColophonWebSocketFactory.resolvingForTests(silent, connectTimeoutMs = 5_000).open("wss://home.test:443/stream", Reports())
        Thread.sleep(300)
        val t0 = System.nanoTime()
        socket.close(1000)
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 500, "close returns at once")
        val end = System.currentTimeMillis() + 3_000
        while (readers() > before) { check(System.currentTimeMillis() < end) { "the address loop went on after the close" }; Thread.sleep(10) }
    }

    @Test(timeout = 60_000) fun socketsOfFailedAttemptsAreClosed() {
        val os = java.lang.management.ManagementFactory.getOperatingSystemMXBean() as? com.sun.management.UnixOperatingSystemMXBean ?: return
        val refused = HostResolver { _, _, _ -> List(6) { InetAddress.getByName("::1") } }
        val factory = ColophonWebSocketFactory.resolvingForTests(refused, connectTimeoutMs = 2_000)
        repeat(3) { val r = Reports(); factory.open("wss://home.test:1/stream", r); r.awaitEnd(10_000) }
        System.gc(); Thread.sleep(200)
        val before = os.openFileDescriptorCount
        repeat(40) { val r = Reports(); factory.open("wss://home.test:1/stream", r); assertTrue(r.awaitEnd(10_000)) }
        Thread.sleep(300)
        val grown = os.openFileDescriptorCount - before
        assertTrue(grown < 24, "240 failed attempts left $grown descriptors open")
    }
}

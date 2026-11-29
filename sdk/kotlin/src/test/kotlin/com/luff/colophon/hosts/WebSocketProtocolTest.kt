package com.luff.colophon.hosts

import com.luff.colophon.hosts.PeerConnection.Companion.close
import com.luff.colophon.hosts.PeerConnection.Companion.frame
import com.luff.colophon.hosts.PeerConnection.Companion.text
import org.junit.Test
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicIntegerArray
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * [ColophonWebSocketFactory] against a scripted server on loopback (its tests-only `ws` mode): one table of cases, each a
 * server script, what the client must report, and the close code the client must send (or none). The table covers
 * the upgrade (accept, refusals with their bodies, malformed heads, timeouts) and every frame rule (reserved bits and
 * opcodes, masking, control frames, length encodings, fragmentation, sizes, UTF-8, close codes, ping and pong, idle).
 * Further tests: client frames are masked with fresh keys, sizes, close codes the client sends, a close while
 * connecting, the URL policy, and every send ending exactly once when the peer drops the connection.
 */
class WebSocketProtocolTest {
    private val factory = ColophonWebSocketFactory.allowingLoopbackForTests(connectTimeoutMs = 2_000, handshakeTimeoutMs = 1_500, idleTimeoutMs = 1_500, closeTimeoutMs = 500)

    /** `expect`: the reports, in order. `sends`: the close code the client must send (0: a close frame without a code; null: none). */
    private class Case(val name: String, val expect: List<String>, val sends: Int? = null, val script: (PeerConnection) -> Unit)

    private fun up(c: PeerConnection) { c.readRequest(); c.accept() }
    /** After the server's part, it waits for the client's close frame (or the end). */
    private fun upThen(vararg bytes: ByteArray): (PeerConnection) -> Unit = { c -> up(c); bytes.forEach { c.write(it) }; c.readUntilClose() }
    private fun refusal(status: String, headers: String, body: String): (PeerConnection) -> Unit = { c ->
        c.readRequest(); c.write("HTTP/1.1 $status\r\n$headers\r\n$body"); Thread.sleep(50)
    }
    private val violation = listOf("open", "closed:null")
    private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

    private val cases: List<Case> = buildList {
        // The upgrade.
        add(Case("a valid upgrade, then a close from the server", listOf("open", "closed:1000"), 1000, upThen(close(1000))))
        add(Case("a wrong Sec-WebSocket-Accept", listOf("closed:null")) { c -> c.readRequest(); c.accept(accept = PeerConnection.acceptFor("x")) })
        add(Case("no Upgrade header", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${PeerConnection.acceptFor(c.key)}\r\n\r\n") })
        add(Case("Connection without upgrade", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Accept: ${PeerConnection.acceptFor(c.key)}\r\n\r\n") })
        add(Case("an extension none was offered", listOf("closed:null")) { c -> c.readRequest(); c.accept("Sec-WebSocket-Extensions: permessage-deflate\r\n") })
        add(Case("a subprotocol none was offered", listOf("closed:null")) { c -> c.readRequest(); c.accept("Sec-WebSocket-Protocol: chat\r\n") })
        add(Case("an HTTP/1.0 upgrade", listOf("closed:null")) { c -> c.readRequest(); c.accept(status = "HTTP/1.0 101 Switching Protocols") })
        add(Case("Upgrade and Connection in other cases, Connection a list", listOf("open", "closed:1000"), 1000) { c ->
            c.readRequest(); c.write("HTTP/1.1 101 OK\r\nupgrade: WebSocket\r\nconnection: keep-alive, Upgrade\r\nsec-websocket-accept: ${PeerConnection.acceptFor(c.key)}\r\n\r\n"); c.write(close(1000)); c.readUntilClose()
        })
        add(Case("403 refused:revoked with its body", listOf("refused:403"), script = refusal("403 Forbidden", "Content-Type: application/json\r\nContent-Length: 29\r\n", """{"result":"refused:revoked"}""" + "\n")))
        add(Case("429 with Retry-After", listOf("refused:429"), script = refusal("429 Too Many Requests", "Retry-After: 7\r\nContent-Length: 27\r\n", """{"result":"refused:window"}""")))
        add(Case("401 with a chunked body", listOf("refused:401"), script = refusal("401 Unauthorized", "Transfer-Encoding: chunked\r\n", "a\r\n{\"result\":\r\n11\r\n\"refused:ticket\"}\r\n0\r\n\r\n")))
        add(Case("404 with no length, ended by the server", listOf("refused:404"), script = refusal("404 Not Found", "Connection: close\r\n", "nope")))
        add(Case("a refusal body over the bound", listOf("refused:503"), script = refusal("503 Service Unavailable", "Content-Length: 9000\r\n", "x".repeat(9000))))
        add(Case("a response head over 16 KiB", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\n" + (1..40).joinToString("") { "X-$it: ${"a".repeat(500)}\r\n" } + "\r\n") })
        add(Case("a malformed status line", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 1O1 Switching\r\n\r\n") })
        add(Case("the connection ends inside the head", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\nUpgr") })
        add(Case("no answer at all (handshake timeout)", listOf("closed:null")) { c -> c.readRequest(); Thread.sleep(2_500) })
        add(Case("a folded header line", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n  more\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${PeerConnection.acceptFor(c.key)}\r\n\r\n") })
        add(Case("bare LF line endings", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: ${PeerConnection.acceptFor(c.key)}\n\n") })
        add(Case("an interim 100 answer", listOf("closed:null")) { c -> c.readRequest(); c.write("HTTP/1.1 100 Continue\r\n\r\n") })
        add(Case("two Sec-WebSocket-Accept headers", listOf("closed:null")) { c -> c.readRequest(); c.accept("Sec-WebSocket-Accept: ${PeerConnection.acceptFor(c.key)}\r\n") })

        // Frames.
        add(Case("a text message", listOf("open", "message:hello", "closed:1000"), 1000, upThen(text("hello"), close(1000))))
        add(Case("an empty text message", listOf("open", "message:", "closed:1000"), 1000, upThen(text(""), close(1000))))
        add(Case("fragments joined, a ping between them answered", listOf("open", "message:abcdef", "closed:1000"), 1000) { c ->
            up(c); c.write(text("ab", fin = false)); c.write(frame(9, "p1".toByteArray())); c.write(frame(0, "cd".toByteArray(), fin = false)); c.write(frame(0, "ef".toByteArray()))
            val pong = c.readFrame()
            check(pong.opcode == 0xA && pong.text == "p1") { "the ping was answered with its payload" }
            c.write(close(1000)); c.readUntilClose()
        })
        add(Case("a UTF-8 character split across fragments", listOf("open", "message:€uro", "closed:1000"), 1000,
            upThen(frame(1, bytes(0xE2, 0x82), fin = false), frame(0, bytes(0xAC) + "uro".toByteArray()), close(1000))))
        add(Case("a continuation with no message", violation, 1002, upThen(frame(0, "x".toByteArray()))))
        add(Case("a new text message inside a fragmented one", violation, 1002, upThen(text("a", fin = false), text("b"))))
        for ((bit, rsv) in listOf("RSV1" to 4, "RSV2" to 2, "RSV3" to 1)) add(Case("reserved bit $bit", violation, 1002, upThen(frame(1, "x".toByteArray(), rsv = rsv))))
        for (op in listOf(3, 4, 5, 6, 7, 0xB, 0xC, 0xD, 0xE, 0xF)) add(Case("reserved opcode $op", violation, 1002, upThen(frame(op, ByteArray(0)))))
        add(Case("a masked server frame", violation, 1002, upThen(frame(1, "x".toByteArray(), masked = true))))
        add(Case("a ping of 126 bytes", violation, 1002, upThen(frame(9, ByteArray(126)))))
        add(Case("a fragmented ping", violation, 1002, upThen(frame(9, "p".toByteArray(), fin = false))))
        add(Case("a 16-bit length for 5 bytes", violation, 1002, upThen(frame(1, "hello".toByteArray(), form = 16))))
        add(Case("a 64-bit length for 200 bytes", violation, 1002, upThen(frame(1, ByteArray(200) { 'a'.code.toByte() }, form = 64))))
        add(Case("a 64-bit length with its top bit set", violation, 1002, upThen(frame(1, ByteArray(0), form = 64, claimed = Long.MIN_VALUE + 5))))
        add(Case("a claimed length of 2^62 with no payload", violation, 1009, upThen(frame(1, ByteArray(0), form = 64, claimed = 1L shl 62))))
        add(Case("a message of exactly 20,480 bytes", listOf("open", "message:" + "m".repeat(20_480), "closed:1000"), 1000, upThen(text("m".repeat(20_480)), close(1000))))
        add(Case("a message of 20,481 bytes", violation, 1009, upThen(text("m".repeat(20_481)))))
        add(Case("fragments adding up to more than 20,480 bytes", violation, 1009, upThen(text("m".repeat(7_000), fin = false), frame(0, ByteArray(7_000) { 'm'.code.toByte() }, fin = false), frame(0, ByteArray(7_000) { 'm'.code.toByte() }))))
        for ((label, b) in listOf("an overlong form" to bytes(0xC0, 0xAF), "a surrogate" to bytes(0xED, 0xA0, 0x80), "a byte that never starts UTF-8" to bytes(0xF5, 0x80, 0x80, 0x80),
                                   "a sequence cut off" to bytes(0x61, 0xE2, 0x82), "a code point above U+10FFFF" to bytes(0xF4, 0x90, 0x80, 0x80))) {
            add(Case("text with $label", violation, 1007, upThen(frame(1, b))))
        }
        add(Case("a binary message", violation, 1003, upThen(frame(2, bytes(1, 2, 3)))))
        add(Case("close 4008 (idle at the home)", listOf("open", "closed:4008"), 4008, upThen(close(4008))))
        add(Case("close 1012 (restart)", listOf("open", "closed:1012"), 1012, upThen(close(1012))))
        add(Case("close 1008 with a reason", listOf("open", "closed:1008"), 1008, upThen(close(1008, "revoked".toByteArray()))))
        add(Case("a close frame with no code", listOf("open", "closed:null"), 0, upThen(close(null))))
        add(Case("a close frame of one byte", violation, 1002, upThen(frame(8, bytes(3)))))
        for (code in listOf(0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535)) add(Case("close code $code", violation, 1002, upThen(close(code))))
        add(Case("a close reason that is not UTF-8", violation, 1007, upThen(close(1000, bytes(0xFF)))))
        add(Case("an unsolicited pong", listOf("open", "message:after", "closed:1000"), 1000, upThen(frame(0xA, "u".toByteArray()), text("after"), close(1000))))
        add(Case("the connection ends without a close frame", listOf("open", "closed:null")) { c -> up(c); c.write(text("x", fin = false)) })
        add(Case("nothing arrives (idle timeout)", listOf("open", "closed:null")) { c -> up(c); Thread.sleep(2_500) })
        add(Case("a message after the server's close is not delivered", listOf("open", "closed:1000"), 1000) { c -> up(c); c.write(close(1000) + text("late")); c.readUntilClose() })
        add(Case("a frame header cut off", listOf("open", "closed:null")) { c -> up(c); c.write(bytes(0x81, 126, 0x01)) })
    }

    @Test(timeout = 300_000) fun everyCaseOfTheProtocolTable() {
        val failures = ArrayList<String>()
        for (case in cases) {
            val observed = ArrayList<PeerConnection>()
            val reports = Reports()
            ScriptedPeer { c -> observed.add(c); case.script(c) }.use { peer ->
                val socket = factory.open(peer.url(), reports)
                if (!reports.awaitEnd(8_000)) failures.add("${case.name}: no end reported; saw ${reports.snapshot()}")
                // The server's script finishes (it reads the client's close, or the connection ends).
                val c = synchronized(observed) { observed.firstOrNull() }
                c?.done?.await(5, TimeUnit.SECONDS)
                Thread.sleep(30)
                val got = reports.snapshot()
                if (got != case.expect) failures.add("${case.name}: reported ${got.map { it.take(60) }}, expected ${case.expect.map { it.take(60) }}")
                val sent = c?.received?.firstOrNull { it.opcode == 8 }
                val code = sent?.let { it.closeCode ?: 0 }
                if (code != case.sends) failures.add("${case.name}: the client sent close ${code}, expected ${case.sends}")
                if (c != null && c.received.any { !it.masked }) failures.add("${case.name}: the client sent an unmasked frame")
                peer.failures.forEach { failures.add("${case.name}: the script failed: $it") }
                socket.close(1000)
            }
        }
        println("websocket protocol table: ${cases.size} cases, ${failures.size} failures")
        assertEquals(listOf(), failures)
    }

    @Test(timeout = 30_000) fun theUpgradeRequestIsMinimalAndTheRefusalCarriesStatusHeadersAndBody() {
        var lines: List<String> = listOf()
        ScriptedPeer { c -> lines = c.readRequest(); c.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nX-Probe: 1\r\n\r\n{\"result\":\"refused:revoked\"}") }.use { peer ->
            val reports = Reports()
            factory.open(peer.url("/v1/libraries/home/stream?ticket=abc_DEF-123&after=i.7"), reports)
            assertTrue(reports.awaitEnd())
            assertEquals("GET /v1/libraries/home/stream?ticket=abc_DEF-123&after=i.7 HTTP/1.1", lines[0])
            val headers = lines.drop(1).associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
            assertEquals(setOf("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version"), headers.keys)
            assertEquals("127.0.0.1:${peer.port}", headers["host"])
            assertEquals("13", headers["sec-websocket-version"])
            assertEquals(16, Base64.getDecoder().decode(headers["sec-websocket-key"]).size)
            val answer = assertNotNull(reports.answer)
            assertEquals(403u, answer.status)
            assertEquals("1", answer.headers.first { it.name.equals("X-Probe", true) }.value)
            assertEquals("""{"result":"refused:revoked"}""", String(answer.body))
            assertEquals(listOf("refused:403"), reports.snapshot())
        }
    }

    @Test(timeout = 30_000) fun clientFramesAreMaskedWithFreshKeysAndSizesAreBounded() {
        val total = 300
        ScriptedPeer { c -> up(c); repeat(total + 1) { c.readFrame() }; c.write(close(1000)); c.readUntilClose() }.use { peer ->
            val reports = Reports()
            val socket = factory.open(peer.url(), reports)
            assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
            assertFailsWith<IllegalArgumentException> { socket.send("x".repeat(20_481)) {} }
            assertFailsWith<IllegalArgumentException> { socket.send("é".repeat(10_241)) {} } // 20,482 bytes in UTF-8
            val done = AtomicInteger()
            repeat(total) { i -> socket.send("message $i ✓") { ok -> if (ok) done.incrementAndGet() }; if (i % 100 == 99) Thread.sleep(50) }
            socket.send("y".repeat(20_480)) { ok -> if (ok) done.incrementAndGet() }
            assertTrue(reports.awaitEnd())
            val c = peer.connections.single()
            c.done.await(5, TimeUnit.SECONDS)
            val data = c.received.filter { it.opcode == 1 }
            assertEquals((0 until total).map { "message $it ✓" } + "y".repeat(20_480), data.map { it.text })
            assertTrue(c.received.all { it.masked && it.fin })
            val keys = data.map { it.mask.toList() }
            assertTrue(keys.toSet().size >= total - 2, "mask keys repeat: ${keys.size - keys.toSet().size}")
            assertEquals(total + 1, done.get())
        }
    }

    @Test(timeout = 30_000) fun theClientClosesWithTheCodeItIsGivenAndReportsNothingAfter() {
        for ((given, sent) in listOf(1000 to 1000, 1001 to 1001, 1002 to 1002, 4000 to 4000, 1005 to 1000, 1006 to 1000, 999 to 1000)) {
            ScriptedPeer { c -> up(c); val f = c.readUntilClose(); if (f != null) c.write(close(f.closeCode)); Thread.sleep(100) }.use { peer ->
                val reports = Reports()
                val socket = factory.open(peer.url(), reports)
                assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
                socket.close(given)
                val c = peer.connections.single()
                assertTrue(c.done.await(5, TimeUnit.SECONDS))
                assertEquals(sent, c.received.single { it.opcode == 8 }.closeCode, "close($given)")
                Thread.sleep(100)
                assertEquals(listOf("open"), reports.snapshot(), "nothing is reported after close($given)")
                assertFailsWith<IllegalStateException> { socket.send("late") {} }
            }
        }
    }

    @Test(timeout = 30_000) fun aCloseWhileConnectingReportsNothingAndDropsTheConnection() {
        ScriptedPeer { c -> c.readRequest(); Thread.sleep(300); try { c.accept(); c.readFrame() } catch (_: Exception) {} }.use { peer ->
            val reports = Reports()
            val socket = factory.open(peer.url(), reports)
            assertFailsWith<IllegalStateException> { socket.send("too early") {} }
            Thread.sleep(100)
            socket.close(1000)
            val end = System.currentTimeMillis() + 5_000
            while (peer.connections.isEmpty() && System.currentTimeMillis() < end) Thread.sleep(5)
            assertTrue(peer.connections.single().done.await(5, TimeUnit.SECONDS), "the connection was dropped")
            Thread.sleep(300)
            assertEquals(listOf(), reports.snapshot())
        }
    }

    @Test fun theUrlPolicyAllowsOnlyWssAndInTestsLoopbackWs() {
        val release = ColophonWebSocketFactory()
        val refusedEverywhere = listOf("ws://127.0.0.1:1/stream?ticket=SECRET", "http://home.test/stream?ticket=SECRET", "https://home.test/stream?ticket=SECRET",
            "wss://user:pw@home.test/stream?ticket=SECRET", "wss://home.test/stream?ticket=SECRET#frag", "wss:///stream?ticket=SECRET", "stream?ticket=SECRET", "ftp://home.test/?ticket=SECRET")
        for (url in refusedEverywhere) {
            val e = assertFailsWith<IllegalArgumentException>(url) { release.open(url, Reports()) }
            assertFalse(e.message!!.contains("SECRET"), "a refusal names the ticket: ${e.message}")
        }
        for (url in listOf("ws://10.0.2.2:8080/s?ticket=SECRET", "ws://localhost:8080/s", "ws://home.test/s", "ws://127.0.0.01/s", "ws://[::2]/s", "ws://127.1/s")) {
            assertFailsWith<IllegalArgumentException>(url) { factory.open(url, Reports()) }
        }
        for (host in listOf("127.0.0.1", "127.255.0.9", "::1", "0:0:0:0:0:0:0:1")) assertTrue(ColophonWebSocketFactory.Target.isLoopbackLiteral(host), host)
        val t = ColophonWebSocketFactory.Target.parse("wss://home.test/v1/libraries/x/stream?ticket=a-b_c", false)
        assertEquals("home.test", t.hostHeader)
        assertEquals("/v1/libraries/x/stream?ticket=a-b_c", t.requestTarget)
        assertEquals("home.test:8443", ColophonWebSocketFactory.Target.parse("wss://home.test:8443/s", false).hostHeader)
    }

    /** A peer that stops reading (a half-open connection) blocks a write; its deadline drops the connection and every send ends once. */
    @Test(timeout = 60_000) fun aWriteThePeerDoesNotTakeEndsAtTheWriteTimeout() {
        val slow = ColophonWebSocketFactory.allowingLoopbackForTests(handshakeTimeoutMs = 2_000, idleTimeoutMs = 30_000, closeTimeoutMs = 500, writeTimeoutMs = 700)
        val release = java.util.concurrent.CountDownLatch(1)
        ScriptedPeer { c -> c.socket.receiveBufferSize = 4096; up(c); release.await(30, TimeUnit.SECONDS) }.use { peer ->
            val reports = Reports()
            val socket = slow.open(peer.url(), reports)
            assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
            val outcomes = java.util.concurrent.ConcurrentHashMap<Int, Int>()
            var i = 0
            val t0 = System.nanoTime()
            while (!reports.ended.await(0, TimeUnit.MILLISECONDS) && i < 2_000) {
                val k = i++
                try { socket.send("w".repeat(20_000)) { outcomes.merge(k, 1, Int::plus) } } catch (_: IllegalStateException) { outcomes.merge(k, 1, Int::plus); Thread.sleep(20) }
            }
            assertTrue(reports.awaitEnd(10_000), "the blocked write ended the connection")
            val ms = (System.nanoTime() - t0) / 1_000_000
            assertEquals(listOf("open", "closed:null"), reports.snapshot())
            val end = System.currentTimeMillis() + 5_000
            while ((0 until i).any { outcomes[it] == null }) { check(System.currentTimeMillis() < end) { "a send has no outcome" }; Thread.sleep(5) }
            assertEquals(listOf(), (0 until i).filter { outcomes[it] != 1 })
            println("colophon socket: a peer that stopped reading ended the connection after $ms ms (write timeout 700 ms), $i sends each ended once")
            release.countDown()
        }
    }

    @Test(timeout = 60_000) fun eachSendEndsExactlyOnceWhenThePeerDropsTheConnection() {
        val opened = java.util.concurrent.CountDownLatch(1)
        ScriptedPeer { c -> up(c); opened.await(10, TimeUnit.SECONDS); Thread.sleep(20); c.socket.setSoLinger(true, 0) }.use { peer ->
            val reports = object : SocketHandlers by Reports() {
                val ended = java.util.concurrent.CountDownLatch(1)
                override fun open() = opened.countDown()
                override fun closed(code: Int?) = ended.countDown()
                override fun refused(answer: com.luff.colophon.HttpAnswer) = ended.countDown()
            }
            val socket = factory.open(peer.url(), reports)
            assertTrue(opened.await(10, TimeUnit.SECONDS))
            val total = 5_000
            val outcomes = AtomicIntegerArray(total)
            var thrown = 0
            for (i in 0 until total) {
                try { socket.send("m$i".repeat(20)) { outcomes.incrementAndGet(i) } } catch (_: IllegalStateException) { thrown++; outcomes.incrementAndGet(i) }
                if (i % 200 == 0) Thread.sleep(1)
            }
            assertTrue(reports.ended.await(20, TimeUnit.SECONDS), "the reset was reported")
            val end = System.currentTimeMillis() + 20_000
            while ((0 until total).any { outcomes.get(it) == 0 }) { check(System.currentTimeMillis() < end) { "a send has no outcome" }; Thread.sleep(5) }
            Thread.sleep(200)
            assertEquals(listOf(), (0 until total).filter { outcomes.get(it) != 1 }, "every send ended exactly once")
            println("colophon socket: $total sends, $thrown refused at once, every other one reported exactly once")
        }
    }
}

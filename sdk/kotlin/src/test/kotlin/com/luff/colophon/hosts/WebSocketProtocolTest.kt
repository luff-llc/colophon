package com.luff.colophon.hosts

import com.luff.colophon.hosts.PeerConnection.Companion.close
import com.luff.colophon.hosts.PeerConnection.Companion.frame
import com.luff.colophon.hosts.PeerConnection.Companion.text
import org.junit.Test
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * [ColophonWebSocketFactory] end to end against a scripted server on loopback (its tests-only `ws` mode): the platform
 * adapter around the core's `WebSocketClient`. The protocol itself (the upgrade, every frame rule, the close handshake,
 * the limits) is tested in the core (`crates/colophon-core/src/v06/ws_tests.rs`); here: a whole connection (upgrade,
 * fragmented text with a ping, sends masked and each ending once, the server's close), a refusal with its status,
 * headers and body, and the URL policy this class enforces.
 */
class WebSocketProtocolTest {
    private val factory = ColophonWebSocketFactory.allowingLoopbackForTests(connectTimeoutMs = 2_000)

    @Test(timeout = 30_000) fun aConnectionCarriesMessagesBothWaysAndEndsWithTheServersClose() {
        ScriptedPeer { c ->
            c.readRequest(); c.accept()
            c.write(text("ab", fin = false) + frame(9, "p1".toByteArray()) + frame(0, "c€".toByteArray()))
            // The messages are sent from another thread than the pong, so it may come before, between or after them.
            val sent = List(4) { c.readFrame() }
            check(sent.single { it.opcode == 0xA }.text == "p1") { "the ping was answered with its payload" }
            check(sent.count { it.opcode == 1 } == 3)
            c.write(close(4008))
            c.readUntilClose()
        }.use { peer ->
            val reports = Reports()
            val socket = factory.open(peer.url(), reports)
            assertTrue(reports.opened.await(5, TimeUnit.SECONDS))
            val done = AtomicInteger()
            repeat(3) { i -> socket.send("message $i ✓") { ok -> if (ok) done.incrementAndGet() } }
            assertTrue(reports.awaitEnd())
            val c = peer.connections.single()
            assertTrue(c.done.await(5, TimeUnit.SECONDS))
            assertEquals(listOf("open", "message:abc€", "closed:4008"), reports.snapshot())
            assertEquals((0 until 3).map { "message $it ✓" }, c.received.filter { it.opcode == 1 }.map { it.text })
            assertTrue(c.received.all { it.masked && it.fin })
            assertEquals(4008, c.received.single { it.opcode == 8 }.closeCode, "the close is answered with its code")
            assertEquals(3, done.get())
            assertEquals("13", c.header("Sec-WebSocket-Version"))
            assertEquals("GET /stream?ticket=T0KEN HTTP/1.1", c.requestLines[0])
            assertFailsWith<IllegalStateException> { socket.send("late") {} }
        }
    }

    @Test(timeout = 30_000) fun aRefusalCarriesItsStatusHeadersAndBody() {
        ScriptedPeer { c -> c.readRequest(); c.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nX-Probe: 1\r\n\r\n{\"result\":\"refused:revoked\"}") }.use { peer ->
            val reports = Reports()
            factory.open(peer.url(), reports)
            assertTrue(reports.awaitEnd())
            val answer = assertNotNull(reports.answer)
            assertEquals(403u, answer.status)
            assertEquals("1", answer.headers.first { it.name.equals("X-Probe", true) }.value)
            assertEquals("""{"result":"refused:revoked"}""", String(answer.body))
            assertEquals(listOf("refused:403"), reports.snapshot())
        }
    }

    @Test fun theUrlPolicyAllowsOnlyWssAndInTestsLoopbackWs() {
        val release = ColophonWebSocketFactory()
        val refusedEverywhere = listOf("ws://127.0.0.1:1/stream?ticket=SECRET", "http://home.test/stream?ticket=SECRET", "https://home.test/stream?ticket=SECRET",
            "wss://user:pw@home.test/stream?ticket=SECRET", "wss://home.test/stream?ticket=SECRET#frag", "wss:///stream?ticket=SECRET", "stream?ticket=SECRET",
            "wss://hömé.test/stream?ticket=SECRET", "wss://home.test/stream?ticket=SÉCRET", "wss://ホーム.test/s?ticket=SECRET")
        for (url in refusedEverywhere) {
            val e = assertFailsWith<IllegalArgumentException>(url) { release.open(url, Reports()) }
            assertFalse(e.message!!.contains("SECRET"), "a refusal names the ticket: ${e.message}")
        }
        // The core's own errors for such URLs name the rule, never the URL or its ticket.
        for (url in listOf("wss://hömé.test/stream?ticket=SECRET", "wss://home.test/stream?ticket=SÉCRET", "https://home.test/?ticket=SECRET")) {
            val target = assertFailsWith<Exception>(url) { com.luff.colophon.websocketTarget(url) }
            val client = assertFailsWith<Exception>(url) { com.luff.colophon.WebSocketClient(url, ByteArray(32), 0, com.luff.colophon.websocketDefaultConfig()) }
            for (e in listOf(target, client)) {
                val text = e.toString() + (e.message ?: "")
                assertFalse(text.contains("SECRET") || text.contains("SÉCRET") || text.contains("hömé"), "an error names the URL: $text")
            }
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
}

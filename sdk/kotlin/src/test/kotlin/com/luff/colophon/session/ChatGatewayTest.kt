package com.luff.colophon.session

import com.luff.colophon.hosts.ColophonWebSocketFactory
import com.luff.colophon.hosts.PeerConnection.Companion.text
import com.luff.colophon.hosts.ScriptedPeer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The Kotlin [ChatGateway] carries the core's gateway over the core's WebSocket client: it signs in to the relay with the
 * device's headers, sends the ready frames, answers pings, reports the selection code and answers a relay request.
 * The pairing protocol itself is the core's (`crates/colophon-core/src/gateway.rs`).
 */
class ChatGatewayTest {
    private fun store() = Files.createTempDirectory("chat-gateway").resolve("gateway.json").toFile()

    @Test fun theIdentityIsKeptInTheStoreAndAStoreFromAnotherRelayIsRefused() {
        val scope = CoroutineScope(SupervisorJob())
        val file = store()
        val first = ChatGateway("https://relay.example", "taupe", file, scope) { _, _, _ -> null }
        val again = ChatGateway("https://relay.example", "taupe", file, scope) { _, _, _ -> null }
        assertEquals(first.tunnel(), again.tunnel())
        assertEquals(32, first.tunnel().length)
        assertFailsWith<Exception> { ChatGateway("https://other.example", "taupe", file, scope) { _, _, _ -> null } }
        assertTrue(first.pairings().isEmpty())
        assertEquals(0, first.endPairings(null))
        scope.cancel()
    }

    @Test(timeout = 30_000) fun itSignsInToTheRelayAndCarriesItsFrames() = runBlocking {
        val replied = CountDownLatch(1)
        val received = java.util.Collections.synchronizedList(ArrayList<String>())
        val peer = ScriptedPeer { c ->
            c.readRequest(); c.accept()
            // ready, entitlement (none set here: not sent), pairing-code
            repeat(2) { received += c.readFrame().text }
            c.write(text("""{"type":"pairing-code","code":"ABC123"}"""))
            c.write(text("""{"type":"ping"}"""))
            received += c.readFrame().text
            c.write(text("""{"id":5,"method":"POST","path":"/taupe/mcp","headers":{},"body":""}"""))
            received += c.readFrame().text
            replied.countDown()
            c.readUntilClose()
        }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        peer.use {
            val gateway = ChatGateway(
                "http://127.0.0.1:${peer.port}", "taupe", store(), scope,
                ColophonWebSocketFactory.allowingLoopbackForTests(connectTimeoutMs = 2_000), "LIBRARY-ID",
            ) { _, _, _ -> null }
            val code = scope.async(start = CoroutineStart.UNDISPATCHED) { gateway.noticeFlow.filterIsInstance<ChatGateway.Notice.SelectionCode>().first() }
            gateway.start()
            assertEquals("ABC123", withTimeout(10_000) { code.await() }.code)
            assertTrue(replied.await(10, TimeUnit.SECONDS))
            gateway.stop()

            val c = peer.connections.first()
            assertEquals("GET /v1/tunnels/${gateway.tunnel()}/connect HTTP/1.1", c.requestLines[0])
            assertTrue(c.header("Authorization")!!.startsWith("Bearer "))
            assertEquals("Android", c.header("X-Marginalia-Platform"))
            assertTrue(c.header("X-Marginalia-Device")!!.isNotEmpty())
            assertEquals("LIBRARY-ID", c.header("X-Colophon-Library"))
            val ready = Json.obj(received[0])!!
            assertEquals("ready", ready["type"])
            assertEquals("taupe", ready["app"])
            assertEquals("pairing-code", Json.obj(received[1])!!["type"])
            assertEquals("pong", Json.obj(received[2])!!["type"])
            val answer = Json.obj(received[3])!!
            assertEquals(5L, answer["id"])
            assertEquals(401L, answer["status"], "a call without a pairing's key is refused")
        }
        scope.cancel()
    }
}

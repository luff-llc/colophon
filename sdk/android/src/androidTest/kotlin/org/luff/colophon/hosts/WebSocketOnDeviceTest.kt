package org.luff.colophon.hosts

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.luff.colophon.hosts.ColophonWebSocketFactory
import com.luff.colophon.hosts.PeerConnection
import com.luff.colophon.hosts.Reports
import com.luff.colophon.hosts.ScriptedPeer
import com.luff.colophon.hosts.TestCertificates
import com.luff.colophon.hosts.TlsPeer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext

/**
 * The SDK's WebSocket client on Android's own TLS (Conscrypt) and sockets: a certificate for the name is accepted
 * with the name in SNI; one for another name, from an untrusted authority or expired is refused, which on Android goes
 * through the default `HostnameVerifier` as well as the endpoint identification; and a few frame and refusal cases of
 * the JVM's protocol table.
 */
@RunWith(AndroidJUnit4::class)
class WebSocketOnDeviceTest {
    private var original: SSLContext? = null
    private val ca = TestCertificates.authority("Colophon Test CA")
    private val loopback: (String) -> InetAddress = { InetAddress.getByName("127.0.0.1") }

    @Before fun trust() { original = SSLContext.getDefault(); SSLContext.setDefault(TestCertificates.trusting(ca.certificate)) }
    @After fun restore() { original?.let { SSLContext.setDefault(it) } }

    private fun tls(leaf: TestCertificates.Issued, issuer: TestCertificates.Issued): Pair<List<String>, List<String>> =
        TlsPeer(TestCertificates.serverContext(leaf, issuer.certificate)).use { peer ->
            val reports = Reports()
            val socket = ColophonWebSocketFactory.resolvingForTests(loopback, handshakeTimeoutMs = 5_000).open("wss://home.test:${peer.port}/stream?ticket=SECRET", reports)
            if (!reports.opened.await(8, TimeUnit.SECONDS)) assertTrue(reports.awaitEnd(8_000))
            socket.close(1000)
            peer.done.await(5, TimeUnit.SECONDS)
            reports.snapshot() to peer.sni.toList()
        }

    @Test fun tlsIsVerifiedByName() {
        assertTrue("the platform knows it runs on Android", ColophonWebSocketFactory.onAndroid)
        val good = tls(TestCertificates.leaf(ca, listOf("home.test")), ca)
        assertEquals(listOf("open"), good.first)
        assertEquals(listOf("home.test"), good.second)
        assertEquals(listOf("closed:null"), tls(TestCertificates.leaf(ca, listOf("other.test")), ca).first)
        val stranger = TestCertificates.authority("Untrusted CA")
        assertEquals(listOf("closed:null"), tls(TestCertificates.leaf(stranger, listOf("home.test")), stranger).first)
        val now = System.currentTimeMillis()
        assertEquals(listOf("closed:null"), tls(TestCertificates.leaf(ca, listOf("home.test"), from = now - 10 * 86_400_000L, until = now - 86_400_000L), ca).first)
    }

    @Test fun framesAndRefusals() {
        val factory = ColophonWebSocketFactory.allowingLoopbackForTests(handshakeTimeoutMs = 2_000, idleTimeoutMs = 2_000, closeTimeoutMs = 500)
        fun run(script: (PeerConnection) -> Unit): Pair<Reports, PeerConnection?> = ScriptedPeer(script).use { peer ->
            val reports = Reports()
            factory.open(peer.url(), reports)
            assertTrue(reports.awaitEnd(8_000))
            val c = peer.connections.firstOrNull()
            c?.done?.await(5, TimeUnit.SECONDS)
            reports to c
        }
        val (text, _) = run { c -> c.readRequest(); c.accept(); c.write(PeerConnection.text("ab", fin = false) + PeerConnection.frame(0, "€".toByteArray())); c.write(PeerConnection.close(1000)); c.readUntilClose() }
        assertEquals(listOf("open", "message:ab€", "closed:1000"), text.snapshot())
        val (refused, _) = run { c -> c.readRequest(); c.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\n{\"result\":\"refused:revoked\"}") }
        assertEquals(listOf("refused:403"), refused.snapshot())
        assertEquals("{\"result\":\"refused:revoked\"}", String(refused.answer!!.body))
        val (masked, c) = run { c -> c.readRequest(); c.accept(); c.write(PeerConnection.frame(1, "x".toByteArray(), masked = true)); c.readUntilClose() }
        assertEquals(listOf("open", "closed:null"), masked.snapshot())
        assertEquals(1002, c!!.received.single { it.opcode == 8 }.closeCode)
        val (big, c2) = run { c -> c.readRequest(); c.accept(); c.write(PeerConnection.text("m".repeat(20_481))); c.readUntilClose() }
        assertEquals(listOf("open", "closed:null"), big.snapshot())
        assertEquals(1009, c2!!.received.single { it.opcode == 8 }.closeCode)
    }
}

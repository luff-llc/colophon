package com.luff.colophon.hosts

import org.junit.After
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * TLS verification of [ColophonWebSocketFactory] against a TLS server in the test: certificates made here
 * ([TestCertificates]), and the test's CA installed as the process's default trust (the one the factory and
 * `HttpsURLConnection` read). A certificate for another name, one from a CA not trusted, and an expired one are each
 * refused before anything is sent; the same server with a matching certificate is accepted, and it saw the name in
 * SNI. `wss` uses the URL's host name for SNI and the name check; the test resolves `home.test` to loopback.
 */
class WebSocketTlsTest {
    private var original: SSLContext? = null
    private val ca = TestCertificates.authority("Colophon Test CA")
    private val stranger = TestCertificates.authority("Untrusted CA")
    private val loopback = com.luff.colophon.hosts.HostResolver { _, _, _ -> listOf(InetAddress.getByName("127.0.0.1")) }

    @Before fun trustTheTestAuthority() { original = SSLContext.getDefault(); SSLContext.setDefault(TestCertificates.trusting(ca.certificate)) }
    @After fun restore() { original?.let { SSLContext.setDefault(it) } }

    private class Outcome(val reports: List<String>, val sni: List<String>, val upgraded: Boolean, val serverError: String?)

    private fun connect(leaf: TestCertificates.Issued, issuer: TestCertificates.Issued, url: (Int) -> String,
                        factory: ColophonWebSocketFactory = ColophonWebSocketFactory.resolvingForTests(loopback)): Outcome {
        TlsPeer(TestCertificates.serverContext(leaf, issuer.certificate)).use { peer ->
            val reports = Reports()
            val socket = factory.open(url(peer.port), reports)
            val opened = reports.opened.await(8, TimeUnit.SECONDS)
            if (!opened) assertTrue(reports.awaitEnd(8_000), "an end is reported")
            socket.close(1000)
            peer.done.await(5, TimeUnit.SECONDS)
            return Outcome(reports.snapshot(), peer.sni, peer.upgraded, peer.error)
        }
    }

    @Test(timeout = 60_000) fun aCertificateForTheNameIsAcceptedAndTheNameIsSentInSni() {
        val good = connect(TestCertificates.leaf(ca, listOf("home.test")), ca, { "wss://home.test:$it/stream?ticket=SECRET" })
        assertEquals(listOf("open"), good.reports)
        assertEquals(listOf("home.test"), good.sni)
        assertTrue(good.upgraded)
        // An IP literal is checked against the certificate's IP addresses (and sends no SNI, which names only hosts).
        val ip = connect(TestCertificates.leaf(ca, listOf(), listOf(byteArrayOf(127, 0, 0, 1))), ca, { "wss://127.0.0.1:$it/stream" })
        assertEquals(listOf("open"), ip.reports)
    }

    @Test(timeout = 60_000) fun aCertificateForAnotherNameIsRefused() {
        val other = connect(TestCertificates.leaf(ca, listOf("other.test")), ca, { "wss://home.test:$it/stream?ticket=SECRET" })
        assertEquals(listOf("closed:null"), other.reports)
        assertTrue(!other.upgraded, "nothing was sent over the connection")
        val wildcardElsewhere = connect(TestCertificates.leaf(ca, listOf("*.other.test")), ca, { "wss://home.test:$it/stream" })
        assertEquals(listOf("closed:null"), wildcardElsewhere.reports)
        // A name certificate for a URL naming the address, and an address certificate for a URL naming a host.
        assertEquals(listOf("closed:null"), connect(TestCertificates.leaf(ca, listOf("home.test")), ca, { "wss://127.0.0.1:$it/stream" }).reports)
        assertEquals(listOf("closed:null"), connect(TestCertificates.leaf(ca, listOf(), listOf(byteArrayOf(127, 0, 0, 1))), ca, { "wss://home.test:$it/stream" }).reports)
    }

    @Test(timeout = 60_000) fun aCertificateFromAnUntrustedAuthorityIsRefused() {
        val untrusted = connect(TestCertificates.leaf(stranger, listOf("home.test")), stranger, { "wss://home.test:$it/stream?ticket=SECRET" })
        assertEquals(listOf("closed:null"), untrusted.reports)
        assertTrue(!untrusted.upgraded)
        // With the platform's own trust (the test CA not installed), the test server's certificate is refused too.
        SSLContext.setDefault(original)
        assertEquals(listOf("closed:null"), connect(TestCertificates.leaf(ca, listOf("home.test")), ca, { "wss://home.test:$it/stream" }).reports)
    }

    @Test(timeout = 60_000) fun anExpiredOrNotYetValidCertificateIsRefused() {
        val day = 86_400_000L
        val now = System.currentTimeMillis()
        val expired = connect(TestCertificates.leaf(ca, listOf("home.test"), from = now - 10 * day, until = now - day), ca, { "wss://home.test:$it/stream" })
        assertEquals(listOf("closed:null"), expired.reports)
        val early = connect(TestCertificates.leaf(ca, listOf("home.test"), from = now + day, until = now + 10 * day), ca, { "wss://home.test:$it/stream" })
        assertEquals(listOf("closed:null"), early.reports)
    }
}

package com.luff.colophon.hosts

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * Test certificates made in the test (P-256, SHA-256 with ECDSA, X.509 v3 in DER written by hand), so the same code runs
 * on the JVM and on Android, which has no certificate builder in its SDK. Test use only: a CA, leaves it signs with
 * chosen names and validity, and the SSL contexts a test server or a test's default trust is built from.
 */
object TestCertificates {
    class Issued(val keys: KeyPair, val certificate: X509Certificate)

    private const val DAY = 86_400_000L

    fun keys(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** A self-signed CA named `name`, valid from `from` to `until` (epoch ms). */
    fun authority(name: String, from: Long = System.currentTimeMillis() - DAY, until: Long = System.currentTimeMillis() + 30 * DAY): Issued {
        val keys = keys()
        val ext = listOf(
            extension("2.5.29.19", true, seq(bool(true))),
            extension("2.5.29.15", true, der(0x03, byteArrayOf(1, 0x06))),
        )
        return Issued(keys, sign(keys, name, name, keys, from, until, ext))
    }

    /** A server certificate for `dns` names and `ips` (raw addresses), signed by `issuer`. */
    fun leaf(issuer: Issued, dns: List<String>, ips: List<ByteArray> = listOf(),
             from: Long = System.currentTimeMillis() - DAY, until: Long = System.currentTimeMillis() + 30 * DAY): Issued {
        val keys = keys()
        val names = dns.map { der(0x82, it.toByteArray(Charsets.US_ASCII)) } + ips.map { der(0x87, it) }
        val ext = listOf(
            extension("2.5.29.19", false, seq()),
            extension("2.5.29.15", true, der(0x03, byteArrayOf(7, 0x80.toByte()))),
            extension("2.5.29.37", false, seq(oid("1.3.6.1.5.5.7.3.1"))),
            extension("2.5.29.17", false, seq(*names.toTypedArray())),
        )
        return Issued(keys, sign(keys, dns.firstOrNull() ?: "server", issuer.certificate.subjectX500Principal.name.removePrefix("CN="), issuer.keys, from, until, ext))
    }

    /** A server context presenting `leaf` with its chain. */
    fun serverContext(leaf: Issued, vararg chain: X509Certificate): SSLContext {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        val password = "test".toCharArray()
        store.setKeyEntry("server", leaf.keys.private, password, arrayOf<java.security.cert.Certificate>(leaf.certificate, *chain))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, SecureRandom()) }
    }

    /** A client context that trusts exactly `authorities` (a test's stand-in for the platform's trust store). */
    fun trusting(vararg authorities: X509Certificate): SSLContext {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        authorities.forEachIndexed { i, c -> store.setCertificateEntry("ca$i", c) }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        return SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, SecureRandom()) }
    }

    // MARK: DER

    private fun length(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
    }
    private fun der(tag: Int, body: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(body.size) + body
    private fun cat(vararg parts: ByteArray): ByteArray = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
    private fun seq(vararg parts: ByteArray) = der(0x30, cat(*parts))
    private fun set(vararg parts: ByteArray) = der(0x31, cat(*parts))
    private fun bool(v: Boolean) = der(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0))
    private fun integer(v: BigInteger) = der(0x02, v.toByteArray())
    private fun octets(b: ByteArray) = der(0x04, b)
    private fun bits(b: ByteArray) = der(0x03, byteArrayOf(0) + b)
    private fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { it.toLong() }
        val out = ByteArrayOutputStream()
        out.write((arcs[0] * 40 + arcs[1]).toInt())
        for (arc in arcs.drop(2)) {
            val groups = ArrayList<Int>()
            var v = arc
            do { groups.add((v and 0x7F).toInt()); v = v ushr 7 } while (v > 0)
            for (i in groups.indices.reversed()) out.write(groups[i] or (if (i > 0) 0x80 else 0))
        }
        return der(0x06, out.toByteArray())
    }
    private fun name(cn: String) = seq(set(seq(oid("2.5.4.3"), der(0x0C, cn.toByteArray(Charsets.UTF_8)))))
    private fun time(ms: Long): ByteArray {
        val f = SimpleDateFormat("yyMMddHHmmss'Z'").apply { timeZone = TimeZone.getTimeZone("UTC") }
        return der(0x17, f.format(Date(ms)).toByteArray(Charsets.US_ASCII))
    }
    private fun extension(id: String, critical: Boolean, value: ByteArray) =
        if (critical) seq(oid(id), bool(true), octets(value)) else seq(oid(id), octets(value))

    private fun sign(subjectKeys: KeyPair, subject: String, issuer: String, issuerKeys: KeyPair, from: Long, until: Long, extensions: List<ByteArray>): X509Certificate {
        val algorithm = seq(oid("1.2.840.10045.4.3.2"))
        val serial = BigInteger(1, ByteArray(8).also { SecureRandom().nextBytes(it) }).add(BigInteger.ONE)
        val tbs = seq(
            der(0xA0, integer(BigInteger.valueOf(2))),
            integer(serial),
            algorithm,
            name(issuer),
            seq(time(from), time(until)),
            name(subject),
            subjectKeys.public.encoded,
            der(0xA3, seq(*extensions.toTypedArray())),
        )
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(issuerKeys.private); update(tbs) }.sign()
        val der = seq(tbs, algorithm, bits(signature))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }
}

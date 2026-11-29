package com.luff.colophon.hosts

import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.CountDownLatch
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * A TLS WebSocket server on loopback for one connection (test use only): it completes the TLS handshake with the
 * context's certificate, records the SNI names the client sent, and upgrades the connection if a request arrives.
 */
class TlsPeer(context: SSLContext) : AutoCloseable {
    private val server = context.serverSocketFactory.createServerSocket(0, 5, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
    val port: Int get() = server.localPort
    val sni: MutableList<String> = Collections.synchronizedList(ArrayList())
    @Volatile var upgraded = false
    @Volatile var error: String? = null
    val done = CountDownLatch(1)
    private val thread = Thread {
        try {
            (server.accept() as SSLSocket).use { s ->
                try {
                    s.startHandshake()
                    (s.session as? ExtendedSSLSession)?.requestedServerNames?.forEach { if (it is SNIHostName) sni.add(it.asciiName) }
                    val c = PeerConnection(s)
                    c.readRequest()
                    upgraded = true
                    c.accept()
                    c.readUntilClose()
                } catch (e: Exception) { error = e.javaClass.simpleName }
            }
        } catch (_: Exception) {} finally { done.countDown() }
    }.apply { isDaemon = true; start() }
    override fun close() { server.close(); thread.join(2_000) }
}

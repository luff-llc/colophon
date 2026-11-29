package com.luff.colophon.hosts

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingDeque
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * The stream's socket on any JVM, Android included: the SDK's own RFC 6455 client over the platform's sockets and TLS,
 * with no dependency. Android has neither `java.net.http` nor a WebSocket client of its own; this is the transport the
 * Android hosts use ([JdkWebSocketFactory] remains on the JVM).
 *
 * - **`wss` only.** Every other scheme is refused before anything is resolved or sent. The URL must have a host and no
 *   user information or fragment. Nothing here logs or reports the URL or the ticket it carries; refusals name the rule,
 *   never the URL.
 * - **TLS is the platform's, verified as `HttpsURLConnection` verifies it.** The socket comes from the process's default
 *   `SSLContext` (the platform's trust store; on Android the system's and the app's network security configuration).
 *   The server name is sent (SNI) and the certificate must match the URL's host: the endpoint identification algorithm
 *   is set to `HTTPS` (an `SSLSocket` does not check the name by itself) and read back after the handshake, and on
 *   Android the platform's default `HostnameVerifier`, the one `HttpsURLConnection` uses, must also accept the session.
 *   There is no parameter for a trust manager, a socket factory or a hostname verifier: a caller cannot weaken it.
 * - **The handshake** sends a fresh `Sec-WebSocket-Key` and requires exactly the matching `Sec-WebSocket-Accept`,
 *   `Upgrade: websocket` and `Connection: upgrade`, and no extension or subprotocol (none is offered: no compression).
 *   Any other answer than 101 is reported through [SocketHandlers.refused] with its status, headers and body (bounded
 *   at 8 KiB), so the stream reads a `403 {"result":"refused:revoked"}` as the home meant it.
 * - **Frames.** Every client frame is masked with a key from `SecureRandom`; text messages up to
 *   [MAX_MESSAGE_BYTES] (the stream's bound) are sent whole and received from their fragments; pings are answered;
 *   the close handshake carries the code (any code a client may send, 1002 included; one it may not is sent as 1000).
 *   A server frame that breaks RFC 6455 fails the connection with the matching close code ([FrameReader]).
 * - **Timeouts.** Resolving, connecting, TLS and the upgrade must finish within `connectTimeoutMs` +
 *   `handshakeTimeoutMs`; an open connection that receives nothing for `idleTimeoutMs` is ended (the home pings every
 *   20 s, so a healthy one never is); a frame whose write the peer does not take within 30 s ends it (a half-open
 *   connection); a close handshake waits at most 5 s for the server.
 *
 * Each connection has one reading thread and, once open, one sending thread; every report reaches `handlers` from one
 * of them (or the deadline thread) under one lock, so the handlers must not block. [HostSocket.send] never blocks on the
 * network: it queues the message (at most 256 at a time) and reports, once, whether it was written to the connection.
 * At most one pong is queued however many pings arrive.
 */
class ColophonWebSocketFactory private constructor(private val config: WebSocketConfig) : SocketFactory {
    @JvmOverloads constructor(
        connectTimeoutMs: Int = 30_000,
        handshakeTimeoutMs: Int = 30_000,
        idleTimeoutMs: Int = 120_000,
    ) : this(WebSocketConfig(connectTimeoutMs, handshakeTimeoutMs, idleTimeoutMs, CLOSE_TIMEOUT_MS, WRITE_TIMEOUT_MS, plaintextLoopback = false, resolve = null))

    override fun open(url: String, handlers: SocketHandlers): HostSocket {
        val target = Target.parse(url, config.plaintextLoopback)
        return WebSocketConnection(target, handlers, config).also { it.start() }
    }

    /**
     * Where a URL points, once it passed the scheme and shape rules. Made only by [parse]: its constructor is private
     * and `parse` is synthetic, so no code outside this module can make a plain-text target.
     */
    internal class Target private constructor(val tls: Boolean, val host: String, val port: Int, val requestTarget: String) {
        /** The `Host` header: the host, and the port when it is not the scheme's own. */
        val hostHeader: String get() {
            val h = if (host.contains(':')) "[$host]" else host
            return if (port == (if (tls) 443 else 80)) h else "$h:$port"
        }
        companion object {
            /** Refuses (with a message that does not contain the URL) anything but `wss`, or loopback `ws` when allowed. */
            @JvmSynthetic fun parse(url: String, plaintextLoopback: Boolean): Target {
                val uri = try { URI(url) } catch (_: Exception) { throw IllegalArgumentException("the stream URL is not a URL") }
                val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("the stream URL has no scheme")
                if (uri.rawUserInfo != null || uri.rawFragment != null) throw IllegalArgumentException("the stream URL has user information or a fragment")
                val rawHost = uri.host ?: throw IllegalArgumentException("the stream URL has no host")
                val host = rawHost.removePrefix("[").removeSuffix("]")
                val tls = when (scheme) {
                    "wss" -> true
                    "ws" -> if (plaintextLoopback && isLoopbackLiteral(host)) false else throw IllegalArgumentException("only wss stream URLs are allowed")
                    else -> throw IllegalArgumentException("only wss stream URLs are allowed")
                }
                val port = if (uri.port == -1) (if (tls) 443 else 80) else uri.port
                if (port !in 1..65535) throw IllegalArgumentException("the stream URL's port is out of range")
                val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
                val target = path + (uri.rawQuery?.let { "?$it" } ?: "")
                if (target.any { it <= ' ' || it.code >= 0x7F }) throw IllegalArgumentException("the stream URL has characters a request line cannot carry")
                return Target(tls, host, port, target)
            }

            /** A loopback IP literal: 127.0.0.0/8 in dotted decimal, or ::1. Never a name (nothing is resolved). */
            fun isLoopbackLiteral(host: String): Boolean {
                if (host == "::1" || host == "0:0:0:0:0:0:0:1") return true
                val parts = host.split('.')
                if (parts.size != 4) return false
                for (p in parts) if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' } || (p.length > 1 && p[0] == '0') || p.toInt() > 255) return false
                return parts[0] == "127"
            }
            fun isIpLiteral(host: String): Boolean = host.contains(':') || host.split('.').let { ps -> ps.size == 4 && ps.all { p -> p.isNotEmpty() && p.all { it in '0'..'9' } } }
        }
    }

    companion object {
        /** The largest message either side may send: the stream's WebSocket message bound (colophon-0.6-stream.md §6). */
        const val MAX_MESSAGE_BYTES = 20_480
        /** The refused answer's body is kept up to this many bytes (a home's refusal is a small JSON object). */
        internal const val MAX_REFUSAL_BODY = 8 * 1024
        internal const val CLOSE_TIMEOUT_MS = 5_000
        internal const val WRITE_TIMEOUT_MS = 30_000
        internal val random = SecureRandom()
        /** Deadlines: the upgrade's, and the close handshake's. One daemon thread for every connection. */
        internal val deadlines = ScheduledThreadPoolExecutor(1, ThreadFactory { r -> Thread(r, "colophon-websocket-deadline").apply { isDaemon = true } })
            .apply { removeOnCancelPolicy = true }

        /**
         * Tests only: a factory that also accepts `ws` to a loopback IP literal (127.0.0.0/8 or ::1, connected to as
         * that literal, never resolved), so a test can reach a home speaking plain HTTP on this device. `wss` is
         * verified exactly as by the public constructors. Internal and synthetic: neither Kotlin outside this module nor
         * Java can call it, and no public constructor or member sets the option.
         */
        @JvmSynthetic internal fun allowingLoopbackForTests(
            connectTimeoutMs: Int = 30_000, handshakeTimeoutMs: Int = 30_000, idleTimeoutMs: Int = 120_000,
            closeTimeoutMs: Int = CLOSE_TIMEOUT_MS, resolve: ((String) -> InetAddress)? = null, writeTimeoutMs: Int = WRITE_TIMEOUT_MS,
        ): ColophonWebSocketFactory = ColophonWebSocketFactory(WebSocketConfig(connectTimeoutMs, handshakeTimeoutMs, idleTimeoutMs, closeTimeoutMs, writeTimeoutMs, plaintextLoopback = true, resolve = resolve))

        /** Tests only: `wss` exactly as in a release, with host names resolved by `resolve` (verification is unchanged). */
        @JvmSynthetic internal fun resolvingForTests(resolve: (String) -> InetAddress, handshakeTimeoutMs: Int = 30_000): ColophonWebSocketFactory =
            ColophonWebSocketFactory(WebSocketConfig(30_000, handshakeTimeoutMs, 120_000, CLOSE_TIMEOUT_MS, WRITE_TIMEOUT_MS, plaintextLoopback = false, resolve = resolve))

        /** Whether this runtime is Android (its default `HostnameVerifier` is then the one `HttpsURLConnection` applies). */
        internal val onAndroid: Boolean = System.getProperty("java.vm.vendor")?.contains("Android", ignoreCase = true) == true ||
            System.getProperty("java.vendor")?.contains("Android", ignoreCase = true) == true
    }
}

/** A factory's settings. Private to this file: only the factory's constructors make one. */
private class WebSocketConfig(
    val connectTimeoutMs: Int,
    val handshakeTimeoutMs: Int,
    val idleTimeoutMs: Int,
    val closeTimeoutMs: Int,
    /** How long one frame's write may take before the connection is dropped. */
    val writeTimeoutMs: Int,
    /** Tests only: also allow `ws` to a loopback IP literal. No public constructor sets it. */
    val plaintextLoopback: Boolean,
    /** Tests only: how a host name is resolved (null: the system's resolver). Never changes what is verified. */
    val resolve: ((String) -> InetAddress)?,
) {
    init {
        require(connectTimeoutMs > 0 && handshakeTimeoutMs > 0 && idleTimeoutMs > 0 && closeTimeoutMs > 0 && writeTimeoutMs > 0) { "timeouts are positive" }
    }
}

/** A handshake that is not a WebSocket upgrade (a transport failure, not a refusal). The message names no data. */
internal class HandshakeFailure(message: String) : IOException(message)

/** One HTTP response head, read strictly and within bounds. */
internal class ResponseHead(val version: String, val status: Int, val headers: List<Header>) {
    fun all(name: String): List<String> = headers.filter { it.name.equals(name, ignoreCase = true) }.map { it.value }
    companion object {
        private const val MAX_LINE = 8 * 1024
        private const val MAX_HEAD = 16 * 1024
        private const val MAX_HEADERS = 100
        private val token = Regex("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

        /** One line ending in CRLF (a bare CR or LF fails), without it. */
        private fun line(input: InputStream, budget: IntArray): String {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0) throw EOFException("the connection ended in the response head")
                if (--budget[0] < 0) throw HandshakeFailure("the response head is too long")
                if (b == '\r'.code) {
                    val n = input.read()
                    if (n != '\n'.code) throw HandshakeFailure("a response line does not end in CRLF")
                    if (--budget[0] < 0) throw HandshakeFailure("the response head is too long")
                    return sb.toString()
                }
                if (b == '\n'.code) throw HandshakeFailure("a response line does not end in CRLF")
                if (b == 0) throw HandshakeFailure("a response line holds a NUL")
                sb.append(b.toChar())
                if (sb.length > MAX_LINE) throw HandshakeFailure("a response line is too long")
            }
        }

        fun read(input: InputStream): ResponseHead {
            val budget = intArrayOf(MAX_HEAD)
            val status = line(input, budget)
            val m = Regex("^(HTTP/1\\.[01]) ([0-9]{3})(?: [\\x09\\x20-\\x7E\\x80-\\xFF]*)?$").matchEntire(status)
                ?: throw HandshakeFailure("the status line is malformed")
            val headers = ArrayList<Header>()
            while (true) {
                val l = line(input, budget)
                if (l.isEmpty()) break
                if (l[0] == ' ' || l[0] == '\t') throw HandshakeFailure("a folded header line")
                val colon = l.indexOf(':')
                if (colon <= 0) throw HandshakeFailure("a header line has no name")
                val name = l.substring(0, colon)
                if (!token.matches(name)) throw HandshakeFailure("a header name is not a token")
                val value = l.substring(colon + 1).trim(' ', '\t')
                if (value.any { it.code < 0x20 && it != '\t' || it.code == 0x7F }) throw HandshakeFailure("a header value holds a control character")
                headers.add(Header(name, value))
                if (headers.size > MAX_HEADERS) throw HandshakeFailure("too many header lines")
            }
            return ResponseHead(m.groupValues[1], m.groupValues[2].toInt(), headers)
        }

        /**
         * The body of a refused upgrade, at most `limit` bytes: by `Content-Length`, by chunks, or to the end of the
         * connection. Anything malformed, over the limit or cut off gives an empty body (the status and headers still
         * stand).
         */
        fun body(input: InputStream, head: ResponseHead, limit: Int): ByteArray = try {
            val lengths = head.all("Content-Length")
            val coding = head.all("Transfer-Encoding")
            when {
                lengths.isNotEmpty() && coding.isNotEmpty() -> ByteArray(0)
                coding.isNotEmpty() -> if (coding.size == 1 && coding[0].equals("chunked", ignoreCase = true)) chunked(input, limit) else ByteArray(0)
                lengths.isNotEmpty() -> {
                    val v = lengths.distinct().singleOrNull()
                    if (v == null || v.isEmpty() || v.length > 9 || !v.all { it in '0'..'9' } || v.toInt() > limit) ByteArray(0) else exactly(input, v.toInt())
                }
                head.status in 100..199 || head.status == 204 || head.status == 304 -> ByteArray(0)
                else -> toEnd(input, limit)
            }
        } catch (_: IOException) { ByteArray(0) }

        private fun exactly(input: InputStream, n: Int): ByteArray {
            val out = ByteArray(n)
            var at = 0
            while (at < n) { val k = input.read(out, at, n - at); if (k < 0) throw EOFException("cut off"); at += k }
            return out
        }
        private fun toEnd(input: InputStream, limit: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(1024)
            while (true) {
                val k = input.read(buf)
                if (k < 0) return out.toByteArray()
                if (out.size() + k > limit) return ByteArray(0)
                out.write(buf, 0, k)
            }
        }
        private fun chunked(input: InputStream, limit: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val budget = intArrayOf(MAX_HEAD)
            while (true) {
                val size = line(input, budget).substringBefore(';').trim()
                if (size.isEmpty() || size.length > 6 || !size.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return ByteArray(0)
                val n = size.toInt(16)
                if (n == 0) return out.toByteArray()
                if (out.size() + n > limit) return ByteArray(0)
                out.write(exactly(input, n))
                if (line(input, budget).isNotEmpty()) return ByteArray(0)
            }
        }
    }
}

/**
 * One client connection. The reading thread connects, upgrades, then reads frames; the sending thread writes queued
 * frames in order. Reports reach `handlers` from the reading thread (and the deadline thread), in order: `open` once,
 * messages, then exactly one of `refused` or `closed`; none after [close] was called.
 */
private class WebSocketConnection(
    private val target: ColophonWebSocketFactory.Target,
    private val handlers: SocketHandlers,
    private val config: WebSocketConfig,
) : HostSocket {
    /** A frame to write; a pong's bytes are made when it is written, from the latest ping (null `bytes`). */
    private class Outgoing(val bytes: ByteArray?, done: ((Boolean) -> Unit)?, val isClose: Boolean = false) {
        private val reported = AtomicBoolean(false)
        private val done = done
        /** Calls `done` once, whatever the outcome. */
        fun finish(ok: Boolean) { if (reported.compareAndSet(false, true)) done?.let { d -> try { d(ok) } catch (_: Throwable) {} } }
    }

    private val reportLock = Any()
    /** The caller closed: nothing more is reported. */
    @Volatile private var closedByCaller = false
    /** `refused` or `closed` was reported (or would have been, after the caller closed). */
    private val ended = AtomicBoolean(false)
    @Volatile private var opened = false
    @Volatile private var raw: Socket? = null
    @Volatile private var output: OutputStream? = null
    private val torn = AtomicBoolean(false)

    private val sendLock = Any()
    private var accepting = false
    private val queue = LinkedBlockingDeque<Outgoing>()
    /** A close frame was queued; nothing else is queued after it. */
    private var closeQueued = false
    @Volatile private var closeWritten = false
    /** Counted down once the close frame is written or the connection is torn down. */
    private val closeDone = java.util.concurrent.CountDownLatch(1)
    /** The sending thread was started (else teardown reports what is queued itself). Guarded by `sendLock`. */
    private var writerStarted = false
    /** A pong is queued and not yet written; later pings only replace its payload (RFC 6455 §5.5.3). */
    private var pongQueued = false
    private var pongPayload = ByteArray(0)
    private val stop = Outgoing(ByteArray(0), null)
    @Volatile private var handshakeDeadline: ScheduledFuture<*>? = null

    fun start() {
        handshakeDeadline = ColophonWebSocketFactory.deadlines.schedule({
            if (!opened) { end(null); teardown() }
        }, (config.connectTimeoutMs + config.handshakeTimeoutMs).toLong(), TimeUnit.MILLISECONDS)
        Thread({ run() }, "colophon-websocket").apply { isDaemon = true }.start()
    }

    // MARK: Reports

    private fun end(code: Int?) {
        if (!ended.compareAndSet(false, true)) return
        synchronized(reportLock) { if (!closedByCaller) try { handlers.closed(code) } catch (_: Throwable) {} }
    }
    private fun refuse(answer: HttpAnswer) {
        if (!ended.compareAndSet(false, true)) return
        synchronized(reportLock) { if (!closedByCaller) try { handlers.refused(answer) } catch (_: Throwable) {} }
    }
    private fun deliver(text: String) {
        if (ended.get()) return
        synchronized(reportLock) { if (!closedByCaller && !ended.get()) try { handlers.message(text) } catch (_: Throwable) {} }
    }

    // MARK: The reading thread

    private fun run() {
        try {
            val sock = Socket()
            raw = sock
            if (closedByCaller || ended.get()) return
            val address = if (!target.tls || ColophonWebSocketFactory.Target.isIpLiteral(target.host)) InetAddress.getByName(target.host)
                else (config.resolve ?: { h -> InetAddress.getByName(h) })(target.host)
            if (closedByCaller || ended.get()) return
            sock.connect(InetSocketAddress(address, target.port), config.connectTimeoutMs)
            sock.tcpNoDelay = true
            val s: Socket = if (target.tls) tls(sock) else sock
            raw = s
            s.soTimeout = config.handshakeTimeoutMs
            val input = BufferedInputStream(s.getInputStream(), 16 * 1024)
            val out = BufferedOutputStream(s.getOutputStream(), 16 * 1024)
            val key = WebSocketProtocol.key(ColophonWebSocketFactory.random)
            val request = "GET ${target.requestTarget} HTTP/1.1\r\nHost: ${target.hostHeader}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n"
            out.write(request.toByteArray(Charsets.US_ASCII))
            out.flush()
            val head = ResponseHead.read(input)
            if (head.status != 101) {
                if (head.status in 100..199) throw HandshakeFailure("an interim answer to the upgrade")
                val body = ResponseHead.body(input, head, ColophonWebSocketFactory.MAX_REFUSAL_BODY)
                refuse(HttpAnswer(head.status.toUInt(), head.headers, body))
                return
            }
            verifyUpgrade(head, WebSocketProtocol.accept(key))
            s.soTimeout = config.idleTimeoutMs
            handshakeDeadline?.cancel(false)
            output = out
            synchronized(sendLock) { accepting = true }
            synchronized(reportLock) {
                if (closedByCaller || ended.get()) return
                opened = true
                try { handlers.open() } catch (_: Throwable) {}
            }
            synchronized(sendLock) {
                if (!accepting) return
                writerStarted = true
                Thread({ write() }, "colophon-websocket-send").apply { isDaemon = true }.start()
            }
            read(FrameReader(input, ColophonWebSocketFactory.MAX_MESSAGE_BYTES), s)
        } catch (v: WebSocketViolation) {
            end(null)
            fail(v.closeCode)
        } catch (_: Throwable) {
            // A failed resolution, connection, TLS handshake (an untrusted or mismatched certificate) or upgrade, an
            // idle timeout, or the connection ending without a close frame: a transport failure.
            end(null)
        } finally {
            // The reading thread ends only once the connection is over (the close handshake done or abandoned at its
            // deadline, a failure, an idle timeout, the end): it drops the connection. Idempotent.
            teardown()
        }
    }

    private fun tls(sock: Socket): SSLSocket {
        val ssl = SSLContext.getDefault().socketFactory.createSocket(sock, target.host, target.port, true) as SSLSocket
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (!ColophonWebSocketFactory.Target.isIpLiteral(target.host)) params.serverNames = listOf(SNIHostName(target.host))
        ssl.sslParameters = params
        ssl.useClientMode = true
        ssl.soTimeout = config.handshakeTimeoutMs
        ssl.startHandshake()
        // Read back: the name check is in force on this socket, and the session is a real one.
        if (ssl.sslParameters.endpointIdentificationAlgorithm?.equals("HTTPS", ignoreCase = true) != true) throw HandshakeFailure("the TLS socket does not check the server's name")
        val session = ssl.session
        if (session == null || !session.isValid || session.cipherSuite == "SSL_NULL_WITH_NULL_NULL") throw HandshakeFailure("the TLS handshake did not complete")
        if (ColophonWebSocketFactory.onAndroid && !HttpsURLConnection.getDefaultHostnameVerifier().verify(target.host, session)) {
            throw HandshakeFailure("the server's certificate does not match its name")
        }
        return ssl
    }

    private fun verifyUpgrade(head: ResponseHead, accept: String) {
        if (head.version != "HTTP/1.1") throw HandshakeFailure("the upgrade is not HTTP/1.1")
        val upgrade = head.all("Upgrade")
        if (upgrade.size != 1 || !upgrade[0].equals("websocket", ignoreCase = true)) throw HandshakeFailure("the answer does not upgrade to websocket")
        val connection = head.all("Connection").flatMap { it.split(',') }.map { it.trim() }
        if (connection.none { it.equals("upgrade", ignoreCase = true) }) throw HandshakeFailure("the answer's Connection does not name upgrade")
        val accepts = head.all("Sec-WebSocket-Accept")
        if (accepts.size != 1 || accepts[0] != accept) throw HandshakeFailure("the answer's Sec-WebSocket-Accept does not match the key")
        if (head.all("Sec-WebSocket-Extensions").isNotEmpty()) throw HandshakeFailure("the answer names an extension none was offered")
        if (head.all("Sec-WebSocket-Protocol").isNotEmpty()) throw HandshakeFailure("the answer names a subprotocol none was offered")
    }

    private fun read(frames: FrameReader, s: Socket) {
        while (true) {
            val event = try { frames.next() } catch (e: SocketTimeoutException) {
                if (closeQueuedNow()) return // the close handshake's deadline ends it
                throw e
            }
            when (event) {
                is WebSocketEvent.Text -> if (!closeQueuedNow()) deliver(event.text)
                is WebSocketEvent.Ping -> pong(event.payload)
                is WebSocketEvent.Pong -> {}
                is WebSocketEvent.Close -> {
                    end(event.code)
                    // Answer with the same code (none for none), unless a close of ours is out; then the server's
                    // side is done, and so is ours once the frame is written.
                    queueClose(event.code?.let { WebSocketProtocol.closePayload(it) } ?: ByteArray(0), first = true)
                    awaitCloseWritten()
                    try { s.shutdownOutput() } catch (_: Exception) {}
                    drainUntilEnd(s)
                    return
                }
            }
        }
    }

    private fun closeQueuedNow(): Boolean = synchronized(sendLock) { closeQueued }

    /** Waits, at most the close timeout, until the sending thread wrote the close frame or the connection was dropped. */
    private fun awaitCloseWritten() { closeDone.await(config.closeTimeoutMs.toLong(), TimeUnit.MILLISECONDS) }
    /** Reads (and ignores) until the server ends the connection, for at most the close timeout. */
    private fun drainUntilEnd(s: Socket) {
        try {
            s.soTimeout = config.closeTimeoutMs
            val input = s.getInputStream()
            val buf = ByteArray(1024)
            val end = System.nanoTime() + config.closeTimeoutMs * 1_000_000L
            while (System.nanoTime() < end && input.read(buf) >= 0) { /* nothing after a close is acted on */ }
        } catch (_: Exception) {}
    }

    /** A protocol violation by the server: close with `code` and drop the connection. */
    private fun fail(code: Int) {
        if (!opened) return
        queueClose(WebSocketProtocol.closePayload(code), first = true)
        awaitCloseWritten()
    }

    // MARK: Sending

    /** Answers a ping. At most one pong is queued: a flood of pings cannot grow the queue. */
    private fun pong(payload: ByteArray) {
        synchronized(sendLock) {
            if (!accepting || closeQueued) return
            pongPayload = payload
            if (pongQueued) return
            pongQueued = true
            queue.offerFirst(Outgoing(null, null))
        }
    }
    /** Queues the one close frame of this connection (first: ahead of queued messages). False if one was already queued. */
    private fun queueClose(payload: ByteArray, first: Boolean): Boolean = synchronized(sendLock) {
        if (!accepting || closeQueued) return false
        closeQueued = true
        val frame = Outgoing(WebSocketProtocol.frame(WebSocketProtocol.CLOSE, payload, ColophonWebSocketFactory.random), null, isClose = true)
        if (first) queue.offerFirst(frame) else queue.offerLast(frame)
        true
    }

    override fun send(text: String, done: (Boolean) -> Unit) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.size > ColophonWebSocketFactory.MAX_MESSAGE_BYTES) throw IllegalArgumentException("the message is larger than the stream allows")
        synchronized(sendLock) {
            if (!accepting || closeQueued || ended.get() || closedByCaller) throw IllegalStateException("the socket is not open")
            if (queue.size >= MAX_QUEUED) throw IllegalStateException("too many messages are waiting to be sent")
            queue.offerLast(Outgoing(WebSocketProtocol.frame(WebSocketProtocol.TEXT, bytes, ColophonWebSocketFactory.random), done))
        }
    }

    private fun write() {
        val out = output ?: return
        var current: Outgoing? = null
        try {
            while (true) {
                val item = queue.take()
                if (item === stop) break
                if (closeWritten) { item.finish(false); continue }
                val bytes = item.bytes ?: synchronized(sendLock) { pongQueued = false; WebSocketProtocol.frame(WebSocketProtocol.PONG, pongPayload, ColophonWebSocketFactory.random) }
                current = item
                // A write the peer does not take (a full window on a half-open connection) blocks: its deadline drops the
                // connection, which ends the write with an error and every queued message as not sent.
                val deadline = ColophonWebSocketFactory.deadlines.schedule({ end(null); teardown() }, config.writeTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
                try {
                    out.write(bytes)
                    out.flush()
                } finally { deadline.cancel(false) }
                current = null
                item.finish(true)
                if (item.isClose) { closeWritten = true; closeDone.countDown() }
            }
        } catch (_: Throwable) {
            // The message being written did not reach the connection (or not whole): it is reported as not sent.
            current?.finish(false)
            end(null)
            teardown()
        } finally {
            synchronized(sendLock) { accepting = false }
            while (true) { val rest = queue.poll() ?: break; rest.finish(false) }
        }
    }

    override fun close(code: Int) {
        synchronized(reportLock) { closedByCaller = true }
        ended.set(true)
        if (!opened) { teardown(); return }
        val sendable = if (WebSocketProtocol.isValidCloseCode(code)) code else 1000
        if (queueClose(WebSocketProtocol.closePayload(sendable), first = false)) {
            // The server answers with its close frame, or the deadline drops the connection.
            ColophonWebSocketFactory.deadlines.schedule({ teardown() }, config.closeTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } else teardown()
    }

    /** Drops the connection and stops the sending thread; every queued message is reported as not sent. Idempotent. */
    private fun teardown() {
        if (!torn.compareAndSet(false, true)) return
        handshakeDeadline?.cancel(false)
        try { raw?.close() } catch (_: Exception) {}
        val started = synchronized(sendLock) {
            accepting = false
            queue.offerLast(stop)
            writerStarted
        }
        closeDone.countDown()
        // The sending thread may never have started: report what is left.
        if (!started) while (true) { val rest = queue.poll() ?: break; rest.finish(false) }
    }

    private companion object { const val MAX_QUEUED = 256 }
}

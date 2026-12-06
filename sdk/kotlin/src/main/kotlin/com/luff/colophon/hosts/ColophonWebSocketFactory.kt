package com.luff.colophon.hosts

import com.luff.colophon.WebSocketClient
import com.luff.colophon.WebSocketEffect
import com.luff.colophon.WebSocketEffectKind
import com.luff.colophon.websocketDefaultConfig
import com.luff.colophon.websocketTarget
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingQueue
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * The stream's socket on any JVM, Android included: the core's WebSocket client (`WebSocketClient`, RFC 6455, sans-IO,
 * docs/hosts-06.md §7.3) over the platform's own sockets and TLS, with no dependency. Android has neither
 * `java.net.http` nor a WebSocket client of its own; this is the transport the Android hosts use ([JdkWebSocketFactory]
 * remains on the JVM).
 *
 * This class makes no protocol decision: the core builds the upgrade request, reads the answer, masks and reads frames,
 * runs the close handshake and owns every time limit (the upgrade, idle, a write the peer does not take, the close
 * handshake, one message's time). What stays here is what only the platform can do:
 *
 * - **`wss` only.** The core parses the URL; this class refuses every target that is not `secure` before anything is
 *   resolved or sent, except in the tests-only loopback mode below. Nothing logs or reports the URL or its ticket.
 * - **TLS, verified as `HttpsURLConnection` verifies it.** The socket comes from the process's default `SSLContext` (the
 *   platform's trust; on Android the system's store and the app's network security configuration). The server name is
 *   sent (SNI), the endpoint identification algorithm is set to `HTTPS` and read back after the handshake (an
 *   `SSLSocket` does not check the name by itself), and on Android the default `HostnameVerifier` must also accept the
 *   session. There is no parameter for a trust manager, a socket factory or a hostname verifier.
 * - **Threads.** Each connection has a reading thread (it resolves, connects, completes TLS, then feeds every chunk it
 *   reads to the core), a sending thread (it performs the core's writes in order and reports each), and the shared
 *   deadline thread (it calls the core's `tick` when the core asks). Every call into the core and the handling of its
 *   effects happen under one lock, so effects are carried out in the order the core gave them; the handlers are
 *   called under it and must not block. Every deadline is timed on the factory's [HostClock]. A host name is resolved
 *   within what is left of the upgrade deadline and the lookup is cancelled when the connection is dropped; lookups
 *   are bounded per factory (at most four outstanding), so a resolver that never returns cannot leave a thread behind per attempt
 *   (on Android `AndroidHosts` gives the platform's cancellable `DnsResolver`).
 *
 * [HostSocket.send] never blocks on the network, and each send's `done` is called exactly once (the core reports one
 * outcome per send).
 */
class ColophonWebSocketFactory private constructor(private val settings: SocketSettings) : SocketFactory {
    /**
     * The release client. `connectTimeoutMs` bounds the TCP connect; every protocol limit is the core's, timed on `clock`
     * (on Android give the hosts' sleep-counting clock, as `AndroidHosts` does).
     */
    @JvmOverloads constructor(connectTimeoutMs: Int = 30_000, clock: HostClock = SystemHostClock) :
        this(SocketSettings(connectTimeoutMs, plaintextLoopback = false, lookup = BoundedLookup(systemResolver, clock), clock = clock))

    override fun open(url: String, handlers: SocketHandlers): HostSocket = open(url, emptyList(), handlers)

    /**
     * The same, with headers on the upgrade request (a relay's device connection signs in with them; the core refuses
     * the names it writes itself and control characters). The headers carry credentials: never logged.
     */
    @JvmSynthetic internal fun open(url: String, headers: List<Pair<String, String>>, handlers: SocketHandlers): HostSocket {
        val target = Target.parse(url, settings.plaintextLoopback)
        return WebSocketConnection(target, headers, handlers, settings).also { it.start() }
    }

    /**
     * Where a URL points: the core's parse of it, and whether it may be connected to. Made only by [parse]: its constructor
     * is private and `parse` is synthetic, so no code outside this module can make a plain-text target.
     */
    internal class Target private constructor(internal val core: com.luff.colophon.WebSocketTarget, internal val url: String) {
        val tls: Boolean get() = core.secure
        val host: String get() = core.host
        val port: Int get() = core.port.toInt()
        val hostHeader: String get() = core.hostHeader
        val requestTarget: String get() = core.requestTarget

        companion object {
            /** Refuses (with a message that does not contain the URL) anything but `wss`, or loopback `ws` when allowed. */
            @JvmSynthetic fun parse(url: String, plaintextLoopback: Boolean): Target {
                val t = try { websocketTarget(url) } catch (_: Exception) { throw IllegalArgumentException("the stream URL is not a wss URL") }
                if (!t.secure && !(plaintextLoopback && isLoopbackLiteral(t.host))) throw IllegalArgumentException("only wss stream URLs are allowed")
                return Target(t, url)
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
        /** The largest message either side may send: the core's limit, the stream's WebSocket message bound. */
        @JvmStatic val MAX_MESSAGE_BYTES: Int get() = websocketDefaultConfig().maxMessage.toInt()
        internal val random = SecureRandom()

        /** The platform wiring: the release client with the platform's clock and resolver (sdk/android). */
        @JvmSynthetic internal fun forPlatform(clock: HostClock, resolver: HostResolver): ColophonWebSocketFactory =
            ColophonWebSocketFactory(SocketSettings(30_000, plaintextLoopback = false, lookup = BoundedLookup(resolver, clock), clock = clock))

        /**
         * Tests only: a factory that also accepts `ws` to a loopback IP literal (127.0.0.0/8 or ::1, connected to as
         * that literal, never resolved), so a test can reach a home speaking plain HTTP on this device. `wss` is verified
         * exactly as by the public constructor. Internal and synthetic: neither Kotlin outside this module nor Java can
         * call it, and no public constructor or member sets the option.
         */
        @JvmSynthetic internal fun allowingLoopbackForTests(connectTimeoutMs: Int = 30_000, clock: HostClock = SystemHostClock): ColophonWebSocketFactory =
            ColophonWebSocketFactory(SocketSettings(connectTimeoutMs, plaintextLoopback = true, lookup = BoundedLookup(systemResolver, clock), clock = clock))

        /** Tests only: `wss` exactly as in a release, with host names resolved by `resolver` (verification is unchanged). */
        @JvmSynthetic internal fun resolvingForTests(resolver: HostResolver, clock: HostClock = SystemHostClock, connectTimeoutMs: Int = 30_000): ColophonWebSocketFactory =
            ColophonWebSocketFactory(SocketSettings(connectTimeoutMs, plaintextLoopback = false, lookup = BoundedLookup(resolver, clock), clock = clock))

        /** Whether this runtime is Android (its default `HostnameVerifier` is then the one `HttpsURLConnection` applies). */
        internal val onAndroid: Boolean = System.getProperty("java.vm.vendor")?.contains("Android", ignoreCase = true) == true ||
            System.getProperty("java.vendor")?.contains("Android", ignoreCase = true) == true
    }
}

/** A factory's settings. Private to this file: only the factory's constructors make one. */
private class SocketSettings(
    val connectTimeoutMs: Int,
    /** Tests only: also allow `ws` to a loopback IP literal. No public constructor sets it. */
    val plaintextLoopback: Boolean,
    /** This factory's name lookups, bounded (at most four outstanding, each within the upgrade deadline, cancelled on drop). */
    val lookup: BoundedLookup,
    /** The monotonic clock of every deadline. */
    val clock: HostClock,
) {
    init { require(connectTimeoutMs > 0) { "the connect timeout is positive" } }
}

/**
 * One connection: the core's client driven by the platform's socket. Reports reach `handlers` in the order the core
 * gives them: `open` once, messages, then exactly one of `refused` or `closed`; none after [close].
 */
private class WebSocketConnection(
    private val target: ColophonWebSocketFactory.Target,
    headers: List<Pair<String, String>>,
    private val handlers: SocketHandlers,
    private val settings: SocketSettings,
) : HostSocket {
    /** Guards every call into the core and the handling of its effects. */
    private val lock = Any()
    private val core = WebSocketClient(target.url, ByteArray(32).also { ColophonWebSocketFactory.random.nextBytes(it) }, settings.clock.monoMs(), websocketDefaultConfig())
        .also { c -> for ((name, value) in headers) c.addHeader(name, value) }
    /** Cancels the name lookup when the connection is dropped. */
    private val lookup = ResolveCancellation()
    /** The caller closed: nothing more is reported (the core reports nothing more either). */
    private var closedByCaller = false
    /** The core asked for the socket to be dropped. */
    @Volatile private var dropped = false
    @Volatile private var socket: Socket? = null
    private val writes = LinkedBlockingQueue<Pair<ULong, ByteArray>>()
    private val stop = 0uL to ByteArray(0)
    /** Each send's `done`, until the core reports its outcome. */
    private val done = HashMap<ULong, (Boolean) -> Unit>()
    private var timer: (() -> Unit)? = null

    private fun now(): Long = settings.clock.monoMs()

    fun start() {
        synchronized(lock) { arm() }
        Thread({ run() }, "colophon-websocket").apply { isDaemon = true }.start()
    }

    /** Calls the core and carries out what it says, under the lock. */
    private fun step(call: (Long) -> List<WebSocketEffect>) {
        synchronized(lock) {
            if (dropped) return
            val effects = try { call(now()) } catch (_: Exception) { drop(); return }
            perform(effects)
        }
    }

    private fun perform(effects: List<WebSocketEffect>) {
        for (e in effects) {
            when (e.kind) {
                WebSocketEffectKind.WRITE -> writes.add((e.id ?: continue) to (e.bytes ?: continue))
                WebSocketEffectKind.OPENED -> report { handlers.open() }
                WebSocketEffectKind.MESSAGE -> e.text?.let { t -> report { handlers.message(t) } }
                WebSocketEffectKind.REFUSED -> e.answer?.let { a -> report { handlers.refused(a) } }
                WebSocketEffectKind.ENDED -> report { handlers.closed(e.code?.toInt()) }
                WebSocketEffectKind.SENT -> done.remove(e.id ?: continue)?.let { d -> try { d(e.ok) } catch (_: Throwable) {} }
                WebSocketEffectKind.CLOSE_SOCKET -> drop()
            }
        }
        arm()
    }

    private inline fun report(r: () -> Unit) { if (!closedByCaller) try { r() } catch (_: Throwable) {} }

    /** The timer at the core's next deadline. */
    private fun arm() {
        timer?.invoke()
        timer = null
        if (dropped) return
        val at = try { core.deadline() } catch (_: Exception) { null } ?: return
        timer = settings.clock.setTimer((at - now()).coerceAtLeast(0)) { step { core.tick(it) } }
    }

    /** Drops the socket and stops the sending thread. Under the lock. */
    private fun drop() {
        if (dropped) return
        dropped = true
        timer?.invoke()
        timer = null
        lookup.cancel()
        try { socket?.close() } catch (_: Exception) {}
        writes.add(stop)
        // Sends the core has not reported (it reports every one before it asks for the drop) end as not sent.
        for (d in done.values) try { d(false) } catch (_: Throwable) {}
        done.clear()
        core.destroy()
    }

    // MARK: The reading thread

    private fun run() {
        try {
            // A literal is not resolved. A name is, within what is left of the core's upgrade deadline.
            val addresses = if (!target.tls || ColophonWebSocketFactory.Target.isIpLiteral(target.host)) listOf(InetAddress.getByName(target.host))
                else settings.lookup.resolve(target.host, left(), lookup)
            val raw = connect(addresses)
            raw.tcpNoDelay = true
            val s: Socket = if (target.tls) tls(raw) else raw
            socket = s
            if (dropped) { s.close(); return }
            val input = s.getInputStream()
            Thread({ write(s.getOutputStream()) }, "colophon-websocket-send").apply { isDaemon = true }.start()
            step { core.connected(it) }
            read(input)
        } catch (_: Throwable) {
            // A failed resolution, connection or TLS handshake (an untrusted, expired or mismatched certificate), or a
            // read that failed: the core decides what it means and what to report.
        } finally {
            step { core.eof(it) }
        }
    }

    /** What is left of the core's upgrade deadline (0 once the connection was dropped). */
    private fun left(): Long = synchronized(lock) { if (dropped) 0L else (try { core.deadline() } catch (_: Exception) { null })?.let { it - now() } ?: 0L }

    /**
     * Connects to the first of `addresses` (the first [MAX_ADDRESSES] in the resolver's order) that answers, trying them
     * in turn under the one upgrade deadline: each gets an equal share of the time left, at least [MIN_ATTEMPT_MS] (or
     * all that is left, if less) and at most the connect timeout, so an unreachable preferred address (an IPv6 route that
     * drops packets) cannot use up the deadline of the others and no attempt gets too little time to connect. A socket
     * whose attempt failed is closed. TLS and the upgrade happen only on the socket that connected.
     */
    private fun connect(resolved: List<InetAddress>): Socket {
        val addresses = resolved.take(MAX_ADDRESSES)
        var last: IOException? = null
        for ((i, address) in addresses.withIndex()) {
            val left = left()
            if (left <= 0) break
            val share = (left / (addresses.size - i)).coerceAtLeast(minOf(MIN_ATTEMPT_MS, left)).coerceAtMost(settings.connectTimeoutMs.toLong()).toInt()
            val raw = Socket()
            socket = raw
            if (dropped) { raw.close(); throw IOException("the connection was dropped") }
            try {
                raw.connect(InetSocketAddress(address, target.port), share)
                return raw
            } catch (e: IOException) {
                try { raw.close() } catch (_: Exception) {}
                last = e
            }
        }
        throw last ?: IOException("no address could be connected to in time")
    }

    private companion object {
        /** The most resolved addresses tried for one connection. */
        const val MAX_ADDRESSES = 8
        /** The least time one connect attempt is given (unless less is left of the deadline). */
        const val MIN_ATTEMPT_MS = 250L
    }

    private fun read(input: InputStream) {
        val buffer = ByteArray(16 * 1024)
        while (!dropped) {
            val n = input.read(buffer)
            if (n < 0) return
            if (n > 0) { val chunk = buffer.copyOf(n); step { core.received(chunk, it) } }
        }
    }

    private fun tls(raw: Socket): SSLSocket {
        val ssl = SSLContext.getDefault().socketFactory.createSocket(raw, target.host, target.port, true) as SSLSocket
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (!ColophonWebSocketFactory.Target.isIpLiteral(target.host)) params.serverNames = listOf(SNIHostName(target.host))
        ssl.sslParameters = params
        ssl.useClientMode = true
        // The core's upgrade deadline bounds the handshake as a whole; this bounds each read of it.
        ssl.soTimeout = settings.connectTimeoutMs
        ssl.startHandshake()
        ssl.soTimeout = 0
        // Read back: the name check is in force on this socket, and the session is a real one.
        if (ssl.sslParameters.endpointIdentificationAlgorithm?.equals("HTTPS", ignoreCase = true) != true) throw IOException("the TLS socket does not check the server's name")
        val session = ssl.session
        if (session == null || !session.isValid || session.cipherSuite == "SSL_NULL_WITH_NULL_NULL") throw IOException("the TLS handshake did not complete")
        if (ColophonWebSocketFactory.onAndroid && !HttpsURLConnection.getDefaultHostnameVerifier().verify(target.host, session)) {
            throw IOException("the server's certificate does not match its name")
        }
        return ssl
    }

    // MARK: The sending thread

    private fun write(out: OutputStream) {
        while (true) {
            val (id, bytes) = writes.take()
            if (id == 0uL && bytes.isEmpty()) return
            val ok = try { out.write(bytes); out.flush(); true } catch (_: IOException) { false }
            step { if (ok) core.written(id, it) else core.writeFailed(id, it) }
            if (!ok) return
        }
    }

    // MARK: The host's calls

    override fun send(text: String, done: (Boolean) -> Unit) {
        synchronized(lock) {
            if (closedByCaller || dropped) throw IllegalStateException("the socket is not open")
            val effects = try { core.sendText(text, now()) } catch (e: Exception) { throw IllegalStateException("the message was not taken") }
            val id = effects.firstOrNull { it.kind == WebSocketEffectKind.WRITE }?.id ?: throw IllegalStateException("the message was not taken")
            this.done[id] = done
            perform(effects)
        }
    }

    override fun close(code: Int) {
        synchronized(lock) {
            closedByCaller = true
            if (dropped) return
            val effects = try { core.sendClose(code.coerceIn(0, 65_535).toUInt(), now()) } catch (_: Exception) { drop(); return }
            perform(effects)
        }
    }
}

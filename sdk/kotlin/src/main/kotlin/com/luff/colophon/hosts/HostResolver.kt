package com.luff.colophon.hosts

import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * How the WebSocket adapter resolves a host name: every address, in the resolver's order, within `timeoutMs`, stopping
 * when `cancellation` is cancelled. The JVM's resolver (`InetAddress`) can do neither; Android's `DnsResolver` can do
 * both (sdk/android). Internal: the platform wiring chooses it.
 */
internal fun interface HostResolver {
    fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): List<InetAddress>
}

/** A lookup's cancellation: the connection cancels it when it is dropped (a close, the upgrade deadline). */
internal class ResolveCancellation {
    private val hooks = ArrayList<() -> Unit>()
    private var cancelled = false
    val isCancelled: Boolean get() = synchronized(this) { cancelled }
    /** Runs `hook` on cancellation (at once if already cancelled). */
    fun onCancel(hook: () -> Unit) {
        val now = synchronized(this) { if (cancelled) true else { hooks.add(hook); false } }
        if (now) runCatching(hook)
    }
    fun cancel() {
        val run = synchronized(this) { if (cancelled) return; cancelled = true; hooks.toList().also { hooks.clear() } }
        run.forEach { runCatching(it) }
    }
}

/** The JVM's own resolver: every address `InetAddress` gives, in its order. It cannot be bounded or cancelled. */
internal val systemResolver = HostResolver { host, _, _ -> InetAddress.getAllByName(host).toList() }

/**
 * One factory's name lookups, bounded whatever the resolver does. Each lookup runs on its own daemon thread and the
 * connection waits for it at most its timeout (what is left of the upgrade deadline) or until it is cancelled; then the
 * connection goes on without it. A resolver call that does not return (the JVM's `InetAddress` on a stalled DNS
 * server cannot be cancelled) is abandoned: its thread is forgotten and frees its place when the call returns. At most
 * [MAX_OUTSTANDING] calls per factory may be outstanding at once (abandoned or in progress); a lookup is refused only
 * while that many are, and the factory recovers as they return. Android's `DnsResolver` honours cancellation, so its
 * calls return, and free their place, as soon as the connection is dropped.
 */
internal class BoundedLookup(private val inner: HostResolver, private val maxOutstanding: Int = MAX_OUTSTANDING) {
    private val lock = Any()
    private var outstanding = 0

    /** Resolver calls that have not returned (tests). */
    val inFlight: Int get() = synchronized(lock) { outstanding }

    fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): List<InetAddress> {
        if (timeoutMs <= 0) throw IOException("no time is left to resolve the name")
        if (cancellation.isCancelled) throw IOException("the name lookup was cancelled")
        synchronized(lock) {
            if (outstanding >= maxOutstanding) throw IOException("too many name lookups are still outstanding")
            outstanding++
        }
        val result = CompletableFuture<List<InetAddress>>()
        val freed = AtomicBoolean(false)
        // The place is freed exactly once, when the resolver call returns, however the wait for it ended.
        val free = { if (freed.compareAndSet(false, true)) synchronized(lock) { outstanding-- } }
        val worker = Thread({
            try { result.complete(inner.resolve(host, timeoutMs, cancellation)) } catch (t: Throwable) { result.completeExceptionally(t) } finally { free() }
        }, "colophon-websocket-resolve").apply { isDaemon = true }
        try { worker.start() } catch (_: Throwable) { free(); throw IOException("the name lookup could not start") }
        // Started before the cancellation is hooked: a cancellation at any point ends the wait, and the worker frees its
        // place whenever its call returns, so no cancellation can strand it.
        cancellation.onCancel { result.completeExceptionally(IOException("the name lookup was cancelled")); worker.interrupt() }
        try {
            val addresses = result.get(timeoutMs, TimeUnit.MILLISECONDS)
            if (addresses.isEmpty()) throw IOException("the name has no address")
            return addresses
        } catch (_: TimeoutException) {
            cancellation.cancel()
            throw IOException("the name lookup timed out")
        } catch (e: ExecutionException) {
            throw (e.cause as? IOException) ?: IOException("the name lookup failed")
        } catch (_: InterruptedException) {
            cancellation.cancel()
            throw IOException("the name lookup was interrupted")
        }
    }

    companion object {
        /** The most resolver calls one factory may have outstanding; past it a lookup is refused until one returns. */
        const val MAX_OUTSTANDING = 4
    }
}

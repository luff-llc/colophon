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
 * connection goes on without it. At most [MAX_OUTSTANDING] lookups may hold a place at once; a lookup is refused only
 * while that many do. A place is freed when its resolver call returns, or, for a call that never returns, once it has
 * been held for [QUARANTINE_MS] on the host clock: so the bound is a rate, at most four threads newly abandoned per
 * quarantine window, and the factory always recovers. That trades a slow, bounded thread leak under a permanently
 * broken system resolver (the JVM's `InetAddress` cannot be cancelled) for availability. Android is unaffected: its
 * `DnsResolver` honours cancellation, so its calls return, and free their place, as soon as a connection is dropped.
 */
internal class BoundedLookup(
    private val inner: HostResolver,
    private val clock: HostClock = SystemHostClock,
    private val maxOutstanding: Int = MAX_OUTSTANDING,
    private val quarantineMs: Long = QUARANTINE_MS,
) {
    private class Place(val since: Long) { var freed = false }
    private val lock = Any()
    private val places = ArrayList<Place>()

    /** Places held now: calls that have not returned and are not yet past their quarantine (tests). */
    val inFlight: Int get() = synchronized(lock) { prune(); places.size }

    private fun prune() {
        val now = clock.monoMs()
        places.removeAll { it.freed || now - it.since >= quarantineMs }
    }

    fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): List<InetAddress> {
        if (timeoutMs <= 0) throw IOException("no time is left to resolve the name")
        if (cancellation.isCancelled) throw IOException("the name lookup was cancelled")
        val place = synchronized(lock) {
            prune()
            if (places.size >= maxOutstanding) throw IOException("too many name lookups are still outstanding")
            Place(clock.monoMs()).also { places.add(it) }
        }
        val result = CompletableFuture<List<InetAddress>>()
        val freed = AtomicBoolean(false)
        // The place is freed once, when the resolver call returns, however the wait for it ended.
        val free = { if (freed.compareAndSet(false, true)) synchronized(lock) { place.freed = true; places.remove(place) } }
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
        /** The most lookups that may hold a place at once; past it a lookup is refused until one is freed. */
        const val MAX_OUTSTANDING = 4
        /** How long a lookup that never returns holds its place (on the host clock): five minutes. */
        const val QUARANTINE_MS = 5 * 60_000L
    }
}

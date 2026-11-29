package com.luff.colophon.hosts

import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * How the WebSocket adapter resolves a host name: within `timeoutMs`, stopping when `cancellation` is cancelled. The
 * JVM's resolver (`InetAddress`) can do neither; Android's `DnsResolver` can do both (sdk/android). Internal: the
 * platform wiring chooses it.
 */
internal fun interface HostResolver {
    fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): InetAddress
}

/** A lookup's cancellation: the connection cancels it when it is dropped (a close, the upgrade deadline). */
internal class ResolveCancellation {
    private val hooks = ArrayList<() -> Unit>()
    private var cancelled = false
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

/** The JVM's own resolver. It cannot be bounded or cancelled, which [BoundedLookup] makes up for. */
internal val systemResolver = HostResolver { host, _, _ -> InetAddress.getByName(host) }

/**
 * One factory's name lookups, bounded whatever the resolver does: one at a time, each answered within its timeout or
 * failed. A resolver call that never returns (the JVM's `InetAddress` on a stalled DNS server) occupies the factory's one
 * lookup slot, and every later attempt fails at once until it returns, so reconnects cannot pile up blocked threads:
 * at most one thread per factory is ever inside the resolver, and the connection waiting for it is released at its
 * timeout or cancellation.
 */
internal class BoundedLookup(private val inner: HostResolver) {
    private val busy = AtomicBoolean(false)
    private val workers = Executors.newCachedThreadPool(ThreadFactory { r -> Thread(r, "colophon-websocket-resolve").apply { isDaemon = true } })

    /** Whether a resolver call is in progress (tests). */
    val outstanding: Boolean get() = busy.get()

    fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): InetAddress {
        if (timeoutMs <= 0) throw IOException("no time is left to resolve the name")
        if (!busy.compareAndSet(false, true)) throw IOException("a name lookup is still outstanding")
        val result = CompletableFuture<InetAddress>()
        val task = try {
            workers.submit {
                try { result.complete(inner.resolve(host, timeoutMs, cancellation)) } catch (t: Throwable) { result.completeExceptionally(t) } finally { busy.set(false) }
            }
        } catch (e: Exception) {
            busy.set(false)
            throw IOException("the name lookup could not start")
        }
        cancellation.onCancel { result.completeExceptionally(IOException("the name lookup was cancelled")); task.cancel(true) }
        try {
            return result.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            cancellation.cancel()
            throw IOException("the name lookup timed out")
        } catch (e: ExecutionException) {
            throw (e.cause as? IOException) ?: IOException("the name lookup failed")
        }
    }
}

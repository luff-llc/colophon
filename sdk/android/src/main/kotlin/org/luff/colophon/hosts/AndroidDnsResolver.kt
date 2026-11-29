package org.luff.colophon.hosts

import android.net.DnsResolver
import android.os.CancellationSignal
import com.luff.colophon.hosts.HostResolver
import com.luff.colophon.hosts.ResolveCancellation
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Name lookups on Android through the platform's `DnsResolver` (API 29+): asynchronous, bounded by the time given and
 * cancelled with the connection (a `CancellationSignal`), so a stalled DNS server never holds a thread past the
 * upgrade deadline. It resolves on the default network, as `InetAddress` does, and gives every address in the order the
 * platform answers, so the adapter can fall back from an unreachable preferred address. A callback that arrives after
 * the lookup ended (timed out or cancelled) is ignored.
 */
internal class AndroidDnsResolver(private val query: Query = Query.platform) : HostResolver {
    /** One asynchronous query: answers once through `answer` or `failed`, and stops when `signal` is cancelled. */
    fun interface Query {
        fun start(host: String, signal: CancellationSignal, answer: (List<InetAddress>) -> Unit, failed: (Throwable) -> Unit)
        companion object {
            private val inline = Executor { it.run() }
            val platform = Query { host, signal, answer, failed ->
                DnsResolver.getInstance().query(null, host, DnsResolver.FLAG_EMPTY, inline, signal, object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(addresses: List<InetAddress>, rcode: Int) = answer(addresses)
                    override fun onError(error: DnsResolver.DnsException) = failed(error)
                })
            }
        }
    }

    override fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): List<InetAddress> {
        val signal = CancellationSignal()
        val done = CountDownLatch(1)
        val settled = AtomicBoolean(false)
        val answer = AtomicReference<List<InetAddress>?>(null)
        val failure = AtomicReference<Throwable?>(null)
        val cancelled = AtomicBoolean(false)
        cancellation.onCancel { cancelled.set(true); signal.cancel(); done.countDown() }
        query.start(host, signal, { a -> if (settled.compareAndSet(false, true)) { answer.set(a); done.countDown() } },
            { e -> if (settled.compareAndSet(false, true)) { failure.set(e); done.countDown() } })
        val inTime = done.await(timeoutMs.coerceAtLeast(0), TimeUnit.MILLISECONDS)
        // Settles the lookup now if nothing did: from here on a late answer or error changes nothing.
        val unanswered = settled.compareAndSet(false, true)
        if (!inTime) { signal.cancel(); throw IOException("the name lookup timed out") }
        if (cancelled.get() || unanswered) { signal.cancel(); throw IOException("the name lookup was cancelled") }
        failure.get()?.let { throw IOException("the name lookup failed") }
        return answer.get()?.takeIf { it.isNotEmpty() } ?: throw UnknownHostException("the name has no address")
    }

    companion object {
        /** The resolver the Android hosts use. */
        val default = AndroidDnsResolver()
    }
}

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
import java.util.concurrent.atomic.AtomicReference

/**
 * Name lookups on Android through the platform's `DnsResolver` (API 29+): asynchronous, bounded by the time given and
 * cancelled with the connection (a `CancellationSignal`), so a stalled DNS server never holds a thread past the
 * upgrade deadline. It resolves on the default network, as `InetAddress` does, and gives the first address.
 */
internal object AndroidDnsResolver : HostResolver {
    private val inline = Executor { it.run() }

    override fun resolve(host: String, timeoutMs: Long, cancellation: ResolveCancellation): InetAddress {
        val signal = CancellationSignal()
        cancellation.onCancel { signal.cancel() }
        val done = CountDownLatch(1)
        val answer = AtomicReference<List<InetAddress>?>(null)
        val failure = AtomicReference<Throwable?>(null)
        DnsResolver.getInstance().query(null, host, DnsResolver.FLAG_EMPTY, inline, signal, object : DnsResolver.Callback<List<InetAddress>> {
            override fun onAnswer(addresses: List<InetAddress>, rcode: Int) { answer.set(addresses); done.countDown() }
            override fun onError(error: DnsResolver.DnsException) { failure.set(error); done.countDown() }
        })
        if (!done.await(timeoutMs.coerceAtLeast(0), TimeUnit.MILLISECONDS)) {
            signal.cancel()
            throw IOException("the name lookup timed out")
        }
        if (signal.isCanceled) throw IOException("the name lookup was cancelled")
        failure.get()?.let { throw IOException("the name lookup failed") }
        return answer.get()?.firstOrNull() ?: throw UnknownHostException("the name has no address")
    }
}

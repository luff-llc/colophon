package org.luff.colophon.hosts

import android.os.CancellationSignal
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.luff.colophon.hosts.BoundedLookup
import com.luff.colophon.hosts.ResolveCancellation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicReference

/**
 * [AndroidDnsResolver] with a query the test answers: every address in order, cancellation ending the lookup at once and
 * cancelling the platform query, a late answer after a cancellation or a timeout ignored, and the platform resolver
 * ending an unanswerable lookup in time. With the factory's [BoundedLookup], a cancelled lookup frees its place at once.
 */
@RunWith(AndroidJUnit4::class)
class AndroidDnsResolverTest {
    private class Held {
        val signal = AtomicReference<CancellationSignal?>(null)
        val answer = AtomicReference<((List<InetAddress>) -> Unit)?>(null)
    }
    private fun held(h: Held) = AndroidDnsResolver { _, signal, answer, _ -> h.signal.set(signal); h.answer.set(answer) }
    private val v6 = InetAddress.getByName("2001:db8::1")
    private val v4 = InetAddress.getByName("192.0.2.1")

    @Test fun everyAddressInTheResolversOrder() {
        val r = AndroidDnsResolver { _, _, answer, _ -> answer(listOf(v6, v4)) }
        assertEquals(listOf(v6, v4), r.resolve("home.test", 1_000, ResolveCancellation()))
    }

    @Test fun aCancellationEndsTheLookupAtOnceAndALateAnswerIsIgnored() {
        val h = Held()
        val r = held(h)
        val c = ResolveCancellation()
        Thread { Thread.sleep(100); c.cancel() }.start()
        val t0 = System.nanoTime()
        try { r.resolve("home.test", 10_000, c); fail("a cancelled lookup answered") } catch (_: IOException) {}
        assertTrue("ended at the cancellation", (System.nanoTime() - t0) / 1_000_000 < 2_000)
        assertTrue("the platform query was cancelled", h.signal.get()!!.isCanceled)
        h.answer.get()!!(listOf(v4)) // late: nothing happens
        // A timeout: the same.
        val h2 = Held()
        try { held(h2).resolve("home.test", 150, ResolveCancellation()); fail("a lookup past its time answered") } catch (_: IOException) {}
        assertTrue(h2.signal.get()!!.isCanceled)
        h2.answer.get()!!(listOf(v4))
    }

    @Test fun aCancelledLookupFreesItsPlaceInTheFactorysBound() {
        val lookup = BoundedLookup(held(Held()), maxOutstanding = 1)
        repeat(5) {
            val c = ResolveCancellation()
            Thread { Thread.sleep(50); c.cancel() }.start()
            try { lookup.resolve("home.test", 10_000, c) } catch (_: IOException) {}
            val end = System.currentTimeMillis() + 2_000
            while (lookup.inFlight != 0) { assertTrue("round $it: freed", System.currentTimeMillis() < end); Thread.sleep(5) }
        }
    }

    /** The platform's `DnsResolver` ends a lookup it cannot answer (a reserved `.invalid` name) within its time, never hangs. */
    @Test fun thePlatformResolverEndsAnUnanswerableLookupInTime() {
        val t0 = System.nanoTime()
        try { AndroidDnsResolver.default.resolve("colophon-test.invalid", 5_000, ResolveCancellation()); fail("an .invalid name resolved") } catch (_: IOException) {}
        assertTrue("within its time", (System.nanoTime() - t0) / 1_000_000 < 6_000)
    }
}

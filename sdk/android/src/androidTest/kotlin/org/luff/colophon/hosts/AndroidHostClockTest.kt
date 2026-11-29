package org.luff.colophon.hosts

import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** [AndroidHostClock] on a device: it reads `elapsedRealtime()`, never goes back, and its timers fire once, on time. */
@RunWith(AndroidJUnit4::class)
class AndroidHostClockTest {
    @Test fun monotonicTimeIsElapsedRealtimeAndNeverGoesBack() {
        val before = SystemClock.elapsedRealtime()
        val mono = AndroidHostClock.monoMs()
        val after = SystemClock.elapsedRealtime()
        assertTrue("$before <= $mono <= $after", mono in before..after)
        // It counts sleep: it is never behind the clock that stops in deep sleep.
        assertTrue(AndroidHostClock.monoMs() >= SystemClock.uptimeMillis())
        var last = AndroidHostClock.monoMs()
        repeat(200_000) { val t = AndroidHostClock.monoMs(); assertTrue("went back: $last then $t", t >= last); last = t }
        val wall = System.currentTimeMillis()
        assertTrue(kotlin.math.abs(AndroidHostClock.wallMs() - wall) < 1_000)
    }

    @Test fun timersFireOnceNotEarlyAndCancelStopsThem() {
        val fired = CountDownLatch(1)
        val count = AtomicInteger()
        val t0 = AndroidHostClock.monoMs()
        var at = 0L
        AndroidHostClock.setTimer(300) { at = AndroidHostClock.monoMs(); count.incrementAndGet(); fired.countDown() }
        assertTrue(fired.await(5, TimeUnit.SECONDS))
        assertTrue("not early: ${at - t0} ms", at - t0 >= 300)
        assertTrue("on time: ${at - t0} ms", at - t0 < 300 + 500)
        val cancelled = AtomicInteger()
        val cancel = AndroidHostClock.setTimer(200) { cancelled.incrementAndGet() }
        cancel()
        // A timer longer than one slice is waited out in slices and still fires once.
        val long = CountDownLatch(1)
        val longAt = AndroidHostClock.monoMs()
        AndroidHostClock.setTimer(AndroidHostClock.SLICE_MS + 500) { count.incrementAndGet(); long.countDown() }
        assertTrue(long.await(10, TimeUnit.SECONDS))
        assertTrue(AndroidHostClock.monoMs() - longAt >= AndroidHostClock.SLICE_MS + 500)
        Thread.sleep(400)
        assertEquals(0, cancelled.get())
        assertEquals(2, count.get())
    }
}

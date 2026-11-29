package org.luff.colophon.hosts

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * [SleepCountingClock] with a sleep-counting source that jumps, as `elapsedRealtime()` does across a deep sleep: a timer
 * due during the jump fires within one slice of the scheduler's own (non-sleeping) time, not after the whole delay.
 */
class SleepCountingClockTest {
    @Test fun aTimerSpanningASleepFiresWithinOneSliceOfItsDueTime() {
        val now = AtomicLong(1_000_000)
        val clock = SleepCountingClock({ now.get() }, slice = 50)
        val fired = CountDownLatch(1)
        val started = System.nanoTime()
        clock.setTimer(3_600_000) { fired.countDown() } // an hour on the sleep-counting clock
        Thread.sleep(20)
        now.addAndGet(3_600_000) // the device slept for an hour
        assertTrue("fired after the sleep", fired.await(2, TimeUnit.SECONDS))
        assertTrue("within a few slices", (System.nanoTime() - started) / 1_000_000 < 1_000)
    }

    @Test fun aTimerDoesNotFireEarlyAndCancelStopsIt() {
        val now = AtomicLong(0)
        val clock = SleepCountingClock({ now.get() }, slice = 20)
        val fired = AtomicLong(0)
        clock.setTimer(500) { fired.incrementAndGet() }
        Thread.sleep(200)
        assertEquals("the source did not move: not due", 0, fired.get())
        now.set(499); Thread.sleep(100)
        assertEquals(0, fired.get())
        now.set(500); Thread.sleep(100)
        assertEquals(1, fired.get())
        val cancel = clock.setTimer(100) { fired.incrementAndGet() }
        cancel()
        now.set(10_000); Thread.sleep(100)
        assertEquals("a cancelled timer never fires", 1, fired.get())
    }

    @Test fun aZeroDelayRunsOnTheTimerThreadNotTheCaller() {
        val clock = SleepCountingClock({ 0L }, slice = 20)
        val thread = arrayOfNulls<Thread>(1)
        val fired = CountDownLatch(1)
        clock.setTimer(0) { thread[0] = Thread.currentThread(); fired.countDown() }
        assertTrue(fired.await(2, TimeUnit.SECONDS))
        assertTrue(thread[0] !== Thread.currentThread())
    }
}

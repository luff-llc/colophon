package org.luff.colophon.hosts

import android.os.SystemClock
import com.luff.colophon.hosts.HostClock
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit

/**
 * The hosts' clock on Android. Monotonic time is `SystemClock.elapsedRealtime()` (`CLOCK_BOOTTIME`), which keeps
 * counting while the device sleeps: a holder that slept for a minute is judged a minute later, never as if no time had
 * passed. (`System.nanoTime()`, which the JVM clock and Java's schedulers use, is `CLOCK_MONOTONIC` on Android and
 * stops in deep sleep.) It is reset only by a reboot, which starts a new process: the hosts then make new endpoints from
 * the stored claim (sessions §S6). Wall time is `System.currentTimeMillis()`.
 *
 * Timers are due on that clock too. Java's scheduler waits on `CLOCK_MONOTONIC`, so a long delay waited out in one
 * piece would be stretched by every sleep it spans (a renewal due in an hour, after half an hour of sleep, would fire
 * half an hour late). Each timer therefore waits in slices of at most [SLICE_MS] and compares `elapsedRealtime()` with
 * its due time after each: it fires at most one slice after it fell due once the device runs again. No wake lock or
 * alarm is taken: while the CPU is suspended (Doze, the screen off) nothing runs, and on resume the overdue timers fire
 * and the hosts carry on through the core's own steps (docs/hosts-06.md §7.4).
 */
object AndroidHostClock : HostClock by SleepCountingClock({ SystemClock.elapsedRealtime() }) {
    /** The longest a timer waits before it checks the sleep-counting clock again. */
    const val SLICE_MS: Long = SleepCountingClock.SLICE_MS
}

/** [AndroidHostClock]'s logic over any monotonic source, so it can be tested with a clock that jumps. */
internal class SleepCountingClock(
    private val now: () -> Long,
    private val timers: ScheduledExecutorService = shared,
    private val slice: Long = SLICE_MS,
) : HostClock {
    override fun monoMs(): Long = now()
    override fun wallMs(): Long = System.currentTimeMillis()
    override fun setTimer(ms: Long, run: () -> Unit): () -> Unit {
        val due = now() + ms.coerceAtLeast(0)
        val lock = Any()
        var cancelled = false
        var pending: ScheduledFuture<*>? = null
        fun arm() {
            synchronized(lock) {
                if (cancelled) return
                val left = due - now()
                if (left <= 0) { cancelled = true; pending = null } else {
                    pending = timers.schedule({ arm() }, minOf(left, slice), TimeUnit.MILLISECONDS)
                    return
                }
            }
            run()
        }
        // Always on the timer thread, never inside the caller (even when already due).
        synchronized(lock) { pending = timers.schedule({ arm() }, minOf(ms.coerceAtLeast(0), slice), TimeUnit.MILLISECONDS) }
        return { synchronized(lock) { cancelled = true; pending?.cancel(false); pending = null } }
    }

    companion object {
        const val SLICE_MS = 2_000L
        val shared: ScheduledExecutorService = ScheduledThreadPoolExecutor(1, ThreadFactory { r -> Thread(r, "colophon-host-timer").apply { isDaemon = true } })
            .apply { removeOnCancelPolicy = true }
    }
}

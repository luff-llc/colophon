package com.luff.colophon.session

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The scheduler on Kotlin (`foundation.scheduler`): runs on triggers only, never overlaps a job, keeps the budget. */
class LibrarySchedulerTest {
    @Test(timeout = 30_000)
    fun aTriggerDuringARunAsksForOneMoreAndTheBudgetDefersWhatNobodyWaitsFor() = runBlocking<Unit> {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val cpu = AtomicLong(0)
        val scheduler = LibraryScheduler(scope, processCpuNanos = { cpu.get() })
        try {
            val runs = AtomicInteger()
            val running = AtomicInteger()
            var overlapped = false
            val release = CompletableDeferred<Unit>()
            val sync = scheduler.register(JobId("sync"), setOf(JobTrigger.WRITE, JobTrigger.HOME_EVENT)) {
                if (running.incrementAndGet() > 1) overlapped = true
                if (runs.incrementAndGet() == 1) release.await()
                cpu.addAndGet(60_000_000) // 60 ms of CPU a run
                running.decrementAndGet()
                JobNext.Idle
            }
            // Registered, not run.
            assertEquals(0, runs.get())
            scheduler.fire(JobTrigger.WRITE)
            scheduler.fire(JobTrigger.WRITE)
            scheduler.fire(JobTrigger.WRITE)
            release.complete(Unit)
            withTimeout(5_000) { while (runs.get() < 2) scheduler.settled(sync) }
            scheduler.settled(sync)
            assertEquals(2, runs.get(), "three writes during one run ask for one more run")
            assertTrue(!overlapped)

            // In the background with nothing running, 100 ms a minute: 120 ms spent, so a home event waits...
            scheduler.setMode(LibraryMode.BACKGROUND_IDLE)
            scheduler.fire(JobTrigger.HOME_EVENT)
            scheduler.settled(sync)
            assertEquals(2, runs.get(), "deferred over the budget")
            // ...but a write runs.
            scheduler.fire(JobTrigger.WRITE)
            withTimeout(5_000) { while (runs.get() < 3) scheduler.settled(sync) }
            assertEquals(3, runs.get())

            // A trigger the job doesn't listen to runs nothing; an explicit ask does.
            scheduler.setMode(LibraryMode.BACKGROUND_PLAYING)
            scheduler.fire(JobTrigger.NETWORK_CHANGE)
            scheduler.settled(sync)
            assertEquals(3, runs.get())
            scheduler.fire(sync, JobTrigger.FOREGROUND)
            withTimeout(5_000) { while (runs.get() < 4) scheduler.settled(sync) }

            // A time the run names comes back as TIME; pausing drops it.
            val timed = AtomicInteger()
            val due = scheduler.register(JobId("due"), setOf(JobTrigger.WRITE)) { trigger ->
                if (trigger == JobTrigger.TIME) timed.incrementAndGet()
                JobNext.After(50, inBackground = true)
            }
            scheduler.fire(due, JobTrigger.WRITE)
            withTimeout(5_000) { while (timed.get() < 1) kotlinx.coroutines.delay(10) }
            scheduler.pause(due)
            val after = timed.get()
            kotlinx.coroutines.delay(200)
            assertTrue(timed.get() <= after + 1, "a paused job takes no more times")
        } finally {
            scope.cancel()
        }
    }
}

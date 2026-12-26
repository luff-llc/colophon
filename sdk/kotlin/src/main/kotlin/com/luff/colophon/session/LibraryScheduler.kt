package com.luff.colophon.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

/**
 * What the app is doing, as far as background work is concerned. The CPU each mode allows per minute matches the
 * integration gate's `library.idle-energy` limits (foreground idle, background playing, background idle).
 */
enum class LibraryMode(val budgetMs: Long) {
    FOREGROUND(300),
    /** In the background with something the person started still running (audio, a download they asked for). */
    BACKGROUND_PLAYING(1_000),
    /** In the background with nothing running for the person: nothing periodic runs. */
    BACKGROUND_IDLE(100),
}

/** Why a job runs. Nothing runs on a fixed timer: a job runs because something happened, or at a time it named. */
enum class JobTrigger {
    /** Something was written on this device. */
    WRITE,
    /** The app came to the foreground, or a person is looking at what the job serves. */
    FOREGROUND,
    /** A home said something changed (a live stream event, a push). */
    HOME_EVENT,
    /** The network came back or changed path. */
    NETWORK_CHANGE,
    /** A time the job itself named ([JobNext.After]). */
    TIME;

    /** A run a person or an entry point is waiting on is never deferred for the budget; the rest are. */
    val waitedOn: Boolean get() = this == WRITE || this == FOREGROUND
}

/** When a job wants to run again, besides its triggers. */
sealed class JobNext {
    /** Only when one of its triggers fires. */
    data object Idle : JobNext()
    /** After [delayMs]. Away from the foreground the time is dropped unless [inBackground]. */
    data class After(val delayMs: Long, val inBackground: Boolean = false) : JobNext()
}

/** One registered job. */
class JobId(val name: String) {
    internal val raw: String = UUID.randomUUID().toString()
    override fun equals(other: Any?) = other is JobId && other.raw == raw
    override fun hashCode() = raw.hashCode()
    override fun toString() = "job.$name"
}

/**
 * The one owner of a library's background work in a process (foundation entry `foundation.scheduler`), as the Swift
 * SDK has it. Each job has the triggers it listens to; a job never loops or sleeps on its own. A run of one job never
 * overlaps another run of the same job: a trigger during a run asks for one more run after it.
 *
 * CPU is counted in a rolling minute ([processCpuNanos]: Android's `Process.getElapsedCpuTime()` in nanoseconds, say);
 * past the mode's budget, a run nobody waits for is deferred and runs once the minute has room again. A run for a write
 * or a return to the foreground always runs.
 */
class LibraryScheduler(
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    /** The process's CPU time so far. Without one nothing is counted, so nothing is deferred. */
    private val processCpuNanos: () -> Long = { 0 },
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    /** Each run's `timing job.<name>` line: name, wall ms, CPU ms, trigger, mode. */
    private val timing: (String, Long, Long, JobTrigger, LibraryMode) -> Unit = { _, _, _, _, _ -> },
) {
    private class Entry(
        val id: JobId,
        val triggers: Set<JobTrigger>,
        val run: suspend (JobTrigger) -> JobNext,
        var paused: Boolean,
    ) {
        var running: Job? = null
        var again: JobTrigger? = null
        var deferred: JobTrigger? = null
        var timer: Job? = null
        var timerInBackground = false

        fun stop() {
            running?.cancel(); running = null
            timer?.cancel(); timer = null
            again = null; deferred = null
        }
    }

    private val mutex = Mutex()
    private val jobs = LinkedHashMap<String, Entry>()
    private val spent = ArrayList<Pair<Long, Long>>()
    private var recheck: Job? = null
    @Volatile var mode: LibraryMode = LibraryMode.FOREGROUND
        private set

    /** Registers a job. It runs when one of [triggers] fires, or at the time its last run named. It is not run now. */
    suspend fun register(id: JobId, triggers: Set<JobTrigger>, paused: Boolean = false, run: suspend (JobTrigger) -> JobNext): JobId =
        mutex.withLock {
            if (jobs[id.raw] == null) jobs[id.raw] = Entry(id, triggers + JobTrigger.TIME, run, paused)
            id
        }

    suspend fun isActive(id: JobId): Boolean = mutex.withLock { jobs[id.raw]?.paused == false }

    /** Forgets [id] and ends its run. */
    suspend fun remove(id: JobId) { mutex.withLock { jobs.remove(id.raw)?.stop() } }

    /** Nothing fires [id] until [resume]; its run, if one is going, ends. */
    suspend fun pause(id: JobId) { mutex.withLock { jobs[id.raw]?.apply { paused = true; stop() } } }

    suspend fun resume(id: JobId) { mutex.withLock { jobs[id.raw]?.paused = false } }

    /** Fires [trigger] for every job that listens to it. */
    suspend fun fire(trigger: JobTrigger) { mutex.withLock { jobs.keys.toList().forEach { start(it, trigger, explicit = false) } } }

    /** Fires [trigger] for one job, whether or not it listens to it (an explicit ask). */
    suspend fun fire(id: JobId, trigger: JobTrigger) { mutex.withLock { start(id.raw, trigger, explicit = true) } }

    /** Runs [id] once after [delayMs]. Away from the foreground the time is dropped unless [inBackground]. */
    suspend fun wake(id: JobId, delayMs: Long, inBackground: Boolean = false) {
        mutex.withLock {
            val job = jobs[id.raw] ?: return
            if (job.paused || (mode != LibraryMode.FOREGROUND && !inBackground)) return
            arm(job, delayMs, inBackground)
        }
    }

    /** Waits until [id] has no run in progress (a barrier for tests and a lock). */
    suspend fun settled(id: JobId) {
        while (true) {
            val running = mutex.withLock { jobs[id.raw]?.running } ?: return
            running.join()
        }
    }

    /** The app changed mode. A return to the foreground fires FOREGROUND; leaving it drops times kept only there. */
    suspend fun setMode(new: LibraryMode): Unit = mutex.withLock {
        if (new == mode) return@withLock
        mode = new
        if (new == LibraryMode.FOREGROUND) {
            jobs.keys.toList().forEach { start(it, JobTrigger.FOREGROUND, explicit = false) }
        } else {
            for (job in jobs.values) if (job.timer != null && !job.timerInBackground) { job.timer?.cancel(); job.timer = null }
        }
    }

    // Running (under the mutex)

    private fun start(key: String, trigger: JobTrigger, explicit: Boolean) {
        val job = jobs[key] ?: return
        if (job.paused || (!explicit && trigger !in job.triggers)) return
        if (job.running != null) {
            if (job.again == null || trigger.waitedOn) job.again = trigger
            return
        }
        if (!trigger.waitedOn && overBudget()) {
            job.deferred = trigger
            scheduleRecheck()
            return
        }
        job.deferred = null
        job.timer?.cancel(); job.timer = null
        val runMode = mode
        job.running = scope.launch {
            val wall = nowMs()
            val cpu = processCpuNanos()
            val next = try { job.run(trigger) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { JobNext.Idle }
            val used = maxOf(0, processCpuNanos() - cpu)
            timing(job.id.name, nowMs() - wall, used / 1_000_000, trigger, runMode)
            mutex.withLock { finished(key, used, next) }
        }
    }

    private fun finished(key: String, cpuNanos: Long, next: JobNext) {
        spent.add(nowMs() to cpuNanos)
        trimSpent()
        val job = jobs[key] ?: return
        job.running = null
        val again = job.again
        job.again = null
        if (again != null) { start(key, again, explicit = true); return }
        if (job.paused || next !is JobNext.After) return
        if (mode != LibraryMode.FOREGROUND && !next.inBackground) return
        arm(job, next.delayMs, next.inBackground)
    }

    private fun arm(job: Entry, delayMs: Long, inBackground: Boolean) {
        job.timer?.cancel()
        job.timerInBackground = inBackground
        val key = job.id.raw
        job.timer = scope.launch {
            delay(delayMs)
            mutex.withLock {
                jobs[key]?.timer = null
                start(key, JobTrigger.TIME, explicit = false)
            }
        }
    }

    // Budget

    private fun overBudget(): Boolean {
        trimSpent()
        return spent.sumOf { it.second } > mode.budgetMs * 1_000_000
    }

    private fun trimSpent() {
        val cutoff = nowMs() - 60_000
        spent.removeAll { it.first < cutoff }
    }

    /** Deferred runs start once the oldest counted run leaves the minute. */
    private fun scheduleRecheck() {
        if (recheck != null) return
        val oldest = spent.firstOrNull()?.first ?: return
        recheck = scope.launch {
            delay(maxOf(0, oldest + 60_000 - nowMs()))
            mutex.withLock {
                recheck = null
                for ((key, job) in jobs.entries.toList()) {
                    val trigger = job.deferred ?: continue
                    job.deferred = null
                    start(key, trigger, explicit = false)
                }
            }
        }
    }
}

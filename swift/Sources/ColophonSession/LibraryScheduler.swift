import Darwin
import Foundation
import os

/// What the app is doing, as far as background work is concerned. The CPU each mode allows per minute matches the
/// integration gate's `library.idle-energy` limits (foreground idle, background playing, background idle).
public enum LibraryMode: String, Sendable, CaseIterable {
    case foreground
    /// In the background with something the person started still running (audio, a download they asked for).
    case backgroundPlaying
    /// In the background with nothing running for the person. iOS suspends the app soon; nothing periodic runs.
    case backgroundIdle

    /// CPU time library jobs may use per rolling minute in this mode before work that nobody waits for is deferred.
    public var budget: Duration {
        switch self {
        case .foreground: .milliseconds(300)
        case .backgroundPlaying: .milliseconds(1_000)
        case .backgroundIdle: .milliseconds(100)
        }
    }
}

/// Why a job runs. Nothing runs on a fixed timer: a job runs because something happened, or at a time it named itself.
public enum JobTrigger: String, Hashable, Sendable, CaseIterable {
    /// Something was written on this device (or the session asked for an exchange after a change).
    case write
    /// The app came to the foreground, or a job was started for a person who is looking at it.
    case foreground
    /// A home said something changed (a live stream event, a push).
    case homeEvent
    /// The network came back or changed path.
    case networkChange
    /// A time the job itself named (`JobNext.after`): a transition coming due, a fallback poll in the foreground.
    case time

    /// A run a person or an entry point is waiting on is never deferred for the budget; the rest are.
    var waitedOn: Bool { self == .write || self == .foreground }
}

/// When a job wants to run again, besides its triggers.
public enum JobNext: Sendable, Equatable {
    /// Only when one of its triggers fires.
    case idle
    /// After `delay`. Away from the foreground the time is dropped unless `inBackground` (a transition that comes due
    /// at a known moment is; a poll is not), and the job waits for a trigger.
    case after(Duration, inBackground: Bool)
}

/// One registered job.
public struct JobID: Hashable, Sendable {
    let raw: UUID
    public let name: String
    /// A new job's identity, before it is registered (so a caller on another actor can name it at once).
    public init(_ name: String) { raw = UUID(); self.name = name }
}

/// The one owner of a library's background work in a process (foundation entry `foundation.scheduler`). The session's
/// exchange with its homes, transitions coming due, the flow's retries and journey checks, compaction and relay answers
/// are jobs here. Each job has the triggers it listens to; a job never loops or sleeps on its own. A run of one job never
/// overlaps another run of the same job: a trigger during a run asks for one more run after it.
///
/// Every run logs a `timing job.<name>` line (wall time, the process CPU it overlapped, the trigger). CPU is counted in a
/// rolling minute; past the mode's budget, a run nobody waits for (`time`, `homeEvent`, `networkChange`) is deferred and
/// logged by job name, and runs once the minute has room again. A run for a write or a return to the foreground always
/// runs.
public actor LibraryScheduler {
    private struct Job {
        let id: JobID
        let triggers: Set<JobTrigger>
        let run: @Sendable (JobTrigger) async -> JobNext
        var paused = false
        var running: Task<Void, Never>?
        var again: JobTrigger?
        var deferred: JobTrigger?
        var timer: Task<Void, Never>?
        var timerInBackground = false
    }

    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    public private(set) var mode: LibraryMode = .foreground
    private var jobs: [UUID: Job] = [:]
    private var spent: [(at: ContinuousClock.Instant, cpu: Duration)] = []
    private var recheck: Task<Void, Never>?

    /// The CPU time a rolling minute allows in any mode, instead of the mode's own (`LibraryMode.budget`).
    private var allowance: Duration?

    public init() { allowance = nil }
    /// For a test of what jobs do, not of what they may use: a run is charged with what the whole process used while it ran,
    /// and other tests run beside it.
    package init(allowance: Duration) { self.allowance = allowance }
    package func allow(_ new: Duration) { allowance = new }

    // MARK: Jobs

    /// Registers a job. It runs when one of `triggers` fires, or at the time its last run named. It is not run now: fire
    /// a trigger for that. A job registered `paused` takes no trigger until `resume`.
    @discardableResult
    public func register(_ id: JobID, on triggers: Set<JobTrigger>, paused: Bool = false,
                         run: @escaping @Sendable () async -> JobNext) -> JobID {
        register(id, on: triggers, paused: paused, trigger: { _ in await run() })
    }

    /// Registers a job whose run is told the trigger that started it (a timer, the network, the foreground).
    @discardableResult
    public func register(_ id: JobID, on triggers: Set<JobTrigger>, paused: Bool = false,
                         trigger run: @escaping @Sendable (JobTrigger) async -> JobNext) -> JobID {
        guard jobs[id.raw] == nil else { return id }
        jobs[id.raw] = Job(id: id, triggers: triggers.union([.time]), run: run, paused: paused)
        return id
    }

    @discardableResult
    public func register(_ name: String, on triggers: Set<JobTrigger>,
                         run: @escaping @Sendable () async -> JobNext) -> JobID {
        register(JobID(name), on: triggers, run: run)
    }

    /// Whether `id` is registered and taking triggers (for tests and hosts).
    public func isActive(_ id: JobID) -> Bool { jobs[id.raw].map { !$0.paused } ?? false }

    /// Removes a job; a run in progress finishes.
    public func remove(_ id: JobID) {
        guard let job = jobs.removeValue(forKey: id.raw) else { return }
        job.timer?.cancel()
    }

    /// A paused job ignores triggers and drops its time. `resume` takes triggers again; it does not run the job.
    public func pause(_ id: JobID) {
        guard var job = jobs[id.raw] else { return }
        job.paused = true; job.again = nil; job.deferred = nil
        job.timer?.cancel(); job.timer = nil
        jobs[id.raw] = job
    }

    public func resume(_ id: JobID) {
        jobs[id.raw]?.paused = false
    }

    /// Only a foreground screen waiting for this exact request gets interactive priority.
    func approvalChanged(_ id: JobID, visible: Bool) {
        fire(id, visible && mode == .foreground ? .foreground : .homeEvent)
    }

    /// Fires `trigger` for every job that listens to it.
    public func fire(_ trigger: JobTrigger) {
        for id in jobs.keys { start(id, trigger) }
    }

    /// Fires `trigger` for one job, whether or not it listens to it (an explicit ask, such as a sync after a write).
    public func fire(_ id: JobID, _ trigger: JobTrigger) {
        start(id.raw, trigger, explicit: true)
    }

    /// Runs `id` once after `delay` (a retry a home asked to wait for). Away from the foreground the time is dropped
    /// unless `inBackground`; the job's triggers still run it sooner.
    public func wake(_ id: JobID, after delay: Duration, inBackground: Bool = false) {
        guard var job = jobs[id.raw], !job.paused, mode == .foreground || inBackground else { return }
        job.timer?.cancel()
        job.timerInBackground = inBackground
        let key = id.raw
        job.timer = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            await self?.timeCame(key)
        }
        jobs[key] = job
    }

    /// Waits until `id` has no run in progress or asked for (a barrier for `drainSync`, a lock and tests).
    public func settled(_ id: JobID) async {
        while let job = jobs[id.raw], let running = job.running {
            await running.value
        }
    }

    // MARK: Mode

    /// The app changed mode. Times named by runs are dropped away from the foreground (unless the run asked to keep
    /// them), and a return to the foreground fires `foreground`.
    public func setMode(_ new: LibraryMode) {
        guard new != mode else { return }
        let old = mode
        mode = new
        Self.log.notice("scheduler mode \(new.rawValue, privacy: .public) (was \(old.rawValue, privacy: .public))")
        if new == .foreground {
            fire(.foreground)
        } else {
            for (key, job) in jobs where job.timer != nil && !job.timerInBackground {
                job.timer?.cancel()
                jobs[key]?.timer = nil
            }
        }
    }

    // MARK: Running

    /// Whether the job runs now, or will after the run in progress. A deferred one doesn't.
    @discardableResult
    private func start(_ key: UUID, _ trigger: JobTrigger, explicit: Bool = false) -> Bool {
        guard var job = jobs[key], !job.paused, explicit || job.triggers.contains(trigger) else { return false }
        if job.running != nil {
            // One more run after this one, for the most urgent reason asked, in whatever order they came.
            if job.again == nil || trigger.waitedOn { job.again = trigger }
            jobs[key] = job
            return true
        }
        if !trigger.waitedOn, overBudget {
            job.deferred = trigger
            jobs[key] = job
            Self.log.notice("scheduler deferred job.\(job.id.name, privacy: .public) (\(trigger.rawValue, privacy: .public)): over the \(self.mode.rawValue, privacy: .public) budget")
            scheduleRecheck()
            return false
        }
        job.deferred = nil
        job.timer?.cancel(); job.timer = nil
        let run = job.run, name = job.id.name, mode = self.mode
        job.running = Task { [weak self] in
            let wall = ContinuousClock.now
            let cpu = Self.processCPU()
            let next = await run(trigger)
            let used = Self.processCPU() - cpu
            OpenTiming.noteJob(name, since: wall, cpu: used, detail: "\(trigger.rawValue) \(mode.rawValue)")
            await self?.finished(key, cpu: used, next: next)
        }
        jobs[key] = job
        return true
    }

    private func finished(_ key: UUID, cpu: Duration, next: JobNext) {
        spent.append((.now, cpu))
        trimSpent()
        if overBudget {
            let name = jobs[key]?.id.name ?? "?"
            Self.log.notice("scheduler over budget in \(self.mode.rawValue, privacy: .public) after job.\(name, privacy: .public)")
        }
        guard var job = jobs[key] else { return }
        job.running = nil
        let again = job.again
        job.again = nil
        jobs[key] = job
        // It was asked for while the job ran, so it runs whether or not the job listens to it, as it would have after the run.
        // Where it has to wait for the budget, the time this run named still holds.
        if let again, start(key, again, explicit: true) { return }
        guard var waiting = jobs[key], !waiting.paused, case .after(let delay, let inBackground) = next, mode == .foreground || inBackground else { return }
        waiting.timerInBackground = inBackground
        waiting.timer = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            await self?.timeCame(key)
        }
        jobs[key] = waiting
    }

    private func timeCame(_ key: UUID) {
        jobs[key]?.timer = nil
        start(key, .time)
    }

    // MARK: Budget

    private var overBudget: Bool {
        trimSpent()
        return spent.reduce(Duration.zero) { $0 + $1.cpu } > (allowance ?? mode.budget)
    }

    private func trimSpent() {
        let cutoff = ContinuousClock.now - .seconds(60)
        spent.removeAll { $0.at < cutoff }
    }

    /// Deferred runs start once the oldest counted run leaves the minute.
    private func scheduleRecheck() {
        guard recheck == nil, let oldest = spent.first?.at else { return }
        recheck = Task { [weak self] in
            try? await Task.sleep(until: oldest + .seconds(60), clock: .continuous)
            await self?.rechecked()
        }
    }

    private func rechecked() {
        recheck = nil
        for (key, job) in jobs {
            if let trigger = job.deferred {
                jobs[key]?.deferred = nil
                start(key, trigger, explicit: true)
            }
        }
    }

    /// The process's user and system CPU time. A run is charged with what the whole process used while it ran, which
    /// counts work beside it too: the budget errs towards deferring.
    static func processCPU() -> Duration {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { return .zero }
        func duration(_ time: timeval) -> Duration { .seconds(Int64(time.tv_sec)) + .microseconds(Int64(time.tv_usec)) }
        return duration(usage.ru_utime) + duration(usage.ru_stime)
    }
}

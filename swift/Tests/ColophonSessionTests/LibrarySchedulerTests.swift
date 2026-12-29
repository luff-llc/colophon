import Foundation
import Testing
@testable import ColophonSession

/// A job's runs, each held until the test lets it end.
private actor HeldRuns {
    private(set) var triggers: [JobTrigger] = []
    private var ends: [CheckedContinuation<JobNext, Never>] = []
    private var starts: [(count: Int, waiter: CheckedContinuation<Void, Never>)] = []

    func run(_ trigger: JobTrigger) async -> JobNext {
        triggers.append(trigger)
        for start in starts where start.count <= triggers.count { start.waiter.resume() }
        starts.removeAll { $0.count <= triggers.count }
        return await withCheckedContinuation { ends.append($0) }
    }
    func end(_ next: JobNext) { if !ends.isEmpty { ends.removeFirst().resume(returning: next) } }
    func started(_ count: Int) async {
        guard triggers.count < count else { return }
        await withCheckedContinuation { starts.append((count, $0)) }
    }
}

struct LibrarySchedulerTests {
    /// A write asks for an exchange (`requestSync`), which the exchange job doesn't listen to by itself. Asked for while an
    /// exchange runs, it was dropped, and with it the time the run named: the write stayed here and the poll ended.
    @Test(.timeLimit(.minutes(1))) func whatIsAskedForDuringARunRunsAfterIt() async {
        let scheduler = LibraryScheduler(allowance: .seconds(3_600)), runs = HeldRuns(), job = JobID("exchange")
        await scheduler.register(job, on: [.foreground, .homeEvent], trigger: { await runs.run($0) })
        await scheduler.fire(job, .foreground)
        await runs.started(1)
        await scheduler.fire(job, .write)
        // Less urgent, and already covered by the run that was asked for.
        await scheduler.fire(job, .homeEvent)
        await runs.end(.after(.milliseconds(1), inBackground: false))
        await runs.started(2)
        #expect(await runs.triggers == [.foreground, .write])
        // The time the last run names holds as before.
        await runs.end(.after(.milliseconds(1), inBackground: false))
        await runs.started(3)
        #expect(await runs.triggers == [.foreground, .write, .time])
        await runs.end(.idle)
        await scheduler.settled(job)
        #expect(await runs.triggers.count == 3)
    }

    /// A job that was paused during its run doesn't run again for what was asked before.
    @Test(.timeLimit(.minutes(1))) func aPausedJobForgetsWhatWasAskedFor() async {
        let scheduler = LibraryScheduler(allowance: .seconds(3_600)), runs = HeldRuns(), job = JobID("exchange")
        await scheduler.register(job, on: [.foreground], trigger: { await runs.run($0) })
        await scheduler.fire(job, .foreground)
        await runs.started(1)
        await scheduler.fire(job, .write)
        await scheduler.pause(job)
        await runs.end(.idle)
        await scheduler.settled(job)
        #expect(await runs.triggers == [.foreground])
    }

    /// However often a home says something changed during a run, that asks for one more, and past the CPU a minute allows it
    /// waits for room like any run nobody waits for. A write doesn't wait.
    @Test(.timeLimit(.minutes(1))) func whatNobodyWaitsForStaysWithinTheBudgetAfterARun() async {
        // Every run is past an allowance below nothing.
        let scheduler = LibraryScheduler(allowance: .seconds(-1)), runs = HeldRuns(), job = JobID("exchange")
        await scheduler.register(job, on: [.homeEvent], trigger: { await runs.run($0) })
        await scheduler.fire(job, .write)
        await runs.started(1)
        for _ in 0..<5 { await scheduler.fire(job, .homeEvent) }
        await runs.end(.idle)
        await scheduler.settled(job)
        #expect(await runs.triggers == [.write])
        await scheduler.fire(job, .write)
        await runs.started(2)
        await scheduler.fire(job, .write)
        await runs.end(.idle)
        await runs.started(3)
        await runs.end(.idle)
        await scheduler.settled(job)
        #expect(await runs.triggers == [.write, .write, .write])
    }

    /// The person's change goes first whatever was asked before or after it, also past the budget.
    @Test(.timeLimit(.minutes(1)), arguments: [[JobTrigger.homeEvent, .write], [.write, .homeEvent], [.homeEvent, .write, .networkChange]])
    func aWriteAskedForDuringARunIsNeverDeferred(asked: [JobTrigger]) async {
        let scheduler = LibraryScheduler(allowance: .seconds(-1)), runs = HeldRuns(), job = JobID("exchange")
        await scheduler.register(job, on: [.homeEvent, .networkChange], trigger: { await runs.run($0) })
        await scheduler.fire(job, .write)
        await runs.started(1)
        for trigger in asked { await scheduler.fire(job, trigger) }
        await runs.end(.idle)
        await runs.started(2)
        #expect(await runs.triggers == [.write, .write])
        await runs.end(.idle)
        // One that already waits for the budget doesn't hold a write back either.
        await scheduler.settled(job)
        await scheduler.fire(job, .homeEvent)
        #expect(await runs.triggers.count == 2)
        await scheduler.fire(job, .write)
        await runs.started(3)
        #expect(await runs.triggers.last == .write)
        await runs.end(.idle)
        await scheduler.settled(job)
    }

    /// What has to wait for the budget doesn't take away the time the run named.
    @Test(.timeLimit(.minutes(1))) func theTimeARunNamedHoldsWhenTheNextRunIsDeferred() async {
        let scheduler = LibraryScheduler(allowance: .seconds(-1)), runs = HeldRuns(), job = JobID("exchange")
        await scheduler.register(job, on: [.homeEvent], trigger: { await runs.run($0) })
        await scheduler.fire(job, .write)
        await runs.started(1)
        await scheduler.fire(job, .homeEvent)
        await runs.end(.after(.seconds(3), inBackground: true))
        await scheduler.settled(job)
        #expect(await runs.triggers == [.write])
        // There is room again before that time, and long before the scheduler looks at what it deferred.
        await scheduler.allow(.seconds(3_600))
        await runs.started(2)
        #expect(await runs.triggers == [.write, .time])
        await runs.end(.idle)
        await scheduler.settled(job)
    }

    /// A time that comes when the minute's CPU is spent runs once the minute has room, with nothing else to start it.
    /// Takes the minute it is about.
    @Test(.timeLimit(.minutes(3))) func aTimeThatComesPastTheBudgetRunsLater() async throws {
        let scheduler = LibraryScheduler(allowance: .zero), runs = HeldRuns(), job = JobID("launch")
        await scheduler.register(job, on: [.foreground], trigger: { trigger in
            // Every run costs something, so the next one in the same minute is past the allowance.
            let before = LibraryScheduler.processCPU()
            while LibraryScheduler.processCPU() == before {}
            return await runs.run(trigger)
        })
        await scheduler.fire(job, .foreground)
        await runs.started(1)
        await runs.end(.after(.milliseconds(1), inBackground: true))
        await scheduler.settled(job)
        try await Task.sleep(for: .seconds(1))
        #expect(await runs.triggers == [.foreground], "the time came, and had to wait")
        await runs.started(2)
        #expect(await runs.triggers == [.foreground, .time])
        await runs.end(.idle)
        await scheduler.settled(job)
    }
}

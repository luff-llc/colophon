import Foundation
import Testing
@testable import ColophonHosts
@testable import ColophonListeningKit
import ColophonSession

/// A holder whose engine refuses every input while the session has it open (a dead handle, whatever the cause) fails
/// closed: the cell fails (`engine`) within a bounded number of refusals, the app is told to pause once, and it never
/// claims the cell again. A session the application locked is suspended instead, and resumes on its own once its
/// engine answers again.
extension NowPlayingSessionTests {
    @Test func aHolderWhoseEngineRefusesEveryInputFailsClosedAndPausesOnce() async throws {
        let w = try await world()
        var refusing: RefusingEngine?
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", source: { let r = RefusingEngine($0); refusing = r; return r })
        let b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 10_000)
        await eventually("B follows A") { b.session.state.holder?.id == a.id }
        let engine = try #require(refusing)

        engine.refuse(true)
        // The beat is 400 ms: the first refused tick comes within one beat, then one retry a second until the third.
        let bound = Int64(400 + 2 * SessionCellHost.tickRetryMs + 200)
        var elapsed: Int64 = 0
        while elapsed < bound, a.pauses.isEmpty {
            await w.clock.advance(100); await settle(1); elapsed += 100
        }
        #expect(a.pauses == [.failed("engine")], "A is told to pause once, within \(bound) ms: \(a.pauses)")
        #expect(await a.session.hostForTests?.state == .failed)
        #expect(!a.holds)
        let failed = a.log.all.contains { if case .failed(.engine, _) = $0 { true } else { false } }
        #expect(failed)

        // A never claims the cell again; B takes it once A has lapsed to it.
        await w.clock.advance(2_000); await settle()
        let outcome = await request(b).value
        guard case .play = outcome else { Issue.record("B: \(outcome)"); return }
        await w.clock.advance(2_000); await settle()
        #expect(b.holds && !a.holds && a.pauses.count == 1)
        await close(a, b)
    }

    @Test func aSessionLockedByTheAppSuspendsTheHostAndItsTicksResumeAfterTheUnlock() async throws {
        let w = try await world()
        var refusing: RefusingEngine?
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", source: { let r = RefusingEngine($0); refusing = r; return r })
        try await play(a, from: 10_000)
        let engine = try #require(refusing)
        let host = try #require(a.session.hostForTests)

        // Locked by the app: every input is refused, none is counted.
        engine.refuse(true, sessionLocked: true)
        for _ in 0..<100 { await w.clock.advance(100) }
        await settle()
        #expect(await host.state == .open)
        #expect(a.pauses.isEmpty && a.holds)

        // Unlocked: with no other input, the retried tick runs the endpoint again within one retry, and A beats.
        engine.refuse(false)
        let calls = await host.stats.calls
        let beats = a.sent("beat")
        await w.clock.advance(SessionCellHost.tickRetryMs + 100); await settle()
        #expect(await host.stats.calls > calls)
        #expect(a.sent("beat") > beats)
        #expect(a.pauses.isEmpty && a.holds)
        await close(a)
    }

    @Test func aTakeWhoseAcknowledgementALockedEngineRefusedEndsWithOneHolderAndAtMostOnePause() async throws {
        let w = try await world()
        var refusing: RefusingEngine?
        let storeA = TestStore(clock: w.clock)
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: storeA, source: { let r = RefusingEngine($0); refusing = r; return r })
        let b = try await player(w, w.second, "B", label: "Car")
        let engine = try #require(refusing)
        // A presses Play; its take's write is outstanding when the app locks, and completes while it is locked.
        storeA.set { $0.hold = true }
        let requestA = request(a)
        await settle()
        engine.refuse(true, sessionLocked: true)
        storeA.release(); await settle()
        // B presses Play meanwhile and takes.
        let outcome = await request(b).value
        guard case .play = outcome else { Issue.record("B: \(outcome)"); return }
        for _ in 0..<5 { await w.clock.advance(1_000) }
        // A unlocks: its kept acknowledgement is delivered, and the two settle on one holder.
        engine.refuse(false)
        for _ in 0..<10 { await w.clock.advance(1_000) }
        // A's request ends in play, or in playLocally once it timed out while A was locked: A plays either way.
        let outcomeA = await requestA.value
        switch outcomeA { case .play, .playLocally: break; default: Issue.record("A: \(outcomeA)") }
        // Both took the free cell at term 1: the claims order by holder (§S4), so the greater member ID keeps the role
        // and the other device is told to pause, once (displaced by the winner).
        let (winner, loser) = a.id > b.id ? (a, b) : (b, a)
        #expect(winner.holds && !loser.holds)
        #expect(a.session.state.holder?.id == winner.id && b.session.state.holder?.id == winner.id)
        #expect(winner.pauses.isEmpty, "\(winner.name) paused: \(winner.pauses)")
        #expect(loser.pauses.count == 1, "\(loser.name) pauses: \(loser.pauses)")
        if case .displaced(let by)? = loser.pauses.first { #expect(by?.id == winner.id) } else { Issue.record("\(loser.name): \(loser.pauses)") }
        await close(a, b)
    }
}

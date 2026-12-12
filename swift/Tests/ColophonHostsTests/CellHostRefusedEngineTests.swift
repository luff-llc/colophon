import Foundation
import Testing
@testable import ColophonHosts
import ColophonSession

/// The host's part when its engine refuses inputs: fail closed while the session has the engine open, stay suspended
/// while the application has the session locked, and keep its tick alive across refusals (a tick that could not run is
/// tried again, so nothing else needs to arrive for the endpoint to run once the engine answers).
extension CellHostTests {
    /// A holds the cell alone (B has gone), on an account the test can make refuse.
    func aloneHolding() async throws -> (Pair, RefusingEngine) {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        let r = try await pair(ManualClock()) { $0.source = engine }
        try await r.a.command("take", json: json(["command": "take", "state": b64("anchor-0")]))
        await eventually { r.a.snapshot?.isHolder == true }
        r.b.close(); await settle()
        return (r, engine)
    }
    func beats(_ log: Log<CellHostEvent>) -> Int { log.all.filter { if case .sent("beat", _) = $0 { true } else { false } }.count }

    @Test func aHostWhoseEngineRefusesEveryInputWhileOpenFailsClosedWithinTheBound() async throws {
        let (r, engine) = try await aloneHolding()
        engine.refuse(true)
        // The default beat is 5 s: the first refused tick comes within one beat, then one retry a second until the third.
        let bound = 5_000 + 2 * SessionCellHost.tickRetryMs + 100
        var elapsed: Int64 = 0
        while elapsed < bound, failedReason(r.logs.a) == nil { await r.clock.advance(100); await settle(1); elapsed += 100 }
        #expect(failedReason(r.logs.a) == .engine)
        #expect(await r.a.state == .failed)
        #expect(r.a.snapshot == nil)
        #expect(!r.carrier.has(r.a))
        #expect(await code { try await r.a.command("ask", json: json(["command": "ask"])) } == "failed")
        await r.close()
    }

    @Test func aHostWhoseSessionIsLockedIsSuspendedAndItsTickRunsAgainAfterTheUnlock() async throws {
        let (r, engine) = try await aloneHolding()
        engine.refuse(true, sessionLocked: true)
        for _ in 0..<30 { await r.clock.advance(1_000); await settle(1) }
        #expect(failedReason(r.logs.a) == nil)
        #expect(await r.a.state == .open)
        let before = beats(r.logs.a)
        #expect(r.a.snapshot?.isHolder == true)
        // Unlocked, with no frame, command or write to drive it: the retried tick runs the endpoint, and A beats.
        engine.refuse(false)
        await r.clock.advance(SessionCellHost.tickRetryMs + 100); await settle()
        #expect(beats(r.logs.a) > before)
        #expect(failedReason(r.logs.a) == nil)
        await r.close()
    }

    func refusedTicks(_ log: Log<CellHostEvent>, _ code: String) -> Int {
        log.all.filter { if case .error(code, "tick") = $0 { true } else { false } }.count
    }

    @Test func refusalsBeforeALockDoNotAddToOneAfterIt() async throws {
        let (r, engine) = try await aloneHolding()
        engine.refuse(true)
        for _ in 0..<200 where refusedTicks(r.logs.a, "locked") < 2 { await r.clock.advance(100); await settle(1) }
        // Locked by the app: the count starts again.
        engine.refuse(true, sessionLocked: true)
        for _ in 0..<200 where refusedTicks(r.logs.a, "EngineSuspended") < 1 { await r.clock.advance(100); await settle(1) }
        // One transient refusal after the unlock, then the engine answers: a healthy cell does not fail.
        engine.refuse(true)
        for _ in 0..<200 where refusedTicks(r.logs.a, "locked") < 3 { await r.clock.advance(100); await settle(1) }
        engine.refuse(false)
        await r.clock.advance(3 * SessionCellHost.tickRetryMs); await settle()
        #expect(failedReason(r.logs.a) == nil)
        #expect(await r.a.state == .open)
        await r.close()
    }

    @Test func anAcknowledgementTheEngineRefusedDuringALockIsDeliveredAfterTheUnlock() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        let r = try await pair(ManualClock()) { $0.source = engine }
        // A takes; its write is outstanding when the app locks, and completes while the session is locked.
        r.stores.a.set { $0.hold = true }
        let taking = r.a.submit("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await settle()
        #expect(try r.a.current?.awaitingPersist() != nil)
        engine.refuse(true, sessionLocked: true)
        r.stores.a.release()
        await eventually { persists(r.logs.a, .stored) == 1 }
        try await taking.value()
        // B takes meanwhile: A is silent.
        try await r.b.command("take", json: json(["command": "take", "state": b64("anchor-b")]))
        await eventually { r.b.snapshot?.isHolder == true }
        for _ in 0..<5 { await r.clock.advance(1_000) }
        #expect(try r.a.current?.awaitingPersist() != nil)
        // Unlocked: the kept acknowledgement reaches the endpoint within one retry, and A is driven again.
        engine.refuse(false)
        await r.clock.advance(SessionCellHost.tickRetryMs + 100); await settle()
        #expect(try r.a.current?.awaitingPersist() == nil)
        for _ in 0..<10 { await r.clock.advance(1_000) }
        let a = r.a.snapshot, b = r.b.snapshot
        // Both took the free cell at term 1 (A's take was decided before B's, but could not be sent): the claims order
        // by holder (§S4), so the greater member ID holds and the other yields to it.
        let winner = max(r.first.id, r.second.id)
        #expect(a?.holder == winner && b?.holder == winner, "both see \(winner.prefix(6)) hold: \(a?.holder ?? "-") / \(b?.holder ?? "-")")
        #expect(a?.isHolder == (winner == r.first.id) && b?.isHolder == (winner == r.second.id))
        #expect(failedReason(r.logs.a) == nil)
        await r.close()
    }

    @Test func aDelegationThatCannotBeRenewedBeforeItEndsFailsTheCell() async throws {
        let (first, _) = try await LocalAccount.pair()
        let key = FlakyKey(try first.account())
        // A delegation of 3 min from a minute ago: it ends in 2 min, and its renewal starts after 1 min.
        let r = try await pair(ManualClock()) { $0.source = key; $0.delegationMs = 180_000 }
        try await r.a.command("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await eventually { r.a.snapshot?.isHolder == true }
        key.failing.withLock { $0 = true }
        for _ in 0..<120 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == .delegation)
        #expect(await r.a.state == .failed)
        key.failing.withLock { $0 = false }
        await r.close()
    }

    @Test func aRenewalThatFailsOnceIsTriedAgainAndTheOtherMembersKeepAcceptingTheHost() async throws {
        let (first, _) = try await LocalAccount.pair()
        let key = FlakyKey(try first.account())
        // Ends in 4 min; the renewal starts after 1 min and fails once, then the key answers.
        let r = try await pair(ManualClock()) { $0.source = key; $0.delegationMs = 300_000 }
        try await r.a.command("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await eventually { r.b.snapshot?.holder == r.first.id }
        key.failing.withLock { $0 = true }
        let renewalFailed = { r.logs.a.all.contains { if case .error(_, "delegation") = $0 { true } else { false } } }
        for _ in 0..<120 where !renewalFailed() { await r.clock.advance(1_000) }
        #expect(renewalFailed())
        key.failing.withLock { $0 = false }
        // Past the first delegation's end and the receivers' clock slack (60 s): A still seals its frames and B still
        // hears it hold (without the renewal A's frames could not be sealed, and B would see A lapse).
        let unsent = { r.logs.a.all.filter { if case .unsent = $0 { true } else { false } }.count }
        let lapsed = { r.logs.b.all.filter { if case .session("holderLapsed", _) = $0 { true } else { false } }.count }
        let (unsentBefore, lapsedBefore) = (unsent(), lapsed())
        for _ in 0..<400 { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == nil)
        #expect(unsent() == unsentBefore, "A could not seal \(unsent() - unsentBefore) frames")
        #expect(lapsed() == lapsedBefore, "B saw A lapse")
        #expect(r.b.snapshot?.holder == r.first.id)
        await r.close()
    }

    @Test func whileAnAcknowledgementIsPendingNoOtherInputReachesTheEndpointAndEachAttemptIsOneRefusal() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        let r = try await pair(ManualClock()) { $0.source = engine }
        r.stores.a.set { $0.hold = true }
        let taking = r.a.submit("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await settle()
        // The engine refuses while the session has it open; the write completes: the acknowledgement is pending.
        engine.refuse(true)
        let mark = r.logs.a.count
        r.stores.a.release()
        await eventually { persists(r.logs.a, .stored) == 1 }
        _ = try? await taking.value()
        // B keeps sending (frames for A) and A's clock runs: nothing but the acknowledgement may reach A's endpoint.
        for _ in 0..<40 where failedReason(r.logs.a) == nil {
            try? await r.b.command("presence", json: json(["command": "presence", "payload": b64("{}")]))
            await r.clock.advance(100); await settle(1)
        }
        let errors = r.logs.a.since(mark).compactMap { e -> String? in if case .error(_, let during) = e { during } else { nil } }
        #expect(failedReason(r.logs.a) == .engine)
        #expect(errors == ["persisted", "persisted", "persisted"], "refused calls: \(errors)")
        await r.close()
    }

    @Test func aRenewalWhoseSignatureNeverReturnsFailsTheCellBeforeTheDelegationEnds() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        // Ends in 4 min; the renewal starts after 1 min, and its signature never comes back.
        let r = try await pair(ManualClock()) { $0.source = engine; $0.delegationMs = 300_000 }
        try await r.a.command("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await eventually { r.a.snapshot?.isHolder == true }
        engine.signHangs.withLock { $0 = true }
        defer { engine.signHangs.withLock { $0 = false } }
        var seconds = 0
        for _ in 0..<300 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000); seconds += 1 }
        #expect(failedReason(r.logs.a) == .delegation)
        #expect(seconds < 240, "failed \(seconds) s in; the delegation ends at 240 s")
        #expect(seconds >= 230, "failed \(seconds) s in, before the renewal had a chance")
        await r.close()
    }

    // MARK: Every wait is bounded

    /// Runs `open` while the manual clock moves by `ms`, a second at a time, and answers whether it threw.
    func openThrows(_ options: CellHostOptions, clock: ManualClock, within ms: Int64) async -> String? {
        let opening = Task { () -> String? in
            do { let h = try await SessionCellHost.open(options); h.close(); return nil } catch { return codeOf(error) }
        }
        let done = OSAllocatedUnfairLockBox<(ended: Bool, code: String?)>((false, nil))
        Task { let code = await opening.value; done.set((true, code)) }
        var elapsed: Int64 = 0
        while !done.get().ended, elapsed <= ms { await clock.advance(1_000); elapsed += 1_000 }
        let ended = await eventually("open ended", seconds: 2) { done.get().ended }
        return ended ? done.get().code : "still opening"

    }

    @Test func anOpenWhoseDelegationIsNeverSignedFailsWithinTheBound() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        engine.signHangs.withLock { $0 = true }
        defer { engine.signHangs.withLock { $0 = false } }
        let clock = ManualClock()
        var options = CellHostOptions(source: engine, carrier: LoopCarrier().view(), namespace: listening, cell: nowPlaying, store: TestStore(clock: clock))
        options.clock = clock
        let code = await openThrows(options, clock: clock, within: SessionCellHost.signTimeoutMs + 2_000)
        #expect(code == "DelegationTimeout")
    }

    @Test func anOpenWhoseStoreNeverLoadsFailsWithinTheBound() async throws {
        let (first, _) = try await LocalAccount.pair()
        let clock = ManualClock()
        let store = TestStore(clock: clock)
        store.set { $0.loadHang = true }
        defer { store.set { $0.loadHang = false } }
        var options = CellHostOptions(source: try first.account(), carrier: LoopCarrier().view(), namespace: listening, cell: nowPlaying, store: store)
        options.clock = clock
        let code = await openThrows(options, clock: clock, within: options.persistTimeoutMs + 2_000)
        #expect(code == "timeout")
    }

    @Test func anOpenWhoseFenceReservationNeverSettlesFailsWithinTheBound() async throws {
        let (first, _) = try await LocalAccount.pair()
        let clock = ManualClock()
        let store = TestStore(clock: clock)
        let saveGate = OneShot<Void>()
        defer { saveGate.resolve(()) }
        store.set { $0.nextSaveGate = saveGate }
        var options = CellHostOptions(source: try first.account(), carrier: LoopCarrier().view(), namespace: listening, cell: nowPlaying, store: store)
        options.clock = clock
        let code = await openThrows(options, clock: clock, within: options.persistTimeoutMs + 2_000)
        #expect(code == "timeout")
    }

    @Test func aRebuildWhoseDelegationIsNeverSignedFailsTheCell() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        let r = try await pair(ManualClock()) { $0.source = engine }
        try await r.a.command("take", json: json(["command": "take", "state": b64("anchor-a")]))
        engine.signHangs.withLock { $0 = true }
        defer { engine.signHangs.withLock { $0 = false } }
        // A clock that went back rebuilds the endpoint, whose delegation is never signed.
        r.clock.jump(to: r.clock.mono - 1_000)
        _ = r.a.submit("presence", json: json(["command": "presence", "payload": b64("{}")]))
        await eventually { await r.a.state == .rebuilding }
        for _ in 0..<40 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == .delegation)
        #expect(await r.a.state == .failed)
        await r.close()
    }

    @Test func anEngineThatNeverAnswersFailsTheCell() async throws {
        let (r, engine) = try await aloneHolding()
        engine.engineHangs.withLock { $0 = true }
        defer { engine.engineHangs.withLock { $0 = false } }
        // Each input waits `persistTimeoutMs` for the engine and counts as refused: three of them fail the cell.
        for _ in 0..<60 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == .engine)
        await r.close()
    }

    @Test func aSessionThatNeverSaysWhetherItsEngineIsOpenStillFailsTheCell() async throws {
        let (r, engine) = try await aloneHolding()
        // Every input is refused (`locked`), and asking the session whether its engine is open never answers.
        engine.openHangs.withLock { $0 = true }
        engine.refuse(true)
        defer { engine.openHangs.withLock { $0 = false } }
        for _ in 0..<60 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == .engine)
        await r.close()
    }

    @Test func aStoreWhoseReadsNeverAnswerAfterAFailedWriteFailsTheCell() async throws {
        let r = try await pair(ManualClock()) { $0.persistAttempts = 3 }
        r.stores.a.set { $0.failures = 1_000; $0.loadHang = true }
        defer { r.stores.a.set { $0.loadHang = false } }
        _ = r.a.submit("take", json: json(["command": "take", "state": b64("anchor-a")]))
        for _ in 0..<60 where failedReason(r.logs.a) == nil { await r.clock.advance(1_000) }
        #expect(failedReason(r.logs.a) == .store)
        await r.close()
    }

    @Test func framesKeptBehindAPendingAcknowledgementAreBoundedLikeTheEndpointsQueue() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        // One command at most: the frames kept behind the acknowledgement do not depend on it.
        let r = try await pair(ManualClock()) { $0.source = engine; $0.maxCommands = 1 }
        r.stores.a.set { $0.hold = true }
        let taking = r.a.submit("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await settle()
        engine.refuse(true, sessionLocked: true)
        r.stores.a.release()
        await eventually { persists(r.logs.a, .stored) == 1 }
        _ = try? await taking.value()
        let drops = { r.logs.a.all.filter { if case .drop("queueFull", _) = $0 { true } else { false } }.count }
        // Three small frames are kept (more than `maxCommands`).
        for _ in 0..<3 { r.a.deliver("{}") }
        await settle()
        #expect(drops() == 0)
        // Over 1 MiB in all: the frame that would pass it is dropped.
        let big = String(repeating: "x", count: 600_000)
        r.a.deliver(big); r.a.deliver(big)
        await settle()
        #expect(drops() == 1)
        engine.refuse(false)
        await r.close()
    }

    @Test func aLeaveDuringALockWithAPendingAcknowledgementReturnsAtItsDeadline() async throws {
        let (first, _) = try await LocalAccount.pair()
        let engine = RefusingEngine(try first.account())
        let r = try await pair(ManualClock()) { $0.source = engine }
        r.stores.a.set { $0.hold = true }
        let taking = r.a.submit("take", json: json(["command": "take", "state": b64("anchor-a")]))
        await settle()
        engine.refuse(true, sessionLocked: true)
        r.stores.a.release()
        await eventually { persists(r.logs.a, .stored) == 1 }
        _ = try? await taking.value()
        // The acknowledgement is pending (the session is locked): the leave waits behind it, but not past its deadline.
        let outcome = OSAllocatedUnfairLockBox<LeaveOutcome?>(nil)
        let host = r.a
        Task { outcome.set(try? await host.leave()) }
        await settle()
        for _ in 0..<30 where outcome.get() == nil { await r.clock.advance(1_000) }
        await eventually { outcome.get() != nil }
        #expect(outcome.get() == .closedBeforeWritten)
        #expect(await r.a.state == .closed)
        engine.refuse(false)
        await r.close()
    }
}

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
}

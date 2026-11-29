import Foundation
import os
import Testing
@testable import ColophonHosts
import ColophonSession

/// A cell host never waits on its carrier longer than `carrierTimeoutMs`: a send that does not return counts as unsent,
/// an attach that does not return fails the open, a detach that does not return is abandoned, and `leave()` always ends
/// the host within its bound.
@MainActor @Suite(.serialized, .timeLimit(.minutes(1))) struct CarrierTimeoutTests {
    /// The loop carrier, with calls that can be made never to return.
    final class Hanging: CellCarrier {
        struct Hangs { var attach = false, send = false, detach = false }
        let inner: any CellCarrier
        let hangs = OSAllocatedUnfairLock(initialState: Hangs())
        init(_ loop: LoopCarrier) { inner = loop.view() }
        private func forever() async { await withCheckedContinuation { (_: CheckedContinuation<Void, Never>) in } }
        func attach(_ cell: any StreamCell) async throws {
            if hangs.withLock({ $0.attach }) { await forever() }
            try await inner.attach(cell)
        }
        func detach(_ cell: any StreamCell) async {
            if hangs.withLock({ $0.detach }) { await forever() }
            await inner.detach(cell)
        }
        func sendSession(_ frame: String) async -> Bool {
            if hangs.withLock({ $0.send }) { await forever(); return false }
            return await inner.sendSession(frame)
        }
        func onPass(_ listener: @escaping @Sendable () -> Void) async -> ListenerToken? { nil }
    }

    func options(_ clock: ManualClock, _ carrier: Hanging) async throws -> CellHostOptions {
        let (first, _) = try await NowPlayingSessionTests.Pair.get()
        var o = CellHostOptions(source: try first.account(), carrier: carrier, namespace: listening, cell: nowPlaying, store: MemoryClaimStore())
        o.clock = clock
        o.carrierTimeoutMs = 1_000
        return o
    }

    @Test func aSendThatNeverReturnsCountsAsUnsentAndLeaveStillEndsTheHost() async throws {
        let clock = ManualClock(), carrier = Hanging(LoopCarrier())
        let log = Log<CellHostEvent>()
        let host = try await SessionCellHost.open(try await options(clock, carrier)) { log.append($0) }
        await settle()
        carrier.hangs.withLock { $0.send = true; $0.detach = true }
        let taking = host.submit("take", json: json(["command": "take", "state": NSNull()]))
        await settle()
        await clock.advance(1_000)
        await clock.advance(1_000)
        try await taking.value()
        let unsent = log.all.compactMap { if case .unsent(let kind, "carrier", _) = $0 { kind } else { nil } }
        #expect(unsent.contains("take") && unsent.contains("state"))
        // leave: the release is stored, its bye cannot be sent, the detach never returns: the host still ends.
        let left = OSAllocatedUnfairLockBox(false)
        let leaving = Task { try await host.leave(); left.set(true) }
        // The host ends once its detach is abandoned (one more carrier bound after it closed): advance until leave returns.
        for _ in 0..<20 {
            await settle()
            if left.get() { break }
            await clock.advance(1_000)
        }
        try await leaving.value
        #expect(await host.state == .closed)
    }

    @Test func closeEndsTheHostWhenTheDetachNeverReturns() async throws {
        let clock = ManualClock(), carrier = Hanging(LoopCarrier())
        let host = try await SessionCellHost.open(try await options(clock, carrier))
        carrier.hangs.withLock { $0.detach = true }
        host.close()
        await settle()
        await clock.advance(1_000)
        await eventually("the host ends") { await host.state == .closed }
    }

    @Test func anAttachThatNeverReturnsFailsTheOpenWithinTheBound() async throws {
        let clock = ManualClock(), carrier = Hanging(LoopCarrier())
        carrier.hangs.withLock { $0.attach = true }
        let o = try await options(clock, carrier)
        let opening = Task { try await SessionCellHost.open(o) }
        await settle()
        await clock.advance(1_000)
        await clock.advance(1_000)
        do {
            _ = try await opening.value
            Issue.record("the open did not fail")
        } catch let e as CellHostError {
            #expect(e.code == .timeout)
        }
    }
}

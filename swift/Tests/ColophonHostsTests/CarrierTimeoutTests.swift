import Foundation
import os
import Testing
@testable import ColophonHosts
import ColophonSession

/// A cell host never waits on its carrier longer than `carrierTimeoutMs`: a send that does not return counts as unsent,
/// an attach that does not return fails the open, a detach that does not return is abandoned, and `leave()` always ends
/// the host within its bound.
@MainActor @Suite(.serialized, .timeLimit(.minutes(1))) struct CarrierTimeoutTests {
    /// Keep selected calls suspended through the deadline and release them at teardown.
    final class Hanging: CellCarrier {
        struct Hangs { var attach = false, send = false, detach = false }
        let inner: any CellCarrier
        let hangs = OSAllocatedUnfairLock(initialState: Hangs())
        let teardown = OneShot<Void>()
        let detaching = OneShot<Void>()
        init(_ loop: LoopCarrier) { inner = loop.view() }
        func attach(_ cell: any StreamCell) async throws {
            if hangs.withLock({ $0.attach }) {
                await teardown.wait()
                throw CancellationError()
            }
            try await inner.attach(cell)
        }
        func detach(_ cell: any StreamCell) async {
            if hangs.withLock({ $0.detach }) {
                detaching.resolve(())
                await teardown.wait()
            }
            await inner.detach(cell)
        }
        func sendSession(_ frame: String) async -> Bool {
            if hangs.withLock({ $0.send }) { await teardown.wait(); return false }
            return await inner.sendSession(frame)
        }
        func sendSession(_ frame: String, fence: SendFence) async -> Bool {
            if hangs.withLock({ $0.send }) { await teardown.wait(); return false }
            return await inner.sendSession(frame, fence: fence)
        }
        func onPass(_ listener: @escaping @Sendable () -> Void) async -> ListenerToken? { nil }
    }

    func options(_ clock: ManualClock, _ carrier: any CellCarrier) async throws -> CellHostOptions {
        let (first, _) = try await NowPlayingSessionTests.Pair.get()
        var o = CellHostOptions(source: try first.account(), carrier: carrier, namespace: listening, cell: nowPlaying, store: MemoryClaimStore())
        o.clock = clock
        o.carrierTimeoutMs = 1_000
        return o
    }

    @Test func aSendThatNeverReturnsCountsAsUnsentAndLeaveStillEndsTheHost() async throws {
        let clock = ManualClock(), carrier = Hanging(LoopCarrier())
        defer { carrier.teardown.resolve(()) }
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
        defer { carrier.teardown.resolve(()) }
        let host = try await SessionCellHost.open(try await options(clock, carrier))
        carrier.hangs.withLock { $0.detach = true }
        host.close()
        // The phase changes before detach. A refused leave waits for the actual end.
        await eventually("detach starts with its timer armed") { carrier.detaching.value != nil && clock.pending > 0 }
        #expect(await host.state == .closed)
        let ended = OneShot<Void>()
        Task { _ = try? await host.leave(); ended.resolve(()) }
        await clock.advance(1_000)
        await eventually("the host ends after one carrier timeout") { ended.value != nil }
    }

    @Test func anAttachThatNeverReturnsFailsTheOpenWithinTheBound() async throws {
        let clock = ManualClock(), carrier = Hanging(LoopCarrier())
        defer { carrier.teardown.resolve(()) }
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

    /// The loop carrier, with an attach or a pass registration that completes only when the test says, after the host
    /// has given up on it.
    final class Late: CellCarrier {
        let loop: LoopCarrier
        let inner: any CellCarrier
        let attachGate = OneShot<Void>(), passGate = OneShot<Void>()
        let delays = OSAllocatedUnfairLock(initialState: (attach: false, pass: false))
        let registered = OSAllocatedUnfairLock(initialState: 0)
        let attaches = OSAllocatedUnfairLock(initialState: 0)
        init(_ loop: LoopCarrier) { self.loop = loop; inner = loop.view() }
        func attach(_ cell: any StreamCell) async throws {
            if delays.withLock({ $0.attach }) { await attachGate.wait() }
            try await inner.attach(cell)
            attaches.withLock { $0 += 1 }
        }
        func detach(_ cell: any StreamCell) async { await inner.detach(cell) }
        func sendSession(_ frame: String) async -> Bool { await inner.sendSession(frame) }
        func sendSession(_ frame: String, fence: SendFence) async -> Bool { await inner.sendSession(frame, fence: fence) }
        func onPass(_ listener: @escaping @Sendable () -> Void) async -> ListenerToken? {
            if delays.withLock({ $0.pass }) { await passGate.wait() }
            registered.withLock { $0 += 1 }
            let registered = registered
            return ListenerToken { registered.withLock { $0 -= 1 } }
        }
    }
    @Test func anAttachThatCompletesAfterItsBoundIsUndone() async throws {
        let clock = ManualClock(), loop = LoopCarrier(), carrier = Late(loop)
        carrier.delays.withLock { $0.attach = true }
        let o = try await options(clock, carrier)
        let opening = Task { try await SessionCellHost.open(o) }
        await settle()
        await clock.advance(1_000); await clock.advance(1_000)
        await #expect(throws: CellHostError.self) { _ = try await opening.value }
        // The attach completes now, after the host ended: it is detached again.
        carrier.attachGate.resolve(())
        await eventually("the late attach happened") { carrier.attaches.withLock { $0 } == 1 }
        await settle()
        #expect(loop.cellCount == 0, "the late attach was undone")
    }

    @Test func aPassRegistrationThatCompletesAfterItsBoundIsDropped() async throws {
        let clock = ManualClock(), loop = LoopCarrier(), carrier = Late(loop)
        carrier.delays.withLock { $0.pass = true }
        let o = try await options(clock, carrier)
        let opening = Task { try await SessionCellHost.open(o) }
        await settle()
        await clock.advance(1_000); await clock.advance(1_000)
        let host = try await opening.value
        carrier.passGate.resolve(())
        await settle()
        #expect(carrier.registered.withLock { $0 } == 0, "the late registration was dropped")
        host.close()
    }

    /// A carrier that pauses between the fence check and the handoff, and records a handoff that happened after
    /// `abort()` returned.
    final class Racing: CellCarrier {
        let abortReturned = OSAllocatedUnfairLock(initialState: false)
        let lateHandoffs = OSAllocatedUnfairLock(initialState: 0)
        let handoffs = OSAllocatedUnfairLock(initialState: 0)
        func attach(_ cell: any StreamCell) async throws { cell.linkUp() }
        func detach(_ cell: any StreamCell) async {}
        func sendSession(_ frame: String) async -> Bool { true }
        func onPass(_ listener: @escaping @Sendable () -> Void) async -> ListenerToken? { nil }
        func sendSession(_ frame: String, fence: SendFence) async -> Bool {
            fence.ifOpen {
                usleep(200)
                if abortReturned.withLock({ $0 }) { lateHandoffs.withLock { $0 += 1 } }
                handoffs.withLock { $0 += 1 }
                return true
            } ?? false
        }
    }

    /// `abort()` racing sends, many times: after it returns, no frame is ever handed to the transport.
    @Test func noFrameIsHandedOnAfterAbortReturns() async throws {
        let (first, _) = try await NowPlayingSessionTests.Pair.get()
        let account = try first.account()
        var handed = 0
        for round in 0..<30 {
            let racing = Racing()
            var o = CellHostOptions(source: account, carrier: racing, namespace: listening, cell: nowPlaying, store: MemoryClaimStore())
            o.carrierTimeoutMs = 10_000
            let host = try await SessionCellHost.open(o)
            for i in 0..<8 { _ = host.submit("presence", json: json(["command": "presence", "payload": b64("{\"n\":\(i)}")])) }
            let delay = UInt32((round * 137) % 1_600)
            await Task.detached {
                usleep(delay)
                host.abort()
                racing.abortReturned.withLock { $0 = true }
            }.value
            try? await Task.sleep(for: .milliseconds(5))
            #expect(racing.lateHandoffs.withLock { $0 } == 0, "round \(round): a frame was handed on after abort() returned")
            handed += racing.handoffs.withLock { $0 }
        }
        #expect(handed > 0, "the races sent something before their aborts")
    }
}

import Foundation
import os
import Testing
@testable import ColophonHosts
@testable import ColophonListeningKit
@testable import ColophonSession

/// A holder whose session is locked (its engine closed: its cell host and stream can no longer call the core) while
/// the other member takes after the lapse, then unlocked and woken (`resumed()`, `retryNow()`): at most one member
/// may hold the cell once frames flow again, and the former holder is told to pause once.
///
/// With the default policy (the timing at which it was found through an app). The hosts' engine access recognised the
/// engine by its object identifier; the engine reopened on unlock was often allocated at the closed one's address, so
/// the former holder's cell host was handed the closed engine's handle, failed every call `locked`, and stayed silent
/// while believing it held: two holders. Each round failed about a third of the time; eight rounds by default (more with
/// `COLOPHON_LOCK_ROUNDS`).
@MainActor @Suite(.serialized, .timeLimit(.minutes(10))) struct NowPlayingLockedHolderTests {
    nonisolated static let rounds = Int(ProcessInfo.processInfo.environment["COLOPHON_LOCK_ROUNDS"] ?? "") ?? 8

    @Test(arguments: 0..<rounds)
    func aLockedHolderLearnsItLostTheCellAfterUnlock(_ round: Int) async throws {
        let (relay, a, b) = try await world()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-np-lock-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { a.close(); b.close(); relay.stop(); try? FileManager.default.removeItem(at: dir) }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        var options = NowPlayingOptions(label: "A")
        let npA = await NowPlayingSession.open(session: a.device.session, stream: a.stream, claimsDatabase: dir.appendingPathComponent("a.sqlite"), options: options)
        options.label = "B"
        let npB = await NowPlayingSession.open(session: b.device.session, stream: b.stream, claimsDatabase: dir.appendingPathComponent("b.sqlite"), options: options)
        defer { npA.close(); npB.close() }
        try await a.when("both available") { npA.state.availability == .available && npB.state.availability == .available }
        let pauses = OSAllocatedUnfairLockBox<[NowPlayingPauseReason]>([])
        let logA = Log<(at: Double, event: CellHostEvent)>(), logB = Log<(at: Double, event: CellHostEvent)>()
        _ = npA.hostForTests?.on { logA.append((nowMs(), $0)) }
        _ = npB.hostForTests?.on { logB.append((nowMs(), $0)) }
        let streamA = Log<(at: Double, event: String)>()
        _ = a.stream.on { e in if case .status(let st) = e { streamA.append((nowMs(), "\(st.kind)")) } }
        npA.onEvent = { if case .pause(let r) = $0 { pauses.set(pauses.get() + [r]) } }

        guard case .play = await npA.requestPlayback() else { Issue.record("A did not take"); return }
        try npA.update(episode: "ep-1", show: "show-1", positionMs: 10_000, playing: true)
        try await b.when("B follows A") { npB.state.holder?.id == a.id }

        // A locks: its engine closes, so its cell host and stream cannot reach the core.
        await a.device.session.lock()
        let outcome = await npB.requestPlayback()
        guard case .play = outcome else { Issue.record("round \(round): B: \(outcome)"); return }
        try await b.when("B holds") { npB.state.isHolder }

        // A unlocks and is woken, as an app does on entering the foreground.
        await a.device.session.unlock()
        let unlocked = nowMs()
        a.stream.retryNow()
        npA.resumed()
        let settled = await settleOneHolder(npA, npB, seconds: 30)
        let aState = npA.state, bState = npB.state
        print("NP_LOCK round \(round): settled=\(settled) after \(String(format: "%.0f", nowMs() - unlocked)) ms; "
              + "A isHolder=\(aState.isHolder) gated=\(aState.gated) holder=\(aState.holder?.id.prefix(6) ?? "-") pauses=\(pauses.get().count); "
              + "B isHolder=\(bState.isHolder) holder=\(bState.holder?.id.prefix(6) ?? "-"); "
              + "A cell holder=\(npA.hostForTests?.snapshot?.holder?.prefix(6) ?? "-") claim=\(npA.hostForTests?.snapshot?.claim.map { "\($0.term)/\($0.holder.prefix(6))" } ?? "-"); "
              + "B cell claim=\(npB.hostForTests?.snapshot?.claim.map { "\($0.term)/\($0.holder.prefix(6))" } ?? "-")")
        if !settled {
            func summary(_ log: Log<(at: Double, event: CellHostEvent)>, since: Double) -> String {
                var counts: [String: Int] = [:]
                for e in log.all where e.at >= since {
                    var k = shape(e.event)
                    if case .drop(let reason, _) = e.event { k += "(\(reason))" }
                    if case .error(let code, let during) = e.event { k += "(\(code)/\(during))" }
                    if case .sent(let kind, _) = e.event { k = "sent:" + kind }
                    if case .session(let name, _) = e.event { k = "event:" + name }
                    counts[k, default: 0] += 1
                }
                return counts.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
            }
            print("NP_LOCK_DIAG round \(round) A after unlock: \(summary(logA, since: unlocked))")
            print("NP_LOCK_DIAG round \(round) A during lock: \(summary(logA, since: 0))")
            print("NP_LOCK_DIAG round \(round) B after unlock: \(summary(logB, since: unlocked))")
            print("NP_LOCK_DIAG round \(round) A stream: \(streamA.all.map { "\(Int($0.at - unlocked)):\($0.event)" }.joined(separator: " ")) live=\(await a.stream.live) phaseA=\(a.device.session.phase) A host phase=\(await npA.hostForTests?.state.rawValue ?? "-")")
        }
        #expect(settled, "round \(round): exactly one member holds after unlock")
        #expect(!(npA.state.isHolder && npB.state.isHolder), "round \(round): two holders")
        // B, which took while A was locked, keeps the role; A is told to pause, once.
        #expect(npB.state.isHolder && !npA.state.isHolder, "round \(round): B holds")
        #expect(npA.state.holder?.id == b.id && npB.state.holder?.id == b.id)
        #expect(pauses.get().count == 1, "round \(round): A's pauses \(pauses.get())")
    }

    /// Waits until exactly one of the two holds and they agree on who, up to `seconds`.
    func settleOneHolder(_ a: NowPlayingSession, _ b: NowPlayingSession, seconds: Double) async -> Bool {
        let end = nowMs() + seconds * 1000
        while nowMs() < end {
            let one = a.state.isHolder != b.state.isHolder
            if one, a.state.holder?.id == b.state.holder?.id, a.state.holder != nil { return true }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return false
    }
}

/// The hosts' engine access across a lock: the engine its cached handle came from is held while it is the key, so a
/// closed engine cannot be freed and another engine allocated at its address mistaken for it; the handle after an
/// unlock is the reopened engine's. (Address reuse itself cannot be forced; the journey above shows it.)
@MainActor @Suite struct HostAccessCacheTests {
    @Test func theCachedEngineIsHeldWhileItIsTheKeyAndTheHandleAfterAnUnlockIsTheNewOne() async throws {
        let device = Device()
        defer { device.close() }
        await device.session.create()
        try #require(device.session.phase == .ready)
        let access = device.session.hostAccess
        weak var closed: ColophonEngine?
        do {
            let first = try await device.session.worker.requireEngine()
            closed = first
            _ = try await access.engine()
        }
        await device.session.lock()
        await device.session.unlock()
        try #require(device.session.phase == .ready)
        // The closed engine is still held by the access (it is the key), so nothing else can take its address.
        #expect(closed != nil, "the access no longer holds the engine its handle came from")
        let reopened = try await device.session.worker.requireEngine()
        #expect(reopened !== closed)
        let expected = try await reopened.run { $0 }
        let handle = try await access.engine()
        #expect(handle === expected, "the access handed out another engine's handle")
        _ = try handle.headSeq()
        // Once the reopened engine is the key, the closed one is released.
        #expect(closed == nil)
    }
}

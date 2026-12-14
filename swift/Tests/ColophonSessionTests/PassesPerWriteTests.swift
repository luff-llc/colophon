import Foundation
import Testing
@testable import ColophonSession

/// What one write costs in exchanges with a quiet home. An explicit `syncNow` is one pass, with or without a write. The
/// background loop spends two on a write: the pass that sends it, and the one its own change wakes for the home's answer;
/// never a third. Build 73 ran four or five per write.
@MainActor @Suite(.serialized) struct PassesPerWriteTests {
    private func settled() async throws -> (Device, SimHome) {
        let home = SimHome()
        let config = HomeConfiguration(endpoint: try #require(URL(string: home.base + "/")), request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }, transport: home)
        let device = Device(homes: [config], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        await device.session.drainSync()
        await device.session.flushExternalChanges()
        try #require(device.session.phase == .ready)
        // Whatever the creation still owes the home goes now, so the counts below are the write's alone.
        for _ in 0..<3 { _ = await device.session.syncNow() }
        return (device, home)
    }

    @Test func anExplicitSyncIsOnePassWithOrWithoutAWrite() async throws {
        let (device, _) = try await settled()
        let session = device.session
        var passes = 0
        session.onPass = { passes += 1 }
        defer { session.onPass = nil }

        try await session.perform(try .saveLink(id: "w", url: URL(string: "https://example.org/w")!, title: "W"), observed: session.observedRevision)
        #expect(await session.syncNow())
        #expect(passes == 1, "a write and an explicit sync: one pass")

        passes = 0
        #expect(await session.syncNow())
        #expect(passes == 1, "nothing to send or take: one pass")
        await session.lock()
    }

    /// Counts passes in a fixed window: the claim is that nothing more happens, so there is no event to wait for.
    @Test func theBackgroundLoopSpendsTwoPassesOnAWrite() async throws {
        let (device, _) = try await settled()
        let session = device.session
        session.startSync()
        try await Task.sleep(for: .milliseconds(500))
        var passes = 0
        session.onPass = { passes += 1 }
        defer { session.onPass = nil }

        try await session.perform(try .saveLink(id: "l", url: URL(string: "https://example.org/l")!, title: "L"), observed: session.observedRevision)
        try await Task.sleep(for: .seconds(2))
        #expect(passes == 2, "a write in the background: the pass that sends it and the one its change wakes, then quiet")
        session.stopSync()
        await session.drainSync()
        await session.lock()
    }
}

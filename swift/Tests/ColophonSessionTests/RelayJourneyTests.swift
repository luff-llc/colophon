import Foundation
import Testing
import ColophonKit
import ColophonSavedKit
import ColophonSession

/// Two devices of one person, each running `ColophonSession`, syncing through the REAL relay as their home
/// (`relay/server.js` on Bun with the Rust home module, started by `RelayHome`), which requires a call for everything
/// spec §13.4 and §14 say needs one. No simulated home anywhere in these tests. The same journey runs through the Rust
/// exports in `crates/colophon-ffi/tests/v05_relay_journey.rs`.
///
/// The journey: an owner creates an account with the home and provisions the slot (the relay is started for the new
/// account ID when the session asks the home for its request); a second device holding a copy of the history from
/// before its approval (as a shared folder would deliver it; under `policy.history: members` a device with nothing
/// can fetch only the head) asks, is approved, learns its approval through the home and syncs; both write and read
/// through `ColophonSavedKit`, with a required and an optional blob; a third device is approved then revoked, reads
/// nothing new and is refused; a pending key change proposed on the first device is shown on the second (which holds
/// a control key) and vetoed there. Under `members` and `public`, and with two or three homes at `headQuorum` 2.
@MainActor @Suite(.serialized) struct RelayJourneyTests {
    private static func base(_ n: Int) -> String { "https://home-\(n).test/v1/accounts/swift" }

    /// The homes, their session configurations, and the relays they start when the owner creates the account.
    private func homes(_ count: Int) -> ([RelayHome], [HomeConfiguration], PausingTransport) {
        let relays = (0..<count).map { RelayHome(base: Self.base($0)) }
        let transports = relays.map { PausingTransport(home: $0.transport()) }
        let configs = zip(relays, transports).map { relay, transport in
            HomeConfiguration(endpoint: URL(string: relay.base + "/")!, label: "Relay \(relay.base.prefix(14))", request: { account in
                try relay.start(account: account, peers: relays.filter { $0 !== relay })
                return try relay.memberRequest(account: account)
            }, transport: transport)
        }
        return (relays, configs, transports[0])
    }
    /// The same homes for a device that does not appoint them.
    private func joining(_ relays: [RelayHome], refusals: RelayHome.Refusals? = nil) -> [HomeConfiguration] {
        relays.map { HomeConfiguration(endpoint: URL(string: $0.base + "/")!, transport: $0.transport(refusals: refusals)) }
    }
    private func items(_ device: Device) async throws -> Int {
        try await SavedStore(session: device.session).load(ItemsQuery(limit: 50)).get().total
    }
    /// Sync until the session says nothing is wrong, at most `tries` times (a home records entries and forwards heads on
    /// its own schedule, every 50 ms here).
    private func settle(_ device: Device, tries: Int = 40) async -> Bool {
        for _ in 0..<tries {
            let ok = await device.session.syncNow()
            if ok, device.session.homeIssues.isEmpty, device.session.homeFaults.isEmpty { return true }
            try? await Task.sleep(for: .milliseconds(150))
        }
        return false
    }
    private func describe(_ device: Device) -> String {
        "phase \(device.session.phase) error \(device.session.lastError ?? "-") issues \(device.session.homeIssues) faults \(device.session.homeFaults.map { "\($0.fault.kind) \($0.fault.status.map(String.init) ?? "")" })"
    }

    /// A home that sends pushes takes this device's address for its own app, and says no for another app's.
    @Test func aDeviceRegistersForPushWithAHomeThatSendsToItsApp() async throws {
        let relay = RelayHome(base: Self.base(0))
        defer { relay.stop() }
        let home = HomeConfiguration(endpoint: URL(string: relay.base + "/")!, request: { account in
            try relay.start(account: account, push: "org.example.app")
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())
        let device = Device(homes: [home], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        #expect(await settle(device), "\(describe(device))")
        let token = Data(repeating: 0xab, count: 32)
        #expect(try await device.session.registerPush(token: token, topic: "org.example.app", development: true, reaches: "iPhone"))
        #expect(try await device.session.registerPush(token: token, topic: "org.example.app", development: true, reaches: "iPhone"), "again")
        #expect(try await !device.session.registerPush(token: token, topic: "org.example.other", development: true, reaches: "iPhone"))
        #expect(await device.session.waitingChanges().isEmpty)
    }

    /// A file leaves the device only when nothing uses it, a home has it and the grace period is over; used again, it is
    /// downloaded again.
    @Test func anUnusedFileLeavesTheDeviceOnceAHomeHasIt() async throws {
        let (relays, configs, transport) = homes(1)
        defer { transport.release.finish(); relays.forEach { $0.stop() } }
        let device = Device(homes: configs, createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        let content = Data((0..<90_000).map { UInt8(truncatingIfNeeded: $0 &* 7) })
        let blob = try await device.session.putBlob(content, namespace: "reading.saved", mediaType: "text/plain", reference: "a", required: true)
        #expect(await settle(device), "\(describe(device))")
        #expect(try await device.session.collectBlobGarbage(gracePeriod: 0) == BlobCollection(), "in use")
        _ = try await device.session.setBlobReference(blob, reference: "a", retain: false)
        #expect(await settle(device), "\(describe(device))")
        #expect(try await device.session.collectBlobGarbage().keptChunks == 2, "within the grace period")
        #expect(try await device.session.collectBlobGarbage(gracePeriod: -1).removedChunks == 2)
        #expect(!device.medium.snapshot().keys.contains { $0.hasPrefix("blobs/") })
        #expect(await settle(device), "\(describe(device))")
        #expect(!device.medium.snapshot().keys.contains { $0.hasPrefix("blobs/") }, "not fetched back while unused")
        _ = try await device.session.setBlobReference(blob, reference: "b", retain: true)
        #expect(await settle(device), "\(describe(device))")
        #expect(try await device.session.blobData(namespace: "reading.saved", digest: blob.digest) == content)
    }

    private func journey(history: HistoryAccess, homeCount: Int) async throws {
        let (relays, configs, transport) = homes(homeCount)
        defer { transport.release.finish(); relays.forEach { $0.stop() } }
        let phoneOwner = SoftwareKeys()
        let first = Device(homes: configs, createWithoutHome: false, additional: [AdditionalController(provider: phoneOwner, label: "Phone owner key")],
                           history: history, headQuorum: min(homeCount, 2))
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        #expect(first.session.homes.count == homeCount, "the homes are appointed at creation")
        try await first.session.perform(try .saveLink(id: "a", url: URL(string: "https://example.org/a")!, title: "A"), observed: first.session.observedRevision)
        let required = Data((0..<90_000).map { UInt8(truncatingIfNeeded: $0 &* 7) })
        let optional = Data((0..<20_000).map { UInt8(truncatingIfNeeded: $0 &* 13) })
        let a = try await first.session.putBlob(required, namespace: "reading.saved", mediaType: "text/plain", reference: "a", required: true)
        let b = try await first.session.putBlob(optional, namespace: "reading.saved", mediaType: "text/plain", reference: "b", required: false)
        #expect(await settle(first), "the first upload and the records reach the home: \(describe(first))")

        // The second device: a copy of the history from before its approval; it asks and is approved.
        let second = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }), owner: phoneOwner,
                            homes: joining(relays), createWithoutHome: false)
        await second.session.restore()
        second.session.stopSync()
        guard case .waitingForApproval = second.session.phase else { Issue.record("expected waiting, got \(describe(second))"); return }
        // The two devices pair by the six-digit code (§7.3) and the owner approves what that pairing confirmed.
        try await approveByCode(joining: second.session, approving: first.session)
        #expect(await settle(first), "\(describe(first))")
        _ = await second.session.syncNow()
        await second.session.refresh()
        #expect(second.session.phase == .ready, "the phone learnt its approval through the home: \(describe(second))")
        #expect(await settle(second), "\(describe(second))")
        #expect(try await items(second) == 1, "the second device reads what the first wrote")
        #expect(await second.session.blobAvailability(namespace: "reading.saved", digest: a.digest) == .available, "a required blob comes with the sync")
        #expect(try await second.session.blobData(namespace: "reading.saved", digest: a.digest) == required)
        guard case .missing = await second.session.blobAvailability(namespace: "reading.saved", digest: b.digest) else {
            Issue.record("an optional blob is not downloaded before it is asked for"); return
        }
        try await second.session.prefetchBlob(namespace: "reading.saved", digest: b.digest)
        #expect(try await second.session.blobData(namespace: "reading.saved", digest: b.digest) == optional)
        try await second.session.perform(try .saveLink(id: "b", url: URL(string: "https://example.org/b")!, title: "B"), observed: second.session.observedRevision)
        #expect(await settle(second), "\(describe(second))")
        #expect(await settle(first), "\(describe(first))")
        #expect(try await items(first) == 2, "the first device reads what the second wrote")

        // A third device is approved, then revoked: it reads nothing new and the home refuses it.
        let thirdRefusals = RelayHome.Refusals()
        let third = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                           homes: joining(relays, refusals: thirdRefusals), createWithoutHome: false)
        await third.session.restore()
        third.session.stopSync()
        // The owner scans the third device's request from its screen (the scan path, §9.1).
        try await approveByScan(joining: third.session, approving: first.session)
        #expect(await settle(first), "\(describe(first))")
        _ = await third.session.syncNow()
        await third.session.refresh()
        #expect(third.session.phase == .ready, "\(describe(third))")
        #expect(await settle(third), "\(describe(third))")
        #expect(try await items(third) == 2)
        // The owner is one update behind. Remove must keep what this member already published.
        try await third.session.perform(try .saveLink(id: "before-removal", url: URL(string: "https://example.org/kept")!, title: "Kept"), observed: third.session.observedRevision)
        try #require(await settle(third))
        try #require(try await items(first) == 2)
        let departing = try #require(third.session.memberID)
        try await first.session.revoke(memberID: departing, publish: true)
        #expect(try await items(first) == 3, "the departing member’s last published item survives removal")
        // Check before any ordinary owner exchange could publish a local-only removal.
        try #require(await settle(second))
        #expect(second.session.members.contains { $0.id == departing && $0.revokedAt != nil })
        #expect(try await items(second) == 3, "a reader that missed the update learns it after removal")
        try await first.session.perform(try .saveLink(id: "c", url: URL(string: "https://example.org/c")!, title: "C"), observed: first.session.observedRevision)
        #expect(await settle(first), "\(describe(first))")
        thirdRefusals.clear()
        _ = await third.session.syncNow()
        // Under `members` the home refuses its call with `refused:revoked` (the home holds the revocation, the device
        // cannot fetch it); under `public` it may fetch the revocation without a call, and then its own check refuses
        // with the same code and sends nothing. Any other refusal fails the test.
        let byHome = third.session.homeFaults.contains { $0.fault.kind == .unauthorized }
        let byItself = third.session.homeIssues.contains { $0.problem == .callRefused(code: "refused:revoked") }
        #expect(byHome || byItself, "the revoked device is refused: \(describe(third)) home said \(thirdRefusals.all)")
        if byHome {
            #expect(!thirdRefusals.all.isEmpty && thirdRefusals.all.allSatisfy { $0 == "refused:revoked" },
                    "the home refuses it as revoked: \(thirdRefusals.all)")
        }
        if history == .members { #expect(byHome, "the home refuses the revoked device: \(describe(third))") }
        #expect(third.session.homeIssues.allSatisfy { if case .callRefused(let code) = $0.problem { code == "refused:revoked" } else { true } },
                "\(describe(third))")
        await third.session.refresh()
        // A device that holds its own revocation is `denied` and serves no query (`notReady`); one the home refused
        // before it could fetch the revocation still reads only what it had.
        if byItself { #expect(third.session.phase == .denied, "\(describe(third))") }
        if third.session.phase == .denied {
            await #expect(throws: SessionError.notReady) { try await items(third) }
        } else {
            #expect(try await items(third) <= 3, "the revoked device reads nothing new: \(describe(third))")
        }

        // A pending key change proposed on the first device is shown on the second and vetoed there.
        // A policy change (a longer recovery delay): a transition with a veto window, signed by the first device's owner.
        let change = "{\"policy\":{\"recoveryDelay\":7200}}"
        let digest = try await first.session.proposeTransition(change)
        #expect(await settle(first), "\(describe(first))")
        #expect(await settle(second), "\(describe(second))")
        let shown = try #require(second.session.notices.pending.first { $0.digest == digest }, "the second device shows the pending change")
        #expect(shown.vetoable, "the phone's owner key may veto it")
        try await second.session.veto(digest)
        let veto = try #require(second.session.duties.submissions.first { $0.kind == .veto })
        #expect(veto.object != digest)
        #expect(second.medium.snapshot()["vetoes/\(veto.object).json"] != nil)
        #expect(veto.finished && veto.homes == homeCount && veto.receipted > 0)
        #expect(veto.complete || second.session.notices.pending.contains { $0.digest == digest } == false)
        #expect(await settle(second), "\(describe(second))")
        var gone = false
        for _ in 0..<60 where !gone {
            _ = await first.session.syncNow()
            gone = !first.session.notices.pending.contains { $0.digest == digest }
            if !gone { try? await Task.sleep(for: .milliseconds(150)) }
        }
        #expect(gone, "the home recorded the veto and the first device no longer shows the change: \(describe(first))")
        if history == .members && homeCount == 1 {
            // This device becomes a reader. Its last edit must reach the other device
            // only after the owner agrees to the final exchange.
            let member = try #require(first.session.memberID)
            let args = Data(#"{"keys":["\#(member)"],"nonce":"reader","scope":{"reading.saved":"read"}}"#.utf8)
            // Lock while the owner's first request is in flight. Its answer belongs to
            // the discarded owner even if the person has already unlocked again.
            await transport.arm()
            let interrupted = Task {
                try await first.session.performAct("app.add", arguments: args) { _ in true }
            }
            var held = transport.started.makeAsyncIterator()
            try #require(await held.next() != nil)
            await first.session.lock()
            #expect(first.session.phase == .locked)
            await first.session.unlock()
            let sent = await transport.sent
            transport.release.finish()
            await #expect(throws: SessionError.staleRevision) { try await interrupted.value }
            #expect(await transport.sent == sent + 1, "only the already requested head may finish")

            try await first.session.perform(try .saveLink(id: "last", url: URL(string: "https://example.org/last")!, title: "Last"), observed: first.session.observedRevision)
            let priorError = first.session.lastError
            await #expect(throws: SessionError.finalSyncDeclined) {
                try await first.session.performAct("app.add", arguments: args) { _ in false }
            }
            #expect(first.session.lastError == priorError)
            try #require(await settle(second))
            #expect(try await items(second) == 4)
            try await first.session.performAct("app.add", arguments: args) { preview in
                let plan = try JSONSerialization.jsonObject(with: preview) as? [String: Any]
                let losses = try #require(plan?["endsWriting"] as? [[String: String]])
                return losses.contains { $0["member"] == member && $0["namespace"] == "reading.saved" && $0["level"] == "write" }
            }
            try #require(await settle(second))
            #expect(try await items(second) == 5)
            #expect(try await items(first) == 5)
        }
        for device in [first, second, third] { device.session.stopSync() }
        if homeCount > 1 {
            // A public head requested during the survivor's pass still belongs to its peer.
            await first.session.drainSync()
            let last = first.session.lastSynced
            if homeCount == 3 {
                try await second.session.perform(try .saveLink(id: "survivor", url: URL(string: "https://example.org/survivor")!, title: "Survivor"),
                                                  observed: second.session.observedRevision)
                try #require(await settle(second), "\(describe(second))")
            }
            let before = try await items(first)
            relays[0].stop()
            #expect(await first.session.syncNow() == false)
            #expect(first.session.lastSynced == last)
            if homeCount == 3 {
                #expect(try await items(first) == before + 1, "two responding homes still deliver the new item: \(describe(first))")
                #expect(!first.session.homeFaults.contains { $0.fault.status == 0 })
            }
            #expect(first.session.homeIssues.map(\.home) == [relays[0].id], "\(describe(first))")
        }
    }

    @Test(.timeLimit(.minutes(2))) func twoDevicesAndARealHomeWithTheHistoryForMembers() async throws {
        try await journey(history: .members, homeCount: 1)
    }
    @Test func twoDevicesAndARealHomeWithAPublicHistory() async throws {
        try await journey(history: .everyone, homeCount: 1)
    }
    @Test(arguments: [2, 3]) func twoDevicesAndRealHomesAtQuorumTwo(homeCount: Int) async throws {
        try await journey(history: .members, homeCount: homeCount)
    }
}

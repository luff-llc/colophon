import Foundation
import Testing
import ColophonKeys
import ColophonKit
@testable import ColophonSession

@MainActor struct MemberReadinessTests {
    @Test(arguments: [[], ["notes"]], [[], ["reading.saved"]])
    func expiryIsCheckedWithoutAnyGrantedLibraryNamespace(namespaces: [String], library: [String]) async throws {
        let clock = ReadinessClock()
        let first = Device(namespaces: ["notes"], libraryNamespaces: ["notes", "reading.saved"], clock: { clock.now })
        await first.session.create()
        try #require(first.session.phase == .ready)
        let services = [ServiceTerms(audience: "urn:test", purposes: ["read"])]
        let second = Device(medium: first.medium, namespaces: namespaces, services: services, libraryNamespaces: library, clock: { clock.now })
        await second.session.restore()
        let expiry = Date(timeIntervalSince1970: floor(clock.now.timeIntervalSince1970) + 3600)
        let scanned = try await first.session.scanRequest(try await second.session.exportRequest())
        try await first.session.approve(scanned.request, pairing: scanned.pairing,
                                        services: ServiceGrant(services: services, expires: ISO8601DateFormatter().string(from: expiry)),
                                        grant: RecordGrantOptions(namespaces: scanned.request.namespaces, access: nil, expires: nil, writeBudget: nil))
        clock.advance(by: expiry.timeIntervalSince(clock.now))
        await second.session.refresh()
        #expect(second.session.phase == .ready, "\(second.session.phase)") // Inclusive expiry bound, like the core.
        clock.advance(by: 0.001)
        await second.session.refresh()
        #expect(second.session.phase == .denied, "\(second.session.phase)")
        #expect(second.session.namespaceRevisions.isEmpty)
    }

    /// Nobody acts when access runs out: the owner's device makes the new key itself, once (after a clean sync).
    @Test func accessThatRanOutLeavesAKeyTheOwnersDeviceMakesOnce() async throws {
        let clock = ReadinessClock()
        let owner = Device(namespaces: ["notes"], clock: { clock.now })
        await owner.session.create()
        try #require(owner.session.phase == .ready)
        let guest = Device(medium: owner.medium, namespaces: ["notes"], clock: { clock.now })
        await guest.session.restore()
        let expiry = Date(timeIntervalSince1970: floor(clock.now.timeIntervalSince1970) + 3600)
        let scanned = try await owner.session.scanRequest(try await guest.session.exportRequest())
        try await owner.session.approve(scanned.request, pairing: scanned.pairing,
                                        grant: RecordGrantOptions(namespaces: nil, access: nil, expires: ISO8601DateFormatter().string(from: expiry), writeBudget: nil))
        let entries = { try owner.medium.listing().filter { $0.path.hasPrefix("authority/") }.count }
        let before = try entries()
        #expect(try await owner.session.worker.keepUp() == false)
        #expect(try entries() == before, "nothing is owed while the access lasts")
        clock.advance(by: 3700)
        await owner.session.refresh()
        #expect(try await owner.session.worker.keepUp())
        #expect(try entries() == before + 1)
        #expect(try await owner.session.worker.keepUp() == false)
        // The worker wrote behind the session's back: the session may see the folder change and be refreshing just now.
        for _ in 0..<500 where owner.session.phase != .ready { try await Task.sleep(for: .milliseconds(10)) }
        #expect(owner.session.phase == .ready, "\(owner.session.phase)")
    }

    /// On a locked device the owner's key signs nothing: what the library owes waits, the sync stands, and the first one
    /// after the device is unlocked makes it.
    @Test func whatTheLibraryOwesWaitsWhileTheOwnerKeyIsLocked() async throws {
        let clock = ReadinessClock()
        let relay = SimHome(base: "https://home.example/v1/accounts/locked-owner")
        let key = LockableKeys()
        relay.now = { Int64(clock.now.timeIntervalSince1970 * 1000) }
        let home = HomeConfiguration(endpoint: try #require(URL(string: relay.base + "/")), request: { account in
            relay.setAccount(account)
            return try relay.memberRequest(account: account, createdMs: Int64(clock.now.timeIntervalSince1970 * 1000) - 5_000)
        }, transport: relay)
        let owner = Device(homes: [home], createWithoutHome: false, namespaces: ["notes"], ownerKey: key, clock: { clock.now })
        await owner.session.create()
        owner.session.stopSync()
        try #require(owner.session.phase == .ready, "\(owner.session.phase)")
        let guest = Device(medium: owner.medium, namespaces: ["notes"], clock: { clock.now })
        await guest.session.restore()
        let expiry = Date(timeIntervalSince1970: floor(clock.now.timeIntervalSince1970) + 3600)
        let scanned = try await owner.session.scanRequest(try await guest.session.exportRequest())
        try await owner.session.approve(scanned.request, pairing: scanned.pairing,
                                        grant: RecordGrantOptions(namespaces: nil, access: nil, expires: ISO8601DateFormatter().string(from: expiry), writeBudget: nil))
        try #require(await owner.session.syncNow(), "\(owner.session.homeIssues) \(owner.session.homeFaults)")
        let entries = { try owner.medium.listing().filter { $0.path.hasPrefix("authority/") }.count }
        let before = try entries()
        clock.advance(by: 3700)
        await owner.session.refresh()
        key.locked = true
        #expect(await owner.session.syncNow(), "\(owner.session.homeIssues) \(owner.session.homeFaults)")
        #expect(owner.session.hasUsableContent)
        #expect(try entries() == before)
        key.locked = false
        _ = await owner.session.syncNow()
        #expect(try entries() == before + 1)
    }

    @Test func provisionalAndRevokedMembersAreDeniedAndMissingEpochKeysStayUnavailable() async throws {
        let device = Device(namespaces: ["notes"])
        await device.session.create()
        let member = try #require(device.session.members.first { $0.id == device.session.memberID })
        let grant = try #require(member.grant)
        let emptyGrant = AccountGrant(namespaces: [], declaredWritable: [], limited: false, readable: [], writable: [], proposalOnly: [],
                                      expires: grant.expires, writeBudget: grant.writeBudget, import: grant.import)
        func changed(provisional: Bool, revokedAt: UInt64?) -> AccountMember {
            AccountMember(id: member.id, label: member.label, kind: member.kind, kindRaw: member.kindRaw, grant: emptyGrant,
                          since: member.since, revokedAt: revokedAt, writes: member.writes, expiresMs: member.expiresMs,
                          provisional: provisional, home: member.home, session: member.session, grantedBy: member.grantedBy, lastMs: member.lastMs)
        }
        for namespaces in [[], ["notes"]] {
            for denied in [changed(provisional: true, revokedAt: nil), changed(provisional: false, revokedAt: 1)] {
                var calls = 0
                let result = await memberReadiness(denied, nowMs: 0, namespaces: namespaces) { _ in calls += 1; return nil }
                #expect(result.phase == .denied)
                #expect(result.readable.isEmpty)
                #expect(calls == 0)
            }
        }
        for reason in [AccountDenialReason.unavailable, .notReadable] {
            var checked: [String] = []
            let result = await memberReadiness(member, nowMs: 0, namespaces: ["notes"]) { namespace in
                checked.append(namespace)
                return AccountDenial(reason: reason, reasonRaw: nil, detail: "epoch key not held")
            }
            #expect(checked == ["notes"])
            #expect(result.phase == .unavailable(reason: "epoch key not held"))
            #expect(result.readable.isEmpty)
        }
    }

    @Test(arguments: [[], ["notes"]])
    func aMissingMemberIsDeniedWithoutAskingAboutAnyNamespace(namespaces: [String]) async {
        var calls = 0
        let result = await memberReadiness(nil, nowMs: 0, namespaces: namespaces) { _ in calls += 1; return nil }
        #expect(result.phase == .denied)
        #expect(result.readable.isEmpty)
        #expect(calls == 0)
    }

    @Test func anUnknownDenialReasonOrARefusedGrantedNamespaceIsDenied() async throws {
        let device = Device(namespaces: ["notes"])
        await device.session.create()
        let member = try #require(device.session.members.first { $0.id == device.session.memberID })
        let granted: [String] = member.grant?.namespaces ?? []
        #expect(granted.contains("notes"))
        let refusals = [AccountDenial(reason: .unknown, reasonRaw: "somethingNew", detail: "a reason from a newer core"),
                        AccountDenial(reason: .notGranted, reasonRaw: nil, detail: "The grant does not include this access")]
        for denial in refusals {
            let result = await memberReadiness(member, nowMs: 0, namespaces: ["notes"]) { _ in denial }
            #expect(result.phase == .denied)
            #expect(result.readable.isEmpty)
        }
    }

    @Test func aSectionTakenAwayIsSkippedWhileAnotherIsOpen() async throws {
        let device = Device(namespaces: ["notes"])
        await device.session.create()
        let held = try #require(device.session.members.first { $0.id == device.session.memberID })
        for readable in [["tasks"], []] as [[String]] {
            let grant = AccountGrant(namespaces: ["notes", "tasks"], declaredWritable: [], limited: true, readable: readable, writable: [],
                                     proposalOnly: [], expires: nil, writeBudget: nil, import: false)
            let member = AccountMember(id: held.id, label: held.label, kind: held.kind, kindRaw: held.kindRaw, grant: grant, since: held.since,
                                       revokedAt: nil, writes: held.writes, expiresMs: nil, provisional: false, home: false,
                                       session: held.session, grantedBy: held.grantedBy, lastMs: nil)
            let result = await memberReadiness(member, nowMs: 0, namespaces: ["notes", "tasks"]) {
                readable.contains($0) ? nil : AccountDenial(reason: .notGranted, reasonRaw: nil, detail: "taken away")
            }
            #expect(result.phase == (readable.isEmpty ? .denied : .ready))
            #expect(result.readable == readable)
        }
    }

    @Test func aRealMemberEngineWithoutUnlockedEpochKeysIsUnavailable() async throws {
        let device = Device(namespaces: ["notes"])
        await device.session.create()
        let account = try #require(device.session.libraryID)
        let key = try device.secrets.key(for: account)
        let engine = try await ColophonEngine.open(source: MediumSource(device.medium),
            listing: try device.medium.listing().map { ListedPath(path: $0.path, version: $0.version) },
            identity: AccountIdentity(kind: .member, id: try #require(device.session.memberID)),
            account: account, namespaces: ["notes"], deviceKey: key, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        do {
            let member = try #require(try await engine.run { try $0.me().member })
            let denial = try #require(try await engine.run { try $0.access(namespace: "notes") })
            #expect(denial.reason == .notReadable)
            let result = await memberReadiness(member, nowMs: Int64(Date().timeIntervalSince1970 * 1000), namespaces: ["notes"]) { _ in denial }
            if case .unavailable = result.phase {} else { Issue.record("expected unavailable, got \(result.phase)") }
            #expect(result.readable.isEmpty)
            await engine.lock()
        } catch {
            await engine.lock()
            throw error
        }
    }

}

/// An owner key as the system gives it: its ID is known, and it is refused while the device is locked.
private final class LockableKeys: AsyncKeyProvider, @unchecked Sendable {
    private let base = SoftwareKeys()
    private let lock = NSLock()
    private var isLocked = false
    var locked: Bool { get { lock.withLock { isLocked } } set { lock.withLock { isLocked = newValue } } }
    private func check() throws { if locked { throw KeyProviderError.presenceFailed } }
    func publicKeys() async throws -> KeyPublicPoints { try await base.publicKeys() }
    func sign(body: Data) async throws -> Data { try check(); return try base.sign(body: body) }
    func sharedSecret(peer: Data) async throws -> SecretBytes { try check(); return try await base.sharedSecret(peer: peer) }
}

/// A fixed clock keeps the inclusive expiry boundary independent of test execution time.
private final class ReadinessClock: @unchecked Sendable {
    private let lock = NSLock()
    private var value = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.withLock { value } }
    func advance(by seconds: TimeInterval) { lock.withLock { value = value.addingTimeInterval(seconds) } }
}

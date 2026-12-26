import ColophonKeys
import Foundation
import Testing
@testable import ColophonSession

/// A library never lets a removed key in again, so a device that was removed comes back with a new one.
@MainActor struct ComeBackTests {
    private func keychain() -> DeviceKeychain {
        DeviceKeychain(accessGroup: "test.come-back", backend: .software, items: MemoryKeychainItems())
    }

    /// The earlier key still opens what the device kept of its earlier libraries, and nothing else uses it.
    @Test func aNewKeyKeepsTheEarlierOneForEarlierRecords() async throws {
        let keychain = keychain()
        let removed = try await KeyCustody.keyID(of: keychain.keys)
        // A library from before notes said which key let the device in, and the one that removed it.
        try keychain.setAccount(DeviceAccount(account: "older", home: nil, homeLabel: ""))
        var left = DeviceAccount(account: "left", home: nil, homeLabel: "")
        left.memberID = removed
        try keychain.setAccount(left)
        await #expect(throws: SessionError.destinationChanged) { try await keychain.replaceMemberKey(removed) }
        #expect(try await KeyCustody.keyID(of: keychain.keys) == removed, "a library in use keeps its key")

        try keychain.deselect("left")
        try await keychain.replaceMemberKey(removed)
        let new = try await KeyCustody.keyID(of: keychain.keys)
        #expect(new != removed)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "left")) == removed)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "older")) == removed)
        var joined = DeviceAccount(account: "joined", home: nil, homeLabel: "")
        joined.memberID = new
        try keychain.setAccount(joined)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "joined")) == new)
        // Another app here that shows the same removal changes nothing more.
        try await keychain.replaceMemberKey(removed)
        #expect(try await KeyCustody.keyID(of: keychain.keys) == new)

        try keychain.forget()
        try keychain.setAccount(left)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "left")) != removed, "forgetting this device forgets the earlier key too")
    }

    /// Leaving is this device's own choice: the library still lists it, so it opens again with nobody's yes.
    @Test func aDeviceThatLeftComesBackAsItIs() async throws {
        let world = try await JoinCheckTests.World()
        let app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        let home = try #require(URL(string: world.home.base))
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: home, homeLabel: "Home")
        else { Issue.record("expected to wait"); return }
        let owner = try #require(world.owner.session)
        let scanned = try await owner.scanRequest(request.request)
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        #expect(await owner.syncNow())
        guard case .opened(let first) = try await ColophonDevice.open(app) else { Issue.record("expected to open"); return }
        let member = try #require(first.memberID)
        first.stopSync()
        await first.lock()

        try app.keychain.deselect(world.library)
        #expect(try await KeyCustody.keyID(of: app.keychain.keys) == member)
        // Its records were set aside when it left, so it takes them from the home again.
        var again = app
        let folder = world.fixture.root.appendingPathComponent("Again")
        again.records = .folder(folder.appendingPathComponent("records"))
        again.privateContainer = folder.appendingPathComponent("private")
        guard case .opened(let second) = try await ColophonDevice.join(again, account: world.library, home: home, homeLabel: "Home")
        else { Issue.record("expected to open without a new approval"); return }
        #expect(second.memberID == member)
        #expect(owner.members.contains { $0.id == member && $0.revokedAt == nil })
        second.stopSync()
        await second.lock()
        await world.lock()
    }

    /// The home says the device was removed, the person leaves, and the library lets the device in again.
    @Test func aDeviceRemovedElsewhereIsLetInAgain() async throws {
        let world = try await JoinCheckTests.World()
        var app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        let door = MembersOnly(world.place, keys: app.keychain.keys)
        app.homeTransport = door
        let home = try #require(URL(string: world.home.base))
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: home, homeLabel: "Home")
        else { Issue.record("expected to wait"); return }
        let owner = try #require(world.owner.session)
        let scanned = try await owner.scanRequest(request.request)
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        #expect(await owner.syncNow())
        let flow = world.fixture.flow(app, named: "Fresh")
        await flow.start()
        let session = try #require(flow.session, "\(flow.state)")
        #expect(session.libraryID == world.library)
        _ = await session.syncNow()
        #expect(!session.removedAtHome)
        let removed = try #require(session.memberID)

        try await owner.revoke(memberID: removed, publish: true)
        door.remove(removed)
        _ = await session.syncNow()
        #expect(session.removedAtHome, "\(session.homeIssues) \(session.homeFaults)")
        #expect(session.hasUsableContent, "what is here stays readable")
        await flow.leave()
        #expect(flow.state == .open(.created), "\(String(describing: flow.notice))")
        let member = try #require(flow.session?.memberID)
        #expect(member != removed)
        #expect(try await KeyCustody.keyID(of: try app.keychain.keys(of: world.library)) == removed)

        await flow.askAnotherDevice()
        let code = try #require(flow.anotherDevice?.code)
        async let asked = world.owner.letIn(shortCode: code)
        await flow.watchAnotherDevice(every: .milliseconds(20))
        let asking = try #require(await asked, "\(String(describing: world.owner.letInProblem))")
        #expect(asking.id == member)
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        await flow.joiningCheckMatches(try JoinCheckTests.waiting(flow))
        // It made nothing of its own meanwhile, so the library opens without a question.
        #expect(flow.session?.libraryID == world.library && flow.session?.memberID == member, "\(flow.state)")
        #expect(owner.members.contains { $0.id == member && $0.revokedAt == nil })
        #expect(owner.members.contains { $0.id == removed && $0.revokedAt != nil })
        await flow.session?.lock()
        await world.lock()
    }
}

/// One device's way to a home that serves the history and the records to members only, as a real one does under
/// `policy.history: members`: once `removed` names the device's key, that key hears `refused:revoked` and never sees why.
final class MembersOnly: HomeTransport, @unchecked Sendable {
    private let home: any HomeTransport
    private let keys: any AsyncKeyProvider
    private let lock = NSLock()
    private var gone: Set<String> = []

    init(_ home: any HomeTransport, keys: any AsyncKeyProvider) { self.home = home; self.keys = keys }

    func remove(_ member: String) { lock.withLock { _ = gone.insert(member) } }

    func send(_ request: HttpRequest) async throws -> HttpAnswer {
        if ["/authority", "/records", "/changes"].contains(where: request.url.contains) {
            let call = request.headers.first { $0.name.lowercased() == "authorization" }?.value
            var caller = SimHome.caller(call).map { String($0.dropFirst("member:".count)) }
            if caller == nil { caller = try await KeyCustody.keyID(of: keys) }
            if let caller, lock.withLock({ gone.contains(caller) }) {
                // A request without a call is asked for one first, as every home does.
                if call == nil { return HttpAnswer(status: 401, headers: [Header(name: "WWW-Authenticate", value: "Colophon")], body: Data()) }
                let body = try JSONSerialization.data(withJSONObject: ["result": "refused:revoked"])
                return HttpAnswer(status: 403, headers: [], body: body)
            }
        }
        return try await home.send(request)
    }
}

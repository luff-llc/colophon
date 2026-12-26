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
        let app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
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
        #expect(flow.journey?.pair.kept == world.library, "\(flow.state)")
        #expect(owner.members.contains { $0.id == member && $0.revokedAt == nil })
        #expect(owner.members.contains { $0.id == removed && $0.revokedAt != nil })
        await flow.session?.lock()
        await world.lock()
    }
}

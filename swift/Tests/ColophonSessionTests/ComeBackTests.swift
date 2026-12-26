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
        try await keychain.finishReplacingKey()
        #expect(try await KeyCustody.keyID(of: keychain.keys) == removed, "nothing removed it")

        // The app stops right after the device left: whichever app starts next makes the new key.
        try keychain.deselect("left", removed: removed)
        #expect(try await KeyCustody.keyID(of: keychain.keys) == removed)
        try await keychain.finishReplacingKey()
        let new = try await KeyCustody.keyID(of: keychain.keys)
        #expect(new != removed)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "left")) == removed)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "older")) == removed)
        var joined = DeviceAccount(account: "joined", home: nil, homeLabel: "")
        joined.memberID = new
        try keychain.setAccount(joined)
        #expect(try await KeyCustody.keyID(of: try keychain.keys(of: "joined")) == new)
        #expect(try keychain.earlierMembers() == [removed])
        // Another app here that starts now changes nothing more.
        try await keychain.finishReplacingKey()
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

    /// A device that was let in, and then removed on another one: its home says so.
    private func removedDevice() async throws -> (world: JoinCheckTests.World, app: DeviceApp, flow: DeviceLibraryFlow, removed: String) {
        let world = try await JoinCheckTests.World()
        var app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        let door = MembersOnly(world.place, keys: app.keychain.keys)
        app.homeTransport = door
        let home = try #require(URL(string: world.home.base))
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: home, homeLabel: "Home")
        else { throw SessionError.notReady }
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
        return (world, app, flow, removed)
    }

    /// The home says the device was removed, the person leaves, and the library lets the device in again.
    @Test func aDeviceRemovedElsewhereIsLetInAgain() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let owner = try #require(world.owner.session)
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

    /// One call from the open library, once its home says that this device was removed.
    @Test func aRemovedDeviceAsksFromTheOpenLibrary() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let owner = try #require(world.owner.session)
        await flow.askToBeLetInAgain(withPasskey: false)
        let waiting = try JoinCheckTests.waiting(flow)
        #expect(!waiting.comparesCheck, "it asks at the address it already used")
        let new = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(new != removed)
        #expect(try await KeyCustody.keyID(of: try app.keychain.keys(of: world.library)) == new)
        let scanned = try await owner.scanRequest(try #require(DeviceLibraryFlow.requestEnvelope(waiting.code)))
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        #expect(await owner.syncNow())
        await flow.checkAgain()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.notice))")
        #expect(session.libraryID == world.library && session.memberID == new)
        #expect(await session.syncNow())
        #expect(!session.removedAtHome)
        #expect(owner.members.contains { $0.id == new && $0.revokedAt == nil })
        #expect(owner.members.contains { $0.id == removed && $0.revokedAt != nil })
        await session.lock()
        await world.lock()
    }

    /// A device that wasn't removed has nothing to ask.
    @Test func aDeviceInItsLibraryKeepsItsKey() async throws {
        let world = try await JoinCheckTests.World()
        let key = try await KeyCustody.keyID(of: world.joinerApp.keychain.keys)
        await world.joiner.askToBeLetInAgain(withPasskey: false)
        #expect(world.joiner.session?.libraryID == world.own && world.joiner.notice?.kind == .couldNotFinish)
        #expect(try await KeyCustody.keyID(of: world.joinerApp.keychain.keys) == key)
        await world.lock()
    }

    /// Lets in the device that `flow` shows waiting: the other device reads the pasted code, so the check is compared.
    private func letIn(_ flow: DeviceLibraryFlow, _ world: JoinCheckTests.World) async throws {
        let waiting = try JoinCheckTests.waiting(flow)
        let asking = try #require(await world.owner.read(code: waiting.code, from: .relayed), "\(String(describing: world.owner.letInProblem))")
        #expect(waiting.check != nil && asking.check == waiting.check, "both devices show the same check")
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(await world.owner.session?.syncNow() == true)
        await flow.checkAgain()
    }

    /// Where the app was stopped while it asked.
    enum Stop: CaseIterable { case afterTheMove, afterTheNote, afterTheKey }

    /// Stopped at any step, also with the home away at the next start, the device goes on asking the same library with a new key.
    @Test(arguments: Stop.allCases) func anInterruptedAskGoesOn(stop: Stop) async throws {
        let (world, app, flow, removed) = try await removedDevice()
        await flow.session?.lock()
        let keychain = app.keychain
        let library = world.library
        try keychain.updateAccount(library) { $0.leftWith = removed }
        try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: Date()) {
            if stop != .afterTheMove { try keychain.goOnAsking(library, removed: removed, knownHead: nil) }
        }
        if stop == .afterTheKey { try await keychain.finishReplacingKey() }

        world.place.offline = true
        let away = world.fixture.flow(app, named: "Fresh")
        await away.start()
        #expect(away.session == nil, "no other library is made meanwhile: \(away.state)")
        #expect(try keychain.account()?.account == library)
        world.place.offline = false

        let again = world.fixture.flow(app, named: "Fresh")
        await again.start()
        let new = try await KeyCustody.keyID(of: keychain.keys)
        #expect(new != removed)
        try await letIn(again, world)
        #expect(again.session?.libraryID == library && again.session?.memberID == new, "\(again.state)")
        await again.session?.lock()
        await world.lock()
    }

    /// The home doesn't answer when it is asked once more: nothing is moved and the key stays.
    @Test func aHomeThatDoesNotAnswerChangesNothing() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        world.place.offline = true
        await flow.askToBeLetInAgain(withPasskey: false)
        #expect(flow.session?.libraryID == world.library && flow.notice?.kind == .couldNotFinish, "\(flow.state)")
        #expect(try await KeyCustody.keyID(of: app.keychain.keys) == removed)
        #expect(try app.keychain.account()?.memberID == removed)
        await flow.session?.lock()
        await world.lock()
    }

    /// What the device wrote after it was removed never reaches the library, stays in the records set aside, and doesn't
    /// hold up what it writes with its new key.
    @Test func aChangeMadeAfterTheRemovalStaysHere() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let old = try #require(flow.session)
        let sent = world.home.holds(prefix: "ops/\(removed)/")
        _ = try await old.perform(try .saveLink(url: try #require(URL(string: "https://example.org/late")), title: "Late"),
                                  observed: old.observedRevision)
        await flow.askToBeLetInAgain(withPasskey: false)
        try await letIn(flow, world)
        let session = try #require(flow.session, "\(flow.state)")
        let new = try #require(session.memberID)
        _ = try await session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/after")), title: "After"),
                                      observed: session.observedRevision)
        #expect(await session.syncNow())
        #expect(!world.home.holds(prefix: "ops/\(new)/").isEmpty)
        #expect(world.home.holds(prefix: "ops/\(removed)/") == sent)
        #expect(try world.fixture.archive(for: "Fresh").listing().contains { $0.path.hasPrefix("ops/\(removed)/") })
        #expect(try app.keychain.earlierMembers() == [removed])
        await session.lock()
        await world.lock()
    }

    /// The device left first and was removed after that. Nothing told it, so it asks with its old key, hears that the home
    /// doesn't know that key, and goes on with a new one. The library it opened meanwhile still opens.
    @Test(arguments: [true, false]) func aDeviceRemovedAfterItLeftAsksWithANewKey(membersOnly: Bool) async throws {
        let world = try await JoinCheckTests.World()
        var app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        let door = MembersOnly(world.place, keys: app.keychain.keys)
        app.homeTransport = door
        let home = try #require(URL(string: world.home.base))
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: home, homeLabel: "Home")
        else { throw SessionError.notReady }
        let owner = try #require(world.owner.session)
        let scanned = try await owner.scanRequest(request.request)
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        #expect(await owner.syncNow())
        let flow = world.fixture.flow(app, named: "Fresh")
        await flow.start()
        let removed = try #require(flow.session?.memberID)
        await flow.leave()
        let own = try #require(flow.session?.libraryID)
        #expect(own != world.library && flow.session?.memberID == removed, "leaving keeps the key")
        try await owner.revoke(memberID: removed, publish: true)
        // Otherwise the home serves the history, which says so.
        if membersOnly { door.remove(removed) }

        await flow.useLibrary(address: try #require(world.owner.libraryAddress))
        let new = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(new != removed)
        #expect(try JoinCheckTests.waiting(flow).putsBackLibrary)
        // Given up, the library made meanwhile is back, with the key that made it.
        await flow.stopWaiting()
        #expect(flow.session?.libraryID == own && flow.session?.memberID == removed, "\(flow.state)")
        #expect(flow.session?.hasUsableContent == true)
        await flow.useLibrary(address: try #require(world.owner.libraryAddress))
        try await letIn(flow, world)
        #expect(flow.journey?.pair == LibraryPair(source: own, kept: world.library), "\(flow.state)")
        #expect(owner.members.contains { $0.id == new && $0.revokedAt == nil })
        await flow.session?.lock()
        await world.lock()
    }

    /// A home that serves less of the history than it had isn't believed.
    @Test func theKnownHistoryIsAFloor() async throws {
        let (world, app, flow, _) = try await removedDevice()
        let head = try #require(try await LibraryRecords.homeHead(app.records, now: Date()))
        #expect(head.seq > 1)
        await flow.askToBeLetInAgain(withPasskey: false)
        #expect(try app.keychain.account()?.knownHead == head)
        try await letIn(flow, world)
        #expect(flow.session?.libraryID == world.library, "\(flow.state)")
        #expect(try app.keychain.account()?.knownHead == nil)

        let member = try #require(flow.session?.memberID)
        let home = try #require(URL(string: world.home.base))
        var elsewhere = app
        elsewhere.records = .memory(MemoryMedium())
        let configuration = elsewhere.configuration(home: HomeConfiguration(endpoint: home, label: "Home", transport: world.place))
        let far = ColophonJoin(configuration: configuration, account: world.library, home: home,
                               seq: UInt64(world.home.entryCount) + 1, head: head.digest)
        #expect(try await far.memberID() == member)
        await #expect(throws: JoinError.self) { _ = try await far.fetchDeviceHistory() }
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
                let body = try JSONSerialization.data(withJSONObject: ["result": "refused:revoked"])
                return HttpAnswer(status: 403, headers: [], body: body)
            }
        }
        return try await home.send(request)
    }
}

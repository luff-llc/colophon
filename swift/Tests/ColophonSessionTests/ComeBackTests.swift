import ColophonKeys
import Foundation
import Security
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

    /// Two apps make the new key at the same time, and one of them stops for so long that the other has finished and used
    /// it: both end with that key, and the note names a key that is there.
    @Test func twoAppsMakeTheSameNewKey() async throws {
        let shared = MemoryKeychainItems()
        let slow = SlowKeychain(shared, at: .replacing)
        let first = DeviceKeychain(accessGroup: "test.come-back", backend: .software, items: slow)
        let second = DeviceKeychain(accessGroup: "test.come-back", backend: .software, items: shared)
        let removed = try await KeyCustody.keyID(of: second.keys)
        var library = DeviceAccount(account: "library", home: nil, homeLabel: "")
        library.memberID = removed
        try second.setAccount(library)
        try second.deselect("library", removed: removed)

        let behind = Task.detached { try await first.finishReplacingKey() }
        for _ in 0..<1000 where !slow.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        try #require(slow.isWaiting)
        try await second.finishReplacingKey()
        let new = try await KeyCustody.keyID(of: second.keys)
        #expect(new != removed)
        var joined = DeviceAccount(account: "joined", home: nil, homeLabel: "")
        joined.memberID = new
        try second.setAccount(joined)
        slow.goOn()
        try await behind.value
        #expect(try await KeyCustody.keyID(of: second.keys) == new, "the slower app put another key there")
        #expect(try await KeyCustody.keyID(of: try second.keys(of: "joined")) == new)
        #expect(try await KeyCustody.keyID(of: try second.keys(of: "library")) == removed)
        #expect(try second.earlierMembers() == [removed])
    }

    /// The other app finished, joined, was removed again and made another key meanwhile: the slow app leaves that one.
    @Test func aSlowAppPutsNoOlderKeyBack() async throws {
        let shared = MemoryKeychainItems()
        let slow = SlowKeychain(shared, at: .madeTheNewKey)
        let first = DeviceKeychain(accessGroup: "test.come-back", backend: .software, items: slow)
        let second = DeviceKeychain(accessGroup: "test.come-back", backend: .software, items: shared)
        var library = DeviceAccount(account: "library", home: nil, homeLabel: "")
        let removed = try await KeyCustody.keyID(of: second.keys)
        library.memberID = removed
        try second.setAccount(library)
        try second.deselect("library", removed: removed)

        let behind = Task.detached { try await first.finishReplacingKey() }
        for _ in 0..<1000 where !slow.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        try #require(slow.isWaiting)
        try await second.finishReplacingKey()
        let next = try await KeyCustody.keyID(of: second.keys)
        library.memberID = next
        try second.setAccount(library)
        try second.deselect("library", removed: next)
        try await second.finishReplacingKey()
        let last = try await KeyCustody.keyID(of: second.keys)
        #expect(Set([removed, next, last]).count == 3)
        slow.goOn()
        try await behind.value
        #expect(try await KeyCustody.keyID(of: second.keys) == last, "a removed key came back")
        #expect(try second.earlierMembers() == [removed, next])
    }

    /// The new key's item is kept as the first one is: on this device only, and never overwritten by another `add`.
    @Test func theFirstNewKeyMadeIsTheOne() async throws {
        let shared = MemoryKeychainItems()
        let one = KeychainKeys(service: "test.later", account: "key", accessGroup: "test.come-back", backend: .software, items: shared)
        let two = KeychainKeys(service: "test.later", account: "key", accessGroup: "test.come-back", backend: .software,
                               items: MissesOnce(shared))
        let first = try await KeyCustody.keyID(of: one)
        #expect(try await KeyCustody.keyID(of: two) == first, "it found none, made its own, and takes the one that is there")
        let item = KeychainItem(service: "test.later", account: "key", accessGroup: "test.come-back")
        #expect(item.query[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(item.query[kSecAttrAccessGroup as String] as? String == "test.come-back")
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
    private func removedDevice(items: MemoryKeychainItems = MemoryKeychainItems()) async throws -> (world: JoinCheckTests.World, app: DeviceApp, flow: DeviceLibraryFlow, removed: String) {
        let (world, app, flow, door) = try await letInDevice(items: items)
        let owner = try #require(world.owner.session), session = try #require(flow.session)
        let removed = try #require(session.memberID)
        try await owner.revoke(memberID: removed, publish: true)
        door.remove(removed)
        _ = await session.syncNow()
        #expect(session.removedAtHome, "\(session.homeIssues) \(session.homeFaults)")
        #expect(session.hasUsableContent, "what is here stays readable")
        return (world, app, flow, removed)
    }

    /// A device that was let in, and its way to the home.
    private func letInDevice(items: MemoryKeychainItems = MemoryKeychainItems()) async throws -> (world: JoinCheckTests.World, app: DeviceApp, flow: DeviceLibraryFlow, door: MembersOnly) {
        let world = try await JoinCheckTests.World()
        var app = world.fixture.app("Fresh", folder: true, items: items, transport: world.place)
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
        return (world, app, flow, door)
    }

    /// The removed screen shows only what this device read in the library's own signed history, so it asks from there
    /// without the home's word.
    @Test func aRemovalReadInTheHistoryNeedsNoHome() async throws {
        let (world, app, flow, _) = try await letInDevice()
        let session = try #require(flow.session)
        let removed = try #require(session.memberID)
        try await world.owner.session?.revoke(memberID: removed, publish: true)
        _ = await session.syncNow()
        for _ in 0..<200 {
            if case .removed(let shown) = flow.state, shown.canAskAgain { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        guard case .removed = flow.state else { Issue.record("expected the removed screen: \(flow.state)"); return }
        world.place.offline = true
        await flow.askToBeLetInAgain(withPasskey: false)
        let new = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(new != removed)
        #expect(try app.keychain.account()?.account == world.library)
        world.place.offline = false
        let again = world.fixture.flow(app, named: "Fresh")
        await again.start()
        try await letIn(again, world)
        #expect(again.session?.libraryID == world.library && again.session?.memberID == new, "\(again.state)")
        await again.session?.lock()
        await world.lock()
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
        // It made nothing of its own meanwhile, so the library opens without a question.
        #expect(flow.session?.libraryID == world.library && flow.session?.memberID == member, "\(flow.state)")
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
        let check = try #require(waiting.check)
        #expect(asking.check == check, "both devices show the same check")
        // The person compares it on the other device, so this one shows it also where it doesn't ask.
        #expect(!waiting.comparesCheck)
        let words = LibraryFlowWords(appName: "Fresh", collection: "library", items: "items", device: "iPhone")
        #expect(words.waiting(waiting).lines.contains { $0.contains(check) })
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

    /// The home doesn't answer when it is asked once more, or the exchange breaks off: nothing is moved and the key stays.
    @Test(arguments: [true, false]) func aHomeThatDoesNotAnswerChangesNothing(offline: Bool) async throws {
        let (world, app, flow, removed) = try await removedDevice()
        if offline { world.place.offline = true } else { (app.homeTransport as? MembersOnly)?.breaksOff = true }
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

    /// The device signs a change of the library with a key of it, over the records it has: what it never sent stays here.
    @Test func aChangeWithTheLibrarysKeySendsNothingThatWasNeverSent() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let old = try #require(flow.session)
        let before = world.home.holds(prefix: "ops/\(removed)/")
        _ = try await old.perform(try .saveLink(url: try #require(URL(string: "https://example.org/late")), title: "Late"),
                                  observed: old.observedRevision)
        let late = try app.records.resolve().listing(prefix: "ops/\(removed)/").map(\.path)
        let bytes = try late.map { MediumWrite(path: $0, bytes: try app.records.resolve().read($0)) }
        await flow.askToBeLetInAgain(withPasskey: false)
        try await letIn(flow, world)
        let first = try #require(flow.session, "\(flow.state)")
        await first.lock()
        // As after a restore: they lie in the library's own folder.
        let medium = try app.records.resolve()
        let held = Set(try medium.listing().map(\.path))
        try medium.write(bytes.filter { !held.contains($0.path) })

        let owner = try #require(world.owner.session)
        let key = SoftwareKeys()
        try await owner.addController(key, label: "Second key", roles: [.approve, .control])
        #expect(await owner.syncNow())
        guard case .opened(let session) = try await ColophonDevice.open(app, owner: key) else { Issue.record("expected to open"); return }
        #expect(await session.syncNow())
        let listed = try await session.unsentChanges()
        #expect(listed.changes.count == 1, "\(listed)")
        // Ending someone's access first hands in all that the home lacks.
        let other = try #require(owner.memberID)
        #expect(await owner.syncNow())
        await owner.lock()
        #expect(await session.syncNow())
        try await session.revoke(memberID: other, publish: true)
        #expect(session.members.contains { $0.id == other && $0.revokedAt != nil })
        #expect(world.home.holds(prefix: "ops/\(removed)/") == before)
        #expect(try await session.unsentChanges() == listed)
        await session.lock()
        await world.lock()
    }

    /// Let in again, the person sees what the device never sent. What they pick is written once, by the new key, also when
    /// another app here goes on with it, and a file comes along from the folder set aside.
    @Test func whatWasNeverSentIsWrittenAgainOnAYes() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let old = try #require(flow.session)
        let before = world.home.holds(prefix: "ops/\(removed)/")
        for title in ["One", "Two", "Three"] {
            _ = try await old.perform(try .saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title),
                                      observed: old.observedRevision)
        }
        let page = Data("A page kept here".utf8)
        let file = try await old.putBlob(page, namespace: "reading.saved", mediaType: "text/plain", reference: "page")
        await flow.askToBeLetInAgain(withPasskey: false)
        try await letIn(flow, world)
        let session = try #require(flow.session, "\(flow.state)")
        let new = try #require(session.memberID)

        func titles(_ found: UnsentChanges) -> [String] {
            found.changes.map { change in ["One", "Two", "Three"].first { String(decoding: change.payload, as: UTF8.self).contains($0) } ?? change.kind }
        }
        let listed = try await session.unsentChanges()
        #expect(titles(listed) == ["One", "Two", "Three", "colophon.blobPublish"], "\(listed)")
        #expect(listed.changes.allSatisfy { $0.refusal == nil && $0.newer == nil })
        world.place.offline = true
        await #expect(throws: SessionError.self) { _ = try await session.unsentChanges() }
        world.place.offline = false

        let picked = listed.changes.filter { titles(UnsentChanges(changes: [$0])) != ["Two"] }
        let left = try await session.writeUnsent(picked)
        #expect(titles(left) == ["Two"], "\(left)")
        #expect(try await session.writeUnsent(picked) == left, "the same yes again")
        #expect(await session.syncNow())
        #expect(try await session.blobData(namespace: "reading.saved", digest: file.digest) == page)
        let chunks = picked.flatMap { $0.chunks }
        #expect(!chunks.isEmpty && chunks.allSatisfy { !world.home.holds(prefix: $0).isEmpty }, "the file itself got there")
        let owner = try #require(world.owner.session)
        #expect(await owner.syncNow())
        #expect(try await owner.blobData(namespace: "reading.saved", digest: file.digest) == page)
        let there = world.home.holds(prefix: "ops/\(new)/")
        #expect(!there.isEmpty && world.home.holds(prefix: "ops/\(removed)/") == before, "no old signature leaves the device")
        await session.lock()

        // Another start of the app, and another app with the same records.
        var other = app
        other.privateContainer = world.fixture.root.appendingPathComponent("Other here")
        for app in [app, other] {
            guard case .opened(let again) = try await ColophonDevice.open(app) else { Issue.record("expected to open"); return }
            #expect(try await again.unsentChanges() == left)
            await again.lock()
        }
        #expect(try await world.owner.session?.unsentChanges() == UnsentChanges(), "a device that was never removed has none")
        await world.lock()
    }

    /// The person says no to some: they stay here, apart from the others, until they are wanted after all. Nothing is sent.
    @Test func whatThePersonKeepsOutStaysHereAndCanBeAddedLater() async throws {
        let (world, app, flow, removed) = try await removedDevice()
        let old = try #require(flow.session)
        for title in ["One", "Two", "Three"] {
            _ = try await old.perform(try .saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title),
                                      observed: old.observedRevision)
        }
        await flow.askToBeLetInAgain(withPasskey: false)
        try await letIn(flow, world)
        let session = try #require(flow.session, "\(flow.state)")
        let new = try #require(session.memberID)
        let all = try await session.unsentChanges()
        try #require(all.changes.count == 3, "\(all)")
        await flow.checkUnsent()
        #expect(flow.unsent == LibraryUnsent(count: 3) && flow.unsentKeptOut == 0)
        let one = all.changes[0], two = all.changes[1], three = all.changes[2]
        let before = world.home.holds(prefix: "ops/")

        let left = try await session.keepOut([one, two])
        #expect(left.changes == [three] && left.keptOut == [one, two], "\(left)")
        await flow.checkUnsent()
        #expect(flow.unsent == LibraryUnsent(count: 1) && flow.unsentKeptOut == 2)
        let none = try await session.keepOut([three])
        #expect(none.changes.isEmpty && none.keptOut == all.changes, "\(none)")
        await flow.checkUnsent()
        #expect(flow.unsent == nil && flow.unsentKeptOut == 3, "the message goes")
        #expect(world.home.holds(prefix: "ops/\(removed)/") == before.filter { $0.hasPrefix("ops/\(removed)/") }, "nothing is sent")
        #expect(world.home.holds(prefix: "ops/\(new)/reading.saved/").isEmpty)
        // With nothing left to say, the flow still looks after each sync: what changes is said without a new start.
        for _ in 1...2 {
            #expect(await session.syncNow())
            try await Task.sleep(for: .milliseconds(1_200))
        }
        #expect(flow.unsent == nil)
        let note = KeptOut(in: app.privateContainer, library: world.library)
        try note.bringBack([three])
        #expect(await session.syncNow())
        for _ in 0..<300 where flow.unsent == nil { try await Task.sleep(for: .milliseconds(20)) }
        #expect(flow.unsent == LibraryUnsent(count: 1) && flow.unsentKeptOut == 2)
        try note.keepOut([three])
        await session.lock()
        await #expect(throws: (any Error).self, "a locked library takes no no") { try await session.bringBack([three]) }

        // Another start of the app, and another app with the same records, which asks for itself.
        guard case .opened(let again) = try await ColophonDevice.open(app) else { Issue.record("expected to open"); return }
        #expect(try await again.unsentChanges() == none)
        #expect(try await again.bringBack([two, three]) == UnsentChanges(changes: [two, three], keptOut: [one]))
        // One that is kept out can be added right from there.
        let rest = try await again.writeUnsent([one])
        #expect(rest == UnsentChanges(changes: [two, three]), "\(rest)")
        #expect(await again.syncNow())
        #expect(world.home.holds(prefix: "ops/\(new)/reading.saved/").count == 1)
        #expect(world.home.holds(prefix: "ops/\(removed)/") == before.filter { $0.hasPrefix("ops/\(removed)/") })

        // A note that can't be read hides nothing, and the next no starts a new one.
        try await again.keepOut([two])
        let file = app.privateContainer.appendingPathComponent("library-kept-out.json")
        #expect(FileManager.default.fileExists(atPath: file.path))
        for damaged in ["{", "[]", "{}", #"{"changes": [1], "unreadable": {}, "unsettled": {}}"#, #"{"changes": ["\#(two.id)"]}"#] {
            try Data(damaged.utf8).write(to: file)
            #expect(try await again.unsentChanges() == rest, "\(damaged)")
        }
        #expect(try await again.keepOut([two]).keptOut == [two])
        await again.lock()
        var other = app
        other.privateContainer = world.fixture.root.appendingPathComponent("Other here")
        guard case .opened(let elsewhere) = try await ColophonDevice.open(other) else { Issue.record("expected to open"); return }
        #expect(try await elsewhere.unsentChanges() == rest)
        await elsewhere.lock()
        await world.lock()
    }

    /// What the person can't pick is said until they don't want to hear it, and again when there is more of it.
    @Test func whatCannotBePickedIsSaidUntilThePersonKnows() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let note = KeptOut(in: folder, library: "one")
        func found(_ unreadable: Int, _ unsettled: Int) -> UnsentChanges {
            UnsentChanges(unreadable: ["notes": unreadable], unsettled: ["notes": unsettled])
        }
        func told(_ found: UnsentChanges) -> LibraryUnsent? {
            LibraryUnsent(note.sort(found)) { id, count in LibraryUnsent.Waiting(id: id, name: "", count: count) }
        }
        #expect(told(found(2, 1)) == LibraryUnsent(hidden: 2, unsettled: 1))
        try note.stopTelling(found(2, 1))
        #expect(told(found(2, 1)) == nil)
        #expect(told(found(3, 1)) == LibraryUnsent(hidden: 3, unsettled: 1) && told(found(2, 2)) == LibraryUnsent(hidden: 2, unsettled: 2))
        // Another library in the same app was never spoken of.
        #expect(!KeptOut(in: folder, library: "two").sort(found(2, 1)).restIsKnown)
        #expect(told(found(2, 1)) == nil)
        // With fewer left, as many as before are others.
        #expect(told(found(1, 1)) == nil && told(found(2, 1)) == LibraryUnsent(hidden: 2, unsettled: 1))
        try note.stopTelling(found(2, 1))
        #expect(note.sort(UnsentChanges()) == UnsentChanges())
        #expect(told(found(1, 0)) == LibraryUnsent(hidden: 1) && told(UnsentChanges(unreadable: ["other": 1])) == LibraryUnsent(hidden: 1))

        func change(_ id: String, holdsBack: Bool = false) -> UnsentChange {
            UnsentChange(id: id, namespace: "notes", kind: "note.put", payload: Data("{}".utf8), created: "2026-12-30T00:00:00Z", holdsBack: holdsBack)
        }
        let words = LibraryFlowWords(appName: "Notes", collection: "list", items: "notes", device: "iPhone")
        let ask = words.keepOutConfirmation([change("aa", holdsBack: true), change("bb")])
        #expect(ask.title == "Keep 2 changes out of your library?" && ask.button == "Keep Out")
        #expect(ask.message == "They stay only on this iPhone. You can add them later. Something you wrote later doesn’t show on your other devices without one of them.")
        #expect(words.keepOutConfirmation([change("bb")]).message == "It stays only on this iPhone. You can add it later.")
        #expect(words.keptOut(0) == nil && words.keptOut(1) == "1 change kept out of your library")
    }

    /// The note holds IDs and nothing else, and what is no ID counts for nothing.
    @Test func theNoteOfOwnKeysHoldsOnlyIDs() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let note = OwnKeys(in: folder), file = folder.appendingPathComponent("own-keys")
        let first = try await KeyCustody.keyID(of: SoftwareKeys()), second = try await KeyCustody.keyID(of: SoftwareKeys())
        #expect(try note.earlier().isEmpty)
        try note.note(first)
        try note.note(first)
        #expect(try note.earlier().isEmpty)
        #expect(try String(contentsOf: file, encoding: .utf8) == first)
        try note.note(second)
        #expect(try note.earlier() == [first])
        #expect(try String(contentsOf: file, encoding: .utf8) == first + "\n" + second)
        try note.note(first)
        #expect(try note.earlier() == [second], "a key that came back is the one it has now")
        try Data("{\"member\": 1}\n\(first)\(first)\n\(first.dropLast())g\n\(second)\n".utf8).write(to: file)
        #expect(try note.earlier().isEmpty)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        #expect(throws: StorageError.self, "what can't be read is never taken for none") { try note.earlier() }
        #expect(throws: StorageError.self) { try note.namesAll() }

        // Records were found with no note of their key: that stays said, whatever keys come after.
        try FileManager.default.removeItem(at: file)
        #expect(try note.namesAll())
        try note.noteUnknown()
        for id in [first, second] { try note.note(id) }
        #expect(try !note.namesAll())
        #expect(try note.earlier() == [first])
        // Where a key is noted, that is the one they are of.
        try FileManager.default.removeItem(at: file)
        try note.note(first)
        try note.noteUnknown()
        #expect(try note.namesAll())
    }

    /// What the core says of each change reaches the app whole: what it would go over, what is still open, and why one was
    /// left. A reason of just now is told where the list gives none.
    @Test func whatWasNeverSentIsToldWhole() throws {
        let json = #"""
        {"changes": [
          {"id": "aa", "namespace": "work", "kind": "request", "payload": {"text": "mine"}, "created": "2026-12-01T00:00:00Z", "needs": [],
           "newer": {"operation": "ff", "author": "someone", "authorLabel": "Laptop", "created": "2026-12-02T00:00:00Z",
                     "replaces": {"text": "theirs"}, "mark": "m1"}},
          {"id": "bb", "namespace": "work", "kind": "log", "payload": {}, "created": "2026-12-01T00:00:00Z", "needs": ["aa"],
           "refused": {"code": "needs", "detail": "aa"}}],
         "unreadable": {"private": 1}, "unsettled": {"work": 2}, "waiting": {"cc": 3}}
        """#
        let found = try UnsentChanges(json: json)
        #expect(found.unreadable == ["private": 1] && found.unsettled == ["work": 2] && found.waiting == ["cc": 3])
        let newer = try #require(found.changes.first?.newer)
        #expect(newer.authorLabel == "Laptop" && newer.mark == "m1" && String(decoding: newer.replaces, as: UTF8.self) == #"{"text":"theirs"}"#)
        #expect(found.changes.map { $0.refusal?.reason } == [nil, .needs])
        let refused = try UnsentChange.Refusal.each(json: #"{"aa": {"code": "newer", "detail": "ff"}, "bb": {"code": "rule", "detail": "x"}, "cc": {"code": "rule", "detail": ""}}"#)
        let left = found.refused(refused)
        #expect(left.changes.map { $0.refusal?.reason } == [.newer, .needs], "what the list says stands")
        #expect(left.unsettled == found.unsettled && left.changes.count == 2)
    }

    /// Two apps here get the same yes at the same moment: each change is written once.
    @Test func twoAppsWriteAgainOnce() async throws {
        let (world, app, flow, _) = try await removedDevice()
        let old = try #require(flow.session)
        for title in ["One", "Two"] {
            _ = try await old.perform(try .saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title),
                                      observed: old.observedRevision)
        }
        await flow.askToBeLetInAgain(withPasskey: false)
        try await letIn(flow, world)
        let first = try #require(flow.session, "\(flow.state)")
        let new = try #require(first.memberID)
        var other = app
        other.privateContainer = world.fixture.root.appendingPathComponent("Other here")
        guard case .opened(let second) = try await ColophonDevice.open(other) else { Issue.record("expected to open"); return }
        let picked = try await first.unsentChanges().changes
        #expect(picked.count == 2)
        #expect(try await second.unsentChanges().changes == picked)
        let before = world.home.holds(prefix: "ops/\(new)/").count
        // One that waits too long for the other says so, and is asked again.
        let writing = [first, second].map { session in
            Task { @MainActor in
                for _ in 0..<20 { do { _ = try await session.writeUnsent(picked); return } catch StorageError.busy {} }
            }
        }
        for task in writing { try await task.value }
        #expect(await first.syncNow())
        #expect(await second.syncNow())
        #expect(world.home.holds(prefix: "ops/\(new)/").count == before + 2, "\(world.home.holds(prefix: "ops/\(new)/"))")
        #expect(try await first.unsentChanges().changes.isEmpty)
        await second.lock()
        await first.lock()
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
        // The library made meanwhile is empty, so nothing asks about it.
        #expect(flow.session?.libraryID == world.library && flow.session?.memberID == new, "\(flow.state)")
        #expect(owner.members.contains { $0.id == new && $0.revokedAt == nil })
        await flow.session?.lock()
        await world.lock()
    }

    /// A home that serves less of the history than it had isn't believed.
    @Test func theKnownHistoryIsAFloor() async throws {
        let (world, app, flow, _) = try await removedDevice()
        let head = try #require(try await known(world.library, by: app))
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
        func join(_ seq: UInt64, _ digest: String) -> ColophonJoin {
            ColophonJoin(configuration: configuration, account: world.library, home: home, seq: seq, head: digest)
        }
        func refusal(_ join: ColophonJoin) async -> String? {
            do { _ = try await join.fetchDeviceHistory(); return nil }
            catch JoinError.rejected(let code, _) { return code }
            catch { return "\(error)" }
        }
        #expect(try await join(head.seq, head.digest).memberID() == member)
        guard case .admitted = try await join(head.seq, head.digest).fetchDeviceHistory() else { Issue.record("expected to be let in"); return }
        #expect(await refusal(join(UInt64(world.home.entryCount) + 1, head.digest)) == "unavailable")
        // As long as it was, and another one.
        #expect(await refusal(join(head.seq, String(repeating: "ab", count: 32))) == "refused:fork")
        await flow.session?.lock()
        await world.lock()
    }

    /// What an app here knows of how far the library went at its home.
    private func known(_ library: String, by app: DeviceApp) async throws -> KnownHead? {
        try await LibraryRecords.knownHead(app.records, account: library, keychain: app.keychain, now: Date())
    }

    /// The device that made the library signed all of it, and still knows how far its home had it. What it signs while the
    /// home is away, with whichever key, is not at the home.
    @Test func aDeviceThatSignedItAllKnowsWhatItsHomeHad() async throws {
        let world = try await JoinCheckTests.World()
        let owner = try #require(world.owner.session)
        try await owner.addController(SoftwareKeys(), label: "Laptop", roles: [.approve, .control])
        #expect(await owner.syncNow())
        let last = UInt64(world.home.entryCount)
        let head = try #require(try await known(world.library, by: world.ownerApp))
        #expect(head.seq == last && last > 1)
        // With an early note, from a receipt of its home. Homes give one only for a change that waits or an act, and none
        // of those is here: this one has the shape of theirs.
        let early = world.fixture.app("Early", items: MemoryKeychainItems(), transport: world.place).keychain
        try early.raiseHistoryMark(of: world.library, to: KnownHead(seq: 1, digest: world.library))
        let medium = try world.ownerApp.records.resolve()
        var files = Dictionary(uniqueKeysWithValues: try medium.listing().map { ($0.path, try medium.read($0.path)) })
        let first = try await LibraryRecords.knownHead(.memory(MemoryMedium(files: files)), account: world.library, keychain: early, now: Date())
        #expect(first?.seq == 1)
        let receipt = try JSONSerialization.data(withJSONObject: ["object": head.digest])
        files["receipts/\(head.digest)/\(world.home.id).receipt.json"] =
            try JSONSerialization.data(withJSONObject: ["body": receipt.base64EncodedString()])
        let receipted = try await LibraryRecords.knownHead(.memory(MemoryMedium(files: files)), account: world.library, keychain: early, now: Date())
        #expect(receipted == head)

        world.place.offline = true
        try await owner.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        _ = await owner.syncNow()
        #expect(try world.ownerApp.records.resolve().listing(prefix: "authority/").count > Int(last))
        #expect(try await known(world.library, by: world.ownerApp) == head)
        // An app that knows nothing of what the home had takes no less than all that is here.
        let new = world.fixture.app("New", items: MemoryKeychainItems(), transport: world.place).keychain
        let all = try #require(try await LibraryRecords.knownHead(world.ownerApp.records, account: world.library, keychain: new, now: Date()))
        #expect(all.seq > last)
        world.place.offline = false
        #expect(await owner.syncNow())
        #expect(try #require(try await known(world.library, by: world.ownerApp)).seq > last)
        await world.lock()
    }

    /// The mark the apps here share only goes on, and one that says nothing counts as none until the next one is noted.
    @Test func theHistoryMarkOnlyGoesOn() throws {
        let items = MemoryKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "group", backend: .software, items: items)
        let other = DeviceKeychain(accessGroup: "group", backend: .software, items: items)
        let first = KnownHead(seq: 5, digest: "aa"), later = KnownHead(seq: 9, digest: "bb")
        #expect(try keychain.historyMark(of: "one") == nil)
        try keychain.raiseHistoryMark(of: "one", to: first)
        #expect(try other.historyMark(of: "one") == first)
        try other.raiseHistoryMark(of: "one", to: later)
        try keychain.raiseHistoryMark(of: "one", to: first)
        try keychain.raiseHistoryMark(of: "one", to: KnownHead(seq: 9, digest: "cc"))
        #expect(try keychain.historyMark(of: "one") == later)
        #expect(try keychain.historyMark(of: "two") == nil)
        // With it, the homes that had it that far.
        try keychain.raiseHistoryMark(of: "one", to: later, at: ["https://a.test"])
        try other.raiseHistoryMark(of: "one", to: later, at: ["https://a.test", "https://b.test"])
        try other.raiseHistoryMark(of: "one", to: first, at: ["https://c.test"])
        #expect(try keychain.historyHomes(of: "one") == ["https://a.test", "https://b.test"])
        try other.raiseHistoryMark(of: "one", to: KnownHead(seq: 10, digest: "dd"), at: ["https://c.test"])
        #expect(try keychain.historyHomes(of: "one") == ["https://c.test"])
        let damaged = KeychainItem(service: "works.luff.colophon.device.history", account: "three", accessGroup: "group")
        #expect(items.add(damaged, secret: SecretBytes(copying: Data("no".utf8)), tag: nil) == errSecSuccess)
        #expect(try keychain.historyMark(of: "three") == nil)
        try keychain.raiseHistoryMark(of: "three", to: first)
        #expect(try keychain.historyMark(of: "three") == first)
    }

    /// Another app here synced last, long after the one that asks: what the home had is known to both.
    @Test func theAppsShareWhatTheHomeHad() async throws {
        let (world, app, flow, _) = try await removedDevice()
        let head = try #require(try app.keychain.historyMark(of: world.library))
        let further = KnownHead(seq: head.seq + 3, digest: String(repeating: "ab", count: 32))
        try app.keychain.raiseHistoryMark(of: world.library, to: further)
        await flow.askToBeLetInAgain(withPasskey: false)
        #expect(try app.keychain.account()?.knownHead == further)
        await world.lock()
    }

    /// Records that don't verify say nothing of what the home had: the device then asks for nothing and keeps its key.
    @Test func recordsThatDoNotVerifyAreNoFloor() async throws {
        let world = try await JoinCheckTests.World()
        let medium = try world.ownerApp.records.resolve()
        var files = Dictionary(uniqueKeysWithValues: try medium.listing().map { ($0.path, try medium.read($0.path)) })
        files["authority/00000002.json"] = files["authority/00000001.json"]
        let nothing = world.fixture.app("New", items: MemoryKeychainItems(), transport: world.place).keychain
        let broken = StorageLocation.memory(MemoryMedium(files: files))
        await #expect(throws: HistoryUnclear.self) {
            _ = try await LibraryRecords.knownHead(broken, account: world.library, keychain: nothing, now: Date())
        }
        // Nor do records that verify, but aren't what the home had.
        let first = KnownHead(seq: 1, digest: world.library), whole = world.ownerApp.records
        try nothing.raiseHistoryMark(of: world.library, to: first)
        #expect(try await LibraryRecords.knownHead(whole, account: world.library, keychain: nothing, now: Date()) != nil)
        let other = world.fixture.app("Other", items: MemoryKeychainItems(), transport: world.place).keychain
        try other.raiseHistoryMark(of: world.library, to: KnownHead(seq: 1, digest: String(repeating: "ab", count: 32)))
        await #expect(throws: HistoryUnclear.self) {
            _ = try await LibraryRecords.knownHead(whole, account: world.library, keychain: other, now: Date())
        }
        await world.lock()
    }

    /// What an interrupted write left beside the entries, and an entry kept beside the one that took its place, say
    /// nothing against the history.
    @Test func otherFilesBesideTheHistoryKeepNobodyOut() async throws {
        let world = try await JoinCheckTests.World()
        let medium = try world.ownerApp.records.resolve()
        var files = Dictionary(uniqueKeysWithValues: try medium.listing().map { ($0.path, try medium.read($0.path)) })
        let last = files.keys.compactMap(DeviceAuthorityCopy.entrySeq).max()
        files["authority/00000002.json.tmp"] = Data("{".utf8)
        files["authority/00000002-\(String(repeating: "ab", count: 32)).json"] = files["authority/00000002.json"]
        let nothing = world.fixture.app("New", items: MemoryKeychainItems(), transport: world.place).keychain
        let head = try await LibraryRecords.knownHead(.memory(MemoryMedium(files: files)), account: world.library, keychain: nothing, now: Date())
        #expect(last != nil && head?.seq == last)
        await world.lock()
    }

    /// The records don't tell what the home had: the device says so, keeps its key, and asks as a new one after it left.
    @Test func aDeviceWithUnclearRecordsAsksAfterItLeft() async throws {
        let items = MemoryKeychainItems()
        let (world, app, flow, removed) = try await removedDevice(items: items)
        let medium = try app.records.resolve()
        let last = try #require(try medium.listing().map(\.path).compactMap(DeviceAuthorityCopy.entrySeq).max())
        // An entry from another time, which the history leaves out, and no note of what the home had.
        try medium.write([MediumWrite(path: String(format: "authority/%08llu.json", last + 1), bytes: try medium.read("authority/00000001.json"))])
        try items.remove(KeychainItem(service: "works.luff.colophon.device.history", account: nil, accessGroup: "test.library-flow"))
        await #expect(throws: HistoryUnclear.self) { _ = try await known(world.library, by: app) }
        let notice = DeviceLibraryFlow.cause(of: HistoryUnclear())
        #expect(notice == .historyUnclear)

        await flow.leave()
        #expect(flow.session?.libraryID != world.library, "\(flow.state)")
        await flow.useLibrary(address: try #require(world.owner.libraryAddress))
        let new = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(new != removed)
        try await letIn(flow, world)
        #expect(flow.session?.libraryID == world.library && flow.session?.memberID == new, "\(flow.state)")
        await flow.session?.lock()
        await world.lock()
    }

    /// Every file under `folder`, by its path there.
    private func files(under folder: URL) throws -> [String: Data] {
        var files: [String: Data] = [:]
        for path in try FileManager.default.subpathsOfDirectory(atPath: folder.path) {
            var isFolder: ObjCBool = false
            let file = folder.appendingPathComponent(path)
            if FileManager.default.fileExists(atPath: file.path, isDirectory: &isFolder), !isFolder.boolValue { files[path] = try Data(contentsOf: file) }
        }
        return files
    }
    private func setAside(beside folder: URL) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: folder.deletingLastPathComponent(), includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix(folder.lastPathComponent + " set aside ") }
    }

    /// A copy whose first record doesn't verify opens nothing and stays as it is until the person asks for a fresh one: that
    /// comes from the home, and the damaged one is kept, with what never left it.
    @Test(arguments: ["{}", "not a record"]) func aFreshCopyComesFromTheHomeAndTheDamagedOneIsKept(text: String) async throws {
        let (world, app, flow, _) = try await letInDevice()
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let session = try #require(flow.session)
        let member = try #require(session.memberID)
        world.place.offline = true
        let link = try #require(URL(string: "https://example.org/unsent"))
        _ = try await session.perform(try .saveLink(url: link, title: "Unsent"), observed: session.observedRevision)
        await session.lock()
        try Data(text.utf8).write(to: folder.appendingPathComponent("authority/00000001.json"))
        let had = try files(under: folder)

        let next = world.fixture.flow(app, named: "Fresh")
        for _ in 1...2 {
            await next.start()
            #expect(next.state == .cannotOpen(.copyDamaged(homeHasIt: true)) && next.session == nil, "\(next.state)")
        }
        // Leaving isn't offered, and does nothing.
        await next.leave()
        #expect(next.state == .cannotOpen(.copyDamaged(homeHasIt: true)))
        #expect(try files(under: folder) == had)
        #expect(try setAside(beside: folder).isEmpty)

        // While the home is away the damaged copy is aside, and the app goes on asking for the library.
        await next.getFreshCopy()
        #expect(next.session == nil && next.state == .unreachable, "\(next.state)")
        let aside = try #require(try setAside(beside: folder).first)
        #expect(try files(under: aside) == had)
        #expect(try app.keychain.account()?.account == world.library)

        world.place.offline = false
        await next.start()
        let opened = try #require(next.session, "\(next.state) \(String(describing: next.lastFailure))")
        #expect(opened.libraryID == world.library && opened.memberID == member, "the same library, with the same key")
        #expect(await opened.syncNow())
        #expect(try await opened.view(namespace: "reading.saved").range(of: Data("Unsent".utf8)) == nil)
        #expect(try setAside(beside: folder).count == 1)
        #expect(try files(under: aside) == had)
        await opened.lock()
        await world.lock()
    }

    /// Without a home there is nowhere to get one: the person leaves, and the copy is kept.
    @Test func aDamagedCopyWithoutAHomeIsKeptWhenThePersonLeaves() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let app = fixture.app("First", folder: true)
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let first = fixture.flow(app, named: "First")
        await first.start()
        let library = try #require(first.session?.libraryID)
        await first.session?.lock()
        try Data("{}".utf8).write(to: folder.appendingPathComponent("authority/00000001.json"))
        let had = try files(under: folder)

        let flow = fixture.flow(app, named: "First")
        await flow.start()
        #expect(flow.state == .cannotOpen(.copyDamaged(homeHasIt: false)), "\(flow.state)")
        await flow.getFreshCopy()
        #expect(try files(under: folder) == had)
        await flow.leave()
        #expect(flow.state == .open(.created) && flow.session?.libraryID != library, "\(flow.state)")
        let aside = try setAside(beside: folder)
        let copy = try #require(aside.first)
        #expect(aside.count == 1)
        #expect(try files(under: copy) == had)
        await flow.session?.lock()
    }

    /// Files that came without this device's note: there is no library to leave, and the copy goes aside all the same.
    @Test func aDamagedCopyWithoutANoteGoesAsideToo() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let app = fixture.app("First", folder: true)
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let first = fixture.flow(app, named: "First")
        await first.start()
        let library = try #require(first.session?.libraryID)
        await first.session?.lock()
        try app.keychain.clearAccount()
        try Data("{}".utf8).write(to: folder.appendingPathComponent("authority/00000001.json"))
        let had = try files(under: folder)

        let flow = fixture.flow(app, named: "First")
        await flow.start()
        #expect(flow.state == .cannotOpen(.copyDamaged(homeHasIt: false)), "\(flow.state)")
        await flow.leave()
        #expect(flow.session != nil && flow.session?.libraryID != library, "\(flow.state)")
        let aside = try setAside(beside: folder)
        let copy = try #require(aside.first)
        #expect(aside.count == 1)
        #expect(try files(under: copy) == had)
        await flow.session?.lock()
    }

    /// What this device knew of the library stays when its copy goes: a home that shows less of the history isn't believed.
    @Test func aFreshCopyIsNeverOlderThanWhatThisDeviceKnew() async throws {
        let (world, app, flow, _) = try await letInDevice()
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let session = try #require(flow.session)
        #expect(await session.syncNow())
        await session.lock()
        let verifier = app.privateContainer.appendingPathComponent("Checkpoints/\(world.library)/verifier")
        let verified = try Data(contentsOf: verifier)
        let noted = try app.keychain.historyMark(of: world.library), kept = try app.keychain.account()?.knownHead
        let known = try #require(KnownHead.further(kept, noted))
        try Data("{}".utf8).write(to: folder.appendingPathComponent("authority/00000001.json"))

        world.home.showsUpTo = known.seq - 1
        let next = world.fixture.flow(app, named: "Fresh")
        await next.start()
        await next.getFreshCopy()
        #expect(next.session == nil, "\(next.state)")
        #expect(next.state == .cannotOpen(.homeShowsLess), "\(next.state)")
        #expect(try setAside(beside: folder).count == 1)
        #expect(try app.records.resolve().listing(prefix: "authority/").isEmpty)
        #expect(try Data(contentsOf: verifier) == verified)
        // What the engine had read of the records that went is beside too, not deleted.
        let state = verifier.deletingLastPathComponent().appendingPathComponent("checkpoint")
        #expect(!FileManager.default.fileExists(atPath: state.path))
        #expect(try FileManager.default.contentsOfDirectory(atPath: app.privateContainer.path).contains { $0.hasPrefix("Checkpoints set aside ") })

        world.home.showsUpTo = nil
        await next.start()
        #expect(next.session?.libraryID == world.library, "\(next.state)")
        await next.session?.lock()
        await world.lock()
    }

    /// The library moved: where its new home is behind, the one that had it all is read.
    @Test func aNewHomeThatIsBehindLeavesTheOneBefore() async throws {
        let (world, app, flow, _) = try await letInDevice()
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let session = try #require(flow.session)
        #expect(await session.syncNow())
        await session.lock()
        let homes = try app.keychain.historyHomes(of: world.library)
        #expect(!homes.isEmpty)
        try app.keychain.updateAccount(world.library) { $0.home = URL(string: "https://moved.test/v1/accounts/moved") }
        world.place.behind = "https://moved.test/"
        world.place.behindOf = world.library
        try Data("{}".utf8).write(to: folder.appendingPathComponent("authority/00000001.json"))
        let next = world.fixture.flow(app, named: "Moved")
        await next.start()
        // Refused for another cause, with a head as far as before, it isn't said to show less, and nobody else is asked.
        world.place.behindEnds = try #require(try app.keychain.historyMark(of: world.library)).seq
        await next.getFreshCopy()
        #expect(next.session == nil && next.state != .cannotOpen(.homeShowsLess), "\(next.state)")
        // Nor with a shorter head of another library that is at that address now.
        world.place.behindEnds = 1
        world.place.behindOf = String(repeating: "0", count: 64)
        await next.start()
        #expect(next.session == nil && next.state != .cannotOpen(.homeShowsLess), "\(next.state)")
        world.place.behindOf = world.library
        await next.start()
        #expect(next.session?.libraryID == world.library, "\(next.state)")
        await next.session?.lock()
        await world.lock()
    }

    /// Giving up needs no home.
    @Test func aWaitingDeviceStopsAskingWithoutItsHome() async throws {
        let (world, _, flow, _) = try await removedDevice()
        await flow.askToBeLetInAgain(withPasskey: false)
        world.place.offline = true
        await flow.checkAgain()
        #expect(try JoinCheckTests.waiting(flow).cannotReachHome)
        await flow.stopWaiting()
        if case .waiting = flow.state { Issue.record("still waiting") }
        #expect(flow.session?.libraryID != world.library, "\(flow.state)")
        await flow.session?.lock()
        await world.lock()
    }

    /// The home shows less of the history once the device asks again: it opens nothing there, and opens when all is back.
    @Test func aHomeThatWentBackLetsNobodyIn() async throws {
        let (world, app, flow, _) = try await removedDevice()
        await flow.askToBeLetInAgain(withPasskey: false)
        let floor = try #require(try app.keychain.account()?.knownHead)
        let waiting = try JoinCheckTests.waiting(flow)
        let asking = try #require(await world.owner.read(code: waiting.code, from: .relayed))
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(await world.owner.session?.syncNow() == true)
        world.home.showsUpTo = floor.seq - 1
        await flow.checkAgain()
        #expect(flow.session == nil)
        // It goes on waiting, and can still stop asking.
        #expect(try JoinCheckTests.waiting(flow).cannotReachHome)
        #expect(try app.records.resolve().listing(prefix: "authority/").isEmpty)
        world.home.showsUpTo = nil
        await flow.checkAgain()
        #expect(flow.session?.libraryID == world.library, "\(flow.state)")
        await flow.session?.lock()
        await world.lock()
    }

    /// The device that asks holds to the history it knew: let in at a home that serves another, it opens nothing.
    /// `compares`: also where the person hasn't compared the check of a library found by a short code.
    @Test(arguments: [true, false]) func aWaitingDeviceOpensNoOtherHistory(compares: Bool) async throws {
        let (world, app, flow, _) = try await removedDevice()
        await flow.askToBeLetInAgain(withPasskey: false)
        let waiting = try JoinCheckTests.waiting(flow)
        let asking = try #require(await world.owner.read(code: waiting.code, from: .relayed))
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(await world.owner.session?.syncNow() == true)

        var note = try #require(try app.keychain.account())
        let known = try #require(note.knownHead)
        note.knownHead = KnownHead(seq: known.seq, digest: String(repeating: "ab", count: 32))
        if compares {
            note.comparesCheck = true
            try app.keychain.clearAccount()
            try app.keychain.setAccountForOpening(note)
        } else {
            try app.keychain.setAccount(note)
        }
        await #expect(throws: JoinError.self) { _ = try await ColophonDevice.open(app) }
        #expect(try app.records.resolve().listing(prefix: "authority/").isEmpty)

        note.knownHead = known
        if compares {
            try app.keychain.clearAccount()
            try app.keychain.setAccountForOpening(note)
            guard case .waiting(let request) = try await ColophonDevice.open(app) else { Issue.record("expected to wait"); return }
            #expect(request.wasLetIn)
        } else {
            try app.keychain.setAccount(note)
            guard case .opened(let session) = try await ColophonDevice.open(app) else { Issue.record("expected to open"); return }
            session.stopSync()
            await session.lock()
        }
        await world.lock()
    }
}

/// A shared keychain where the first look finds nothing, as when another app adds the item right after it.
private final class MissesOnce: KeychainItemStore, @unchecked Sendable {
    private let inner: MemoryKeychainItems
    private let lock = NSLock()
    private var looked = false
    init(_ inner: MemoryKeychainItems) { self.inner = inner }
    func read(_ item: KeychainItem) throws -> SecretBytes? {
        let first = lock.withLock { defer { looked = true }; return !looked }
        return first ? nil : try inner.read(item)
    }
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus { inner.add(item, secret: secret, tag: tag) }
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        inner.update(item, data: data, matchingTag: matchingTag, newTag: newTag)
    }
    func replace(_ item: KeychainItem, with secret: SecretBytes) throws { try inner.replace(item, with: secret) }
    func remove(_ item: KeychainItem) throws { try inner.remove(item) }
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus { inner.remove(item, matchingTag: matchingTag) }
}

/// The shared keychain as an app sees it that stops while it makes a new key, until `goOn`.
private final class SlowKeychain: KeychainItemStore, @unchecked Sendable {
    /// Right after the new key is there, or right before it is put in the place of the removed one.
    enum Stop { case madeTheNewKey, replacing }
    private let stop: Stop
    private let inner: MemoryKeychainItems
    private let gate = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var waits = false
    var isWaiting: Bool { lock.withLock { waits } }

    init(_ inner: MemoryKeychainItems, at stop: Stop) { self.inner = inner; self.stop = stop }
    func goOn() { gate.signal() }
    private func wait() {
        lock.withLock { waits = true }
        gate.wait()
    }

    func replace(_ item: KeychainItem, with secret: SecretBytes) throws {
        if stop == .replacing { wait() }
        try inner.replace(item, with: secret)
    }
    func read(_ item: KeychainItem) throws -> SecretBytes? { try inner.read(item) }
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus {
        let status = inner.add(item, secret: secret, tag: tag)
        if stop == .madeTheNewKey, item.service.hasSuffix(".later") { wait() }
        return status
    }
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        inner.update(item, data: data, matchingTag: matchingTag, newTag: newTag)
    }
    func remove(_ item: KeychainItem) throws { try inner.remove(item) }
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus { inner.remove(item, matchingTag: matchingTag) }
}

/// One device's way to a home that serves the history and the records to members only, as a real one does under
/// `policy.history: members`: once `removed` names the device's key, that key hears `refused:revoked` and never sees why.
final class MembersOnly: HomeTransport, @unchecked Sendable {
    private let home: any HomeTransport
    private let keys: any AsyncKeyProvider
    private let lock = NSLock()
    private var gone: Set<String> = []
    private var broken = false
    /// Every call breaks off, though the home is there.
    var breaksOff: Bool {
        get { lock.withLock { broken } }
        set { lock.withLock { broken = newValue } }
    }

    private var takes = false
    /// It still takes changes of the library, and answers nothing else to a key it calls removed.
    var takesChanges: Bool {
        get { lock.withLock { takes } }
        set { lock.withLock { takes = newValue } }
    }

    init(_ home: any HomeTransport, keys: any AsyncKeyProvider) { self.home = home; self.keys = keys }

    func remove(_ member: String) { lock.withLock { _ = gone.insert(member) } }

    func send(_ request: HttpRequest) async throws -> HttpAnswer {
        if breaksOff { throw URLError(.cannotParseResponse) }
        if takesChanges, request.method == .post, request.url.hasSuffix("/authority") { return try await home.send(request) }
        if ["/authority", "/records", "/changes"].contains(where: request.url.contains) {
            let call = request.headers.first { $0.name.lowercased() == "authorization" }?.value
            if let call {
                if let caller = SimHome.caller(call).map({ String($0.dropFirst("member:".count)) }), lock.withLock({ gone.contains(caller) }) {
                    let body = try JSONSerialization.data(withJSONObject: ["result": "refused:revoked"])
                    return HttpAnswer(status: 403, headers: [], body: body)
                }
            } else {
                // A request without a call is asked for one first, as every home does.
                let own = try await KeyCustody.keyID(of: keys)
                if lock.withLock({ gone.contains(own) }) {
                    return HttpAnswer(status: 401, headers: [Header(name: "WWW-Authenticate", value: "Colophon")], body: Data())
                }
            }
        }
        return try await home.send(request)
    }
}

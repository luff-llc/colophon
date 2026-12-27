import Foundation
import Testing
@testable import ColophonSession

@MainActor struct NoticesTests {
    private func deviceWithALaptop(home withHome: Bool = true) async throws -> (Device, SoftwareKeys, SimHome?) {
        let laptop = SoftwareKeys()
        if !withHome {
            let device = Device(additional: [AdditionalController(provider: laptop, label: "Laptop", roles: [.approve, .control, .recover])])
            await device.session.create()
            return (device, laptop, nil)
        }
        // With no home nothing witnesses time, so a change takes effect at once: the delay and the veto need a home.
        let home = SimHome()
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, request: make, transport: home)],
                            createWithoutHome: false, additional: [AdditionalController(provider: laptop, label: "Laptop", roles: [.approve, .control, .recover])])
        await device.session.create()
        device.session.stopSync()
        return (device, laptop, home)
    }

    /// The laptop alone signs a change: it waits, and the owner, who did not sign it, may call it off until it is due.
    @Test func aWaitingChangeIsShownWithItsSignerAndDueTimeAndOneCallCancelsIt() async throws {
        let (device, laptop, simHome) = try await deviceWithALaptop()
        let home = try #require(simHome)
        try await makeChangesWait(device.session, owner: device.owner)
        #expect(device.session.notices.waiting.isEmpty)
        try await changeAsLaptop(device, laptop: laptop)
        await device.session.refresh()
        #expect(await device.session.syncNow())
        let waiting = try #require(device.session.notices.waiting.first, "the change is shown")
        let laptopID = try await KeyCustody.keyID(of: laptop)
        #expect(waiting.by == laptopID)
        #expect(waiting.homes && waiting.homeEndpoints.contains { $0.hasPrefix("https://second.example") }, "\(waiting)")
        #expect(waiting.dueMs >= waiting.issuedMs + 3_600_000)
        #expect(device.session.notices.mayCancelWaiting)
        #expect(device.session.homes.count == 1, "not in before it is due")
        let card = try #require(GateModel.notices(device.session.notices, names: device.session.keyNames, offersStopAll: false).first { $0.id.hasPrefix("library.notice.waiting.") })
        #expect(card.lines.contains("Made by “Laptop”."), "\(card.lines)")
        #expect(card.lines.contains { $0.hasPrefix("If this wasn’t you, tap Stop This Change before ") }, "\(card.lines)")
        #expect(card.controls.map(\.action) == [.cancelChanges([waiting.id])])
        #expect(try await device.session.cancelChanges(only: [waiting.id]).isPlain)
        #expect(device.session.notices.waiting.isEmpty, "a change called off no longer waits")
        #expect(await device.session.syncNow())
        #expect(device.session.notices.waiting.isEmpty)
        #expect(device.session.homes.map(\.id) == [home.id])
    }

    /// Stopping what waits stops what the person read. Another app of this device makes a second change meanwhile, which
    /// this one doesn't know of: nothing is stopped, and it is there to read. Then a stop works at once.
    @Test func anotherChangeIsReadBeforeItIsStopped() async throws {
        let world = try await JoinCheckTests.World()
        let flow = world.owner, session = try #require(world.owner.session)
        session.stopSync()
        // It hears of the other app's changes from their folder, sometimes before the next line here. Not in this test.
        session.watchTask?.cancel()
        await session.flushExternalChanges()
        try await makeChangesWait(session, owner: world.ownerApp.keychain.ownerKeys)
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        let read = flow.waitingChanges
        try #require(read.count == 1)
        try await addKeyElsewhere(world, label: "Laptop")
        try #require(flow.waitingChanges.count == 1, "this session doesn't know of it yet")
        await flow.stopChanges(read)
        #expect(flow.notice?.kind == .waitingChanged && flow.waitingChanges.count == 2, "\(String(describing: flow.notice))")
        // Read before, and one of them does something else now.
        var otherwise = flow.waitingChanges
        otherwise[0].does.putsOut = [.init(name: "Sam’s iPod")]
        await flow.stopChanges(otherwise)
        #expect(flow.notice?.kind == .waitingChanged && flow.waitingChanges.count == 2, "\(String(describing: flow.notice))")

        await flow.stopChanges(flow.waitingChanges)
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")
        await flow.stopChanges(read)
        #expect(flow.notice?.kind == .changeNoLongerWaits)

        // One that was read waits no more: the rest is stopped, and the person is told.
        try await session.addController(SoftwareKeys(), label: "Desk", roles: [.approve, .control])
        await flow.stopChanges(read + flow.waitingChanges)
        #expect(flow.waitingChanges.isEmpty && flow.notice?.kind == .changesStopped(StoppedChanges(gone: read.map(\.id))), "\(String(describing: flow.notice))")

        // Whoever keeps making changes can't hold off a stop of everything.
        try await session.addController(SoftwareKeys(), label: "Watch", roles: [.approve, .control])
        try await addKeyElsewhere(world, label: "Television")
        await flow.stopAllChanges()
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")
        #expect(!session.libraryKeys.contains { ["Watch", "Television"].contains($0.label) })
        await world.lock()
    }
    /// Finishing a waiting change can ask about devices it would leave behind. Whoever stops all that waits instead has
    /// answered: the question goes, and the change isn't made after all.
    @Test func aStopAnswersTheQuestionAboutDevicesLeftBehind() async throws {
        let world = try await JoinCheckTests.World()
        let flow = world.owner, session = try #require(world.owner.session)
        session.stopSync()
        try await makeChangesWait(session, owner: world.ownerApp.keychain.ownerKeys)
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        let change = try #require(flow.waitingChanges.first)
        // As `finishChange` runs it, for a change that a device couldn't follow.
        await flow.manage { session in
            guard session.notices.waiting.contains(where: { $0.id == change.id }) else {
                flow.notice = LibraryNotice(kind: .changeNoLongerWaits)
                return
            }
            throw SessionError.leavesBehind([LibraryLeftBehind(id: "m1", name: "iPad")])
        }
        try #require(flow.leavingBehind != nil)
        await flow.stopAllChanges()
        #expect(flow.leavingBehind == nil && flow.waitingChanges.isEmpty)
        await flow.continueLeavingBehind()
        #expect(flow.waitingChanges.isEmpty && flow.leavingBehind == nil && !session.libraryKeys.contains { $0.label == "Tablet" })
        // Asked for by its old row, it says why nothing happens.
        await flow.finishChange(change)
        #expect(flow.notice?.kind == .changeNoLongerWaits, "\(String(describing: flow.notice))")
        await world.lock()
    }
    /// Another app of the owner's device, over the same records, adds a key: the change waits.
    private func addKeyElsewhere(_ world: JoinCheckTests.World, label: String) async throws {
        var app = world.ownerApp
        app.privateContainer = world.fixture.root.appendingPathComponent("Other/private")
        let flow = world.fixture.flow(app, named: "Other")
        await flow.start()
        let session = try #require(flow.session, "\(flow.state)")
        session.stopSync()
        try await session.addController(SoftwareKeys(), label: label, roles: [.approve, .control])
        await session.lock()
    }

    /// A stop that no home answered counts on this device only, and says so until a home has it.
    @Test func aStopTheHomeDoesNotHaveYetSaysSo() async throws {
        let (device, _, simHome) = try await deviceWithALaptop()
        let home = try #require(simHome), session = device.session
        try await makeChangesWait(session, owner: device.owner)
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        try #require(await session.syncNow())
        #expect(await session.homesHaveAll())
        home.online = false
        let stopped = try await session.cancelChanges(only: session.notices.waiting.map(\.id))
        #expect(stopped == StoppedChanges(isAtHome: false) && session.notices.waiting.isEmpty)
        #expect(NoticeWords.stopped(stopped).contains("Your home hasn’t confirmed it yet"))
        home.online = true
        #expect(await session.syncNow())
        #expect(await session.homesHaveAll())
    }

    /// A home that says no to the stop, or that has another device's change first, keeps it from being made at all: it is
    /// never told as done. A stop of everything catches up and is signed again.
    @Test func aStopThatComesSecondIsNotMadeAndAStopOfEverythingIsSignedAgain() async throws {
        let (device, _, simHome) = try await deviceWithALaptop()
        let home = try #require(simHome), session = device.session
        try await makeChangesWait(session, owner: device.owner)
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        try #require(await session.syncNow())
        let read = session.notices.waiting.map(\.id)
        try #require(read.count == 1)

        home.answer = { $0.method == .post && $0.url.hasSuffix("/authority") ? HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notGranted")) : nil }
        await #expect(throws: SessionError.changeRefused("refused:notGranted")) { try await session.cancelChanges(only: read) }
        #expect(session.notices.waiting.map(\.id) == read, "nothing was stopped")
        home.answer = nil
        try #require(await session.syncNow())

        // Another device with the same keys, whose change reaches the home and not this device.
        let other = Device(medium: MemoryMedium(files: device.medium.snapshot()), member: device.member, owner: device.owner,
                           homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, transport: home)], createWithoutHome: false)
        await other.session.restore()
        other.session.stopSync()
        try #require(await other.session.syncNow())
        try await other.session.addController(SoftwareKeys(), label: "Watch", roles: [.approve, .control])
        await #expect(throws: SessionError.changeRefused("fork")) { try await session.cancelChanges(only: read) }
        #expect(session.notices.waiting.map(\.id) == read, "nothing was stopped")
        #expect(try await session.cancelAllChanges().isPlain)
        #expect(session.notices.waiting.isEmpty)
        try #require(await other.session.syncNow())
        #expect(other.session.notices.waiting.isEmpty, "the home has the stop")
        #expect(!session.libraryKeys.contains { ["Tablet", "Watch"].contains($0.label) })
    }

    /// The home has a change from an offer and a later one only from a sync. The next is offered to it all the same before
    /// this device keeps it, and so is one made right after another.
    @Test func aChangeIsOfferedFirstWhateverToldThatTheHomeHasTheOnesBefore() async throws {
        let (device, _, simHome) = try await deviceWithALaptop()
        let home = try #require(simHome), session = device.session
        try #require(await session.syncNow())
        func add(_ label: String) async throws { try await session.addController(SoftwareKeys(), label: label, roles: [.approve]) }
        func isRefused(_ label: String) async {
            home.answer = { $0.method == .post && $0.url.hasSuffix("/authority") ? HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notGranted")) : nil }
            await #expect(throws: SessionError.changeRefused("refused:notGranted")) { try await add(label) }
            home.answer = nil
            #expect(!session.libraryKeys.contains { $0.label == label }, "\(label) was kept")
        }
        try await add("First")
        await isRefused("Right after")
        // A sync takes the home further than the offer did.
        home.online = false
        try await add("Kept")
        home.online = true
        try #require(await session.syncNow())
        await isRefused("After the sync")
        #expect(["First", "Kept"].allSatisfy { label in session.libraryKeys.contains { $0.label == label } })
        #expect(await session.syncNow())
        #expect(await session.homesHaveAll())
    }

    /// The permission this app asked for to bring items in is not shown as a change. It doesn't keep the others from being
    /// stopped, and is stopped with them: the person is told before, and it can be asked for again. A request file someone
    /// else left in the library's folder hides nothing.
    @Test func thisDevicesOwnBringInDoesNotHoldOffAStop() async throws {
        let world = try await JoinCheckTests.World()
        let flow = world.owner, session = try #require(world.owner.session)
        session.stopSync()
        try await makeChangesWait(session, owner: world.ownerApp.keychain.ownerKeys)
        let stranger = SoftwareKeys(), keys = try await stranger.publicKeys()
        let spec = RequestSpec(account: world.library, signing: keys.signing, agreement: keys.agreement, label: "Reader", kind: .device,
                               termsJson: SessionWorker.terms(namespaces: ["reading.saved"], access: [.write], expires: nil, budget: nil),
                               created: try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000) - 1000),
                               custody: nil, operator: nil, endpoints: [])
        let request = try AccountRequest.prepare(spec: spec)
        let sig = try await stranger.sign(body: try request.step().body)
        let raw = try request.finish(signature: Signature(signature: sig, authenticatorData: nil, clientData: nil)).raw
        await #expect(throws: CombineFailure.pendingAccess) { try await session.worker.approveImportRequest(raw, spaces: ["reading.saved"]) }
        let medium = try #require(try world.ownerApp.records.resolve() as? MemoryMedium)
        medium.put("requests/bring-in/\(try await KeyCustody.keyID(of: stranger)).json", raw)
        await session.refresh()
        #expect(session.notices.waiting.count == 1 && !session.notices.stopsBringIn, "shown, whatever files there are")
        await flow.stopChanges(flow.waitingChanges)
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")

        let importer = SoftwareKeys(), spaces = ["reading.saved"]
        func ask() async {
            await #expect(throws: CombineFailure.pendingAccess) { try await session.worker.requestImportAccess(key: importer, spaces: spaces, label: "Reader") }
            await session.refresh()
        }
        await ask()
        #expect(session.notices.waiting.isEmpty && flow.stopsBringIn)
        await flow.stopChanges(flow.waitingChanges)
        #expect(flow.notice?.kind == .onlyBringInWaits)
        flow.dismissNotice()

        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        try #require(flow.waitingChanges.count == 1)
        let card = try #require(GateModel.notices(session.notices, offersStopAll: false).first)
        #expect(card.controls.first?.confirmation?.message == LibraryFlowWords.StopChange.message(bringIn: true))
        #expect(try await session.worker.importRequest(key: importer, spaces: spaces)?.state == .pending)
        await flow.stopChanges(flow.waitingChanges)
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")
        #expect(!flow.stopsBringIn, "the bring-in was stopped with it")
        #expect(try await session.worker.importRequest(key: importer, spaces: spaces) == nil, "it is asked for again, not waited for")
        await ask()
        #expect(flow.stopsBringIn)
        await world.lock()
    }

    @Test func vetoingSomethingThatIsNotPendingIsRefusedWithATypedError() async throws {
        let device = Device()
        await device.session.create()
        let before = device.medium.snapshot().count
        await #expect(throws: ColophonError.self) { try await device.session.veto(String(repeating: "0", count: 64)) }
        #expect(device.medium.snapshot().count == before, "a refused veto stores nothing")
    }

    @Test func aChangeNoKeyOnThisDeviceSignedIsShownAfterwardsUntilTheyAcknowledge() async throws {
        let (device, laptop, _) = try await deviceWithALaptop(home: false)
        // The laptop's key is not on this device: a change it makes alone takes effect at once and is shown afterwards.
        try await changeAsLaptop(device, laptop: laptop)
        let later = Device(medium: device.medium, member: device.member, owner: device.owner)
        await later.session.restore()
        await later.session.refresh()
        let unseen = later.session.notices.unseenActivations
        #expect(!unseen.isEmpty, "an activation no key on this device signed is shown")
        for activation in unseen { await later.session.acknowledgeActivation(seq: activation.seq) }
        #expect(later.session.notices.unseenActivations.isEmpty, "acknowledged")
    }
}

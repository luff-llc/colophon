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
        let card = try #require(GateModel.notices(device.session.notices, names: device.session.keyNames).first { $0.id.hasPrefix("library.notice.waiting.") })
        #expect(card.lines.contains("Made by “Laptop”."), "\(card.lines)")
        #expect(card.lines.contains { $0.hasPrefix("If this wasn’t you, tap Stop This Change before ") }, "\(card.lines)")
        #expect(card.controls.map(\.action) == [.cancelChanges([waiting.id])])
        try await device.session.cancelChanges(only: [waiting.id])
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
        #expect(flow.waitingChanges.isEmpty && flow.notice?.kind == .restStopped, "\(String(describing: flow.notice))")

        // Whoever keeps making changes can't hold off a stop of everything.
        try await session.addController(SoftwareKeys(), label: "Watch", roles: [.approve, .control])
        try await addKeyElsewhere(world, label: "Television")
        await flow.stopAllChanges()
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")
        #expect(!session.libraryKeys.contains { ["Watch", "Television"].contains($0.label) })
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

    /// The permission this device asked for to bring items in is not shown as a change. It doesn't keep the others from
    /// being stopped, and is stopped with them.
    @Test func thisDevicesOwnBringInDoesNotHoldOffAStop() async throws {
        let world = try await JoinCheckTests.World()
        let flow = world.owner, session = try #require(world.owner.session)
        session.stopSync()
        try await makeChangesWait(session, owner: world.ownerApp.keychain.ownerKeys)
        let importer = SoftwareKeys(), keys = try await importer.publicKeys()
        let spec = RequestSpec(account: world.library, signing: keys.signing, agreement: keys.agreement, label: "Reader", kind: .device,
                               termsJson: SessionWorker.terms(namespaces: ["reading.saved"], access: [.write], expires: nil, budget: nil),
                               created: try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000) - 1000),
                               custody: nil, operator: nil, endpoints: [])
        let request = try AccountRequest.prepare(spec: spec)
        let sig = try await importer.sign(body: try request.step().body)
        let raw = try request.finish(signature: Signature(signature: sig, authenticatorData: nil, clientData: nil)).raw
        await #expect(throws: CombineFailure.pendingAccess) { try await session.worker.approveImportRequest(raw, spaces: ["reading.saved"]) }
        await session.refresh()
        let bringIn = try #require(session.notices.waiting.first { !$0.admits.isEmpty })
        // This device asked for it itself.
        let path = "requests/bring-in/\(try #require(bringIn.admits.first).id).json"
        let medium = try #require(try world.ownerApp.records.resolve() as? MemoryMedium)
        medium.put(path, raw)
        await session.refresh()
        try #require(session.notices.waiting.isEmpty)
        await flow.stopChanges(flow.waitingChanges)
        #expect(flow.notice?.kind == .changeNoLongerWaits)

        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        let read = flow.waitingChanges
        try #require(read.count == 1 && read.first?.id != bringIn.id)
        await flow.stopChanges(read)
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil, "\(String(describing: flow.notice))")
        // Without the note it would be shown like any other, if it still waited.
        medium.remove(path)
        await session.refresh()
        #expect(session.notices.waiting.isEmpty, "the bring-in was stopped with it")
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

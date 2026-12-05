import Foundation
import Testing
import ColophonKit
import ColophonSavedKit
@testable import ColophonSession

/// `appointHomes` against the REAL relay (`RelayHome`): an account created without a home appoints one later and adds a
/// passkey-form controller in one transition. Every session and relay run on one clock the test moves, and the relay has
/// no scheduler timer (heads are published by `RelayHome.tick`), so nothing waits on real time.
@MainActor @Suite(.serialized) struct AppointHomesTests {
    nonisolated private static let t0: Int64 = 1_795_165_200_000 // 2026-11-20T09:00:00Z

    @Test func appointmentRefusesHomeRequestingRecords() async throws {
        let home = SimHome()
        let config = HomeConfiguration(endpoint: URL(string: home.base + "/")!, request: { account in
            try home.memberRequest(account: account, createdMs: home.now() - 5000,
                terms: #"{"serves":["home"],"records":[{"namespace":"notes","access":"read"}]}"#)
        }, transport: home)
        let device = Device(homes: [config], createWithoutHome: false)
        await device.session.create()
        #expect(device.session.lastError?.contains("only home service") == true)
    }

    /// Starts its relay for the account the first time the session asks for the home's request; later calls (a second
    /// `appointHomes`) get a fresh request from the running relay.
    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func run(_ body: () throws -> Void) rethrows { try lock.withLock { if !done { try body(); done = true } } }
    }
    private func appointable(_ relay: RelayHome) -> HomeConfiguration {
        let once = Once()
        return HomeConfiguration(endpoint: URL(string: relay.base + "/")!, label: "Relay home", request: { account in
            try once.run { try relay.start(account: account) }
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())
    }
    private func joining(_ relay: RelayHome) -> HomeConfiguration { HomeConfiguration(endpoint: URL(string: relay.base + "/")!, transport: relay.transport()) }
    private func describe(_ device: Device) -> String {
        "phase \(device.session.phase) error \(device.session.lastError ?? "-") issues \(device.session.homeIssues) faults \(device.session.homeFaults.map { "\($0.fault.kind) \($0.fault.status.map(String.init) ?? "")" })"
    }
    /// Exchanges until clean, one relay pass after each exchange.
    private func settle(_ device: Device, _ relay: RelayHome, _ clock: TestClock) async throws {
        for _ in 0..<6 {
            clock.advance(1000)
            let ok = await device.session.syncNow()
            try await relay.tick()
            if ok, device.session.homeIssues.isEmpty, device.session.homeFaults.isEmpty { return }
        }
        Issue.record("did not settle: \(describe(device))")
    }
    private func items(_ device: Device) async throws -> Int {
        try await SavedStore(session: device.session).load(ItemsQuery(limit: 50)).get().total
    }
    private func save(_ device: Device, _ id: String) async throws {
        try await device.session.perform(try .saveLink(id: id, url: URL(string: "https://example.org/\(id)")!, title: id), observed: device.session.observedRevision)
    }
    /// A controller engine over `medium` (locked), to read the keyring as the account states it.
    private func controllerEngine(_ medium: MemoryMedium, id: String, account: String, clock: TestClock) async throws -> ColophonEngine {
        try await ColophonEngine.open(label: "test.controller", source: MediumSource(medium), listing: medium.listing().map { ListedPath(path: $0.path, version: $0.version) },
            identity: AccountIdentity(kind: .controller, id: id), account: account, namespaces: [], saved: nil,
            deviceKey: SecretBytes(copying: Data(repeating: 0x33, count: 32)), nowMs: clock.now)
    }
    /// The passkey opens its own slot with nothing else: the account unlocks by it alone.
    private func unlocksAlone(_ medium: MemoryMedium, passkey: TestPasskey, account: String, clock: TestClock) async throws -> Bool {
        let id = try await KeyCustody.keyID(of: passkey)
        let engine = try await controllerEngine(medium, id: id, account: account, clock: clock)
        let slots = try await engine.run { try $0.slots() }
        guard let slot = slots.first(where: { $0.controllers.map(\.id) == [id] }) else { return false }
        let inputs = try await engine.run { try $0.beginUnlockSlot(index: slot.index) }
        let secrets = try await KeyCustody([passkey]).answer(unlock: inputs)
        _ = try await engine.finishUnlockSlot(index: slot.index, secrets: secrets)
        let unlocked = try await engine.run { try $0.isUnlocked() }
        await engine.lock()
        return unlocked
    }
    private func transitions(_ medium: MemoryMedium) -> Int { medium.snapshot().keys.filter { $0.hasPrefix("transitions/") }.count }

    enum SyncMode: CaseIterable { case active, paused, suspended }

    @Test(arguments: SyncMode.allCases)
    func aJoinedDeviceCanConfigureAnAppointedHomeLive(_ mode: SyncMode) async throws {
        let first = Device()
        let second = Device(medium: first.medium, homes: [])
        let session = second.session
        defer { first.session.stopSync(); session.stopSync() }
        await first.session.create()
        await session.restore()
        try await approveByCode(joining: session, approving: first.session)
        await session.refresh()
        try #require(session.phase == .ready)

        let home = SimHome()
        let endpoint = try #require(URL(string: home.base + "/"))
        let appointment = HomeConfiguration(endpoint: endpoint, request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }, transport: home)
        first.session.stopSync()
        try #require(await first.session.appointHomes([appointment]) == .done)
        try #require(await first.session.syncNow())
        await session.refresh()
        try #require(session.homes.count == 1)
        await session.configureHomes([])
        #expect(session.hasConfiguredHomes == false)
        #expect(await session.syncNow() == false)

        let context = session.context
        let requestCount = home.requestLog.count
        switch mode {
        case .active: break
        case .paused: session.stopSync()
        case .suspended: await session.lock()
        }
        let configuration = HomeConfiguration(endpoint: endpoint, transport: home)
        await session.configureHomes([configuration])
        #expect(session.hasConfiguredHomes)
        if mode == .active {
            #expect(session.syncTask != nil)
        } else {
            #expect(session.syncState == .idle)
            #expect(session.syncTask == nil)
            #expect(home.requestLog.count == requestCount)
        }
        if mode == .suspended {
            #expect(session.phase == .locked)
            #expect(await session.syncNow() == false)
            await session.unlock()
            #expect(session.syncTask != nil)
        }
        session.stopSync()
        await session.drainSync()
        try #require(session.phase == .ready)
        #expect(session.context == context)

        let duplicate = SimHome(base: home.base)
        let equivalentEndpoint = try #require(URL(string: home.base))
        await session.configureHomes([HomeConfiguration(endpoint: equivalentEndpoint, transport: duplicate)])
        #expect(session.syncTask == nil)
        let beforeManualSync = home.requestLog.count
        #expect(await session.syncNow())
        #expect(home.requestLog.count > beforeManualSync)
        #expect(duplicate.requestLog.isEmpty)
    }

    /// (2) Created without a home, records written, then one `appointHomes` appoints the relay and adds a passkey (control,
    /// recover): done at once, the session uploads without a relaunch, a second device joins through the home and reads the
    /// records, and the passkey unlocks the account alone.
    @Test func aHomeAppointedLaterWithAPasskeyServesASecondDevice() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        #expect(first.session.homes.isEmpty && first.session.notices.noHome)
        try await save(first, "a"); try await save(first, "b")
        let account = try #require(first.session.libraryID)

        let passkey = TestPasskey()
        let outcome = try await first.session.appointHomes([appointable(relay)], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        #expect(outcome == .done, "no home before: final at once")
        #expect(passkey.assertCount == 1)
        #expect(first.session.homes.count == 1 && !first.session.notices.noHome, "\(first.session.homes)")
        #expect(first.session.syncState != .disabled, "the running session syncs with the appointed home")
        let passkeyID = try await KeyCustody.keyID(of: passkey)
        let keyring = try await controllerEngine(first.medium, id: passkeyID, account: account, clock: clock)
        let controllers = try await keyring.run { try $0.controllers() }
        await keyring.lock()
        let added = try #require(controllers.first { $0.id == passkeyID })
        #expect(added.roles == [.control, .recover] && added.hasSlot && !added.provisional && added.form == .webauthn)
        try await settle(first, relay, clock)

        // A second device holding the account's history (as a folder would deliver it), and no records, joins through the home.
        let second = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                            homes: [joining(relay)], createWithoutHome: false, clock: { clock.date })
        await second.session.restore()
        second.session.stopSync()
        guard case .waitingForApproval = second.session.phase else { Issue.record("expected waiting, got \(describe(second))"); return }
        try await approveByCode(joining: second.session, approving: first.session)
        try await settle(first, relay, clock)
        try await settle(second, relay, clock)
        await second.session.refresh()
        #expect(second.session.phase == .ready, "\(describe(second))")
        try await settle(second, relay, clock)
        #expect(try await items(second) == 2, "the second device reads, through the home, what was written before the home existed")
        #expect(try await unlocksAlone(second.medium, passkey: passkey, account: account, clock: clock), "the passkey unlocks alone")
    }

    /// (3) A call that stops after any one of its steps (the transition signed, then recorded, then the slot built) is
    /// finished by the same call on a relaunched session: one transition, one controller, one slot, one home.
    @Test(arguments: [SessionWorker.AppointStep.signed, .recorded, .slotted])
    func aCallStoppedBetweenStepsIsFinishedByCallingAgain(_ step: SessionWorker.AppointStep) async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-crash", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready)
        try await save(first, "a")
        let account = try #require(first.session.libraryID)
        let home = appointable(relay)
        let passkey = TestPasskey()
        await first.session.worker.setAppointStopForTests(step)
        await #expect(throws: SessionWorker.AppointStopped.self) {
            try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        }
        first.session.stopSync()
        #expect(transitions(first.medium) == 1, "one transition signed before the stop")
        #expect(passkey.assertCount == 1)

        let again = first.relaunch()
        await again.restore()
        clock.advance(1000)
        let outcome = try await again.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        again.stopSync()
        #expect(outcome == .done)
        #expect(passkey.assertCount == (step == .slotted ? 1 : 2), "resume needs one fresh PRF get only if the slot was absent")
        #expect(transitions(first.medium) == 1, "nothing was appointed or added twice")
        #expect(again.homes.count == 1)
        let passkeyID = try await KeyCustody.keyID(of: passkey)
        let keyring = try await controllerEngine(first.medium, id: passkeyID, account: account, clock: clock)
        let controllers = try await keyring.run { try $0.controllers() }
        let slots = try await keyring.run { try $0.slots() }
        await keyring.lock()
        #expect(controllers.filter { $0.id == passkeyID }.count == 1 && controllers.count == 2)
        #expect(slots.filter { $0.controllers.map(\.id) == [passkeyID] }.count == 1, "one slot of the passkey's own")
        #expect(try await unlocksAlone(first.medium, passkey: passkey, account: account, clock: clock))
    }

    /// (4) With a home already current the same call is an ordinary pending transition: it answers `.pending`, and calling
    /// it again answers the same transition without signing another.
    @Test func withAHomeAlreadyCurrentTheCallIsPending() async throws {
        let clock = TestClock(Self.t0)
        let current = RelayHome(base: "https://appoint.test/v1/accounts/swift-a", port: RelayHome.freePort(), clock: { clock.now })
        let next = RelayHome(base: "https://appoint.test/v1/accounts/swift-b", port: RelayHome.freePort(), clock: { clock.now })
        defer { current.stop(); next.stop() }
        let first = Device(homes: [appointable(current)], createWithoutHome: false, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, current, clock)
        let before = transitions(first.medium)
        let passkey = TestPasskey()
        let home = appointable(next)
        let outcome = try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        guard case .pending(let digests) = outcome, digests.count == 1, let digest = digests.first else { Issue.record("expected one pending, got \(outcome)"); return }
        #expect(transitions(first.medium) == before + 1)
        #expect(first.session.homes.count == 1, "not appointed before its delay")
        #expect(first.session.notices.pending.contains { $0.digest == digest })
        clock.advance(1000)
        let repeated = try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        #expect(repeated == .pending(transitions: [digest]), "the same transition, not a second one")
        #expect(transitions(first.medium) == before + 1)
    }

    /// (5) Adopting a key on a library that has a home: added with the library's other control key (the passkey) as
    /// cosigner, the owner and it are every control key, so the change is a full set (spec §8.7) and the new key is current
    /// once the home's head covers its activation. The clock moves a few seconds, never past the library's delay.
    @Test func aKeyAddedWithEveryControlKeyIsCurrentWithoutTheDelay() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-adopt", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let account = try #require(first.session.libraryID)
        let passkey = TestPasskey()
        try #require(try await first.session.appointHomes([appointable(relay)], adding: (key: passkey, label: "Passkey", roles: [.control, .recover])) == .done)
        first.session.stopSync()
        try await settle(first, relay, clock)

        let adopted = TestPasskey()
        try await first.session.addController(adopted, label: "New passkey", roles: [.approve, .control, .recover], immediate: false,
                                              cosigners: [passkey])
        first.session.stopSync()
        let id = try await KeyCustody.keyID(of: adopted)
        let ownerID = try await KeyCustody.keyID(of: first.owner)
        // The call returns with the activation recorded at the clock the home last signed a head at, so it is final
        // (§8.7) once the home signs a later head covering it and the device records that: the clock moves a second
        // per exchange until then, a few seconds in all.
        for _ in 0..<10 {
            try await settle(first, relay, clock)
            let engine = try await controllerEngine(first.medium, id: ownerID, account: account, clock: clock)
            let held = try await engine.run { try $0.controllers() }.first { $0.id == id }
            await engine.lock()
            if held?.provisional == false { break }
            clock.advance(1000)
        }
        let keyring = try await controllerEngine(first.medium, id: ownerID, account: account, clock: clock)
        let controllers = try await keyring.run { try $0.controllers() }
        let delay = try await keyring.run { try $0.policy() }.recoveryDelay
        await keyring.lock()
        let added = try #require(controllers.first { $0.id == id }, "the new key is in the keyring: \(controllers.map(\.id))")
        #expect(!added.provisional && !added.suspended && added.roles.contains(.control), "current, not pending")
        #expect(first.session.notices.pending.isEmpty, "nothing waits out the delay")
        #expect(clock.now - Self.t0 < Int64(delay) * 1000, "the clock never passed the library's delay")
        // The session builds the new key's own slot by itself after a pass that finds it current: never called again.
        try await settle(first, relay, clock)
        #expect(try await unlocksAlone(first.medium, passkey: adopted, account: account, clock: clock), "the new key unlocks alone")
    }

    /// (5b) The same key added with the owner alone (not every control key): it waits out the library's delay, and while
    /// it waits the session builds no slot and asks neither key for anything more.
    @Test func aKeyAddedByTheOwnerAloneGetsNoSlotWhileItWaits() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-adopt-alone", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let account = try #require(first.session.libraryID)
        let passkey = TestPasskey()
        try #require(try await first.session.appointHomes([appointable(relay)], adding: (key: passkey, label: "Passkey", roles: [.control, .recover])) == .done)
        first.session.stopSync()
        try await settle(first, relay, clock)

        let adopted = TestPasskey()
        try await first.session.addController(adopted, label: "New passkey", roles: [.approve, .control, .recover], immediate: false)
        first.session.stopSync()
        let prompts = (adopted.assertCount + adopted.prfRequests, passkey.assertCount + passkey.prfRequests)
        for _ in 0..<3 { try await settle(first, relay, clock) }
        #expect(first.session.notices.pending.count == 1, "waiting out the delay: \(describe(first))")
        #expect(!(try await unlocksAlone(first.medium, passkey: adopted, account: account, clock: clock)), "no slot while it waits")
        #expect((adopted.assertCount + adopted.prfRequests, passkey.assertCount + passkey.prfRequests) == prompts, "no further prompts while it waits")
    }

    /// A home that answers with another identity after a crash (same endpoint, another member) is not appointed again: the
    /// pending appointment names its endpoint. A request that does not name the configured endpoint is refused unsigned.
    @Test func aHomeIsBoundByItsEndpointNotByTheMemberItAnswersWith() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-rotating", port: RelayHome.freePort(), clock: { clock.now })
        let impostor = RelayHome(base: relay.base, port: RelayHome.freePort(), clock: { clock.now })
        let elsewhere = RelayHome(base: "https://elsewhere.test/v1/accounts/swift", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready)
        // A request for another endpoint than the configured one: refused before anything is signed.
        let wrong = HomeConfiguration(endpoint: URL(string: relay.base + "/")!, request: { try elsewhere.memberRequest(account: $0) }, transport: relay.transport())
        await #expect(throws: SessionError.invalidCommand) { try await first.session.appointHomes([wrong]) }
        #expect(transitions(first.medium) == 0)
        // The first call stops once its transition is signed; the home then answers as another member.
        let started = Once()
        let rotating = HomeConfiguration(endpoint: URL(string: relay.base + "/")!, request: { account in
            var first = false
            try started.run { try relay.start(account: account); first = true }
            return try (first ? relay : impostor).memberRequest(account: account)
        }, transport: relay.transport())
        await first.session.worker.setAppointStopForTests(.signed)
        await #expect(throws: SessionWorker.AppointStopped.self) { try await first.session.appointHomes([rotating]) }
        first.session.stopSync()
        let again = first.relaunch()
        await again.restore()
        let outcome = try await again.appointHomes([rotating])
        again.stopSync()
        #expect(outcome == .done)
        #expect(transitions(first.medium) == 1, "not appointed twice")
        #expect(again.homes.map(\.id) == [relay.id], "the home first appointed, not the impostor")
    }

    /// A key already in the keyring with other roles than asked is refused, not taken as done; nothing is signed.
    @Test func anExistingKeyWithOtherRolesIsRefused() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-roles", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        let key = SoftwareKeys()
        try await first.session.addController(key, label: "Key", roles: [.approve], immediate: true)
        let before = first.medium.snapshot().count
        await #expect(throws: SessionError.invalidCommand) {
            try await first.session.appointHomes([appointable(relay)], adding: (key: key, label: "Key", roles: [.control, .recover]))
        }
        #expect(first.medium.snapshot().count == before && transitions(first.medium) == 0, "nothing signed")
        #expect(first.session.homes.isEmpty)
    }

    /// A key that is a controller but held only in a combined [owner, key] slot gets its own slot: done means it unlocks alone.
    @Test func aKeyInOnlyACombinedSlotGetsItsOwn() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-combined", port: RelayHome.freePort(), clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        let account = try #require(first.session.libraryID)
        let key = SoftwareKeys()
        try await first.session.addController(key, label: "Key", roles: [.approve], immediate: true)
        let ownerID = try await KeyCustody.keyID(of: first.owner), keyID = try await KeyCustody.keyID(of: key)
        // The owner builds a slot both keys must open together.
        let owner = try await controllerEngine(first.medium, id: ownerID, account: account, clock: clock)
        let own = try #require(try await owner.run { try $0.slots() }.first { $0.controllers.map(\.id) == [ownerID] })
        let custody = try await KeyCustody([first.owner, key])
        let inputs = try await owner.run { try $0.beginUnlockSlot(index: own.index) }
        _ = try await owner.finishUnlockSlot(index: own.index, secrets: try await custody.answer(unlock: inputs))
        let written = try await owner.execute(custody: custody) { e in
            try withEntropy(32) { try e.beginAddSlot(signer: ownerID, plan: SlotPlan(controllers: [ownerID, keyID], label: "Both"), entropy: $0) }
        }
        await owner.lock()
        try first.medium.write(written.stores.map { MediumWrite(path: $0.path, bytes: $0.bytes) })
        let outcome = try await first.session.appointHomes([appointable(relay)], adding: (key: key, label: "Key", roles: [.approve]))
        first.session.stopSync()
        #expect(outcome == .done)
        let keyring = try await controllerEngine(first.medium, id: keyID, account: account, clock: clock)
        let slots = try await keyring.run { try $0.slots() }
        await keyring.lock()
        #expect(slots.filter { $0.controllers.map(\.id) == [keyID] }.count == 1, "its own slot was built")
        #expect(slots.contains { Set($0.controllers.map(\.id)) == [ownerID, keyID] })
    }
}

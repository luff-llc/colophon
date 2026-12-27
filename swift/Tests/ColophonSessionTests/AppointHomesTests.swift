import Foundation
import Testing
import ColophonKit
import ColophonSavedKit
@testable import ColophonSession

/// `appointHomes` against the REAL relay (`RelayHome`): an account created without a home appoints one later and adds a
/// passkey-form controller in one change of law. Every session and relay run on one clock the test moves, and the relay has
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
    /// A home that records what it was given before it answers the next request, as one with its own scheduler does: a
    /// removal checks within one step that the home holds it.
    private struct Prompt: HomeTransport {
        let relay: RelayHome, inner: any HomeTransport, clock: TestClock
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            // A home signs one head for one moment, so time passes before it takes something.
            if request.method != .get { clock.advance(1000) }
            let answer = try await inner.send(request)
            if request.method != .get { try await relay.tick() }
            return answer
        }
    }
    private func prompt(_ relay: RelayHome, _ clock: TestClock) -> HomeConfiguration {
        let once = Once()
        return HomeConfiguration(endpoint: URL(string: relay.base + "/")!, label: "Relay home", request: { account in
            try once.run { try relay.start(account: account) }
            return try relay.memberRequest(account: account)
        }, transport: Prompt(relay: relay, inner: relay.transport(), clock: clock))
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
    /// The changes of law the library's owners have signed.
    private func changes(_ medium: MemoryMedium) -> Int {
        medium.snapshot().filter { path, bytes in
            guard path.hasPrefix("authority/"), let envelope = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                  let body = (envelope["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
                  let entry = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let operation = entry["operation"] as? String
            else { return false }
            return operation == "amend" || operation == "propose"
        }.count
    }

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
            #expect(session.syncOn)
        } else {
            #expect(session.syncState == .idle)
            #expect(!session.syncOn)
            #expect(home.requestLog.count == requestCount)
        }
        if mode == .suspended {
            #expect(session.phase == .locked)
            #expect(await session.syncNow() == false)
            await session.unlock()
            #expect(session.syncOn)
        }
        session.stopSync()
        await session.drainSync()
        try #require(session.phase == .ready)
        #expect(session.context == context)

        let duplicate = SimHome(base: home.base)
        let equivalentEndpoint = try #require(URL(string: home.base))
        await session.configureHomes([HomeConfiguration(endpoint: equivalentEndpoint, transport: duplicate)])
        #expect(!session.syncOn)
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
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift", clock: { clock.now })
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

    /// (3) A call that stops after any one of its steps (the change signed and recorded, then the slot built) is
    /// finished by the same call on a relaunched session: one change, one controller, one slot, one home.
    @Test(arguments: [SessionWorker.AppointStep.signed, .slotted])
    func aCallStoppedBetweenStepsIsFinishedByCallingAgain(_ step: SessionWorker.AppointStep) async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-crash", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready)
        try await save(first, "a")
        let account = try #require(first.session.libraryID)
        let home = appointable(relay)
        let passkey = TestPasskey()
        let before = changes(first.medium)
        await first.session.worker.setAppointStopForTests(step)
        await #expect(throws: SessionWorker.AppointStopped.self) {
            try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        }
        first.session.stopSync()
        #expect(changes(first.medium) == before + 1, "one change signed before the stop")
        #expect(passkey.assertCount == 1)

        let again = first.relaunch()
        await again.restore()
        clock.advance(1000)
        let outcome = try await again.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        again.stopSync()
        #expect(outcome == .done)
        #expect(passkey.assertCount == (step == .slotted ? 1 : 2), "resume needs one fresh PRF get only if the slot was absent")
        #expect(changes(first.medium) == before + 1, "nothing was appointed or added twice")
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

    /// (4) When the library's law makes changes wait, the call answers `.pending`; calling it again answers the same change
    /// without signing another, and once that is due it is done.
    @Test func whenTheLawMakesChangesWaitTheCallIsPending() async throws {
        let clock = TestClock(Self.t0)
        let current = RelayHome(base: "https://appoint.test/v1/accounts/swift-a", clock: { clock.now })
        let next = RelayHome(base: "https://appoint.test/v1/accounts/swift-b", clock: { clock.now })
        defer { current.stop(); next.stop() }
        let first = Device(homes: [appointable(current)], createWithoutHome: false, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, current, clock)
        try await makeChangesWait(first.session, owner: first.owner)
        let before = changes(first.medium)
        let passkey = TestPasskey()
        let home = appointable(next)
        let outcome = try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        guard case .pending(let ids) = outcome, ids.count == 1, let id = ids.first else { Issue.record("expected one pending, got \(outcome)"); return }
        #expect(changes(first.medium) == before + 1)
        #expect(first.session.homes.count == 1, "not appointed before its delay")
        #expect(first.session.notices.waiting.contains { $0.id == id })
        clock.advance(1000)
        let repeated = try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        #expect(repeated == .pending(changes: [id]), "the same change, not a second one")
        #expect(changes(first.medium) == before + 1)
        try await settle(first, current, clock)
        clock.advance(3_601_000)
        let due = try await first.session.appointHomes([home], adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        first.session.stopSync()
        #expect(due == .done)
        #expect(first.session.homes.count == 2)
        #expect(changes(first.medium) == before + 1, "nothing was signed twice")
    }

    /// (5) Adopting a key on a library that has a home: the owner signs, the new key proves it is held, and it is current
    /// with its own slot when the call returns.
    @Test func aKeyAddedByTheOwnerIsCurrentAtOnce() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-adopt", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let account = try #require(first.session.libraryID)
        let passkey = TestPasskey()
        try #require(try await first.session.appointHomes([appointable(relay)], adding: (key: passkey, label: "Passkey", roles: [.control, .recover])) == .done)
        first.session.stopSync()
        try await settle(first, relay, clock)

        let prompts = passkey.assertCount + passkey.prfRequests
        let adopted = TestPasskey(credential: Data([4, 5, 6]))
        try await first.session.addController(adopted, label: "New passkey", roles: [.approve, .control])
        first.session.stopSync()
        let id = try await KeyCustody.keyID(of: adopted)
        let added = try #require(first.session.libraryKeys.first { $0.id == id }, "the new key is in: \(first.session.libraryKeys.map(\.id))")
        #expect(!added.provisional && !added.suspended && added.roles.contains(.control), "current, not waiting")
        #expect(first.session.notices.waiting.isEmpty && first.session.notices.pending.isEmpty)
        #expect(passkey.assertCount + passkey.prfRequests == prompts, "no other key of the library is asked")
        #expect(try await unlocksAlone(first.medium, passkey: adopted, account: account, clock: clock), "the new key unlocks alone")
        try await settle(first, relay, clock)
    }

    /// A key an earlier version signed for is not signed a second time while that change may still take effect, vetoed or not.
    @Test(arguments: [[], ["veto"]]) func aKeyAnEarlierVersionSignedForIsNotSignedTwice(vetoes: [String]) async throws {
        let clock = TestClock(Self.t0)
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let key = SoftwareKeys()
        let id = try await KeyCustody.keyID(of: key)
        await first.session.worker.setEarlierChangesForTests([Pending(digest: "ab", by: "1", signers: [], issuedMs: Self.t0, anchorSeq: 1, firstSeenSeq: 1,
            dueMs: Self.t0 + 10_000, vetoDeadlineMs: nil, fullSet: false, components: ["keyring"], removes: [], adds: [id], vetoes: vetoes, vetoable: false)])
        #expect(try await first.session.appointHomes([], adding: (key: key, label: "New key", roles: [.approve, .control])) == .pending(changes: ["ab"]))
        #expect(first.session.notices.waiting.isEmpty && !first.session.libraryKeys.contains { $0.id == id })
        clock.advance(10_000)
        #expect(try await first.session.appointHomes([], adding: (key: key, label: "New key", roles: [.approve, .control])) == .done)
        #expect(first.session.libraryKeys.contains { $0.id == id })
        await first.session.lock()
    }

    /// (5b) The same where changes wait: while it waits the session builds no slot and asks neither key for anything more.
    /// Once it is due this session puts it in force. A device key has its slot with that, a passkey on the next call.
    @Test(arguments: [false, true]) func aKeyThatWaitedOpensTheLibraryOnceItIsIn(isPasskey: Bool) async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-adopt-waits-\(isPasskey)", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let account = try #require(first.session.libraryID)
        let passkey = TestPasskey()
        try #require(try await first.session.appointHomes([appointable(relay)], adding: (key: passkey, label: "Passkey", roles: [.control, .recover])) == .done)
        first.session.stopSync()
        try await settle(first, relay, clock)
        try await makeChangesWait(first.session, owner: first.owner)

        let adopted = TestPasskey(credential: Data([4, 5, 6])), tablet = SoftwareKeys()
        let key: any AsyncKeyProvider = isPasskey ? adopted : tablet
        let id = try await KeyCustody.keyID(of: key)
        let prompts = { [adopted.assertCount + adopted.prfRequests, passkey.assertCount + passkey.prfRequests] }
        try await first.session.addController(key, label: "New key", roles: [.approve, .control])
        first.session.stopSync()
        let asked = prompts()
        for _ in 0..<3 { try await settle(first, relay, clock) }
        #expect(first.session.notices.waiting.count == 1, "waiting out the delay: \(describe(first))")
        #expect(!first.session.libraryOwnerSlots.contains([id]), "no slot while it waits")
        await #expect(throws: SessionError.self, "another standing is another request") {
            try await first.session.appointHomes([], adding: (key: key, label: "New key", roles: [.approve]))
        }
        clock.advance(3_601_000)
        await #expect(throws: SessionError.self, "also once it is due") {
            try await first.session.appointHomes([], adding: (key: key, label: "Another name", roles: [.approve, .control]))
        }
        #expect(first.session.notices.waiting.count == 1, "and nothing was put in force for it")
        _ = try await first.session.worker.recordDue()
        for _ in 0..<3 { try await settle(first, relay, clock) }
        #expect(first.session.notices.waiting.isEmpty, "\(describe(first))")
        #expect(prompts() == asked, "no passkey is asked in the background")
        #expect(first.session.libraryOwnerSlots.contains([id]) != isPasskey, "a device key has its slot with the change")
        guard isPasskey else { return }
        #expect(try await first.session.appointHomes([], adding: (key: key, label: "New key", roles: [.approve, .control])) == .done)
        #expect(try await unlocksAlone(first.medium, passkey: adopted, account: account, clock: clock), "the new key unlocks alone")
    }

    /// (5c) A removed key's lock is replaced for every key that stays, in the same step. With a passkey among them nothing
    /// happens in the background: `enactChange`, with the passkey to confirm, finishes it.
    @Test(arguments: [false, true]) func aRemovalThatWaitedReplacesTheLock(withPasskey: Bool) async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-lock-\(withPasskey)", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(homes: [appointable(relay)], createWithoutHome: false, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, relay, clock)
        let tablet = SoftwareKeys(), passkey = TestPasskey()
        try #require(try await first.session.appointHomes([], adding: (key: tablet, label: "Tablet", roles: [.approve, .control])) == .done)
        if withPasskey {
            try #require(try await first.session.appointHomes([], adding: (key: passkey, label: "Passkey", roles: [.approve, .control])) == .done)
        }
        first.session.stopSync()
        try await settle(first, relay, clock)
        try await makeChangesWait(first.session, owner: first.owner)
        let id = try await KeyCustody.keyID(of: tablet)
        try await first.session.performAct("key.remove", arguments: Data(#"{"key":"\#(id)"}"#.utf8))
        #expect(first.session.notices.waiting.map(\.dropsKeys) == [[id]])
        try await settle(first, relay, clock)
        clock.advance(3_700_000)
        let prompts = passkey.assertCount + passkey.prfRequests
        let due = try await first.session.worker.recordDue()
        #expect(passkey.assertCount + passkey.prfRequests == prompts, "no passkey is asked in the background")
        #expect(due.notices.waiting.count == (withPasskey ? 1 : 0))
        if withPasskey {
            let removal = try #require(first.session.notices.waiting.first?.id)
            await #expect(throws: (any Error).self) { try await first.session.enactChange(removal) }
            await first.session.refresh()
            #expect(first.session.notices.waiting.count == 1, "nothing is half done")
            // Removing the key again finishes it: the change that waits does that and nothing more.
            #expect(first.session.notices.waiting.first?.removesKeyOnly == true)
            try await first.session.removeLibraryKey(id, keeping: [passkey])
        }
        await first.session.refresh()
        #expect(first.session.notices.waiting.isEmpty && !first.session.notices.notices.vaultRetiring, "the lock it opened is replaced")
        #expect(!first.session.libraryKeys.contains { $0.id == id })
        #expect(first.session.libraryOwnerSlots.count == (withPasskey ? 2 : 1), "every key that stays has its own")
        try await save(first, "after")
        try await settle(first, relay, clock)
    }

    /// (5d) A member given more while changes wait has the keys once the change takes effect by itself.
    @Test func accessThatWaitedComesWithItsKeys() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-access-waits", clock: { clock.now })
        defer { relay.stop() }
        let names = ["reading.saved", "notes"]
        let first = Device(homes: [appointable(relay)], createWithoutHome: false, namespaces: names, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        let notebook = try DomainCommand(namespace: "notes", kind: "createNotebook", payloadJSON: Data(#"{"id":"old","title":"Earlier notebook"}"#.utf8))
        _ = try await first.session.perform(notebook, observed: first.session.observedRevision)
        try await settle(first, relay, clock)
        let reader = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                            homes: [joining(relay)], createWithoutHome: false, namespaces: names, clock: { clock.date })
        await reader.session.restore()
        reader.session.stopSync()
        try await approveByCode(joining: reader.session, approving: first.session,
                                grant: RecordGrantOptions(namespaces: ["reading.saved"], access: [.read, .write], expires: nil, writeBudget: nil))
        try await settle(first, relay, clock)
        for _ in 0..<2 { try await settle(reader, relay, clock) }
        let member = try #require(reader.session.memberID)
        try await makeChangesWait(first.session, owner: first.owner)
        try await first.session.performAct("member.access", arguments: Data(#"{"member":"\#(member)","records":[{"namespace":"notes","access":"read"}]}"#.utf8))
        #expect(first.session.notices.waiting.map(\.widens) == [[member]])
        #expect(first.session.notices.waiting.map(\.endsWriting) == [false])
        try await settle(first, relay, clock)
        // Whatever a change does, what was written while it waited comes in from every home first.
        try await settle(reader, relay, clock)
        try await save(reader, "late")
        try await settle(reader, relay, clock)
        let late = Data("https://example.org/late".utf8), slashed = Data(#"https:\/\/example.org\/late"#.utf8)
        func hasLate() async throws -> Bool {
            let view = try await first.session.view(namespace: "reading.saved")
            return view.range(of: late) != nil || view.range(of: slashed) != nil
        }
        #expect(try await !hasLate())
        clock.advance(3_700_000)
        let due = try await first.session.worker.recordDue()
        #expect(due.notices.waiting.isEmpty && due.notices.notices.owed.isEmpty, "in force without a tap, and nothing is owed")
        #expect(try await hasLate(), "what the member wrote came in first")
        try await settle(first, relay, clock)
        for _ in 0..<2 { try await settle(reader, relay, clock) }
        #expect(try await reader.session.view(namespace: "notes").range(of: Data("Earlier notebook".utf8)) != nil, "the reader opens what was written before")
    }

    /// A home that refuses changes of the library while it is told to, and counts what it is asked.
    private final class Refusing: HomeTransport, @unchecked Sendable {
        private let inner: any HomeTransport, lock = NSLock()
        private var on = false, refusals = 0, asked = 0
        init(_ inner: any HomeTransport) { self.inner = inner }
        func refuse(_ on: Bool) { lock.withLock { self.on = on } }
        var refused: Int { lock.withLock { refusals } }
        var requests: Int { lock.withLock { asked } }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            let refuses = lock.withLock {
                asked += 1
                let refuses = on && request.method == .post && request.url.hasSuffix("/authority")
                if refuses { refusals += 1 }
                return refuses
            }
            return refuses ? HttpAnswer(status: 422, headers: [], body: Data(#"{"result":"malformed"}"#.utf8)) : try await inner.send(request)
        }
    }

    /// A due change that the home refuses is sent once, and again when the person asks. With nothing to try, asking sends nothing.
    @Test func aDueChangeTheHomeRefusesIsTriedWhenThePersonAsks() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-due-refused", clock: { clock.now })
        defer { relay.stop() }
        let once = Once(), home = Refusing(relay.transport())
        let configuration = HomeConfiguration(endpoint: URL(string: relay.base + "/")!, label: "Relay home", request: { account in
            try once.run { try relay.start(account: account) }
            return try relay.memberRequest(account: account)
        }, transport: home)
        let first = Device(homes: [configuration], createWithoutHome: false, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, relay, clock)
        try await makeChangesWait(first.session, owner: first.owner)
        try await first.session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve])
        first.session.stopSync()
        try await settle(first, relay, clock)
        clock.advance(3_700_000)
        home.refuse(true)
        for _ in 0..<3 { _ = try await first.session.worker.recordDue() }
        #expect(home.refused == 1, "signed and sent once")
        await first.session.refresh()
        #expect(first.session.notices.heldOff == "malformed")
        home.refuse(false)
        #expect(try await first.session.worker.recordDue().notices.waiting.count == 1, "and not tried by itself")
        await first.session.retryHeldOff()
        #expect(first.session.notices.heldOff == nil)
        #expect(try await first.session.worker.recordDue().notices.waiting.isEmpty, "the person asked, so it is in force")
        let before = home.requests
        #expect(try await first.session.worker.retryHeldOff() == nil, "nothing is left to try")
        for _ in 0..<3 { await first.session.retryHeldOff() }
        #expect(home.requests == before, "so nothing is sent")
    }

    /// (5e) A removal that waited takes effect by itself when it takes nothing back. While it would, it stays waiting: the
    /// background tries it once for what this device holds, and the person's own try is an answer, not a fault.
    @Test(arguments: [false, true]) func aRemovalThatWaitedTakesNothingBack(wroteLate: Bool) async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-removal-\(wroteLate)", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(homes: [prompt(relay, clock)], createWithoutHome: false, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, relay, clock)
        let phone = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                           homes: [joining(relay)], createWithoutHome: false, clock: { clock.date })
        await phone.session.restore()
        phone.session.stopSync()
        try await approveByCode(joining: phone.session, approving: first.session,
                                grant: RecordGrantOptions(namespaces: ["reading.saved"], access: [.read, .write], expires: nil, writeBudget: nil))
        try await settle(first, relay, clock)
        for _ in 0..<2 { try await settle(phone, relay, clock) }
        let member = try #require(phone.session.memberID)
        try await makeChangesWait(first.session, owner: first.owner)
        try await settle(first, relay, clock)
        try await first.session.performAct("device.remove", arguments: Data(#"{"key":"\#(member)"}"#.utf8))
        try #require(first.session.notices.waiting.map(\.removes) == [[member]])
        try await settle(first, relay, clock)
        try await settle(phone, relay, clock)
        if wroteLate {
            try await save(phone, "late")
            try await settle(phone, relay, clock)
        }
        clock.advance(3_700_000)
        #expect(try await first.session.worker.recordDue().notices.waiting.count == (wroteLate ? 1 : 0))
        guard wroteLate else { return }
        #expect(try await first.session.worker.recordDue().notices.waiting.count == 1, "asked again with nothing new: no error, and still waiting")
        await first.session.refresh()
        let id = try #require(first.session.notices.waiting.first?.id)
        await #expect(throws: SessionError.wouldTakeBack) { try await first.session.enactChange(id) }
        #expect(first.session.phase == .ready && first.session.hasUsableContent, "\(describe(first))")
        #expect(first.session.notices.waiting.count == 1)
        #expect(try await items(first) == 1, "what the phone wrote is here")
    }

    /// What the core refuses while an act is planned was never signed: the library stays open and usable.
    @Test func aRefusedActLeavesTheSessionAsItWas() async throws {
        let clock = TestClock(Self.t0)
        let device = Device(createWithoutHome: true, clock: { clock.date })
        await device.session.create()
        try #require(device.session.phase == .ready, "\(describe(device))")
        let unknown = String(repeating: "0", count: 64)
        let nobody = Data(#"{"member":"\#(unknown)","records":[{"namespace":"reading.saved","access":"read"}]}"#.utf8)
        do {
            try await device.session.performAct("member.access", arguments: nobody)
            Issue.record("the core let in more access for nobody")
        } catch SessionError.invalidCommand(let reason) {
            #expect(!reason.isEmpty && SessionError.invalidCommand(reason) != .invalidCommand, "in the core's words")
        }
        #expect(device.session.phase == .ready && device.session.hasUsableContent)
        try await save(device, "after")
        #expect(try await items(device) == 1)
    }

    /// A member who loses one section keeps the others, and nothing of the lost one stays on screen.
    @Test func aSectionTakenAwayLeavesNothingOnScreen() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-section-lost", clock: { clock.now })
        defer { relay.stop() }
        let names = ["reading.saved", "notes"]
        let first = Device(homes: [appointable(relay)], createWithoutHome: false, namespaces: names, clock: { clock.date })
        await first.session.create()
        first.session.stopSync()
        try #require(first.session.phase == .ready, "\(describe(first))")
        try await settle(first, relay, clock)
        let reader = Device(medium: MemoryMedium(files: first.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                            homes: [joining(relay)], createWithoutHome: false, namespaces: names, clock: { clock.date })
        await reader.session.restore()
        reader.session.stopSync()
        try await approveByCode(joining: reader.session, approving: first.session,
                                grant: RecordGrantOptions(namespaces: names, access: [.read], expires: nil, writeBudget: nil))
        try await settle(first, relay, clock)
        for _ in 0..<2 { try await settle(reader, relay, clock) }
        let session = reader.session
        let notes = NamespaceStore<Int, Data>(session: session, namespace: "notes") { _ in try await session.view(namespace: "notes") }
        let saved = NamespaceStore<Int, Data>(session: session, namespace: "reading.saved") { _ in try await session.view(namespace: "reading.saved") }
        _ = try await notes.load(1); _ = try await saved.load(1)
        let member = try #require(session.memberID)
        try await first.session.performAct("member.limit", arguments: Data(#"{"member":"\#(member)","scope":{"reading.saved":"read"}}"#.utf8))
        try await settle(first, relay, clock)
        // The section goes while a read of it is on its way back.
        session.afterViewForTests = {
            session.afterViewForTests = nil
            for _ in 0..<2 { try? await self.settle(reader, relay, clock) }
        }
        await #expect(throws: SessionError.staleRevision) { try await session.view(namespace: "notes") }
        #expect(session.phase == .ready, "the other section stays open")
        #expect(session.namespaceRevisions["notes"] == nil)
        #expect(notes.latest(1) == nil && notes.state == .unavailable)
        #expect(saved.latest(1) != nil)
    }

    /// A home that answers with another identity after a crash (same endpoint, another member) is not appointed again: the
    /// appointment already made names its endpoint. A request that does not name the configured endpoint is refused unsigned.
    @Test func aHomeIsBoundByItsEndpointNotByTheMemberItAnswersWith() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-rotating", clock: { clock.now })
        let impostor = RelayHome(base: relay.base, clock: { clock.now })
        let elsewhere = RelayHome(base: "https://elsewhere.test/v1/accounts/swift", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        try #require(first.session.phase == .ready)
        // A request for another endpoint than the configured one: refused before anything is signed.
        let before = changes(first.medium)
        let wrong = HomeConfiguration(endpoint: URL(string: relay.base + "/")!, request: { try elsewhere.memberRequest(account: $0) }, transport: relay.transport())
        await #expect(throws: SessionError.invalidCommand) { try await first.session.appointHomes([wrong]) }
        #expect(changes(first.medium) == before)
        // The first call stops once its change is signed; the home then answers as another member.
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
        #expect(changes(first.medium) == before + 1, "not appointed twice")
        #expect(again.homes.map(\.id) == [relay.id], "the home first appointed, not the impostor")
    }

    /// A key already in the keyring with other roles than asked is refused, not taken as done; nothing is signed.
    @Test func anExistingKeyWithOtherRolesIsRefused() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-roles", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        let key = SoftwareKeys()
        try await first.session.addController(key, label: "Key", roles: [.approve])
        let before = first.medium.snapshot().count
        await #expect(throws: SessionError.invalidCommand) {
            try await first.session.appointHomes([appointable(relay)], adding: (key: key, label: "Key", roles: [.control, .recover]))
        }
        #expect(first.medium.snapshot().count == before, "nothing signed")
        #expect(first.session.homes.isEmpty)
    }

    /// A key that is a controller but held only in a combined [owner, key] slot gets its own slot: done means it unlocks alone.
    @Test func aKeyInOnlyACombinedSlotGetsItsOwn() async throws {
        let clock = TestClock(Self.t0)
        let relay = RelayHome(base: "https://appoint.test/v1/accounts/swift-combined", clock: { clock.now })
        defer { relay.stop() }
        let first = Device(createWithoutHome: true, clock: { clock.date })
        await first.session.create()
        let account = try #require(first.session.libraryID)
        let key = SoftwareKeys()
        try await first.session.addController(key, label: "Key", roles: [.approve])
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

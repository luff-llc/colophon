import Foundation
import Testing
import ColophonKit
import ColophonSavedKit
@testable import ColophonSession

/// A library with two homes, against two REAL relays (`RelayHome`): a home added to a library that already has one, with
/// the device's owner key and the library's passkey signing (every key that can change it: a full set, spec §8.7, due as
/// soon as the homes receipt it). The session waits for those receipts itself (`submitUntilReceipted`), so these relays
/// run their own scheduler. The device and both relays read one test clock that moves with real time; the test never
/// sleeps: each exchange is followed by one relay pass, and a pass that leaves something waiting moves the clock past the
/// home's `Retry-After`.
@MainActor @Suite(.serialized) struct SecondHomeTests {
    /// The app's one transport: like `URLSessionHomeTransport` it reaches any home, here by routing each relay's `https://`
    /// name to that relay on loopback. It counts what it sends to each, and moves every relay's test clock to the device's
    /// before each request.
    private final class Router: HomeTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var routes: [(relay: RelayHome, transport: any HomeTransport)] = []
        private var counts: [String: Int] = [:]
        func add(_ relay: RelayHome) { lock.withLock { routes.append((relay, relay.transport())) } }
        func sent(to relay: RelayHome) -> Int { lock.withLock { counts[relay.base] ?? 0 } }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            let (all, route) = lock.withLock { () -> ([RelayHome], (relay: RelayHome, transport: any HomeTransport)?) in
                let route = routes.first { request.url.hasPrefix($0.relay.base) }
                if let route { counts[route.relay.base, default: 0] += 1 }
                return (routes.map(\.relay), route)
            }
            guard let route else { throw URLError(.unsupportedURL) }
            for relay in all { relay.touch() }
            return try await route.transport.send(request)
        }
    }
    /// Real time plus what the test has moved it on by.
    private final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var offsetMs: Int64 = 0
        var ms: Int64 { lock.withLock { RelayHome.nowMs() + offsetMs } }
        var date: Date { Date(timeIntervalSince1970: Double(ms) / 1000) }
        func advance(_ by: Int64) { lock.withLock { offsetMs += by } }
    }
    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func run(_ body: () throws -> Void) rethrows { try lock.withLock { if !done { try body(); done = true } } }
    }
    /// A home the session appoints: the relay starts for the library when the session first asks for its request.
    private func appointable(_ relay: RelayHome, peers: [RelayHome], router: Router) -> HomeConfiguration {
        let once = Once()
        return HomeConfiguration(endpoint: URL(string: relay.base + "/")!, label: "Relay \(relay.base.prefix(16))", request: { account in
            try once.run { try relay.start(account: account, peers: peers) }
            return try relay.memberRequest(account: account)
        }, transport: router)
    }
    private func describe(_ session: ColophonSession) -> String {
        "phase \(session.phase) error \(session.lastError ?? "-") homes \(session.homes.map { "\($0.endpoints.first ?? "?") \($0.status)" }) issues \(session.homeIssues) faults \(session.homeFaults.map { "\($0.fault.kind) \($0.fault.status.map(String.init) ?? "") \($0.fault.code ?? "")" })"
    }
    /// Exchanges until clean (and `until` holds), one pass of each running relay after each exchange; a pass that is not
    /// clean moves the clock a second on, past a home's `Retry-After` (a head that is due but not yet signed). Bounded.
    private func settle(_ session: ColophonSession, _ relays: [RelayHome], clock: Clock, passes: Int = 12,
                        until done: (ColophonSession) -> Bool = { _ in true }) async throws {
        for _ in 0..<passes {
            let ok = await session.syncNow()
            for relay in relays { try await relay.tick() }
            if ok, session.homeIssues.isEmpty, session.homeFaults.isEmpty, done(session) { return }
            clock.advance(1_000)
        }
        Issue.record("did not settle: \(describe(session))")
    }
    private func current(_ session: ColophonSession) -> [Home] { session.homes.filter { $0.status != .unknown } }
    private func homeID(_ session: ColophonSession, _ relay: RelayHome) -> String? {
        session.homes.first { $0.endpoints.contains { $0.hasPrefix(relay.base) } }?.id
    }
    /// The library's delay in milliseconds, as the history on the device's medium states it.
    private func recoveryDelayMs(_ device: Device, clock: Clock) async throws -> Int64 {
        let medium = device.medium
        let engine = try await ColophonEngine.open(label: "test.policy", source: MediumSource(medium),
            listing: medium.listing().map { ListedPath(path: $0.path, version: $0.version) },
            identity: AccountIdentity(kind: .controller, id: try await KeyCustody.keyID(of: device.owner)),
            account: try #require(device.session.libraryID), namespaces: [], saved: nil,
            deviceKey: SecretBytes(copying: Data(repeating: 0x33, count: 32)), nowMs: clock.ms)
        let policy = try await engine.run { try $0.policy() }
        await engine.lock()
        return Int64(policy.recoveryDelay) * 1000
    }

    /// The library made without a home, then the first home and a passkey (control, recover) in one transition (final at
    /// once: no home before), then the second home appointed with the device's owner key and the passkey.
    private func libraryWithTwoHomes(_ a: RelayHome, _ b: RelayHome, router: Router, clock: Clock) async throws -> (Device, TestPasskey) {
        let device = Device(createWithoutHome: true, clock: { clock.date })
        await device.session.create()
        try #require(device.session.phase == .ready, "\(describe(device.session))")
        let passkey = TestPasskey()
        let first = try await device.session.appointHomes([appointable(a, peers: [b], router: router)],
                                                          adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        device.session.stopSync()
        try #require(first == .done)
        try await settle(device.session, [a], clock: clock)
        let started = clock.ms
        let second = try await device.session.appointHomes([appointable(b, peers: [a], router: router)], cosigners: [passkey])
        device.session.stopSync()
        #expect(second == .done, "the owner key and the passkey are every control key: appointed at once")
        #expect(clock.ms - started < (try await recoveryDelayMs(device, clock: clock)), "never the library's delay")
        try await settle(device.session, [a, b], clock: clock)
        try #require(current(device.session).count == 2, "\(describe(device.session))")
        return (device, passkey)
    }

    /// (a) A session whose app was configured with one home syncs with the second home its library names; relaunched right
    /// after the home was added, it holds the change as recorded and sends nothing again.
    @Test func aHomeTheAppWasNotConfiguredWithIsSyncedFromTheHistory() async throws {
        let clock = Clock()
        let a = RelayHome(base: "https://second-a.test/v1/accounts/swift", clock: { clock.ms }, scheduling: true)
        let b = RelayHome(base: "https://second-b.test/v1/accounts/swift", clock: { clock.ms }, scheduling: true)
        defer { a.stop(); b.stop() }
        let router = Router(); router.add(a); router.add(b)
        let (device, _) = try await libraryWithTwoHomes(a, b, router: router, clock: clock)

        // Relaunched, with the app's configuration naming only the first home.
        let again = device.relaunch()
        await again.restore()
        again.stopSync()
        await again.configureHomes([HomeConfiguration(endpoint: URL(string: a.base + "/")!, transport: router)])
        again.stopSync()
        try #require(again.phase == .ready, "\(describe(again))")
        #expect(current(again).count == 2, "the history on the device names both homes before any sync: \(describe(again))")
        #expect(again.notices.pending.isEmpty, "the appointment is recorded, not pending")
        try await settle(again, [a, b], clock: clock)
        try await again.perform(try .saveLink(id: "after", url: URL(string: "https://example.org/after")!, title: "After"), observed: again.observedRevision)
        let before = router.sent(to: b)
        try await settle(again, [a, b], clock: clock)
        #expect(router.sent(to: b) > before, "the session reached the home it was not configured with")
        #expect(again.homeIssues.isEmpty && again.homeFaults.isEmpty, "\(describe(again))")

        // Take the first home in the engine's actual exchange order offline. Only the
        // remaining relay can supply this new link to a reader with the earlier files.
        let engine = try await again.worker.requireEngine()
        let order = try await engine.run { try $0.exchangeHomes() }
        try #require(Set(order.map(\.id)) == [a.id, b.id])
        let (lost, survivor) = order[0].id == a.id ? (a, b) : (b, a)
        let reader = Device(medium: device.medium.copy(), member: device.member, owner: device.owner, clock: { clock.date })
        let last = again.lastSynced
        lost.stop()
        let url = URL(string: "https://example.org/survivor")!
        try await again.perform(try .saveLink(id: "survivor", url: url, title: "Still here"), observed: again.observedRevision)
        #expect(await again.syncNow() == false)
        #expect(again.lastSynced == last)
        #expect(again.homeIssues == [HomeIssue(home: lost.id, problem: .offline)], "\(describe(again))")
        #expect(again.syncState == .offline(reason: HomeWords.unavailable))

        reader.session.stopSync()
        await reader.session.restore()
        await reader.session.configureHomes([HomeConfiguration(endpoint: URL(string: survivor.base + "/")!, transport: router)])
        #expect(await reader.session.syncNow() == false)
        #expect(reader.session.lastSynced == nil)
        let rows = try await SavedStore(session: reader.session).load(ItemsQuery(limit: 10)).get().rows
        #expect(rows.contains { $0.id == "survivor" && $0.title == "Still here" && $0.url == url.absoluteString })
    }

    /// (c) A stopped home is removed at once when the device's owner key and the passkey sign: a full set needs no receipt
    /// from the home it removes.
    @Test func aStoppedHomeIsRemovedAtOnceWithEveryControlKey() async throws {
        let clock = Clock()
        let a = RelayHome(base: "https://remove-a.test/v1/accounts/swift", clock: { clock.ms }, scheduling: true)
        let b = RelayHome(base: "https://remove-b.test/v1/accounts/swift", clock: { clock.ms }, scheduling: true)
        defer { a.stop(); b.stop() }
        let router = Router(); router.add(a); router.add(b)
        let (device, passkey) = try await libraryWithTwoHomes(a, b, router: router, clock: clock)
        let session = device.session
        let gone = try #require(homeID(session, b))
        b.stop()

        // What `DeviceLibraryFlow.removeHome` signs.
        let change = try #require(SessionWorker.canonicalJSON(["homes": ["revoke": [gone]]]))
        let started = clock.ms
        try await session.proposeTransition(change, cosigners: [passkey])
        session.stopSync()
        // The revocation is final once the one remaining witness, A, has a head covering it recorded (§8.7 "Final").
        try await settle(session, [a], clock: clock) { s in !current(s).contains { $0.id == gone } }
        #expect(!current(session).contains { $0.id == gone }, "removed: \(describe(session))")
        #expect(current(session).count == 1)
        #expect(session.notices.pending.isEmpty, "not waiting out the delay")
        #expect(clock.ms - started < (try await recoveryDelayMs(device, clock: clock)))
    }
}

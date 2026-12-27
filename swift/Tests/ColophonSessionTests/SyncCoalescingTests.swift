import Foundation
import Testing
import ColophonKit
import ColophonSavedKit
@testable import ColophonSession

/// An exchange refreshes the engine from the folder before its first home, and before a later home only when something
/// besides its own writes arrived; a folder hint that arrives during a pass is reconciled once with the refresh that
/// follows the pass, not a second time.
@MainActor struct SyncCoalescingTests {
    /// A medium that counts its listings. With `hints` off it sends no change hints, so no watcher refresh lists it.
    final class CountingMedium: RecordMedium, @unchecked Sendable {
        let inner = MemoryMedium()
        private let lock = NSLock()
        private var count = 0
        private let hints: Bool
        init(hints: Bool) { self.hints = hints }
        var listings: Int { lock.withLock { count } }
        func listing() throws -> [MediumEntry] { lock.withLock { count += 1 }; return try inner.listing() }
        func read(_ path: String) throws -> Data { try inner.read(path) }
        func readBlob(_ path: String) throws -> Data { try inner.readBlob(path) }
        func write(_ writes: [MediumWrite]) throws { try inner.write(writes) }
        func changes() -> AsyncStream<Void> { hints ? inner.changes() : AsyncStream { $0.finish() } }
    }

    private func appointing(_ home: SimHome, transport: (any HomeTransport)? = nil) throws -> HomeConfiguration {
        HomeConfiguration(endpoint: try #require(URL(string: home.base + "/")), request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }, transport: transport ?? home)
    }

    private func session(_ medium: CountingMedium, homes: [HomeConfiguration], root: URL) -> ColophonSession {
        ColophonSession(configuration: .init(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root, keys: SoftwareKeys(), ownerController: SoftwareKeys(), homes: homes, createWithoutHome: false,
            deviceSecrets: MemoryDeviceSecrets()))
    }

    @Test(.timeLimit(.minutes(1)))
    func aLaterHomeOfAPassRefreshesOnlyForAFolderChange() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let first = SimHome(base: "https://first.example"), second = SimHome(base: "https://second.example")
        let medium = CountingMedium(hints: false)
        let session = session(medium, homes: [try appointing(first), try appointing(second)], root: root)
        defer { session.stopSync() }
        await session.create()
        session.stopSync()
        await session.drainSync()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        try #require(session.homes.count == 2)

        try await session.perform(try .saveLink(id: "a", url: URL(string: "https://example.org/a")!, title: "A"), observed: session.observedRevision)
        let local = medium.inner.snapshot().keys.filter { $0.hasPrefix("ops/") }.sorted()
        try #require(!local.isEmpty)
        let before = medium.listings
        let worker = session.worker
        let reconciles = await worker.markedReconciles, later = await worker.laterHomeRefreshes
        let sentFirst = first.requestLog.count, sentSecond = second.requestLog.count
        let result = try await worker.exchange()
        let listings = medium.listings - before
        #expect(listings == 2, "the folder is listed before each home")
        #expect(await worker.laterHomeRefreshes == later, "nothing external changed: the second home did not refresh the engine")
        #expect(await worker.markedReconciles == reconciles, "the exchange itself ran no full reconcile")
        #expect(result.issues.isEmpty && result.faults.isEmpty, "\(result.issues) \(result.faults)")
        #expect(first.requestLog.count > sentFirst && second.requestLog.count > sentSecond, "both homes were exchanged with")
        // The sync result is unchanged: both homes hold the record written before the pass.
        let atFirst = first.holds(prefix: "ops/"), atSecond = second.holds(prefix: "ops/")
        #expect(local.allSatisfy { atFirst.contains($0) && atSecond.contains($0) }, "first \(atFirst) second \(atSecond)")
    }

    @Test(.timeLimit(.minutes(1)))
    func aFolderHintDuringAPassIsReconciledOnce() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let home = SimHome()
        let transport = PausingTransport(home: home)
        let medium = CountingMedium(hints: true)
        let session = session(medium, homes: [try appointing(home, transport: transport)], root: root)
        defer { transport.release.finish(); session.stopSync(); session.refreshWillFinish = nil }
        await session.create()
        session.stopSync()
        await session.drainSync()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        await session.drainSync()
        let worker = session.worker
        let reconciles = await worker.markedReconciles, coalesced = await worker.coalescedRefreshes

        let (refreshed, finished) = AsyncStream<Void>.makeStream()
        session.refreshWillFinish = { finished.yield(()) }
        await transport.arm()
        let pass = Task { await session.syncNow() }
        var held = transport.started.makeAsyncIterator()
        try #require(await held.next() != nil)
        // The pass is held at its first request. A local write lands (its snapshot is shown, but the engine now holds
        // a write no marked reconcile has seen) and the folder watcher reports the change.
        try await session.perform(try .saveLink(id: "a", url: URL(string: "https://example.org/a")!, title: "A"), observed: session.observedRevision)
        session.externalChange()
        var refreshes = refreshed.makeAsyncIterator()
        try #require(await refreshes.next() != nil)
        #expect(await worker.markedReconciles == reconciles, "the hint during the pass reconciled nothing")
        #expect(await worker.coalescedRefreshes > coalesced)
        #expect(await worker.owesRefresh, "the hint left its refresh to the one after the pass")

        transport.release.finish()
        #expect(await pass.value)
        await session.drainSync()
        let after = await worker.markedReconciles
        // Before, the hint reconciled during the pass and the pass's own refresh reconciled again. Now the hint is
        // answered from the folder mark and the owed refresh after the pass reconciles once.
        #expect(after - reconciles == 1, "one full reconcile for the pass and the hint together, got \(after - reconciles)")
        #expect(await worker.owesRefresh == false)
        #expect(session.phase == .ready && session.syncState == .idle, "\(session.phase) \(session.syncState)")
        let pushed = medium.inner.snapshot().keys.filter { $0.hasPrefix("ops/") }
        #expect(!pushed.isEmpty, "the write is in the folder")
        #expect(try await SavedStore(session: session).load(ItemsQuery(limit: 10)).get().total == 1)
    }

    /// A sync that brought something names a time for one more, which brings nothing and names none. Past the CPU a minute
    /// allows, that one waits too.
    @Test(.timeLimit(.minutes(1)), arguments: [false, true])
    func aSyncThatBringsSomethingIsFollowedByOneMoreAtMost(pastTheBudget: Bool) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let home = SimHome(), medium = CountingMedium(hints: false)
        let member = SoftwareKeys(), owner = SoftwareKeys()
        var configuration = SessionConfiguration(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("a"), keys: member, ownerController: owner, homes: [try appointing(home)],
            createWithoutHome: false, deviceSecrets: MemoryDeviceSecrets())
        configuration.scheduler = LibraryScheduler(allowance: .seconds(pastTheBudget ? -1 : 3_600))
        let session = ColophonSession(configuration: configuration)
        session.followingSync = .seconds(3_600)
        var passes = 0
        session.onPass = { passes += 1 }
        defer { session.onPass = nil; session.stopSync() }
        // What a sync asked for during its run reaches the scheduler by the next drain.
        func quiet() async {
            var before: Int
            repeat { before = passes; await session.drainSync() } while passes != before
        }
        await session.create()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        // The same member in another process writes to the folder, which sends no hint: only a sync brings it.
        let other = ColophonSession(configuration: .init(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("b"), keys: member, ownerController: owner, createWithoutHome: true,
            deviceSecrets: MemoryDeviceSecrets()))
        defer { other.stopSync() }
        await other.restore()
        try #require(other.phase == .ready, "\(other.phase) \(other.lastError ?? "")")
        await quiet()
        try await other.perform(try .saveLink(id: "elsewhere", url: URL(string: "https://example.org/e")!, title: "E"), observed: other.observedRevision)

        let before = passes, revision = session.revision
        session.requestSync()
        await quiet()
        #expect(session.revision != revision, "the sync brought the record")
        #expect(passes - before == 1, "the next one waits for its time")
        #expect(session.syncsThatBrought > 0)

        // The same again with a time that comes at once.
        session.followingSync = .milliseconds(1)
        try await other.perform(try .saveLink(id: "again", url: URL(string: "https://example.org/again")!, title: "Again"), observed: other.observedRevision)
        let (ended, end) = AsyncStream<Void>.makeStream()
        session.onPass = { passes += 1; end.yield(()) }
        var ends = ended.makeAsyncIterator()
        session.requestSync()
        try #require(await ends.next() != nil)
        if pastTheBudget {
            await quiet()
            #expect(passes - before == 2 && session.syncsThatBrought > 0)
        } else {
            try #require(await ends.next() != nil)
            await quiet()
            #expect(passes - before == 3 && session.syncsThatBrought == 0, "the second brought nothing")
        }
    }

    /// Syncs that keep bringing something come further and further apart, whatever they cost.
    @Test func syncsThatFollowOneAnotherSlowDown() {
        let waits = [1, 2, 3, 6, 7, 8, 1_000].map { ColophonSession.nextSync(after: $0, shortest: .seconds(1)) }
        #expect(waits == [1, 2, 4, 32, 64, 64, 64].map { Duration.seconds($0) })
    }

    /// The person's own change never waits for the CPU a minute allows, also when it is made while a sync runs, and one
    /// change asks for one sync.
    @Test(.timeLimit(.minutes(1)), arguments: [false, true])
    func aWriteDuringASyncGoesOut(pastTheBudget: Bool) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let home = SimHome(), medium = CountingMedium(hints: false)
        let transport = PausingTransport(home: home)
        var configuration = SessionConfiguration(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root, keys: SoftwareKeys(), ownerController: SoftwareKeys(), homes: [try appointing(home, transport: transport)],
            createWithoutHome: false, deviceSecrets: MemoryDeviceSecrets())
        configuration.scheduler = LibraryScheduler(allowance: .seconds(pastTheBudget ? -1 : 3_600))
        let session = ColophonSession(configuration: configuration)
        // A sync that follows what one brought is not counted here.
        session.followingSync = .seconds(3_600)
        var passes = 0
        session.onPass = { passes += 1 }
        defer { transport.release.finish(); session.onPass = nil; session.stopSync() }
        func quiet() async {
            var before: Int
            repeat { before = passes; await session.drainSync() } while passes != before
        }
        func atHome() -> Bool {
            let held = Set(home.holds(prefix: "ops/"))
            return medium.inner.snapshot().keys.filter { $0.hasPrefix("ops/") }.allSatisfy { held.contains($0) }
        }
        await session.create()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        await quiet()

        var before = passes
        try await session.perform(try .saveLink(id: "a", url: URL(string: "https://example.org/a")!, title: "A"), observed: session.observedRevision)
        await quiet()
        #expect(passes - before == 1)
        #expect(atHome())

        before = passes
        await transport.arm()
        session.requestSync()
        var held = transport.started.makeAsyncIterator()
        try #require(await held.next() != nil)
        try await session.perform(try .saveLink(id: "b", url: URL(string: "https://example.org/b")!, title: "B"), observed: session.observedRevision)
        transport.release.finish()
        await quiet()
        #expect(passes - before == 2, "the sync that ran and the one for the write")
        #expect(atHome())

        // A sync can show a change of this device before the change's own call returns. It asks all the same, once.
        before = passes
        let shown = try await session.worker.currentSnapshot()
        try #require(shown.revision == session.revision && shown.phase == session.phase)
        session.apply(shown)
        await quiet()
        #expect(passes == before, "nothing new was shown")
        session.apply(shown, own: true)
        await quiet()
        #expect(passes - before == 1)
    }

    /// A record the engine could not read when it was listed is not covered by the folder mark: the next hint, with the
    /// folder unchanged, reconciles and reads it.
    @Test(.timeLimit(.minutes(1)))
    func aReadTheEngineDroppedIsReadByTheNextHint() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let medium = CountingMedium(hints: false)
        let member = SoftwareKeys(), owner = SoftwareKeys()
        func open(_ name: String) -> ColophonSession {
            ColophonSession(configuration: .init(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
                privateContainer: root.appendingPathComponent(name), keys: member, ownerController: owner, createWithoutHome: true,
                deviceSecrets: MemoryDeviceSecrets()))
        }
        let session = open("a")
        defer { session.stopSync() }
        await session.create()
        try #require(session.phase == .ready)
        let other = open("b")
        defer { other.stopSync() }
        await other.restore()
        try #require(other.phase == .ready)
        try await other.perform(try .saveLink(id: "elsewhere", url: URL(string: "https://example.org/e")!, title: "E"), observed: other.observedRevision)

        let worker = session.worker
        // Exercise the dropped read and the checkpoint audit separately, independent of the debounce timer.
        try await session.flushCheckpoint()
        medium.inner.setFault(.throwOnRead("not downloaded yet"))
        let first = try? await worker.refreshIfStale()
        medium.inner.setFault(.none)
        let reconciles = await worker.markedReconciles
        let second = try await worker.refreshIfStale()
        #expect(second != nil, "the folder is unchanged, but the engine dropped a read: the hint reconciles (first: \(first != nil))")
        #expect(await worker.markedReconciles == reconciles + 1)
        if let second { #expect(second.phase == .ready) }

        medium.inner.setFault(.throwOnRead("not downloaded yet"))
        do {
            try await session.flushCheckpoint()
            Issue.record("the checkpoint accepted an unreadable record")
        } catch let error as ColophonError {
            guard case .integrity = error else { throw error }
        }
        medium.inner.setFault(.none)
        #expect(session.phase == .retry)
        session.externalChange()
        await session.batchTask?.value
        #expect(session.phase == .ready)
        #expect(session.lastError == nil)
        #expect(try await SavedStore(session: session).load(ItemsQuery(limit: 10)).get().total == 1)
    }

    /// Holds the first request of either home until released, and names the home it held.
    actor FirstRequest {
        nonisolated let started: AsyncStream<String>
        nonisolated let release: AsyncStream<Void>.Continuation
        private let signal: AsyncStream<String>.Continuation
        private let resume: AsyncStream<Void>
        private var armed = false
        init() { (started, signal) = AsyncStream<String>.makeStream(); (resume, release) = AsyncStream<Void>.makeStream() }
        func arm() { armed = true }
        func hold(_ base: String) async {
            guard armed else { return }
            armed = false
            signal.yield(base)
            for await _ in resume {}
        }
    }
    struct HeldTransport: HomeTransport {
        let home: SimHome
        let gate: FirstRequest
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            await gate.hold(home.base)
            return try await home.send(request)
        }
    }

    /// A record another session puts in the folder while the first home of a pass is in flight reaches the engine before
    /// the second home, which then receives it in the same pass.
    @Test(.timeLimit(.minutes(1)))
    func aRecordWrittenElsewhereDuringTheFirstHomeReachesTheSecond() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let first = SimHome(base: "https://first.example"), second = SimHome(base: "https://second.example")
        let gate = FirstRequest()
        let medium = CountingMedium(hints: false)
        let member = SoftwareKeys(), owner = SoftwareKeys()
        let session = ColophonSession(configuration: .init(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("a"), keys: member, ownerController: owner,
            homes: [try appointing(first, transport: HeldTransport(home: first, gate: gate)), try appointing(second, transport: HeldTransport(home: second, gate: gate))],
            createWithoutHome: false, deviceSecrets: MemoryDeviceSecrets()))
        defer { gate.release.finish(); session.stopSync() }
        await session.create()
        session.stopSync()
        await session.drainSync()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        _ = try await session.worker.exchange()
        // The same member on another process over the same folder, with no homes: its write is not this worker's.
        let other = ColophonSession(configuration: .init(memberLabel: "Device", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("b"), keys: member, ownerController: owner, createWithoutHome: true,
            deviceSecrets: MemoryDeviceSecrets()))
        defer { other.stopSync() }
        await other.restore()
        try #require(other.phase == .ready, "\(other.phase) \(other.lastError ?? "")")

        let worker = session.worker
        let later = await worker.laterHomeRefreshes
        let before = Set(medium.inner.snapshot().keys.filter { $0.hasPrefix("ops/") })
        await gate.arm()
        let pass = Task { try await worker.exchange() }
        var held = gate.started.makeAsyncIterator()
        let heldBase = try #require(await held.next())
        try await other.perform(try .saveLink(id: "elsewhere", url: URL(string: "https://example.org/e")!, title: "E"), observed: other.observedRevision)
        let injected = Set(medium.inner.snapshot().keys.filter { $0.hasPrefix("ops/") }).subtracting(before)
        try #require(!injected.isEmpty)
        gate.release.finish()
        let result = try await pass.value
        #expect(result.issues.isEmpty && result.faults.isEmpty, "\(result.issues) \(result.faults)")
        #expect(await worker.laterHomeRefreshes == later + 1, "the engine was refreshed before the second home")
        let secondHome = heldBase == first.base ? second : first
        let atSecond = Set(secondHome.holds(prefix: "ops/"))
        #expect(injected.isSubset(of: atSecond), "the second home received the record written during the first: \(atSecond)")
    }
}

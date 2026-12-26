import Foundation
import Testing
import ColophonKit
import ColophonKitStorage
@testable import ColophonSession

#if DEBUG || targetEnvironment(simulator)
/// The app's first rows, kept beside the saved state (`OpeningScreen`): handed back only for exactly that library, this
/// device's identity, the scope and that saving of the state. Anything else, and the app opens as it does without them.
@MainActor struct OpeningScreenTests {
    private let rows = Data("ten rows".utf8)
    private func settings(_ rows: @escaping @MainActor @Sendable (ColophonSession) -> OpeningScreen?) -> LibraryFlowSettings {
        var settings = LibraryFlowSettings(appName: "Reader", defaultHomeBase: URL(filePath: "/"), defaultHomeLabel: "Home", relyingParty: "example.org")
        settings.openingScreen = rows
        return settings
    }
    private func current(_ session: ColophonSession) -> OpeningScreen {
        OpeningScreen(bytes: rows, revisions: session.namespaceRevisions.filter { $0.key == "reading.saved" })
    }
    private func add(_ title: String, to session: ColophonSession) async throws {
        let link = try DomainCommand.saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title)
        // The library may write on its own between the read of its revision and this write: an app asks again then.
        #expect(try await until {
            do { _ = try await session.perform(link, observed: session.observedRevision); return true }
            catch SessionError.staleRevision { return false }
        })
    }
    /// The session saves on its own too: after a write, and when it sees its own files change. A test that needs one
    /// exact saving asks again when such a save came between.
    private func until(_ done: () async throws -> Bool) async throws -> Bool {
        for _ in 0..<40 { if try await done() { return true }; try await Task.sleep(for: .milliseconds(50)) }
        return false
    }
    private typealias Files = [(name: String, bytes: Data)]
    private func put(_ files: Files, of library: String, in app: DeviceApp) throws {
        let folder = app.privateContainer.appendingPathComponent("Checkpoints/\(library)")
        for file in files { try file.bytes.write(to: folder.appendingPathComponent(file.name)) }
    }
    /// The saved state's files with the rows of exactly that saving.
    private func saving(_ session: ColophonSession, of library: String, in app: DeviceApp) async throws -> Files {
        let folder = app.privateContainer.appendingPathComponent("Checkpoints/\(library)")
        var files: Files = []
        #expect(try await until {
            await session.saveForNextOpen()
            files = try FileManager.default.subpathsOfDirectory(atPath: folder.path).compactMap { name in
                let file = folder.appendingPathComponent(name)
                // Another save may be taking a file away.
                guard let bytes = try? Data(contentsOf: file) else { return nil }
                return (name, bytes)
            }
            guard let screen = files.first(where: { $0.name == "screen" }), let header = files.first(where: { $0.name == "checkpoint" }),
                  let member = session.memberID else { return false }
            return OpeningScreenSeal.open(screen.bytes, for: .init(library: library, member: member, scope: app.configuration(home: nil).openedNamespaces,
                                                                    checkpoint: header.bytes), key: try app.keychain.secrets.key(for: library)) != nil
        })
        return files
    }
    /// A library this app made and left as a person leaves it, with its first rows kept.
    private func kept(_ fixture: DeviceLibraryFlowTests.Fixture) async throws -> (app: DeviceApp, flow: DeviceLibraryFlow, session: ColophonSession, library: String) {
        let app = fixture.app("Reader")
        let flow = DeviceLibraryFlow(app: app, settings: settings { current($0) })
        await flow.start()
        let session = try #require(flow.session)
        try await add("First", to: session)
        let library = try #require(session.libraryID)
        #expect(try await until { await session.saveForNextOpen(); return await DeviceLibraryFlow.keptScreen(of: library, in: flow.app) == rows })
        // The flow adds the collections every app reads: that is the scope the rows are sealed for.
        return (flow.app, flow, session, library)
    }

    @Test func theRowsComeBackForTheSameLibraryAndSavedState() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        session.stopSync()

        // The next launch: what shows, if the open is slow enough for anything to show, is exactly those rows; and they are
        // the app's to dismiss.
        let next = DeviceLibraryFlow(app: app, settings: settings { current($0) })
        await next.start()
        #expect(next.session?.libraryID == library)
        #expect(next.openingScreen == nil || next.openingScreen == rows)
        next.dismissOpeningScreen()
        #expect(next.openingScreen == nil)
        next.session?.stopSync()
    }

    /// A library that opens faster than its rows are read still shows them, until the app's own list does.
    @Test func rowsReadAfterTheLibraryOpenedShowUntilTheAppDismissesThem() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        session.stopSync()
        let late = Data("late rows".utf8)
        let next = DeviceLibraryFlow(app: app, settings: settings { current($0) })
        await next.start()
        defer { next.session?.stopSync() }
        #expect(next.session?.libraryID == library)

        next.keptRowsArrived(late, of: "another library")
        #expect(next.openingScreen != late)
        next.keptRowsArrived(late, of: library)
        #expect(next.openingScreen == late)
        next.dismissOpeningScreen()
        next.keptRowsArrived(late, of: library)
        #expect(next.openingScreen == nil)
    }

    /// An app that knows which library it showed last opens it ahead of the flow, and can draw its rows before that.
    @Test func aSessionStartedAheadHasTheRowsAndOpensOnce() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        session.stopSync()

        let next = ColophonSession(configuration: app.configuration(home: nil))
        #expect(await next.keptOpeningScreen(of: library) == rows)
        #expect(await next.keptOpeningScreen(of: "another library") == nil)
        next.restoreAhead()
        next.restoreAhead()
        await next.restore()
        #expect(next.libraryID == library)
        #expect(next.hasUsableContent)
        // Nothing written elsewhere is missed: a later change still arrives.
        try await add("Second", to: next)
        next.stopSync()

        let locked = ColophonSession(configuration: app.configuration(home: nil))
        locked.restoreAhead()
        await locked.lock()
        #expect(!locked.hasUsableContent)
        locked.stopSync()
    }

    @Test func anythingElseThanThatExactStateOpensAsToday() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let folder = app.privateContainer.appendingPathComponent("Checkpoints/\(library)")
        let screen = folder.appendingPathComponent("screen"), header = folder.appendingPathComponent("checkpoint")
        // The state was saved again without rows (an older build does this): the rows left behind are of another saving.
        try await add("Second", to: session)
        #expect(try await until { await session.worker.saveForNextOpen(); return await answer() == nil })
        // And saved again with them.
        #expect(try await until { await session.saveForNextOpen(); return await answer() == rows })

        let key = try app.keychain.secrets.key(for: library)
        let member = try #require(session.memberID), scope = app.configuration(home: nil).openedNamespaces
        // Locked, the session saves nothing more: these files stay as they are put.
        let files = try await saving(session, of: library, in: app)
        await session.lock()
        try put(files, of: library, in: app)
        let good = try Data(contentsOf: screen), state = try Data(contentsOf: header)
        func answer() async -> Data? { await DeviceLibraryFlow.keptScreen(of: library, in: app) }

        // Another library: never, even with this one's file in its place.
        let other = String(repeating: "a", count: 64)
        let elsewhere = app.privateContainer.appendingPathComponent("Checkpoints/\(other)")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try good.write(to: elsewhere.appendingPathComponent("screen")); try state.write(to: elsewhere.appendingPathComponent("checkpoint"))
        #expect(await DeviceLibraryFlow.keptScreen(of: other, in: app) == nil)

        // Another identity, scope, saving or device key.
        func opens(library id: String? = nil, member who: String? = nil, scope spaces: [String]? = nil, state bytes: Data? = nil, key device: SecretBytes? = nil) -> Bool {
            OpeningScreenSeal.open(good, for: .init(library: id ?? library, member: who ?? member, scope: spaces ?? scope, checkpoint: bytes ?? state), key: device ?? key) != nil
        }
        #expect(opens())
        #expect(opens(scope: scope.reversed()), "the order of the scope is not part of it")
        #expect(!opens(library: other)); #expect(!opens(member: other)); #expect(!opens(scope: scope + ["notes"]))
        #expect(!opens(state: Data(repeating: 1, count: 32))); #expect(!opens(key: try SecretBytes.random(count: 32)))

        // Damaged, from another version, cut short, missing.
        var damaged = good; damaged[damaged.count / 2] ^= 1
        try damaged.write(to: screen); #expect(await answer() == nil)
        try Data("another version".utf8).write(to: screen); #expect(await answer() == nil)
        try good.prefix(8).write(to: screen); #expect(await answer() == nil)
        try Data(repeating: 0, count: OpeningScreen.maximumBytes * 4).write(to: screen); #expect(await answer() == nil)
        try FileManager.default.removeItem(at: screen); #expect(await answer() == nil)
        try good.write(to: screen); #expect(await answer() == rows)
    }

    /// Killed after a write and before the state is saved again: the rows shown are the older ones, and the open library
    /// has the write.
    @Test func rowsOlderThanTheLastWriteGiveWayToTheWholeState() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        let before = try await saving(session, of: library, in: app)
        let shown = session.namespaceRevisions["reading.saved"]
        try await add("Second", to: session)
        #expect(session.namespaceRevisions["reading.saved"] != shown)
        // The saves after the write have run, and a locked session makes no more: put back what a kill before them leaves.
        await session.lock()
        try put(before, of: library, in: app)

        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) == rows)
        let next = DeviceLibraryFlow(app: app, settings: settings { current($0) })
        await next.start()
        let open = try #require(next.session)
        let items = String(decoding: try await open.query(namespace: "reading.saved", name: "items", arguments: Data("{}".utf8)), as: UTF8.self)
        #expect(items.contains("First") && items.contains("Second"))
        open.stopSync()
    }

    @Test func rowsReadAtAnotherRevisionAreNotKept() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, flow, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let before = current(session)
        try await add("Second", to: session)
        session.openingScreen = { before }
        await session.saveForNextOpen()
        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) == nil)
        session.openingScreen = { OpeningScreen(bytes: Data(repeating: 1, count: OpeningScreen.maximumBytes + 1), revisions: session.namespaceRevisions) }
        await session.saveForNextOpen()
        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) == nil)
        _ = flow
    }

    /// The app can end while it is asked for its rows (half a second on a large library): nothing is stored yet then, so
    /// the state and the rows of the save before still belong together.
    @Test func anAppEndedWhileAskedForItsRowsKeepsTheOnesBefore() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let next = Data("the next rows".utf8), seen = Seen()
        #expect(try await until {
            await session.saveForNextOpen()
            let revisions = current(session).revisions
            await session.worker.saveForNextOpen(screen: {
                await seen.see(await DeviceLibraryFlow.keptScreen(of: library, in: app))
                return OpeningScreen(bytes: next, revisions: revisions)
            })
            guard await seen.last == rows else { return false }
            return await DeviceLibraryFlow.keptScreen(of: library, in: app) == next
        })
    }
    /// A session calls off its waiting save when a newer one is due. The one under way still stores the state, so it
    /// stores the rows too: without them the next open would have none.
    @Test func aSaveCalledOffStillKeepsItsRows() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let next = Data("the next rows".utf8), worker = session.worker
        #expect(try await until {
            let revisions = current(session).revisions
            let (asked, ask) = AsyncStream.makeStream(of: Void.self), (calledOff, callOff) = AsyncStream.makeStream(of: Void.self)
            let save = Task {
                await worker.saveForNextOpen(screen: {
                    ask.finish()
                    for await _ in calledOff {}
                    return OpeningScreen(bytes: next, revisions: revisions)
                })
            }
            for await _ in asked {}
            save.cancel(); callOff.finish()
            await save.value
            return await DeviceLibraryFlow.keptScreen(of: library, in: app) == next
        })
    }
    /// The state is what matters: rows that don't come in time never hold it back.
    @Test func rowsThatComeLateDoNotHoldTheStateBack() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let header = app.privateContainer.appendingPathComponent("Checkpoints/\(library)/checkpoint")
        let before = try Data(contentsOf: header), revisions = current(session).revisions, started = ContinuousClock.now
        await session.worker.saveForNextOpen(screen: {
            try? await Task.sleep(for: .seconds(60))
            return OpeningScreen(bytes: Data("late".utf8), revisions: revisions)
        })
        #expect(ContinuousClock.now - started < .seconds(20))
        #expect(try Data(contentsOf: header) != before)
        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) != Data("late".utf8))
    }
    private actor Seen {
        private(set) var last: Data?
        func see(_ rows: Data?) { last = rows }
    }

    /// Every way a library leaves this device locks its session first (moving, leaving, a removal).
    @Test func aLockedLibraryKeepsNoRows() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        await session.lock()
        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) == nil)
        let file = app.privateContainer.appendingPathComponent("Checkpoints/\(library)/screen")
        #expect(!FileManager.default.fileExists(atPath: file.path))
        session.stopSync()
    }

    @Test func aScreenThatShowsSomethingElseTakesTheRowsAway() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, _) = try await kept(fixture)
        session.stopSync()
        let changes: [@MainActor @Sendable (DeviceLibraryFlow) -> Void] = [
            { $0.state = .unreachable }, { $0.state = .removed(RemovedDevice(since: nil, canStillRead: false)) },
            { $0.notice = LibraryNotice(kind: .openedWithout(name: "Another")) },
        ]
        for change in changes {
            let flow = DeviceLibraryFlow(app: app, settings: settings { current($0) })
            flow.showForTests(rows)
            #expect(flow.openingScreen == rows)
            change(flow)
            #expect(flow.openingScreen == nil)
        }
    }
}
#endif

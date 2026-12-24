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
        _ = try await session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title), observed: session.observedRevision)
    }
    /// A write asks for two saves of its own, one second and two seconds later. Both have run, or never will, so none
    /// changes the files a test looks at, however slow the machine.
    private func quiet(_ session: ColophonSession) async throws {
        await session.drainSync()
        let scheduler = await session.worker.configuration.scheduler
        await scheduler.pause(session.resealJob)
        await scheduler.settled(session.resealJob)
        try await session.flushCheckpoint()
    }
    /// A library this app made and left as a person leaves it, with its first rows kept.
    private func kept(_ fixture: DeviceLibraryFlowTests.Fixture) async throws -> (app: DeviceApp, flow: DeviceLibraryFlow, session: ColophonSession, library: String) {
        let app = fixture.app("Reader")
        let flow = DeviceLibraryFlow(app: app, settings: settings { current($0) })
        await flow.start()
        let session = try #require(flow.session)
        try await add("First", to: session)
        try await quiet(session)
        await session.saveForNextOpen()
        // The flow adds the collections every app reads: that is the scope the rows are sealed for.
        return (flow.app, flow, session, try #require(session.libraryID))
    }

    @Test func theRowsComeBackForTheSameLibraryAndSavedState() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        #expect(await DeviceLibraryFlow.keptScreen(of: library, in: app) == rows)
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

    @Test func anythingElseThanThatExactStateOpensAsToday() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        defer { session.stopSync() }
        let folder = app.privateContainer.appendingPathComponent("Checkpoints/\(library)")
        let screen = folder.appendingPathComponent("screen"), header = folder.appendingPathComponent("checkpoint")
        let good = try Data(contentsOf: screen), state = try Data(contentsOf: header)
        func answer() async -> Data? { await DeviceLibraryFlow.keptScreen(of: library, in: app) }

        // Another library: never, even with this one's file in its place.
        let other = String(repeating: "a", count: 64)
        let elsewhere = app.privateContainer.appendingPathComponent("Checkpoints/\(other)")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try good.write(to: elsewhere.appendingPathComponent("screen")); try state.write(to: elsewhere.appendingPathComponent("checkpoint"))
        #expect(await DeviceLibraryFlow.keptScreen(of: other, in: app) == nil)

        // Another identity, scope, saving or device key.
        let key = try app.keychain.secrets.key(for: library)
        let member = try #require(session.memberID), scope = app.configuration(home: nil).openedNamespaces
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

        // The state was saved again without rows (an older build does this): the rows left behind are of another saving.
        try await add("Second", to: session)
        try await quiet(session)
        await session.worker.saveForNextOpen()
        #expect(await answer() == nil)
        // And saved again with them.
        await session.saveForNextOpen()
        #expect(await answer() == rows)
    }

    /// Killed after a write and before the state is saved again: the rows shown are the older ones, and the open library
    /// has the write.
    @Test func rowsOlderThanTheLastWriteGiveWayToTheWholeState() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let (app, _, session, library) = try await kept(fixture)
        let folder = app.privateContainer.appendingPathComponent("Checkpoints/\(library)")
        let before = try FileManager.default.subpathsOfDirectory(atPath: folder.path).compactMap { name -> (name: String, bytes: Data)? in
            let file = folder.appendingPathComponent(name)
            return try file.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true ? nil : (name, try Data(contentsOf: file))
        }
        let shown = session.namespaceRevisions["reading.saved"]
        try await add("Second", to: session)
        #expect(session.namespaceRevisions["reading.saved"] != shown)
        session.stopSync()
        // The saves after the write have run; put back what a kill before them leaves.
        try await quiet(session)
        for file in before { try file.bytes.write(to: folder.appendingPathComponent(file.name)) }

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

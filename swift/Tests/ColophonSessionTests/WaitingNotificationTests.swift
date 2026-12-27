import ColophonHosts
@testable import ColophonSession
import Foundation
import os
import Testing

/// The whole way of a waiting change's notification: a library with a home, a sync in the background, and who made it.
@MainActor struct WaitingNotificationTests {
    @Test func aBackgroundSyncTellsOfAChangeMadeElsewhereAndNotOfThisAppsOwn() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let home = fixture.home
        let phone = fixture.app("Phone", folder: true, transport: home)
        try await fixture.createHostedLibrary(in: phone, withItem: true)
        let shown = OSAllocatedUnfairLock<[WaitingNotification]>(initialState: [])
        let library = Library(app: phone, settings: fixture.flow(phone, named: "Phone").settings) { _, change in
            shown.withLock { $0.append(change) }
            return true
        }
        let session = try await library.ready().session
        session.stopSync()
        #expect(await library.backgroundRefresh())
        try await makeChangesWait(session, owner: phone.keychain.ownerKeys)

        // Made in this app: it waits, and nothing is shown.
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        let own = try #require(session.notices.waiting.first)
        #expect(session.notices.madeHere == [own.id])
        #expect(await library.backgroundRefresh())
        #expect(session.notices.waiting.map(\.id) == [own.id] && shown.withLock { $0 }.isEmpty)

        // The same key, in another app's session.
        var other = phone
        other.privateContainer = fixture.root.appendingPathComponent("Other/private")
        // What an earlier exchange read, and nobody was told of, doesn't count for a later sync.
        _ = try await session.worker.exchange()
        try await addKey(elsewhere: other, in: fixture)

        // A sync that reaches no home tells of nothing; the next one that does tells, once.
        home.online = false
        #expect(await library.backgroundRefresh() == false)
        #expect(shown.withLock { $0 }.isEmpty)
        home.online = true
        for _ in 0..<2 { #expect(await library.backgroundRefresh()) }
        let foreign = try #require(session.notices.waiting.first { $0.id != own.id })
        #expect(shown.withLock { $0 }.map(\.change) == [foreign.id])
        #expect(shown.withLock { $0 }.first?.title == NoticeWords.keyBeingAdded)

        // A home that answers with a fault of its own has shown nothing: nothing is told of.
        try await addKey(elsewhere: other, in: fixture)
        home.answer = { _ in HttpAnswer(status: 500, headers: [], body: Data()) }
        _ = await library.backgroundRefresh()
        #expect(shown.withLock { $0 }.count == 1)
        home.answer = nil
        #expect(await library.backgroundRefresh())
        #expect(shown.withLock { $0 }.count == 2)

        // Nor of one a home has not confirmed: it refused, or its answer can't be read. This device knows of the change.
        try await addKey(elsewhere: other, in: fixture)
        await session.refresh()
        #expect(session.notices.waiting.count == 4)
        // A home that shows its history but not its head has not said what is newest.
        home.answer = { request in
            if request.method == .post || request.url.hasSuffix("/head") { return HttpAnswer(status: 500, headers: [], body: Data()) }
            return nil
        }
        _ = await library.backgroundRefresh()
        #expect(shown.withLock { $0 }.count == 2)
        for answer in [HttpAnswer(status: 410, headers: [], body: Data()), HttpAnswer(status: 200, headers: [], body: Data("no".utf8))] {
            home.answer = { $0.url.contains("/authority") || $0.url.hasSuffix("/head") ? answer : nil }
            _ = await library.backgroundRefresh()
            #expect(shown.withLock { $0 }.count == 2)
        }
        home.answer = nil

        // A launch syncs before its session is handed out: what it brought is kept for whoever listens then.
        await session.lock()
        let launched = fixture.flow(phone, named: "Phone")
        await launched.start()
        let early = try #require(launched.session)
        // Nothing here asks for a sync: only the launch's own can have left it.
        var unheard: SessionNotices?
        for _ in 0..<100 where unheard == nil {
            unheard = early.takeUnheardNotices()
            if unheard == nil { try await Task.sleep(for: .milliseconds(100)) }
        }
        #expect(unheard?.waiting.count == 4)
        early.stopSync()
        await early.lock()

        // Another launch of this app still knows which one it made.
        let again = Library(app: phone, settings: fixture.flow(phone, named: "Phone").settings) { _, change in
            shown.withLock { $0.append(change) }
            return true
        }
        #expect(await again.backgroundRefresh())
        #expect(shown.withLock { $0 }.count == 3)
        again.flow.session?.stopSync()
        await again.flow.session?.lock()
    }

    /// Another app's session adds a key with the same owner key, and sends it.
    private func addKey(elsewhere app: DeviceApp, in fixture: DeviceLibraryFlowTests.Fixture) async throws {
        let flow = fixture.flow(app, named: "Other")
        await flow.start()
        let session = try #require(flow.session, "\(flow.state)")
        try await session.addController(SoftwareKeys(), label: "Laptop", roles: [.approve, .control])
        session.stopSync()
        _ = await session.syncNow()
        await session.lock()
    }
}

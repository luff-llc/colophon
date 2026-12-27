import Foundation
import Testing
import ColophonSavedKit
@testable import ColophonSession

/// The end of a bring-in, seen from the two pieces that keep every change: the earlier library stays readable while its
/// writes wait, and what waited goes into the library that took its place.
@MainActor struct LibraryContinuationTests {
    private func link(_ id: String) throws -> DomainCommand {
        try .saveLink(id: id, url: #require(URL(string: "https://example.org/\(id)")), title: id)
    }
    private func ids(_ session: ColophonSession) async throws -> [String] {
        try await SavedStore(session: session).load(ItemsQuery(limit: 100)).get().rows.map { $0.id }.sorted()
    }
    private func outbox() -> LibraryOutbox {
        LibraryOutbox(folder: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString),
                      secrets: MemoryDeviceSecrets())
    }

    @Test func heldWritesWaitWhileTheLibraryStaysReadable() async throws {
        let device = Device()
        let session = device.session
        await session.create()
        let library = try #require(session.libraryID)
        _ = try await session.perform(try link("a"), observed: session.observedRevision)
        let context = session.context

        try await session.holdWrites()
        #expect(session.phase == .ready)
        #expect(session.hasUsableContent)
        #expect(try await ids(session) == ["a"])
        await #expect(throws: SessionError.notReady) {
            _ = try await session.perform(try link("refused"), observed: session.observedRevision)
        }
        // Nor does the library's own key change anything.
        await #expect(throws: SessionError.notReady) { try await session.cancelAllChanges() }
        let outbox = outbox()
        let ticket = await outbox.add(try link("b"), library: library)
        await outbox.drain(into: session)
        #expect(await outbox.fate(of: ticket.id) == .waiting)

        // A cancelled task still ends the hold.
        let ending = Task { await session.releaseWrites() }
        ending.cancel()
        await ending.value
        #expect(!session.holdsWrites)
        await outbox.drain(into: session)
        guard case .applied = await outbox.fate(of: ticket.id) else { Issue.record("The waiting change was not made"); return }
        #expect(try await ids(session) == ["a", "b"])
        #expect(session.context == context, "holding writes opens nothing again")
        await outbox.removeAll()
    }

    @Test func aChangeLeftForTheEarlierLibraryGoesIntoTheOneThatTookItsPlace() async throws {
        let device = Device()
        let session = device.session
        await session.create()
        let outbox = outbox()
        let carried = await outbox.add(try link("carried"), library: "earlier")
        let foreign = await outbox.add(try link("foreign"), library: "another")
        await outbox.drain(into: session, continuing: "earlier")
        guard case .applied = await outbox.fate(of: carried.id) else { Issue.record("The change was lost"); return }
        #expect(await outbox.fate(of: foreign.id) == .refused(.forAnotherLibrary))
        #expect(try await ids(session) == ["carried"])

        // Without a bring-in between them, one library's change never lands in another.
        let late = await outbox.add(try link("late"), library: "earlier")
        await outbox.drain(into: session)
        #expect(await outbox.fate(of: late.id) == .refused(.forAnotherLibrary))
        #expect(try await ids(session) == ["carried"])
        await outbox.removeAll()
    }
}

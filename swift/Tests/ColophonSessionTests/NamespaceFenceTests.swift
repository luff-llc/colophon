import Foundation
import Testing
import ColophonSession

/// A write is stale only when a namespace it touches moved since the caller looked: a write to another namespace (notes
/// while saving a link, marks while editing a note) or a synced-in change elsewhere leaves it current.
@MainActor struct NamespaceFenceTests {
    private func link(_ id: String) throws -> DomainCommand {
        try .saveLink(id: id, url: URL(string: "https://example.org/\(id)")!, title: id.uppercased())
    }
    private func notebook(_ id: String) throws -> DomainCommand {
        try DomainCommand(namespace: "notes", kind: "createNotebook", payloadJSON: Data(#"{"id":"\#(id)","title":"\#(id)"}"#.utf8))
    }

    @Test func aWriteElsewhereDoesNotMakeAPendingWriteStale() async throws {
        let device = Device(namespaces: ["reading.saved", "notes"])
        await device.session.create()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        let seen = device.session.observedRevision
        try await device.session.perform(try notebook("n1"), observed: device.session.observedRevision)
        // The library moved (notes), but reading.saved did not: the link the person was saving still goes in.
        try await device.session.perform(try link("a"), observed: seen)
        // reading.saved moved now: a write bound to what was seen before is refused.
        await #expect(throws: SessionError.staleRevision) {
            try await device.session.perform(try link("b"), observed: seen)
        }
    }

    @Test func aReadReturnsWhatItSawInsteadOfFailing() async throws {
        let device = Device(namespaces: ["reading.saved", "notes"])
        await device.session.create()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        let (items, observed) = try await device.session.queryObserving(namespace: "reading.saved", name: "items", arguments: Data("{}".utf8))
        #expect(!items.isEmpty)
        try await device.session.perform(try link("a"), observed: observed)
        await #expect(throws: SessionError.staleRevision) {
            try await device.session.perform(try link("b"), observed: observed)
        }
    }

    /// Fawn, Dec 5: the catalog declared on open (a namespace added, then this member widened to it) signed two authority
    /// entries and refused the person's first notebook. Authority entries that leave this member's standing as it was
    /// do not make a write stale.
    @Test func declaringTheCatalogDoesNotMakeAPendingWriteStale() async throws {
        let device = Device(namespaces: ["reading.saved", "notes"])
        await device.session.create()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        let seen = device.session.observedRevision
        let entries = device.medium.snapshot().count
        try await device.session.ensureCatalog()
        let after = device.medium.snapshot().count
        #expect(after > entries)
        try await device.session.perform(try notebook("n1"), observed: seen)
        #expect(device.session.lastError == nil, "\(device.session.lastError ?? "")")
    }
}

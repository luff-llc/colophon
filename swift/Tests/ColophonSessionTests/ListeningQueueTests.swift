import ColophonKit
import ColophonSavedKit
import Foundation
import Testing
@testable import ColophonSession

/// The listening queue of saved articles, in a library whose home says who follows it.
@MainActor struct ListeningQueueTests {
    /// A home that keeps a list of who follows the library, and names nobody but the caller.
    private final class KeepsReaders: HomeTransport, @unchecked Sendable {
        let home = SimHome()
        private let since = Int64(Date().timeIntervalSince1970 * 1000)
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            let says = Header(name: LibraryReads.header, value: accountReadsHeader(app: "", version: ""))
            if request.method == .get, request.url == home.base + "/readers" {
                let list = try JSONSerialization.data(withJSONObject: ["since": since, "readers": [Any]()] as [String: Any])
                return HttpAnswer(status: 200, headers: [says], body: list)
            }
            let given = try await home.send(request)
            let others = given.headers.filter { $0.name.lowercased() != LibraryReads.header.lowercased() }
            return HttpAnswer(status: given.status, headers: others + [says], body: given.body)
        }
    }

    @Test func aPersonOrdersWhatTheySaved() async throws {
        let place = KeepsReaders(), home = place.home
        let request: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5_000)
        }
        let device = Device(homes: [.init(endpoint: URL(string: home.base + "/")!, request: request, transport: place)], createWithoutHome: false)
        let session = device.session
        await session.create()
        try #require(session.phase == .ready)
        session.stopSync()
        for id in ["a", "b"] {
            try await session.perform(try .saveLink(id: id, url: try #require(URL(string: "https://example.org/\(id)")), title: id.uppercased()),
                                      observed: session.observedRevision)
        }
        // The home is met in one pass and asked for its list in the next.
        for _ in 0..<2 { #expect(await session.syncNow()) }

        let first = try await session.perform(try SetQueue(expect: .null, items: ["b", "a"]).domainCommand(), observed: session.observedRevision)
        guard case .saved(let revision) = first else { Issue.record("not saved: \(first)"); return }
        let queue = try await SavedStore(session: session).load(QueueQuery()).get()
        #expect(queue.revision == revision)
        #expect(queue.items.map(\.id) == ["b", "a"])
        #expect(queue.items.map(\.title) == ["B", "A"])
        #expect(queue.items.map(\.url) == ["https://example.org/b", "https://example.org/a"])

        // The whole order is replaced, from the one it was made from.
        try await session.perform(try SetQueue(expect: .value(revision), items: ["a"]).domainCommand(), observed: session.observedRevision)
        #expect(try await SavedStore(session: session).load(QueueQuery()).get().items.map(\.id) == ["a"])
    }
}

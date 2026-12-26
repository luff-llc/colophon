import Foundation
import os
import Testing
@testable import ColophonHosts
import ColophonSession

/// `OpenItemPublisher` over a real home: what one device has open reaches another member, and closing it does too.
@MainActor @Suite(.serialized, .timeLimit(.minutes(2))) struct OpenItemPublisherTests {
    @Test func whatIsOpenIsHeardUntilItCloses() async throws {
        let (relay, a, b) = try await world()
        defer { a.close(); b.close(); relay.stop() }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        let heard = OSAllocatedUnfairLock<[String]>(initialState: [])
        var options = CellHostOptions(account: try ColophonHostAccount(session: b.device.session), carrier: b.stream,
                                      namespace: "listening.podcasts", cell: OpenItemPublisher.cellName, store: MemoryClaimStore())
        options.policy = try OpenItemPublisher.policy()
        let listener = try await CellSession.join(options)
        defer { listener.close() }
        let token = listener.events { event in
            guard case .presenceChanged(_, let payload) = event else { return }
            heard.withLock { $0.append(payload.map { String(decoding: $0, as: UTF8.self) } ?? "gone") }
        }
        defer { token.cancel() }
        func last(_ words: String) -> Bool { heard.withLock { $0.last?.contains(words) == true } }

        // Opened before the stream is there: it is said once it is.
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone")
        phone.show(OpenItem(id: "one", title: "One", progress: 0.42), on: "shelf")
        phone.follow(a.device.session, a.stream)
        try await b.when("B hears what is open") { last(#""id":"one","progressPermille":420"#) }

        // Another screen opens over it, before and after the first one says it changed.
        phone.show(OpenItem(id: "two", title: "Two"), on: "page")
        try await b.when("B hears the screen on top") { last(#""id":"two""#) }
        phone.close("page")
        try await b.when("B hears the one beneath again") { last(#""id":"one""#) }
        phone.close("shelf")
        try await b.when("B hears that nothing is open") { last(#"{"label":"Phone"}"#) }

        // Turned off while something is open: the others hear a goodbye.
        phone.show(OpenItem(id: "three", title: "Three"), on: "page")
        try await b.when("B hears the third") { last(#""id":"three""#) }
        phone.follow(nil, nil)
        try await b.when("B hears it leave") { last("gone") }
    }

    @Test func whatIsSaidFitsInAFrame() throws {
        let long = String(repeating: "界", count: 5_000)
        let item = OpenItem(id: "a", title: long, from: long, place: long, progress: 7, text: long)
        let told = try #require(OpenItemPublisher.encode(label: long, item: item, openFor: .seconds(2)))
        #expect(told.count < 8_192)
        let open = try #require((try JSONSerialization.jsonObject(with: told) as? [String: Any])?["open"] as? [String: Any])
        #expect(open["progressPermille"] as? Int == 1_000)
        #expect(open["forMs"] as? Int == 2_000)
    }
}

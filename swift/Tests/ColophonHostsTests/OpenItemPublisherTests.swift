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

    /// A device that plays stays in the cell with nothing open, and leaves it at once when the person turns following off.
    @Test func aDeviceThatStaysIsHereWithNothingOpen() async throws {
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
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone")
        phone.follow(a.device.session, a.stream)
        phone.staysHere = true
        try await b.when("B hears that A is here") { heard.withLock { $0.last == #"{"label":"Phone"}"# } }
        phone.show(OpenItem(id: "one", title: "One"), on: "page")
        try await b.when("B hears what is open") { heard.withLock { $0.last?.contains(#""id":"one""#) == true } }
        phone.close("page")
        try await b.when("B hears that A is still here") { heard.withLock { $0.last == #"{"label":"Phone"}"# } }
        phone.follow(nil, nil)
        try await b.when("B hears it leave") { heard.withLock { $0.last == "gone" } }
    }

    /// Another app on the device turned the switch off and nobody told this one: it reads it before it says anything.
    @Test func nothingIsSaidOnceTheSwitchIsOff() async throws {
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
            guard case .presenceChanged(_, let payload?) = event else { return }
            heard.withLock { $0.append(String(decoding: payload, as: UTF8.self)) }
        }
        defer { token.cancel() }
        let device = FollowSwitch()
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone", allowed: { device.on })
        phone.show(OpenItem(id: "one", title: "One"), on: "shelf")
        phone.follow(a.device.session, a.stream)
        try await b.when("B hears what is open") { heard.withLock { $0.contains { $0.contains(#""id":"one""#) } } }
        device.on = false
        phone.show(OpenItem(id: "two", title: "Two"), on: "page")
        try await Task.sleep(for: .seconds(3))
        #expect(heard.withLock { !$0.contains { $0.contains(#""id":"two""#) } })
        phone.follow(nil, nil)
    }

    /// What is open belongs to the session it was shown in: another one, also of the same library, starts with nothing.
    @Test func anotherSessionStartsWithNothingOpen() async throws {
        let (relay, a, b) = try await world()
        defer { a.close(); b.close(); relay.stop() }
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone")
        phone.show(OpenItem(id: "one", title: "One"), on: "shelf")
        phone.follow(a.device.session, a.stream)
        #expect(phone.shown.count == 1)
        // Off and on again is the same session.
        phone.follow(nil, nil)
        phone.follow(a.device.session, a.stream)
        #expect(phone.shown.count == 1)
        #expect(a.device.session.libraryID == b.device.session.libraryID)
        phone.follow(b.device.session, b.stream)
        #expect(phone.shown.isEmpty)
        phone.follow(nil, nil)
    }

    /// The app sees the new session before the publisher hears of it. What it shows then belongs to the new one and is told.
    @Test func whatIsShownBeforeTheNewSessionIsHeardOfIsTold() async throws {
        let (relay, a, b) = try await world()
        defer { a.close(); b.close(); relay.stop() }
        let app = OpenSession()
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone", open: { app.session })
        phone.show(OpenItem(id: "none", title: "Before any library"), on: "start")
        app.session = a.device.session
        phone.show(OpenItem(id: "one", title: "One"), on: "shelf")
        phone.follow(a.device.session, a.stream)
        #expect(phone.shown.map(\.item.id) == ["none", "one"])

        // The switch off and on again is the same session: what was shown meanwhile stays, also while none was open. It is the
        // same library, read by the same people.
        phone.follow(nil, nil)
        app.session = nil
        phone.show(OpenItem(id: "meanwhile", title: "Meanwhile"), on: "meanwhile")
        phone.follow(a.device.session, a.stream)
        #expect(phone.shown.map(\.item.id) == ["none", "one", "meanwhile"])
        phone.follow(nil, nil)
        phone.show(OpenItem(id: "between", title: "Between"), on: "between")
        app.session = b.device.session
        phone.show(OpenItem(id: "two", title: "Two"), on: "page")
        phone.follow(b.device.session, b.stream)
        #expect(phone.shown.map(\.item.id) == ["two"])
        phone.follow(nil, nil)
    }

    /// Shown in one library while nobody could follow, and the switch goes on in another: it isn't told there.
    @Test func whatWasShownInAnotherLibraryIsNeverTold() async throws {
        let (relay, a, b) = try await world()
        defer { a.close(); b.close(); relay.stop() }
        let app = OpenSession()
        app.session = a.device.session
        let phone = OpenItemPublisher(part: "listening.podcasts", label: "Phone", open: { app.session })
        phone.show(OpenItem(id: "one", title: "One"), on: "shelf")
        app.session = b.device.session
        phone.follow(b.device.session, b.stream)
        #expect(phone.shown.isEmpty)
        phone.follow(nil, nil)
    }

    @Test func whatIsSaidFitsInAFrame() throws {
        let long = String(repeating: "界", count: 5_000)
        let item = OpenItem(id: "a", title: long, from: long, place: long, progress: 7, text: long)
        let told = try #require(OpenItemPublisher.encode(label: long, item: item, openFor: .seconds(2)))
        #expect(told.count < 8_192)
        let open = try #require((try JSONSerialization.jsonObject(with: told) as? [String: Any])?["open"] as? [String: Any])
        #expect(open["progressPermille"] as? Int == 1_000)
        #expect(open["forMs"] as? Int == 2_000)

        // Characters that take six bytes each as JSON writes them.
        let controls = String(repeating: "\u{1}", count: 5_000)
        let wide = OpenItem(id: "a", title: controls, from: controls, place: controls, text: controls)
        let bounded = try #require(OpenItemPublisher.encode(label: controls, item: wide, openFor: .zero))
        #expect(bounded.count <= OpenItemPublisher.mostBytes)
        #expect(String(decoding: bounded, as: UTF8.self).contains(#""id":"a""#))
        #expect(OpenItemPublisher.encode(label: "Phone", item: OpenItem(id: long, title: "Long"), openFor: .zero) == nil)
    }
}

/// The device's switch, as a publisher reads it.
@MainActor final class FollowSwitch { var on = true }

/// The session an app has open, as a publisher asks for it.
@MainActor final class OpenSession { var session: ColophonSession? }

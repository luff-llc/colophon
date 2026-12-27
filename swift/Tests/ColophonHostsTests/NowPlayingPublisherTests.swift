import Foundation
import os
import Testing
@testable import ColophonHosts
@testable import ColophonListeningKit
import ColophonSession

/// `NowPlayingPublisher` over a real home: what one device plays reaches another member, and nothing here moves a player.
@MainActor @Suite(.serialized, .timeLimit(.minutes(2))) struct NowPlayingPublisherTests {
    @Test func whatPlaysIsHeardAndTheOneThatPlaysKeepsTheRole() async throws {
        let (relay, a, b) = try await world()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-publisher-\(UUID().uuidString)")
        defer { a.close(); b.close(); relay.stop(); try? FileManager.default.removeItem(at: dir) }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let listener = await NowPlayingSession.open(session: b.device.session, stream: b.stream,
                                                    claimsDatabase: dir.appendingPathComponent("b.sqlite"), options: NowPlayingOptions(label: "Agent"))
        defer { listener.close() }

        // Playing before the stream is there: it is said once it is.
        let phone = NowPlayingPublisher(label: "Phone", folder: dir.appendingPathComponent("a"))
        phone.update(NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 600_000, playing: true))
        phone.follow(a.device.session, a.stream)
        defer { phone.follow(nil, nil) }
        try await b.when("B hears the episode") {
            listener.state.holder?.id == a.id && listener.state.lastAnchor?.episode == "ep-1" && listener.state.lastAnchor?.playing == true
        }
        let heard = try #require(listener.state.lastAnchor)
        #expect(heard.positionMs >= 600_000 && heard.positionMs < 610_000)

        // B asks for the role: A plays, so it keeps it.
        guard case .declined = await listener.requestPlayback() else { Issue.record("a playing device gave the role up"); return }

        phone.update(NowPlayingPlayback(episode: "ep-2", show: "show-1", positionMs: 5_000, playing: true))
        try await b.when("B hears the other episode") { listener.state.lastAnchor?.episode == "ep-2" }
        // The player closed: that is a pause where it had got to.
        phone.update(nil)
        try await b.when("B hears the pause") { listener.state.lastAnchor?.playing == false }
        #expect(listener.state.lastAnchor?.episode == "ep-2")

        // Paused, it lets the role go.
        guard case .play = await listener.requestPlayback() else { Issue.record("a paused device kept the role"); return }
    }
    /// Another app on the device turned the switch off while this one plays on and says nothing: it looks now and then,
    /// and the others hear that nothing plays here.
    @Test func aSwitchTurnedOffElsewhereIsNoticedWhileItPlays() async throws {
        let (relay, a, b) = try await world()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-publisher-\(UUID().uuidString)")
        defer { a.close(); b.close(); relay.stop(); try? FileManager.default.removeItem(at: dir) }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let listener = await NowPlayingSession.open(session: b.device.session, stream: b.stream,
                                                    claimsDatabase: dir.appendingPathComponent("b.sqlite"), options: NowPlayingOptions(label: "Agent"))
        defer { listener.close() }
        let device = FollowSwitch()
        let phone = NowPlayingPublisher(label: "Phone", folder: dir.appendingPathComponent("a"), lookEvery: .milliseconds(200), allowed: { device.on })
        phone.follow(a.device.session, a.stream)
        defer { phone.follow(nil, nil) }
        phone.update(NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 600_000, playing: true))
        try await b.when("B hears the episode") {
            listener.state.holder?.id == a.id && listener.state.lastAnchor?.playing == true
        }
        device.on = false
        try await b.when("B hears that it stopped") { listener.state.lastAnchor?.playing == false && listener.state.holder?.id != a.id }
    }
    /// Turned off while an episode plays: the others hear that it stopped here, and nothing said later reaches them.
    @Test func turningItOffSaysThatNothingPlaysHere() async throws {
        let (relay, a, b) = try await world()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-publisher-\(UUID().uuidString)")
        defer { a.close(); b.close(); relay.stop(); try? FileManager.default.removeItem(at: dir) }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let listener = await NowPlayingSession.open(session: b.device.session, stream: b.stream,
                                                    claimsDatabase: dir.appendingPathComponent("b.sqlite"), options: NowPlayingOptions(label: "Agent"))
        defer { listener.close() }
        let phone = NowPlayingPublisher(label: "Phone", folder: dir.appendingPathComponent("a"))
        phone.follow(a.device.session, a.stream)
        phone.update(NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 600_000, playing: true))
        try await b.when("B hears the episode") {
            listener.state.holder?.id == a.id && listener.state.lastAnchor?.playing == true
        }
        phone.follow(nil, nil)
        try await b.when("B hears that it stopped") { listener.state.lastAnchor?.playing == false && listener.state.holder?.id != a.id }
        phone.update(NowPlayingPlayback(episode: "ep-2", show: "show-1", positionMs: 0, playing: true))
        try await Task.sleep(for: .seconds(2))
        #expect(listener.state.lastAnchor?.episode == "ep-1")
        #expect(listener.state.lastAnchor?.playing == false)
    }

    /// Handing playback over and being followed on one record: the role passes whether or not anyone may follow, and turning
    /// following off changes nothing for the player.
    @Test func aDeviceIsFollowedWhileItHandsPlaybackOver() async throws {
        let (relay, a, b) = try await world()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-publisher-\(UUID().uuidString)")
        defer { a.close(); b.close(); relay.stop(); try? FileManager.default.removeItem(at: dir) }
        try await a.startStream(); try await b.startStream()
        try await a.when("A's stream is live") { await a.stream.live }
        try await b.when("B's stream is live") { await b.stream.live }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let phone = await NowPlayingSession.open(session: a.device.session, stream: a.stream,
                                                 claimsDatabase: dir.appendingPathComponent("a.sqlite"), options: NowPlayingOptions(label: "Phone"))
        let tablet = await NowPlayingSession.open(session: b.device.session, stream: b.stream,
                                                  claimsDatabase: dir.appendingPathComponent("b.sqlite"), options: NowPlayingOptions(label: "Tablet"))
        defer { phone.close(); tablet.close() }
        let here = OSAllocatedUnfairLock<Bool>(initialState: false)
        var options = CellHostOptions(account: try ColophonHostAccount(session: b.device.session), carrier: b.stream,
                                      namespace: "listening.podcasts", cell: OpenItemPublisher.cellName, store: MemoryClaimStore())
        options.policy = try OpenItemPublisher.policy()
        let listener = try await CellSession.join(options)
        defer { listener.close() }
        let token = listener.events { event in
            guard case .presenceChanged(_, let payload) = event else { return }
            here.withLock { $0 = payload != nil }
        }
        defer { token.cancel() }

        let followed = OpenItemPublisher(part: "listening.podcasts", label: "Phone")
        followed.follow(a.device.session, a.stream)
        followed.staysHere = true
        guard case .play = await phone.requestPlayback() else { Issue.record("the phone did not get the free role"); return }
        try phone.update(episode: "ep-1", show: "show-1", positionMs: 60_000, ratePermille: 1_000, playing: true)
        try await b.when("the phone plays and may be followed") {
            tablet.state.holder?.id == a.id && tablet.state.lastAnchor?.playing == true && here.withLock { $0 }
        }

        // The phone may be followed, and hands over at once all the same; it stays one that may be followed.
        guard case .play(let start?) = await tablet.requestPlayback() else { Issue.record("a followed phone kept the role"); return }
        #expect(start.anchor.episode == "ep-1" && start.positionMs >= 60_000)
        #expect(!phone.state.isHolder && tablet.state.isHolder && here.withLock { $0 })

        // Back on the phone, and following turned off there while it plays: only the cell that says so is left.
        guard case .play = await phone.requestPlayback() else { Issue.record("the tablet kept the role"); return }
        try phone.update(episode: "ep-1", show: "show-1", positionMs: 70_000, ratePermille: 1_000, playing: true)
        followed.follow(nil, nil)
        try await b.when("nobody may follow the phone") { !here.withLock { $0 } }
        #expect(phone.state.isHolder && phone.state.lastAnchor?.playing == true)
        guard case .play = await tablet.requestPlayback() else { Issue.record("the phone kept the role"); return }
        #expect(!phone.state.isHolder && tablet.state.isHolder)
    }
}

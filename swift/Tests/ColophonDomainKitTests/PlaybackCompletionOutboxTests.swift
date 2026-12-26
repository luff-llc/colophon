import Foundation
import Testing
import ColophonListeningKit

/// Episodes that finish while the library can't be opened wait in the outbox and go in one after another.
@MainActor struct PlaybackCompletionOutboxTests {
    private let ns = "listening.podcasts"
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    private let secrets = MemoryDeviceSecrets()

    private func outbox() -> LibraryOutbox { LibraryOutbox(folder: folder, secrets: secrets, rules: [PlaybackCompletionRule()]) }

    /// A finish as its writer saw the library before any of the waiting changes.
    private func finish(_ episode: String, position: String? = nil, state: String? = nil, queue: [String],
                        head: String?) throws -> DomainCommand {
        let event = CompletePlaybackEventsElement(actualDuration: 60, audio: "recording-" + episode, endSeconds: 60, episode: episode,
                                                  eventID: UUID().uuidString, expectedPosition: position.map { .value($0) } ?? .null,
                                                  expectedState: state.map { .value($0) } ?? .null, show: "show")
        return try CompletePlayback(baseQueue: queue, events: [event], expect: head.map { .value($0) } ?? .null,
                                    id: UUID().uuidString).domainCommand()
    }
    private func start(_ episode: String, state: String? = nil) throws -> DomainCommand {
        try SetState(consumption: .inProgress, expect: state.map { .value($0) } ?? .null, id: episode, show: "show").domainCommand()
    }
    private func row(_ h: DomainHarness, _ episode: String) async throws -> (consumption: String?, seconds: Double?) {
        let detail = try await h.value(ns, "episode", ["id": episode])
        let row = detail["row"] as? [String: Any]
        return (row?["consumption"] as? String, (row?["seconds"] as? NSNumber)?.doubleValue)
    }
    private func queue(_ h: DomainHarness) async throws -> [String] {
        let page = try #require(try await h.value(ns, "queue")["page"] as? [String: Any])
        return (page["rows"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    }
    private func ready() async throws -> DomainHarness {
        let h = DomainHarness(); try await h.start()
        try await h.send(ns, "follow", ["id": "show", "url": "https://example.org/feed", "title": "Show"])
        return h
    }

    @Test func everyWaitingFinishIsSavedAndLeavesUpNext() async throws {
        let h = try await ready()
        let position = try await h.send(ns, "position", ["id": "A", "show": "show", "seconds": 5])
        let state = try await h.send(ns, "setState", ["id": "A", "show": "show", "consumption": "inProgress"])
        let head = try await h.send(ns, "queue", ["episodes": ["A", "B", "C", "D"]])
        let queued = ["A", "B", "C", "D"]
        let first = outbox()
        await first.add(try finish("A", position: position, state: state, queue: queued, head: head), coalescing: "position:A")
        await first.add(try start("B"))
        await first.add(try finish("B", queue: queued, head: head), coalescing: "position:B")
        await first.add(try start("C"))
        await first.add(try finish("C", queue: queued, head: head), coalescing: "position:C")
        // The process ends before the library opens.
        let next = outbox()
        await next.drain(into: h.session)
        #expect(await next.waitingCount == 0)
        for episode in ["A", "B", "C"] {
            let saved = try await row(h, episode)
            #expect(saved.consumption == "completed", "\(episode)")
            #expect(saved.seconds == 60, "\(episode)")
        }
        #expect(try await queue(h) == ["D"])
    }

    @Test func aNewerPlaceFromAnotherDeviceWinsOnlyForItsEpisode() async throws {
        let h = try await ready()
        let head = try await h.send(ns, "queue", ["episodes": ["A", "B", "C"]])
        let queued = ["A", "B", "C"], outbox = outbox()
        await outbox.add(try finish("A", queue: queued, head: head), coalescing: "position:A")
        await outbox.add(try start("B"))
        await outbox.add(try finish("B", queue: queued, head: head), coalescing: "position:B")
        await outbox.add(try start("C"))
        await outbox.add(try finish("C", queue: queued, head: head), coalescing: "position:C")
        // Elsewhere: a newer place in A, a newer state of B, and Up Next in another order with one more.
        try await h.send(ns, "position", ["id": "A", "show": "show", "seconds": 12, "seek": true])
        try await h.send(ns, "setState", ["id": "B", "show": "show", "consumption": "abandoned"])
        try await h.send(ns, "queue", ["episodes": ["new", "C", "B", "A"], "expect": head])
        await outbox.drain(into: h.session)
        let a = try await row(h, "A"), b = try await row(h, "B"), c = try await row(h, "C")
        #expect(a.seconds == 12)
        #expect(a.consumption != "completed")
        #expect(b.consumption == "abandoned")
        #expect(c.consumption == "completed")
        #expect(try await queue(h) == ["new", "B", "A"])
    }

    @Test func aJumpReplacesAWaitingFinishAndASecondFinishReplacesTheFirst() async throws {
        let h = try await ready()
        let head = try await h.send(ns, "queue", ["episodes": ["A", "B"]])
        let outbox = outbox()
        await outbox.add(try finish("A", queue: ["A", "B"], head: head), coalescing: "position:A")
        await outbox.add(try Position(expect: .null, id: "A", seconds: 20, seek: true, show: "show").domainCommand(),
                         coalescing: "position:A")
        await outbox.add(try finish("B", queue: ["A", "B"], head: head), coalescing: "position:B")
        await outbox.add(try start("B"))
        await outbox.add(try finish("B", queue: ["A", "B"], head: head), coalescing: "position:B")
        #expect(await outbox.waitingCount == 3)
        await outbox.drain(into: h.session)
        let a = try await row(h, "A"), b = try await row(h, "B")
        #expect(a.seconds == 20)
        #expect(a.consumption != "completed")
        #expect(b.consumption == "completed")
        #expect(try await queue(h) == ["A"])
    }

    /// A checkpoint that was already going in when the episode ended isn't replaced by the finish: it lands before it.
    @Test func aFinishFollowsItsOwnEpisodesEarlierPlace() async throws {
        let h = try await ready()
        let outbox = outbox()
        await outbox.add(try Position(expect: .null, id: "A", seconds: 40, seek: false, show: "show").domainCommand())
        await outbox.add(try finish("A", queue: [], head: nil))
        await outbox.add(try finish("A", queue: [], head: nil))
        await outbox.drain(into: h.session)
        let a = try await row(h, "A")
        #expect(a.consumption == "completed")
        #expect(a.seconds == 60)
    }

    /// The library opened and took the episode's start, but the player had not read it back when the episode ended.
    @Test func aFinishFollowsAStartItsWriterHasNotReadYet() async throws {
        let h = try await ready()
        let head = try await h.send(ns, "queue", ["episodes": ["A", "B"]])
        let outbox = outbox()
        await outbox.add(try start("A"))
        await outbox.add(try start("B"))
        await outbox.drain(into: h.session)
        // Another device's state of B is newer than this device's start of it.
        try await h.send(ns, "setState", ["id": "B", "show": "show", "consumption": "abandoned"])
        await outbox.add(try finish("A", queue: ["A", "B"], head: head), coalescing: "position:A")
        await outbox.add(try finish("B", queue: ["A", "B"], head: head), coalescing: "position:B")
        await outbox.drain(into: h.session)
        let a = try await row(h, "A"), b = try await row(h, "B")
        #expect(a.consumption == "completed")
        #expect(b.consumption == "abandoned")
        #expect(try await queue(h) == ["B"])
    }

    /// Up Next longer than one page of the core's answer is named whole.
    @Test func aLongUpNextKeepsItsOrder() async throws {
        let h = try await ready()
        let episodes = (0..<250).map { "episode-\($0)" }
        try await h.send(ns, "queue", ["episodes": episodes])
        let outbox = outbox()
        await outbox.add(try finish("episode-120", queue: ["episode-120"], head: nil))
        await outbox.drain(into: h.session)
        let saved = try await row(h, "episode-120")
        #expect(saved.consumption == "completed")
        #expect(try await h.value(ns, "queue", ["limit": 1])["page"].flatMap { ($0 as? [String: Any])?["total"] as? Int } == 249)
    }
}

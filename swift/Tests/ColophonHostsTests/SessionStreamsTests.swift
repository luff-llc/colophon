import Foundation
import Observation
import Testing
@testable import ColophonHosts
import ColophonListeningKit
import ColophonSession

@MainActor struct SessionStreamsTests {
    @Test func remoteWritesArriveByStreamThenByFallbackPoll() async throws {
        let (relay, a, b) = try await world()
        let reader = a.device.session
        let writer = b.device.session
        let ceiling = Duration.milliseconds(500)
        let beforeHello = reader.lastSynced
        let streams = SessionStreams(session: reader, socket: a.network.sockets(relay), fallback: ceiling)
        let listeningStore = ListeningStore(session: reader)
        defer {
            streams.stop()
            reader.stopSync()
            writer.stopSync()
            listeningStore.close()
            a.close()
            b.close()
            relay.stop()
        }

        // World leaves periodic exchange paused. A's first pull can therefore come only from the stream.
        try #require(await waitUntil {
            reader.livePollCeiling == nil && reader.lastSynced != beforeHello
        }, "A reached a live stream and ran its hello catch-up")
        writer.startSync()
        let liveDeadline = DispatchTime.now() + .seconds(3)
        let beforeLiveWrite = reader.namespaceRevisions[listening]
        try await saveShow("live", on: writer)
        try #require(await waitUntil(by: liveDeadline) {
            reader.namespaceRevisions[listening] != beforeLiveWrite
        }, "A published B's live write within three seconds")
        let live = try await listeningStore.load(ShowsQuery()).get()
        #expect(live.rows.map(\.id) == ["live"])

        let beforePeriodicSync = reader.lastSynced
        reader.startSync()
        try #require(await waitUntil { reader.lastSynced != beforePeriodicSync }, "A started periodic sync")
        let beforeOutage = reader.lastSynced
        // This World gate wraps only the socket. A's ordinary HTTP exchange still reaches the same relay.
        a.network.down()
        try #require(await waitUntil {
            reader.livePollCeiling == ceiling && reader.lastSynced != beforeOutage
        }, """
        A installed the fallback and ran its first outage pass: ceiling \(String(describing: reader.livePollCeiling)), \
        \(reader.syncState), last \(String(describing: reader.lastSynced)) before \(String(describing: beforeOutage)), \
        \(reader.homeFaults) \(reader.homeIssues)
        """)
        await reader.drainSync()

        let fallbackDeadline = DispatchTime.now() + .seconds(3)
        let beforeFallbackWrite = reader.namespaceRevisions[listening]
        try await saveShow("fallback", on: writer)
        try #require(await waitUntil(by: fallbackDeadline) {
            reader.namespaceRevisions[listening] != beforeFallbackWrite
        }, "A's recurring poll published B's write with the socket still down")
        let polled = try await listeningStore.load(ShowsQuery()).get()
        #expect(Set(polled.rows.map(\.id)) == ["live", "fallback"])
        #expect(reader.livePollCeiling == ceiling)
    }

    private func saveShow(_ id: String, on session: ColophonSession) async throws {
        let command = try DomainCommand(namespace: listening, kind: "follow",
                                        payload: ["id": id, "title": id, "url": "https://example.org/\(id)"])
        let receipt = try await session.perform(command, observed: session.observedRevision)
        if case .saved = receipt { return }
        Issue.record("B did not save \(id)")
        throw Relay.Missing(description: "save \(id)")
    }

    /// Each observation is one-shot. The deadline lets a missing update fail without polling or sleeping.
    private func waitUntil(by deadline: DispatchTime = .now() + .seconds(5), _ condition: () -> Bool) async -> Bool {
        let (changes, updates) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        defer { updates.finish() }
        DispatchQueue.main.asyncAfter(deadline: deadline) { updates.finish() }
        var iterator = changes.makeAsyncIterator()
        while DispatchTime.now() < deadline {
            if withObservationTracking(condition, onChange: { updates.yield(()) }) { return true }
            guard await iterator.next() != nil else { return false }
        }
        return false
    }
}

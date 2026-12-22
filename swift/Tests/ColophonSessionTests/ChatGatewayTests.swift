import ColophonKit
import ColophonSession
import Foundation
import Testing

@Suite struct ChatGatewayTests {
    private func store() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("chat-gateway-\(UUID().uuidString)/gateway.json")
    }

    @Test func theIdentityIsKeptInTheStoreAndReusedNextLaunch() async throws {
        let url = store()
        let relay = try #require(URL(string: "https://relay.example"))
        let first = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _, _ in nil }
        let tunnel = try await first.tunnel()
        let again = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _, _ in nil }
        let same = try await again.tunnel()
        #expect(tunnel == same)
        #expect(tunnel.count == 32)
    }

    @Test func aStoreFromAnotherRelayIsRefused() throws {
        let url = store()
        let relay = try #require(URL(string: "https://relay.example"))
        let other = try #require(URL(string: "https://other.example"))
        _ = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _, _ in nil }
        #expect(throws: (any Error).self) { try ChatGateway(relay: other, app: "taupe", store: url) { _, _, _ in nil } }
    }

    @Test func withNoPairingsThereIsNothingToEnd() async throws {
        let relay = try #require(URL(string: "https://relay.example"))
        let gateway = try ChatGateway(relay: relay, app: "sepia", store: store()) { _, _, _ in nil }
        let pairings = try await gateway.pairings()
        #expect(pairings.isEmpty)
        let ended = try await gateway.endPairings(after: nil)
        #expect(ended == 0)
    }

    @Test func theEntitlementFollowsEveryReadyOnceSet() throws {
        let gateway = try LibraryGateway(origin: "https://relay.example", app: "taupe", entries: [], random: Data(repeating: 7, count: 32))
        let early = try gateway.entitlement(jws: "jws-1")
        #expect(early.isEmpty)
        let opened = try gateway.opened(nowMs: 0)
        #expect(opened.count == 3)
        let sent = opened[1]
        #expect(sent.contains("\"entitlement\""))
        #expect(sent.contains("jws-1"))
        let now = try gateway.entitlement(jws: nil)
        #expect(now.isEmpty)
    }
}

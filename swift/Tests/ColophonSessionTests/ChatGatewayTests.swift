import ColophonKit
import ColophonSession
import Foundation
import Testing

@Suite struct ChatGatewayTests {
    private func store() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("chat-gateway-\(UUID().uuidString)/gateway.json")
    }

    @MainActor @Test func aPairedChatRetryAfterRelaunchIsOneSuggestion() async throws {
        let device = Device(namespaces: ["reading.books"])
        await device.session.create()
        let book = ["title": "Dune", "creator": "Frank Herbert"]
        let other = ["id": "b", "title": "Ulysses", "creator": "James Joyce"]
        typealias Object = [String: Any]

        func call(_ session: ColophonSession, _ rpc: Int, _ input: [String: String], pairing: String = "first",
                  requestID: String = "retry", mayPropose: Bool = true, tool: String = "addBook") async throws -> Object {
            let params: Object = ["name": "reading.books__\(tool)", "arguments": input, "_meta": ["colophon/requestId": requestID]]
            let body = try JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": rpc, "method": "tools/call", "params": params])
            let reply = await LibraryTools.answer(session: session, body: body, from: .init(pairing: pairing, name: "Chat",
                allowed: .init(propose: mayPropose, save: ["reading.books"])))
            let data = try #require(reply)
            let response = try #require(try JSONSerialization.jsonObject(with: data) as? Object)
            #expect(response["id"] as? Int == rpc)
            let result = try #require(response["result"] as? Object)
            return try #require(result["structuredContent"] as? Object)
        }

        device.medium.setFault(.failWrite(after: 0))
        let refused = try await call(device.session, 0, book)
        #expect(refused["reason"] as? String == "unavailable")
        device.medium.setFault(.none)
        await device.session.refresh()

        let first = try await call(device.session, 1, book)
        let proposed = try #require(first["result"] as? Object)
        #expect(proposed["effect"] as? String == "proposed")
        let operation = try #require(proposed["proposal"] as? String)
        let objectID = try #require(proposed["id"] as? String)
        #expect(!objectID.isEmpty)

        let again = device.relaunch()
        await again.restore()
        let retry = try await call(again, 2, book)
        let replay = try #require(retry["result"] as? Object)
        #expect(replay["proposal"] as? String == operation)
        #expect(replay["id"] as? String == objectID)
        let conflict = try await call(again, 3, other)
        #expect(conflict["reason"] as? String == "conflict")
        let invalid = try await call(again, 4, book, requestID: "")
        #expect(invalid["reason"] as? String == "invalidPayload")
        let denied = try await call(again, 5, book, mayPropose: false)
        #expect(denied["reason"] as? String == "outOfScope")
        let pending = try await again.suggestions(in: "reading.books")
        #expect(pending.map(\.id) == [operation])
        let suggestion = try #require(pending.first)
        #expect(suggestion.chatApp?.callsItself == "Chat" && suggestion.kind == "colophon.suggest")
        let payload = try #require(try JSONSerialization.jsonObject(with: suggestion.payload) as? Object)
        let change = try #require((payload["children"] as? [Object])?.first?["payload"] as? Object)
        #expect(change["id"] as? String == objectID)

        func bookCount() async throws -> Int? {
            let read = try await call(again, 6, [:], tool: "books")
            let result = read["result"] as? Object
            let query = result?["value"] as? Object
            let page = query?["value"] as? Object
            return page?["total"] as? Int
        }
        #expect(try await bookCount() == 0)
        try await again.resolve(pending, accept: true, observed: again.observedRevision)
        #expect(try await bookCount() == 1)
        let independent = try await call(again, 7, other, pairing: "second")
        let second = try #require(independent["result"] as? Object)
        #expect(second["id"] as? String == other["id"])
        let another = try #require(second["proposal"] as? String)
        #expect(another != operation)
    }

    @MainActor @Test func aPairedChatSuggestsAWholeListOnce() async throws {
        let device = Device(namespaces: ["reading.books"])
        await device.session.create()
        typealias Object = [String: Any]
        let pairing = String(repeating: "ab", count: 16)

        func send(_ session: ColophonSession, _ method: String, _ params: Object) async throws -> Object {
            let body = try JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 1, "method": method, "params": params])
            let reply = await LibraryTools.answer(session: session, body: body, from: .init(pairing: pairing, name: "Ch\u{202E}at",
                allowed: .init(propose: true, save: [])))
            let data = try #require(reply)
            let response = try #require(try JSONSerialization.jsonObject(with: data) as? Object)
            return try #require(response["result"] as? Object)
        }
        func suggest(_ session: ColophonSession, _ tool: String = "addBook") async throws -> Object {
            let groups: [Object] = ["Dune", "Emma"].map { title in
                ["calls": [["tool": tool, "input": ["title": title, "creator": "Someone"]] as Object]]
            }
            let result = try await send(session, "tools/call", ["name": "reading_books__suggest",
                "arguments": ["requestId": "week", "title": "To read", "groups": groups] as Object])
            return try #require(result["structuredContent"] as? Object)
        }

        let tools = try #require(try await send(device.session, "tools/list", [:])["tools"] as? [Object])
        #expect(tools.contains { $0["name"] as? String == "reading_books__suggest" })
        let wrong = try await suggest(device.session, "addBok")
        #expect(wrong["reason"] as? String == "invalidList" && (wrong["wrong"] as? [Object])?.count == 2)

        device.medium.setFault(.failWrite(after: 0))
        #expect(try await suggest(device.session)["ok"] as? Bool == false)
        device.medium.setFault(.none)
        await device.session.refresh()
        #expect(try await device.session.suggestions(in: "reading.books").isEmpty)

        let first = try await suggest(device.session)
        #expect(first["ok"] as? Bool == true)
        let made = try #require(first["groups"] as? [Object]).compactMap { $0["proposal"] as? String }
        #expect(made.count == 2)
        let again = device.relaunch()
        await again.restore()
        let repeated = try await suggest(again)
        let found = try #require(repeated["groups"] as? [Object]).compactMap { $0["proposal"] as? String }
        #expect(found == made)

        let waiting = try await again.suggestions(in: "reading.books")
        #expect(Set(waiting.map(\.id)) == Set(made))
        #expect(waiting.allSatisfy { $0.chatApp == .init(id: pairing, callsItself: "Chat") && $0.list?.title == "To read" })
        #expect(waiting.allSatisfy { $0.list?.id == first["list"] as? String })
    }

    @Test func theIdentityIsKeptInTheStoreAndReusedNextLaunch() async throws {
        let url = store()
        let relay = try #require(URL(string: "https://relay.example"))
        let first = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _ in nil }
        let tunnel = try await first.tunnel()
        let again = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _ in nil }
        let same = try await again.tunnel()
        #expect(tunnel == same)
        #expect(tunnel.count == 32)
    }

    @Test func aStoreFromAnotherRelayIsRefused() throws {
        let url = store()
        let relay = try #require(URL(string: "https://relay.example"))
        let other = try #require(URL(string: "https://other.example"))
        _ = try ChatGateway(relay: relay, app: "taupe", store: url) { _, _ in nil }
        #expect(throws: (any Error).self) { try ChatGateway(relay: other, app: "taupe", store: url) { _, _ in nil } }
    }

    @Test func withNoPairingsThereIsNothingToEnd() async throws {
        let relay = try #require(URL(string: "https://relay.example"))
        let gateway = try ChatGateway(relay: relay, app: "sepia", store: store()) { _, _ in nil }
        let pairings = try await gateway.pairings()
        #expect(pairings.isEmpty)
        let ended = try await gateway.endPairings(after: nil)
        #expect(ended == 0)
    }

    @Test func theAgentsRulesAnswerInJSON() throws {
        let change = #"{"change":{"kind":"plant","id":"p1","set":{"watered":true},"was":{"watered":false}},"now":{"watered":true},"kinds":[{"name":"plant","version":2,"merge":"fields","fields":{"name":{"type":"string","max":200},"removed":{"type":"boolean"},"watered":{"type":"boolean"}},"required":["name"],"maxBytes":4096}]}"#
        let undo = try JSONSerialization.jsonObject(with: Data(agentRule(name: "undo", inputJson: change).utf8)) as? NSDictionary
        #expect(undo == ["id": "p1", "watered": false] as NSDictionary)
        // Without the app's kinds nobody can say whether there is a way back.
        #expect(throws: (any Error).self) { try agentRule(name: "undo", inputJson: #"{"change":{},"now":{}}"#) }
        #expect(throws: (any Error).self) { try agentRule(name: "sudo", inputJson: "{}") }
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

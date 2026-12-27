import ColophonKit
import Foundation

enum ProposalReceipt: Sendable {
    case operation(String)
    case paired(ToolProposal)
}

struct ChatProposal: Sendable {
    let pairing: String
    /// What the chat app calls itself.
    let name: String
    let requestID: String?
}

/// Answers a chat app's MCP messages from this device's session, for `ChatGateway`'s `answer`. The protocol, the tool
/// list and the outcome shapes are the core's (`library_tools_*`, the same layer `colophon mcp` serves), so a chat app
/// sees the same tools whoever answers it. A pairing sees this device's reads and, when it may propose, its operations
/// as suggestions a person accepts (`suggestions(in:)`); it never writes, also where the person lets it save
/// (`ChatGateway.Allowed.save`): saving goes with their words and an undo, which these tools don't carry. In a 1.0 library
/// such a pairing can also suggest a whole list in one call, with each section's `suggest` tool.
///
/// ```swift
/// let gateway = try ChatGateway(relay: relay, app: "sepia", store: store) { body, from in
///     await LibraryTools.answer(session: session, body: body, from: from)
/// }
/// ```
public enum LibraryTools {
    /// The JSON-RPC answer to `body`, or nil when there is nothing to send (a notification).
    /// Pass the authenticated caller supplied by ChatGateway. Only the explicit
    /// MCP request ID deduplicates suggestions. JSON-RPC message IDs may repeat.
    @MainActor public static func answer(session: ColophonSession, body: Data, from: ChatGateway.Caller) async -> Data? {
        let end = ContinuousClock.now + patience
        let tools: String
        do { tools = String(decoding: try withoutHidden(try await session.tools()), as: UTF8.self) }
        catch { tools = "[]" }
        let step: ToolsStep
        do {
            // Without an open library the protocol is still answered, with no tools.
            if let begun = try? await session.beginTools(body, tools: tools, mayPropose: from.allowed.propose) { step = begun }
            else { step = try libraryToolsBegin(body: body, toolsJson: tools, mayPropose: from.allowed.propose) }
        } catch { return nil }
        if step.answered { return step.answer.isEmpty ? nil : Data(step.answer.utf8) }
        let text: String?
        do {
            if step.list {
                text = try await suggest(step, session: session, from: from, until: end)
            } else if step.propose {
                let command = try DomainCommand(namespace: step.namespace, kind: step.name, payloadJSON: Data(step.inputJson.utf8))
                let chat = ChatProposal(pairing: from.pairing, name: from.name, requestID: step.requestId)
                guard case .paired(let proposal) = try await session.propose(command, observed: session.observedRevision, chat: chat) else {
                    throw SessionError.invalidCommand
                }
                text = try proposal.answer(callIdJson: step.callIdJson)
            } else {
                let value = try await read(session: session, namespace: step.namespace, name: step.name, input: step.inputJson)
                switch value {
                case .success(let json): text = try libraryToolsRead(callIdJson: step.callIdJson, tool: step.tool, valueJson: json)
                case .failure(let refused): text = try libraryToolsFailed(callIdJson: step.callIdJson, tool: step.tool, reason: refused.reason,
                                                                       detail: "The library refused this read")
                }
            }
        } catch {
            text = try? libraryToolsFailed(callIdJson: step.callIdJson, tool: step.tool, reason: reason(of: error),
                                           detail: words(for: error))
        }
        return text.map { Data($0.utf8) }
    }

    /// A chat app is answered within this time, before the relay (25 seconds) stops waiting: a list that isn't finished
    /// then says how far it is. The five seconds between are for the way here and back.
    static let patience: Duration = .seconds(20)

    /// The answer to a list. The relay hands over calls side by side, and one that wrote just before says nothing against
    /// this one: what the calls rely on is in their own `was`, so it is read against the newest copy.
    @MainActor private static func suggest(_ step: ToolsStep, session: ColophonSession, from: ChatGateway.Caller,
                                           until end: ContinuousClock.Instant) async throws -> String {
        let chat = ChatProposal(pairing: from.pairing, name: from.name, requestID: step.requestId)
        while true {
            do { return try await session.suggestList(step, chat: chat, observed: session.observedRevision, until: end) }
            catch SessionError.staleRevision where ContinuousClock.now < end { try await Task.sleep(for: .milliseconds(20)) }
        }
    }

    /// Namespaces never offered to a chat app: the library's proofs of purchase are for paid services, not for reading.
    static let hidden: Set<String> = ["library.purchases"]

    /// The device's tool list without tools in `hidden` namespaces (a tool is named `<namespace>__<name>`).
    static func withoutHidden(_ tools: Data) throws -> Data {
        guard let list = try JSONSerialization.jsonObject(with: tools) as? [[String: Any]] else { return tools }
        let kept = list.filter { tool in
            guard let name = tool["name"] as? String, let range = name.range(of: "__") else { return true }
            return !hidden.contains(String(name[..<range.lowerBound]))
        }
        return try JSONSerialization.data(withJSONObject: kept)
    }

    struct Refused: Error { let reason: String }

    /// A query's value as JSON text, or the reason it was refused. `read` is the namespace's whole fold.
    @MainActor static func read(session: ColophonSession, namespace: String, name: String, input: String) async throws -> Result<String, Refused> {
        if name == "read" {
            let view = try await session.view(namespace: namespace)
            guard let object = try JSONSerialization.jsonObject(with: view) as? [String: Any] else { return .failure(Refused(reason: "unavailable")) }
            guard object["ok"] as? Bool == true, let value = object["value"] else {
                return .failure(Refused(reason: (object["reason"] as? String) ?? "unavailable"))
            }
            return .success(String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys]), as: UTF8.self))
        }
        let bytes = try await session.query(namespace: namespace, name: name, arguments: Data(input.utf8))
        if let object = try? JSONSerialization.jsonObject(with: bytes, options: .fragmentsAllowed) as? [String: Any],
           object["ok"] as? Bool == false, let reason = object["reason"] as? String {
            return .failure(Refused(reason: reason))
        }
        return .success(String(decoding: bytes, as: UTF8.self))
    }

    /// What a chat app is told of an error: the core's own words for a refusal, and otherwise nothing of this device, such
    /// as a file's path.
    static func words(for error: Error) -> String {
        switch error {
        case ColophonError.denied(_, _, _, let detail), ColophonError.refused(_, _, let detail): detail
        case SessionError.staleRevision, SessionError.destinationChanged: "The library changed meanwhile"
        case SessionError.invalidCommand(_): "The library doesn't take this here"
        default: "This device can't do that right now"
        }
    }

    static func reason(of error: Error) -> String {
        switch error {
        case let error as ColophonError: error.reason ?? "unavailable"
        case SessionError.notReady: "unavailable"
        case SessionError.staleRevision, SessionError.destinationChanged, SessionError.changeRefused: "conflict"
        case SessionError.invalidCommand(_): "invalidPayload"
        default: "unavailable"
        }
    }
}

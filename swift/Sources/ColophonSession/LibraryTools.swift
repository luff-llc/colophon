import ColophonKit
import Foundation

struct ChatProposal: Sendable {
    let pairing: String
    let requestID: String?
}

/// Answers a chat app's MCP messages from this device's session, for `ChatGateway`'s `answer`. The protocol, the tool
/// list and the outcome shapes are the core's (`library_tools_*`, the same layer `colophon mcp` serves), so a chat app
/// sees the same tools whoever answers it. A pairing sees this device's reads and, when it may propose, its operations
/// as suggestions a person accepts (`suggestions(in:)`); it never writes.
///
/// ```swift
/// let gateway = try ChatGateway(relay: relay, app: "sepia", store: store) { body, pairing, mayPropose in
///     await LibraryTools.answer(session: session, body: body, pairing: pairing, mayPropose: mayPropose)
/// }
/// ```
public enum LibraryTools {
    /// The JSON-RPC answer to `body`, or nil when there is nothing to send (a notification).
    /// Pass the authenticated pairing supplied by ChatGateway. Only the explicit
    /// MCP request ID deduplicates suggestions. JSON-RPC message IDs may repeat.
    @MainActor public static func answer(session: ColophonSession, body: Data, pairing: String, mayPropose: Bool) async -> Data? {
        let tools: String
        do { tools = String(decoding: try withoutHidden(try await session.tools()), as: UTF8.self) }
        catch { tools = "[]" }
        let step: ToolsStep
        do { step = try libraryToolsBegin(body: body, toolsJson: tools, mayPropose: mayPropose) }
        catch { return nil }
        if step.answered { return step.answer.isEmpty ? nil : Data(step.answer.utf8) }
        let text: String?
        do {
            if step.propose {
                let command = try DomainCommand(namespace: step.namespace, kind: step.name, payloadJSON: Data(step.inputJson.utf8))
                let chat = ChatProposal(pairing: pairing, requestID: step.requestId)
                switch try await session.propose(command, observed: session.observedRevision, chat: chat) {
                case .saved(let operation):
                    text = try libraryToolsProposed(callIdJson: step.callIdJson, tool: step.tool, namespace: step.namespace, proposal: operation)
                case .queued:
                    text = try libraryToolsFailed(callIdJson: step.callIdJson, tool: step.tool, reason: "unavailable",
                                                  detail: "The suggestion is not saved yet; ask again")
                }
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
                                           detail: error.localizedDescription)
        }
        return text.map { Data($0.utf8) }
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

    static func reason(of error: Error) -> String {
        switch error {
        case let error as ColophonError: error.reason ?? "unavailable"
        case SessionError.notReady: "unavailable"
        case SessionError.staleRevision, SessionError.destinationChanged: "conflict"
        case SessionError.invalidCommand(_): "invalidPayload"
        default: "unavailable"
        }
    }
}

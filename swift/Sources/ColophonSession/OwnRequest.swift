import Foundation

/// This device's own membership request (spec §9.1), one code path the session and anything that asks for it before the session opens share: the terms are
/// the configuration's (namespaces, access, services), the label and kind its member's, `created` a second before
/// `nowMs`. It is stored once at `requests/<member ID>.json` and reused from there, so a session opened after a join
/// finds the very request the owner approved.
enum OwnRequest {
    static func path(_ memberID: String) -> String { "requests/\(memberID).json" }

    static func make(_ configuration: SessionConfiguration, keys: any AsyncKeyProvider, account: String, nowMs: Int64) async throws -> Data {
        let publicKeys = try await keys.publicKeys()
        let spec = RequestSpec(account: account, signing: publicKeys.signing, agreement: publicKeys.agreement, label: configuration.memberLabel,
            kind: configuration.memberKind,
            termsJson: SessionWorker.terms(namespaces: configuration.requestNamespaces, access: configuration.access, expires: nil, budget: nil, services: configuration.services,
                                         propose: configuration.proposeNamespaces),
            created: try accountFormatDate(ms: nowMs - 1000), custody: nil, operator: nil, endpoints: [])
        let request = try AccountRequest.prepare(spec: spec)
        let signature = try await keys.sign(body: try request.step().body)
        return try request.finish(signature: Signature(signature: signature, authenticatorData: nil, clientData: nil)).raw
    }

    /// The stored request of `memberID`, or a new one made and stored.
    static func ensure(_ configuration: SessionConfiguration, medium: any RecordMedium, keys: any AsyncKeyProvider, account: String,
                       memberID: String, nowMs: Int64) async throws -> Data {
        let path = path(memberID)
        if let stored = try? medium.read(path) { return stored }
        let bytes = try await make(configuration, keys: keys, account: account, nowMs: nowMs)
        try medium.write([MediumWrite(path: path, bytes: bytes)])
        return bytes
    }

    /// Keeps `raw` as the request of `memberID`, in place of an earlier one.
    static func keep(_ raw: Data, medium: any RecordMedium, memberID: String) throws {
        let path = path(memberID)
        if let stored = try? medium.read(path) {
            if stored == raw { return }
            try remove(medium: medium, memberID: memberID)
        }
        try medium.write([MediumWrite(path: path, bytes: raw)])
    }

    /// Forgets the stored request of `memberID`: the next one asked for is new.
    static func remove(medium: any RecordMedium, memberID: String) throws {
        guard let folder = (medium as? FolderMedium)?.folder else { throw SessionError.destinationChanged }
        let stored = folder.appendingPathComponent(path(memberID))
        if FileManager.default.fileExists(atPath: stored.path) { try FileManager.default.removeItem(at: stored) }
    }

    /// Whether two requests ask for the same thing by the same keys: everything they sign is compared, but when they were made.
    static func saysTheSame(_ one: Data, _ other: Data) -> Bool {
        func body(_ raw: Data) -> Data? {
            guard let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let text = envelope["body"] as? String,
                  let bytes = Data(base64Encoded: text), let signed = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                  signed["created"] is String else { return nil }
            // Written out again, and compared byte for byte: a parsed `true` equals a parsed 1, and texts are equal in more than one spelling.
            return SessionWorker.canonicalJSON(signed.filter { $0.key != "created" }).map { Data($0.utf8) }
        }
        if one == other { return true }
        guard let first = body(one), let second = body(other) else { return false }
        return first == second
    }

    /// The account a request envelope names (its body's `account`), or nil when it does not parse.
    static func account(_ raw: Data) -> String? {
        guard let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let text = envelope["body"] as? String,
              let body = Data(base64Encoded: text), let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return nil }
        return value["account"] as? String
    }
}

import Foundation

/// A proof of purchase kept in the library (`library.purchases`), so that every app the library lets in can hand it to
/// a paid service: an app's purchase covers its kind of data for the whole library, and a rented home covers it all.
/// The record ID is the purchase's original transaction ID; `jws` is the App Store transaction JWS and `renewal` the
/// renewal JWS while in grace. Paid services check the proof themselves (Apple's chain, the product, its
/// `appAccountToken` against `HomeProvisioning.purchaseToken(libraryID:)`); holding a record proves nothing alone.
public struct LibraryPurchaseProof: Sendable, Equatable {
    public let id: String
    public let app: String
    public let product: String
    public let jws: String
    public let renewal: String?

    public init(id: String, app: String, product: String, jws: String, renewal: String? = nil) {
        self.id = id; self.app = app; self.product = product; self.jws = jws; self.renewal = renewal
    }
}

extension ColophonSession {
    /// Every proof of purchase the library keeps, or none when this session does not read `library.purchases` (list it
    /// in the session's namespaces).
    public func purchaseProofs() async throws -> [LibraryPurchaseProof] {
        guard namespaceRevisions["library.purchases"] != nil else { return [] }
        var proofs: [LibraryPurchaseProof] = []
        var cursor: String?
        repeat {
            var arguments: [String: Any] = ["kind": "purchase", "limit": 200]
            if let cursor { arguments["cursor"] = cursor }
            let data = try await query(namespace: "library.purchases", name: "list",
                                       arguments: try JSONSerialization.data(withJSONObject: arguments))
            let page = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            for item in page?["items"] as? [[String: Any]] ?? [] {
                guard let id = item["id"] as? String, let value = item["value"] as? [String: Any],
                      let app = value["app"] as? String, let product = value["product"] as? String,
                      let jws = value["jws"] as? String else { continue }
                proofs.append(LibraryPurchaseProof(id: id, app: app, product: product, jws: jws, renewal: value["renewal"] as? String))
            }
            cursor = page?["nextCursor"] as? String
        } while cursor != nil
        return proofs
    }
}

extension DomainCommand {
    /// Keeps (or replaces) a proof of purchase in the library.
    public static func libraryPurchase(_ proof: LibraryPurchaseProof) throws -> Self {
        var payload: [String: Any] = ["id": proof.id, "app": proof.app, "product": proof.product, "jws": proof.jws]
        if let renewal = proof.renewal { payload["renewal"] = renewal }
        return try Self(namespace: "library.purchases", kind: "purchase", payloadJSON: try JSONSerialization.data(withJSONObject: payload))
    }
}

extension LibraryPurchaseProof {
    /// The most proofs a paid service takes at once (the relay and the checker share this limit).
    public static let sendLimit = 4

    /// When the purchase's period ends, as the transaction says (nil for a purchase that doesn't end). Read without
    /// checking the signature: it only chooses which proofs to send; the paid service checks each one.
    public var expires: Date? { Self.claim("expiresDate", in: jws) }
    /// When the store signed the transaction.
    public var signed: Date? { Self.claim("signedDate", in: jws) }

    /// When the billing grace period ends, as the kept renewal proof says (nil without a renewal proof or a grace
    /// period). Read unverified, like `expires`.
    public var graceExpires: Date? { renewal.flatMap { Self.claim("gracePeriodExpiresDate", in: $0) } }

    /// The proofs worth sending to a paid service: live ones, or past their date but still in a billing grace period
    /// that the kept renewal proof shows, newest first, at most `sendLimit`. Any other expired proof only gets the
    /// library refused, so it is kept but not sent.
    public static func toSend(_ proofs: [LibraryPurchaseProof], now: Date = .now) -> [LibraryPurchaseProof] {
        proofs.filter { proof in
            guard let expires = proof.expires, expires <= now else { return true }
            return proof.graceExpires.map { $0 > now } ?? false
        }
            .sorted { ($0.signed ?? .distantPast) > ($1.signed ?? .distantPast) }
            .prefix(sendLimit).map { $0 }
    }

    private static func claim(_ name: String, in jws: String) -> Date? {
        let parts = jws.split(separator: ".")
        guard parts.count == 3 else { return nil }
        var text = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        guard let data = Data(base64Encoded: text),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ms = object[name] as? Double else { return nil }
        return Date(timeIntervalSince1970: ms / 1000)
    }
}

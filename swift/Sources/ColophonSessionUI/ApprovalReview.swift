import ColophonSession
import Foundation

/// Fields that the stock approval sheet can present in full.
struct ApprovalReview {
    struct Record: Decodable {
        let namespace: String
        let access: String
        let kinds: [String]?
    }
    private struct Fields: Decodable {
        struct Service: Decodable {
            let audience: String
            let purposes: [String]
        }
        let records: [Record]?
        let services: [Service]?
        let expires: String?
        let writes: UInt64?
    }

    let records: [Record]
    let services: [ServiceTerms]
    let expires: String?
    let writes: UInt64?
    let conditions: String?

    init(_ json: String) throws {
        let data = Data(json.utf8)
        guard let terms = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw LibraryUIError.unavailable("The request terms could not be read.")
        }
        func check(_ object: [String: Any], keys: Set<String>) throws {
            if let unknown = object.keys.sorted().first(where: { !keys.contains($0) }) {
                throw LibraryUIError.unavailable("This sheet cannot review the requested field ‘\(unknown)’.")
            }
        }
        try check(terms, keys: ["records", "services", "conditions", "expires", "writes"])
        for record in terms["records"] as? [[String: Any]] ?? [] {
            try check(record, keys: ["namespace", "access", "kinds"])
        }
        for service in terms["services"] as? [[String: Any]] ?? [] {
            try check(service, keys: ["audience", "purposes"])
        }
        let fields = try JSONDecoder().decode(Fields.self, from: data)
        records = fields.records ?? []
        services = (fields.services ?? []).map { ServiceTerms(audience: $0.audience, purposes: $0.purposes) }
        expires = fields.expires
        writes = fields.writes
        if let predicates = terms["conditions"] {
            guard let list = predicates as? [Any] else { throw LibraryUIError.unavailable("The request conditions could not be read.") }
            conditions = String(decoding: try JSONSerialization.data(withJSONObject: list, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
        } else { conditions = nil }
    }
}

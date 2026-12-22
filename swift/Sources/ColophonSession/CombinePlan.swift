import Foundation

/// The observable state of an attempt to combine libraries.
public enum LibraryCombineState: Equatable, Sendable {
    case idle
    case running(progress: Double?)
    case failed(message: String)
    case done(successor: LibrarySuccessor)
}

/// A preview of what will move from one library to another.
public struct CombinePlan: Decodable, Equatable, Sendable {
    public struct Count: Equatable, Sendable {
        public let label: String
        public let count: Int

        public init(label: String, count: Int) {
            self.label = label
            self.count = count
        }
    }

    public let closingLibraryName: String
    /// Nil when the plan keeps a new library.
    public let keptLibraryName: String?
    public let countsByKind: [Count]
    public let itemsPresentInBoth: Int
    /// Nil when some items could not be projected.
    public let conflictsExpected: Int?
    public let newAccess: [String]
    public let itemsThatCannotBeCarried: [Count]

    private enum CodingKeys: String, CodingKey {
        case closingLibraryName, keptLibraryName, operations, knownKinds, itemsPresentInBoth, conflictsExpected
        case keyAccess, deviceAccess, appAccess, operationBlockers, notices, intoNew
    }

    private struct Access: Decodable {
        let label: String
    }

    private struct Issue: Decodable {
        let namespace: String
        let kind: String
        let count: Int
        let reasons: [String]?
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        closingLibraryName = try values.decodeIfPresent(String.self, forKey: .closingLibraryName) ?? "Library"
        let intoNew = try values.decodeIfPresent(Bool.self, forKey: .intoNew) ?? false
        let keptName = try values.decodeIfPresent(String.self, forKey: .keptLibraryName)
        keptLibraryName = intoNew ? nil : keptName ?? (values.contains(.keptLibraryName) ? "Library" : nil)
        let known = try values.decodeIfPresent([String: Set<String>].self, forKey: .knownKinds)
        let operations = try values.decode([String: [String: Int]].self, forKey: .operations)
        countsByKind = Self.counts(operations.flatMap { namespace, kinds in
            kinds.map { kind, count in (Self.label(namespace: namespace, kind: kind, known: known), count) }
        })
        itemsPresentInBoth = try values.decodeIfPresent(Int.self, forKey: .itemsPresentInBoth) ?? 0
        let keys = try values.decodeIfPresent([String].self, forKey: .keyAccess) ?? []
        let devices = try values.decodeIfPresent([String].self, forKey: .deviceAccess) ?? []
        let apps = try values.decodeIfPresent([Access].self, forKey: .appAccess) ?? []
        newAccess = Array(Set(keys + devices + apps.map(\.label))).sorted()
        let blocked = try values.decodeIfPresent([Issue].self, forKey: .operationBlockers) ?? []
        conflictsExpected = try values.decodeIfPresent(Int.self, forKey: .conflictsExpected)
            ?? (intoNew && blocked.isEmpty ? 0 : nil)
        let notices = try values.decodeIfPresent([Issue].self, forKey: .notices) ?? []
        let excluded = notices.filter { issue in
            issue.reasons?.contains(where: {
                $0 == "declined proposal has no accepted result" || $0 == "pending proposal has no accepted result"
            }) == true
        }
        itemsThatCannotBeCarried = Self.counts((blocked + excluded).map {
            (Self.label(namespace: $0.namespace, kind: $0.kind, known: known), $0.count)
        })
    }

    private static func label(namespace: String, kind: String, known: [String: Set<String>]?) -> String {
        if let known, known[namespace]?.contains(kind) != true { return kind }
        return switch namespace {
        case "reading.books": "books"
        case "reading.saved": "saved items"
        case "notes": "notes"
        case "listening.podcasts": "listening positions"
        default: kind
        }
    }

    private static func counts(_ rows: [(String, Int)]) -> [Count] {
        var totals: [String: Int] = [:]
        for (label, count) in rows {
            totals[label, default: 0] += count
        }
        let order = ["books", "saved items", "notes", "listening positions"]
        let labels = order.filter { totals[$0] != nil } + totals.keys.filter { !order.contains($0) }.sorted()
        return labels.compactMap { label in totals[label].map { Count(label: label, count: $0) } }
    }
}

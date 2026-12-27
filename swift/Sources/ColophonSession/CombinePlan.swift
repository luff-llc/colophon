import Foundation

/// The two verified identities shown together at review. Labels can change or coincide.
public struct LibraryPair: Equatable, Sendable {
    public let source: String
    public let kept: String

    public init(source: String, kept: String) {
        self.source = source
        self.kept = kept
    }
}

/// The observable state of an attempt to combine libraries.
public enum LibraryCombineState: Equatable, Sendable {
    case idle
    case running(progress: Double?)
    case failed(message: String)
    /// A successor is present only after the source library closed.
    case done(successor: LibrarySuccessor?)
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
    /// Items that would come in, per collection (`listening.podcasts`, `notes`, …), for screens that name their own words.
    public let countsByCollection: [String: Int]
    public let itemsPresentInBoth: Int
    /// Records the earlier library holds, per collection and the collection's own category (`show`, `episode`,
    /// `book`, `note`, `item`…): things a person counts, where `countsByCollection` counts changes.
    public let items: [String: [String: Int]]
    /// The same for the kept library, as this device can read it. Empty when it holds nothing here yet.
    public let keptItems: [String: [String: Int]]
    /// Nil when some items could not be projected.
    public let conflictsExpected: Int?
    public let newAccess: [String]
    public let blockers: [String]
    public let alreadyImported: Int
    /// Exclusions outside the app's scope do not block other eligible operations.
    public let canBringIn: Bool
    /// Collections eligible for a separate, time-limited import key after owner approval.
    public let importAccessNamespaces: [String]
    /// Restored from the exact signed request and the kept library's verified history.
    public internal(set) var importRequest: ImportRequest?

    public struct ImportRequest: Equatable, Sendable {
        public let member: String
        /// A signed request for the owner's CLI. Nil when this device can finish the grant.
        public let code: String?
        public let due: Date?
        public enum State: Equatable, Sendable { case needsOwner, pending, finishing, ended }
        public let state: State
    }

    /// Every record the earlier library holds in these collections is already in the kept one: nothing waits and
    /// nothing is blocked. The journey switches libraries only then.
    public var everythingIn: Bool {
        !needsCatalogForItems && blockers.isEmpty && !operationsBlocked && countsByKind.reduce(0) { $0 + $1.count } <= alreadyImported
    }
    /// Some records here could not be checked for the kept library (a catch-up written after the review, say).
    let operationsBlocked: Bool

    /// A new review is needed after import. Signing is still subject to the source library's law.
    public let canCloseSource: Bool
    let review: String?
    /// The plan as the core wrote it, for the screen the core words (`MergeOffer`).
    var written = Written()
    /// Two plans that say the same are the same, however their histories moved.
    struct Written: Equatable, Sendable {
        var json = "{}"
        static func == (_: Written, _: Written) -> Bool { true }
    }
    static func read(_ json: String) throws -> CombinePlan {
        var plan = try JSONDecoder().decode(CombinePlan.self, from: Data(json.utf8))
        plan.written = Written(json: json)
        return plan
    }
    /// A separate local setup step. This preview never authorizes a transfer after setup.
    public internal(set) var catalogToSetUp: [String] = []
    /// The source holds items in scope that the destination cannot admit until it declares their collection.
    /// This describes the gap even on a device that cannot perform setup.
    public internal(set) var needsCatalogForItems = false
    var catalogDevice: String?
    public let itemsThatCannotBeCarried: [Count]

    private enum CodingKeys: String, CodingKey {
        case review, alreadyImported, canCloseSource, importAccessNamespaces
        case closingLibraryName, keptLibraryName, operations, knownKinds, itemsPresentInBoth, conflictsExpected, items, keptItems
        case keyAccess, deviceAccess, appAccess, operationBlockers, notices, intoNew, cantBringHere, blockers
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

    /// More source records can arrive during a copy. The copy itself can reduce the
    /// remaining overlap and conflicts. It must never authorize a new warning.
    func canContinueCopy(reviewed: CombinePlan, afterCopy: Bool) -> Bool {
        guard itemsThatCannotBeCarried == reviewed.itemsThatCannotBeCarried,
              needsCatalogForItems == reviewed.needsCatalogForItems else { return false }
        if afterCopy, let conflictsExpected, let original = reviewed.conflictsExpected {
            return itemsPresentInBoth <= reviewed.itemsPresentInBoth && conflictsExpected <= original
        }
        return itemsPresentInBoth == reviewed.itemsPresentInBoth && conflictsExpected == reviewed.conflictsExpected
    }

    /// What the person reviewed is still what this plan would do: the same counts, the same items left behind, the
    /// same already there and the same answer to "can bring in". The review digest also covers both heads, which move
    /// for things the person never saw (a device's own decision record, a key's catalog step at open).
    func showsTheSame(as reviewed: CombinePlan) -> Bool {
        countsByCollection == reviewed.countsByCollection && itemsThatCannotBeCarried == reviewed.itemsThatCannotBeCarried
            && items == reviewed.items && keptItems == reviewed.keptItems
            && itemsPresentInBoth == reviewed.itemsPresentInBoth && conflictsExpected == reviewed.conflictsExpected
            && needsCatalogForItems == reviewed.needsCatalogForItems
            && alreadyImported == reviewed.alreadyImported && canBringIn == reviewed.canBringIn
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        closingLibraryName = try values.decodeIfPresent(String.self, forKey: .closingLibraryName) ?? "Library"
        let intoNew = try values.decodeIfPresent(Bool.self, forKey: .intoNew) ?? false
        let keptName = try values.decodeIfPresent(String.self, forKey: .keptLibraryName)
        keptLibraryName = intoNew ? nil : keptName ?? (values.contains(.keptLibraryName) ? "Library" : nil)
        let known = try values.decodeIfPresent([String: Set<String>].self, forKey: .knownKinds)
        let operations = try values.decode([String: [String: Int]].self, forKey: .operations)
        countsByCollection = operations.mapValues { $0.values.reduce(0, +) }.filter { $0.value > 0 }
        countsByKind = Self.counts(operations.flatMap { namespace, kinds in
            kinds.map { kind, count in (Self.label(namespace: namespace, kind: kind, known: known), count) }
        })
        itemsPresentInBoth = try values.decodeIfPresent(Int.self, forKey: .itemsPresentInBoth) ?? 0
        items = try values.decodeIfPresent([String: [String: Int]].self, forKey: .items) ?? [:]
        keptItems = try values.decodeIfPresent([String: [String: Int]].self, forKey: .keptItems) ?? [:]
        blockers = try values.decodeIfPresent([String].self, forKey: .blockers) ?? []
        let keys = try values.decodeIfPresent([String].self, forKey: .keyAccess) ?? []
        let devices = try values.decodeIfPresent([String].self, forKey: .deviceAccess) ?? []
        let apps = try values.decodeIfPresent([Access].self, forKey: .appAccess) ?? []
        newAccess = Array(Set(keys + devices + apps.map(\.label))).sorted()
        let blocked = try values.decodeIfPresent([Issue].self, forKey: .operationBlockers) ?? []
        operationsBlocked = !blocked.isEmpty
        conflictsExpected = try values.decodeIfPresent(Int.self, forKey: .conflictsExpected)
            ?? (intoNew && blocked.isEmpty ? 0 : nil)
        review = try values.decodeIfPresent(String.self, forKey: .review)
        importAccessNamespaces = try values.decodeIfPresent([String].self, forKey: .importAccessNamespaces) ?? []
        alreadyImported = try values.decodeIfPresent(Int.self, forKey: .alreadyImported) ?? 0
        canBringIn = review != nil && blockers.isEmpty && blocked.isEmpty
            && countsByKind.reduce(0) { $0 + $1.count } > alreadyImported
        canCloseSource = try values.decodeIfPresent(Bool.self, forKey: .canCloseSource) ?? false
        let notices = try values.decodeIfPresent([Issue].self, forKey: .notices) ?? []
        let excluded = notices.filter { issue in
            issue.reasons?.contains(where: {
                $0 == "declined proposal has no accepted result" || $0 == "pending proposal has no accepted result"
            }) == true
        }
        let skipped = try values.decodeIfPresent([String: [String: Int]].self, forKey: .cantBringHere) ?? [:]
        let skippedCounts = skipped.flatMap { space, kinds in
            kinds.map { kind, count in (Self.label(namespace: space, kind: kind, known: known), count) }
        }
        itemsThatCannotBeCarried = Self.counts(skippedCounts + (blocked + excluded).map {
            (Self.label(namespace: $0.namespace, kind: $0.kind, known: known), $0.count)
        })
    }

    private static func label(namespace: String, kind: String, known: [String: Set<String>]?) -> String {
        // The store's own records about files: named by what a person has, never by the kind.
        if kind == "colophon.blobPublish" || kind == "colophon.blobReference" { return "stored files" }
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

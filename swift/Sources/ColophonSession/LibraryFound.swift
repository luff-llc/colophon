import ColophonKit
import Foundation

/// A library this device has seen, by any way: the app's own records, the device's note, another app here, a copy set
/// aside.
public struct LibrarySighting: Codable, Equatable, Sendable {
    public enum Standing: String, Codable, Sendable { case open, closed, ended, test }

    public var library: String
    /// What the person calls it.
    public var name: String?
    /// The apps on this device that use it, by name.
    public var apps: [String]
    /// The device itself is in it.
    public var device: Bool
    /// How many things it holds, where this device can read it.
    public var items: Int?
    public var changedMs: UInt64?
    /// The version of its format.
    public var format: UInt32
    public var standing: Standing
    /// The library that takes its place, by its own history.
    public var combinedInto: String?

    public init(library: String, name: String? = nil, apps: [String] = [], device: Bool = false, items: Int? = nil,
                changedMs: UInt64? = nil, format: UInt32 = 0, standing: Standing = .open, combinedInto: String? = nil) {
        self.library = library
        self.name = name
        self.apps = apps
        self.device = device
        self.items = items
        self.changedMs = changedMs
        self.format = format
        self.standing = standing
        self.combinedInto = combinedInto
    }
}

/// Two libraries to bring together. `kept` stays, and every app here goes on with it.
public struct LibraryToMerge: Codable, Equatable, Sendable {
    /// Why a library is the one that stays.
    public enum Because: String, Codable, Sendable { case successor, newer, moreApps, thisDevice, holdsMore, changedLast }

    public let earlier: String
    public let kept: String
    public let because: Because

    private struct Question: Encodable {
        struct Decided: Encodable {
            let earlier: String
            let kept: String
            let choice = "notNow"
        }

        let sightings: [LibrarySighting]
        let decided: [Decided]
    }

    /// The pairs worth asking about, the library to keep already chosen. Empty when nobody needs to be asked. `notNow`:
    /// the pairs the person turned down.
    public static func find(_ sightings: [LibrarySighting], notNow: [LibraryPair] = []) throws -> [LibraryToMerge] {
        let question = Question(sightings: sightings, decided: notNow.map { .init(earlier: $0.source, kept: $0.kept) })
        let answer = try deviceLibrariesFound(inputJson: String(decoding: JSONEncoder().encode(question), as: UTF8.self))
        return try JSONDecoder().decode([LibraryToMerge].self, from: Data(answer.utf8))
    }
}

/// One of the two, as the person knows it.
public struct NamedLibrary: Codable, Equatable, Sendable {
    public var name: String
    /// What is in it, counted and worded by the app: "14 shows and 1,204 episodes".
    public var holds: String?

    public init(name: String, holds: String? = nil) {
        self.name = name
        self.holds = holds
    }
}

/// The one screen that asks about a pair, with every word on it: the core has them, so each platform says the same.
public struct MergeOffer: Decodable, Equatable, Sendable {
    /// How much of the person it needs. `quiet`: show nothing.
    public enum Form: String, Decodable, Sendable { case quiet, oneTap, askDevice, waiting, working, done }

    public let form: Form
    public let title: String
    public let line: String
    public let primary: String?
    public let secondary: String?
    /// What holds in any case, one short sentence each.
    public let rules: [String]
    /// What that comes to here, for whoever opens the details.
    public let details: [String]
    /// In the details: goes on with two libraries for good.
    public let separate: String?
    /// How many texts wait for the person to pick from, after.
    public let toPick: Int

    public init(form: Form, title: String, line: String, primary: String?, secondary: String?, rules: [String] = [],
                details: [String] = [], separate: String? = nil, toPick: Int = 0) {
        self.form = form
        self.title = title
        self.line = line
        self.primary = primary
        self.secondary = secondary
        self.rules = rules
        self.details = details
        self.separate = separate
        self.toPick = toPick
    }

    struct Names {
        var earlier: NamedLibrary
        var kept: NamedLibrary
        var because: LibraryToMerge.Because
        var apps: [String]
        var asked: Bool
        var until: String?
    }

    static func make(_ names: Names, plan: CombinePlan, record: PairDecisions?, facts: DeviceLibraryFlow.KeptFacts,
                     now: Date) throws -> MergeOffer {
        func object(_ value: some Encodable) throws -> Any { try JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) }
        var question: [String: Any] = [
            "earlier": try object(names.earlier), "kept": try object(names.kept),
            "because": names.because.rawValue, "apps": names.apps, "asked": names.asked,
            // What `combineAside` won't do by itself after a wait: the person sees the review again.
            "confirmAgain": plan.itemsPresentInBoth > 0 || plan.conflictsExpected != 0
                || !plan.itemsThatCannotBeCarried.isEmpty || plan.needsCatalogForItems,
            "plan": try JSONSerialization.jsonObject(with: Data(plan.written.json.utf8)),
            "needsCatalog": plan.needsCatalogForItems, "nowMs": UInt64(max(0, now.timeIntervalSince1970 * 1000)),
            "decisions": ["bringing": record?.bringing == true, "broughtIn": record?.broughtIn == true] as [String: Any],
            "keys": ["thisDeviceIsKey": facts.thisDeviceIsKey, "passkeyIsKey": facts.passkeyIsKey,
                     "keyDevices": facts.keyDevices] as [String: Any],
        ]
        if let choice = record?.choice, var decisions = question["decisions"] as? [String: Any] {
            decisions["choice"] = choice.rawValue
            question["decisions"] = decisions
        }
        if let until = names.until { question["when"] = until }
        if let request = plan.importRequest {
            var fields: [String: Any] = ["state": String(describing: request.state)]
            if let due = request.due { fields["dueMs"] = UInt64(max(0, due.timeIntervalSince1970 * 1000)) }
            question["importRequest"] = fields
        }
        let asked = String(decoding: try JSONSerialization.data(withJSONObject: question), as: UTF8.self)
        return try JSONDecoder().decode(MergeOffer.self, from: Data(try deviceMergeOffer(inputJson: asked).utf8))
    }
}

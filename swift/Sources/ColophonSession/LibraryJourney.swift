import Foundation

// The journey an app leads a person through when it finds records on this device that belong to a different library
// than the one the device opens (the kept library). Until the bring-in lands, the app keeps working on its own earlier
// library, so what is on the device stays usable. The flow restores the journey on every launch from the kept
// library's history and a small record in the app's own container, never from a flag another app could change.

/// One of the two libraries of a journey.
public enum LibrarySide: String, Codable, Sendable, Equatable {
    /// The library this app made and used here before (its records are on this device).
    case earlier
    /// The library the device opens for its other apps.
    case kept
}

/// Where the person is in the journey. The screens render one view per step.
public struct LibraryJourney: Sendable, Equatable {
    public enum Step: Sendable, Equatable {
        /// Both libraries are here and nothing was chosen yet: the gate is showing (`LibraryState.otherLibrary`).
        case found
        /// Not Now: the app stays on its earlier library. Settings shows a quiet row that reopens the journey.
        case notNow
        /// Keep Them Separate: the app uses `LibraryJourney.working`; the other library stays on this device.
        case separate
        /// The kept library must allow this device to add records, and a key elsewhere has to approve.
        case approval(LibraryApproval)
        /// Approved: the kept library's safety period runs until `due`. The app keeps using its earlier library.
        case waiting(LibraryWait)
        /// Records are being copied. Resumes by itself after a relaunch.
        case bringing
        /// The records are in the kept library and the app opens it. They can be taken out again, or the earlier
        /// library closed, from Settings.
        case broughtIn
    }

    public let pair: LibraryPair
    /// The library this app opens on this device right now.
    public internal(set) var working: LibrarySide
    public internal(set) var step: Step
    /// What to call each library: its own name when the library has one, else the app that made it and the month.
    /// Never a key's label.
    public internal(set) var earlierName: String
    public internal(set) var keptName: String
    /// Items per collection (`listening.podcasts`, `notes`, `reading.books`, `reading.saved`, …) from the last preview:
    /// what is in the earlier library and would come in. Empty before the first preview.
    public var earlierCounts: [String: Int] = [:]
    /// Changes per collection already in the kept library, from this device's copy of it, for the gate's second card.
    public var keptCounts: [String: Int] = [:]
    /// Where each library is kept, as a person names the home ("toolsperson.com"); nil while it lives on this device only.
    public var earlierHome: String?
    public var keptHome: String?
    /// The kept library has no name of its own yet (none in its history, none the person gave on this device): the
    /// screens offer to name it, once. Two libraries never both read as their home's name.
    public internal(set) var keptNeedsName = false
    /// The last preview, for the review screen and the done screen.
    public var plan: CombinePlan?
    /// A confirmed removal still needs to finish syncing or opening the earlier library.
    public internal(set) var returnPending = false
    /// A failure of the last journey action, in words a person reads, with the next step. Nil when the last one worked.
    public var failure: LibraryJourneyFailure?
    /// The kept library's keys are on a computer, so allowing the bring-in here waits unless the keys change or the
    /// computer signs too: the one path the journey shows from Bring Them In (`LibraryBringInKeys`). Nil when this
    /// device can allow it at once, or the access is already in place.
    public var bringInKeys: LibraryBringInKeys?
    /// How long the kept library waits before it takes in records signed by one key alone (its recovery delay), from
    /// the last preview. Nil before one.
    public var keptDelay: TimeInterval?

    public init(pair: LibraryPair, working: LibrarySide, step: Step, earlierName: String, keptName: String) {
        self.pair = pair; self.working = working; self.step = step
        self.earlierName = earlierName; self.keptName = keptName
    }

    /// The kept library, named for a person, and which library to name first on a card.
    public func name(_ side: LibrarySide) -> String { side == .earlier ? earlierName : keptName }
}

/// What the kept library needs before this device may add records to it (state 6).
public struct LibraryApproval: Sendable, Equatable {
    public enum Route: Sendable, Equatable {
        /// This device is a key of the kept library: it signs the permission itself. No screen needed.
        case thisDevice
        /// Another device holds the key (`names`: what its key calls it, never a generic label). It approves with the
        /// one command, or makes this device a key.
        case anotherDevice(names: [String])
        /// A passkey or security key is the library's key: one Face ID confirms.
        case passkey
    }
    public var route: Route
    /// The signed request, one line: what the approving device reads. Nil when this device approves itself.
    public var request: String?
    /// The one command to run on the device that holds the key, with the request in it, for a copy button.
    public var command: String? { request.map { "colophon approve \($0)" } }
    /// The kept library lacks the catalog collections every app expects (`library`, `library.purchases`): the same
    /// approval adds them.
    public var catalogMissing: Bool
    /// The request ran out before it was approved: Ask Again starts a new one.
    public var expired: Bool
    /// The request was approved and waits for the key's device to finish sharing the library's keys.
    public var finishing: Bool
    /// The collections this device's temporary key may read, write and bring records into.
    public var collections: [String] = []
    /// When that temporary key's access ends: what the kept library recorded once it allowed it, else what it records
    /// when allowed now. Nil when the kept library's waiting period couldn't be read.
    public var accessEnds: Date?
    /// The keys on this device can allow it together, so it takes effect without the kept library's wait (the core
    /// decides when it records it). Otherwise allowing it starts the wait.
    public var atOnce = false

    public init(route: Route, request: String?, catalogMissing: Bool = false, expired: Bool = false, finishing: Bool = false) {
        self.route = route; self.request = request; self.catalogMissing = catalogMissing
        self.expired = expired; self.finishing = finishing
    }
}

/// Bringing records into a library whose keys are on a computer: this device becomes a key (one command on the
/// computer), then the person picks one way to bring them in. Built from the kept library's history at each preview.
public struct LibraryBringInKeys: Sendable, Equatable {
    /// One way to bring them in once this device is a key.
    public enum Way: Sendable, Equatable {
        /// This device and a passkey become the library's keys and the computer's key is retired; then both sign the
        /// permission, which takes effect at once. The computer keeps reading and writing as a device.
        case keysHere
        /// The computer stays a key and signs the permission with this device now: one command there, one code
        /// pasted here and one answer pasted back, within five minutes.
        case signOnBoth
        /// The computer stays a key; the permission signed here waits the library's delay, and the computer approves
        /// once more after it.
        case wait
    }
    /// Where the kept library's keys stand: whether this device is a key yet, and its passkey.
    public var setup: LibraryKeySetup
    /// The computer that holds the key, by the name it has among the library's devices, else "the computer that made
    /// your library". Never a library's name.
    public var computer: String
    /// When a permission signed here alone would take effect (now plus the library's delay). Nil if unknown.
    public var waitEnds: Date?
    /// Retiring the computer's key takes effect at once (the library's rules allow it). Otherwise it waits until
    /// `retireEnds`, and Keep the Computer's Key and Sign on Both is the quicker way.
    public var retireAtOnce: Bool
    public var retireEnds: Date?
    /// A permission for this bring-in that is already waiting, and when it takes effect. A way that brings them in
    /// sooner replaces it; it never blocks or doubles the bring-in.
    public var pendingDue: Date?
    /// A computer and this device cannot replace a waiting permission on behalf of a third key.
    public var canSignOnBoth: Bool {
        setup.keys.count == 2 && setup.keys.contains { $0.kind == .thisDevice && $0.checked }
            && setup.keys.contains { $0.kind == .computer }
    }
    public var recommended: Way {
        if retireAtOnce && setup.keys.filter({ $0.kind == .computer || $0.kind == .device }).count == 1
            && setup.computerCanApprove { return .keysHere }
        return canSignOnBoth ? .signOnBoth : .wait
    }

    public init(setup: LibraryKeySetup, computer: String, waitEnds: Date?, retireAtOnce: Bool, retireEnds: Date?,
                pendingDue: Date? = nil) {
        self.setup = setup; self.computer = computer; self.waitEnds = waitEnds
        self.retireAtOnce = retireAtOnce; self.retireEnds = retireEnds; self.pendingDue = pendingDue
    }
}

/// The safety period after the kept library allowed this device in (state 7).
public struct LibraryWait: Sendable, Equatable {
    /// When the records can come in.
    public var due: Date
    /// Who finishes after the wait. Empty: this device does it by itself (it is a key of the kept library). Otherwise
    /// the devices holding the kept library's key, where the same approval runs once more after `due`.
    public var finishOn: [String]
    public init(due: Date, finishOn: [String] = []) { self.due = due; self.finishOn = finishOn }
}

/// A journey step that could not finish, with what the person can do next.
public enum LibraryJourneyFailure: Sendable, Equatable {
    /// The kept library's home did not answer. The earlier library still works.
    case keptUnreachable
    /// The earlier library could not be read on this device.
    case earlierUnreadable
    /// The earlier library's home did not answer while it was read for the bring-in. It still works here.
    case earlierUnreachable
    /// Either library changed while the person was looking: review again.
    case changed
    /// This device can't ask the kept library for access (it is not in that library).
    case notInKeptLibrary
    /// Anything else: try again.
    case couldNotFinish
}

/// The words the journey's screens and Settings rows use. Plain words only: library, key, passkey, device, home.
public enum LibraryJourneyWords {
    /// The word a person uses for a collection's records.
    public static func collection(_ namespace: String, count: Int? = nil) -> String {
        let one = count == 1
        return switch namespace {
        case "listening.podcasts": one ? "podcast" : "podcasts"
        case "notes": one ? "note" : "notes"
        case "reading.books": one ? "book" : "books"
        case "reading.saved": one ? "saved article" : "saved articles"
        case "library": "library settings"
        case "library.devices": "device settings"
        case "connections": "connections"
        case "reading.projects": "reading projects"
        case "library.purchases": "purchases"
        default: namespace
        }
    }

    /// "142 podcasts and 30 notes", in the order apps show them.
    public static func counts(_ counts: [String: Int]) -> String {
        let order = ["listening.podcasts", "reading.books", "reading.saved", "notes"]
        let keys = order.filter { (counts[$0] ?? 0) > 0 } + counts.keys.filter { !order.contains($0) && (counts[$0] ?? 0) > 0 }.sorted()
        let parts = keys.map { "\(counts[$0] ?? 0) \(collection($0, count: counts[$0]))" }
        switch parts.count {
        case 0: return "nothing"
        case 1: return parts[0]
        default: return parts.dropLast().joined(separator: ", ") + " and " + (parts.last ?? "")
        }
    }

    /// "12 shows, 130 episodes": the records a collection holds, by the categories a person counts, from
    /// `CombinePlan.items`. Categories that only describe other records (a source, a checkpoint, a queue) are left
    /// out. Nil when the collection names none of them, so the caller can say what it can instead.
    public static func things(_ namespace: String, _ categories: [String: Int]) -> String? {
        let words: [(String, String, String)] = switch namespace {
        case "listening.podcasts": [("show", "show", "shows"), ("episode", "episode", "episodes"),
                                    ("playlist", "playlist", "playlists"), ("note", "note", "notes")]
        case "reading.books": [("book", "book", "books"), ("note", "note", "notes")]
        case "reading.saved": [("item", "saved article", "saved articles"), ("feed", "feed", "feeds"),
                               ("annotation", "highlight", "highlights")]
        case "notes": [("notebook", "notebook", "notebooks"), ("entry", "entry", "entries"), ("cell", "note", "notes")]
        default: []
        }
        let parts = words.compactMap { category, one, many -> String? in
            guard let count = categories[category], count > 0 else { return nil }
            return "\(count.formatted()) \(count == 1 ? one : many)"
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    /// What to call the two libraries: each one's verified name (from its history), else the name the person gave it
    /// on this device (`given`); for an earlier library without either, the app that made it and the month; for a kept
    /// library, "your library" until the person names it. Never a home's name: two libraries on one home would read the
    /// same. Two names that still match get short IDs beside them.
    public static func names(earlier: String?, kept: String?, pair: LibraryPair, given: [String: String] = [:],
                             app: String, made: Date?) -> (earlier: String, kept: String) {
        func verified(_ name: String?) -> String? {
            guard let name = name?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty,
                  name.caseInsensitiveCompare("Library") != .orderedSame else { return nil }
            return name
        }
        func short(_ id: String) -> String { String(id.prefix(6)) }
        var e = verified(earlier) ?? verified(given[pair.source]) ?? fallbackName(app: app, made: made)
        var k = verified(kept) ?? verified(given[pair.kept]) ?? unnamedKept
        if e.caseInsensitiveCompare(k) == .orderedSame {
            e += " (\(short(pair.source)))"; k += " (\(short(pair.kept)))"
        }
        return (e, k)
    }

    /// The kept library before the person names it.
    public static let unnamedKept = "your library"

    /// A library without a name of its own: the app that made it and the month, "Taupe's library from November".
    public static func fallbackName(app: String, made: Date?) -> String {
        guard let made else { return "\(app)’s earlier library" }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .gmt
        calendar.locale = Locale(identifier: "en_US_POSIX")
        let month = calendar.component(.month, from: made)
        let symbols = calendar.standaloneMonthSymbols
        guard symbols.indices.contains(month - 1) else { return "\(app)’s earlier library" }
        return "\(app)’s library from \(symbols[month - 1])"
    }
}

/// A device asking to open the library, for a prompt on a device that can let it in.
public struct LibraryDeviceRequest: Sendable, Equatable, Identifiable {
    public let id: String
    /// What the asking device calls itself, shown as its own claim.
    public let name: String
    /// Its request, for `read(code:)`.
    public let code: String
    public init(id: String, name: String, code: String) { self.id = id; self.name = name; self.code = code }
}

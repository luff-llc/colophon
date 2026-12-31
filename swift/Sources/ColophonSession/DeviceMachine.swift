import ColophonKeys
import ColophonKit
import Foundation

/// The core's device machine (`colophon_core::device`), stepped through `deviceStep`: what the device holds and what
/// happened go in, what the app shows and what the host does come out. Every platform runs the same decisions; this
/// file only mirrors the JSON. The machine itself stays opaque: it is passed back exactly as the core wrote it.
struct DeviceMachine: Sendable {
    private var machine: Data?

    /// One step. A step the core refuses (a malformed event) is an SDK bug and throws.
    mutating func step(_ event: Event, now: Date) throws -> Step {
        let encoder = JSONEncoder()
        let eventJSON = try encoder.encode(event)
        var input = Data(#"{"event":"#.utf8)
        input.append(eventJSON)
        input.append(Data(#","nowMs":\#(Int64(now.timeIntervalSince1970 * 1000))"#.utf8))
        if let machine {
            input.append(Data(#","machine":"#.utf8))
            input.append(machine)
        }
        input.append(Data("}".utf8))
        let output = try deviceStep(inputJson: String(decoding: input, as: UTF8.self))
        let data = Data(output.utf8)
        let step = try JSONDecoder().decode(Step.self, from: data)
        if let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], let kept = object["machine"] {
            machine = try JSONSerialization.data(withJSONObject: kept, options: [.sortedKeys])
        }
        return step
    }

    /// Forgets the machine: the next step starts from Starting.
    mutating func reset() { machine = nil }

    // MARK: In

    struct Facts: Codable, Sendable, Equatable {
        struct Records: Codable, Sendable, Equatable {
            var present: Bool
            var library: String?
            /// They can be read, but the library's first record doesn't verify, so they name none.
            var damaged = false
        }
        struct Note: Codable, Sendable, Equatable {
            var library: String
            var member: String?
            var hasHome: Bool
            var joiningKeptFrom: String?
            var ownerPasskey: Bool
        }
        var records: Records
        var note: Note?
        var memberKey: String?
        var hasOwnerKey: Bool
        var testLibrary: Bool
        /// The records are a library this device's own keys made, with no note yet.
        var unfinishedLibrary = false
    }

    enum PasskeyOutcome: String, Codable, Sendable {
        case opened, noPasskey, cancelled, notReached, notForLibrary, forAnotherLibrary

        private enum Keys: String, CodingKey { case kind }
        init(from decoder: any Decoder) throws {
            let kind = try decoder.container(keyedBy: Keys.self).decode(String.self, forKey: .kind)
            guard let outcome = Self(rawValue: kind) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: kind))
            }
            self = outcome
        }
        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            try c.encode(rawValue, forKey: .kind)
        }
    }

    enum OpenPhase: String, Codable, Sendable { case ready, waitingForApproval, updateRequired, keysUnavailable, other }

    struct SyncResult: Codable, Sendable, Equatable {
        var finished = false
        var behind = false
        var refused: LibraryReason.HomeRefusal?
        var unauthorized = false
        /// The pass ended, and the library let this device in but the device still lacks the library's keys.
        var keysOwed = false
    }

    struct Opened: Codable, Sendable {
        var library: String
        var member: String?
        var usable: Bool
        var phase: OpenPhase
        /// Nil: not removed. Else when, when known.
        var removed: Removal?
        var combinedInto: Bool
        var testEndsMs: Int64?
        var sync: SyncResult
        var otherApps: [String]
        var firstOpenHere: Bool

        private enum Keys: String, CodingKey {
            case library, member, usable, phase, removed, combinedInto, testEndsMs, sync, otherApps, firstOpenHere
        }
        init(library: String, member: String?, usable: Bool, phase: OpenPhase, removed: Removal?, combinedInto: Bool,
             testEndsMs: Int64?, sync: SyncResult, otherApps: [String], firstOpenHere: Bool) {
            self.library = library; self.member = member; self.usable = usable; self.phase = phase
            self.removed = removed; self.combinedInto = combinedInto; self.testEndsMs = testEndsMs
            self.sync = sync; self.otherApps = otherApps; self.firstOpenHere = firstOpenHere
        }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            library = try c.decode(String.self, forKey: .library)
            member = try c.decodeIfPresent(String.self, forKey: .member)
            usable = try c.decode(Bool.self, forKey: .usable)
            phase = try c.decode(OpenPhase.self, forKey: .phase)
            removed = try c.decodeIfPresent(Removal.self, forKey: .removed)
            combinedInto = try c.decode(Bool.self, forKey: .combinedInto)
            testEndsMs = try c.decodeIfPresent(Int64.self, forKey: .testEndsMs)
            sync = try c.decode(SyncResult.self, forKey: .sync)
            otherApps = try c.decode([String].self, forKey: .otherApps)
            firstOpenHere = try c.decode(Bool.self, forKey: .firstOpenHere)
        }
        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            try c.encode(library, forKey: .library)
            try c.encode(member, forKey: .member)
            try c.encode(usable, forKey: .usable)
            try c.encode(phase, forKey: .phase)
            try c.encodeIfPresent(removed, forKey: .removed)
            try c.encode(combinedInto, forKey: .combinedInto)
            try c.encode(testEndsMs, forKey: .testEndsMs)
            try c.encode(sync, forKey: .sync)
            try c.encode(otherApps, forKey: .otherApps)
            try c.encode(firstOpenHere, forKey: .firstOpenHere)
        }
    }

    /// A removal the verified history names, at this time when known: `{"sinceMs": n|null}`.
    struct Removal: Codable, Sendable, Equatable {
        var sinceMs: Int64?
        init(sinceMs: Int64?) { self.sinceMs = sinceMs }
        private enum Keys: String, CodingKey { case sinceMs }
        init(from decoder: any Decoder) throws {
            sinceMs = try decoder.container(keyedBy: Keys.self).decodeIfPresent(Int64.self, forKey: .sinceMs)
        }
        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            try c.encode(sinceMs, forKey: .sinceMs)
        }
    }

    /// The host's classification of a platform error (`DeviceMachine.fault(for:)`).
    enum Fault: Codable, Sendable, Equatable {
        case offline
        case homeBusy(retryAtMs: Int64?)
        case homeShowsLess, homeGone, newerFormat, keysUnavailable, deviceFull, storageUnavailable
        case removed(sinceMs: Int64?, canStillRead: Bool)
        case passkeyCancelled, libraryChanged
        case homeRefused(LibraryReason.HomeRefusal)
        case unexpected(typeName: String)

        private enum Keys: String, CodingKey { case kind, retryAtMs, sinceMs, canStillRead, refusal, typeName }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            switch try c.decode(String.self, forKey: .kind) {
            case "offline": self = .offline
            case "homeBusy": self = .homeBusy(retryAtMs: try c.decodeIfPresent(Int64.self, forKey: .retryAtMs))
            case "homeShowsLess": self = .homeShowsLess
            case "homeGone": self = .homeGone
            case "newerFormat": self = .newerFormat
            case "keysUnavailable": self = .keysUnavailable
            case "deviceFull": self = .deviceFull
            case "storageUnavailable": self = .storageUnavailable
            case "removed": self = .removed(sinceMs: try c.decodeIfPresent(Int64.self, forKey: .sinceMs),
                                            canStillRead: try c.decode(Bool.self, forKey: .canStillRead))
            case "passkeyCancelled": self = .passkeyCancelled
            case "libraryChanged": self = .libraryChanged
            case "homeRefused": self = .homeRefused(try c.decode(LibraryReason.HomeRefusal.self, forKey: .refusal))
            case let other: self = .unexpected(typeName: try c.decodeIfPresent(String.self, forKey: .typeName) ?? "Fault." + other)
            }
        }
        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            switch self {
            case .offline: try c.encode("offline", forKey: .kind)
            case .homeBusy(let at): try c.encode("homeBusy", forKey: .kind); try c.encode(at, forKey: .retryAtMs)
            case .homeShowsLess: try c.encode("homeShowsLess", forKey: .kind)
            case .homeGone: try c.encode("homeGone", forKey: .kind)
            case .newerFormat: try c.encode("newerFormat", forKey: .kind)
            case .keysUnavailable: try c.encode("keysUnavailable", forKey: .kind)
            case .deviceFull: try c.encode("deviceFull", forKey: .kind)
            case .storageUnavailable: try c.encode("storageUnavailable", forKey: .kind)
            case .removed(let since, let read):
                try c.encode("removed", forKey: .kind); try c.encode(since, forKey: .sinceMs); try c.encode(read, forKey: .canStillRead)
            case .passkeyCancelled: try c.encode("passkeyCancelled", forKey: .kind)
            case .libraryChanged: try c.encode("libraryChanged", forKey: .kind)
            case .homeRefused(let refusal): try c.encode("homeRefused", forKey: .kind); try c.encode(refusal, forKey: .refusal)
            case .unexpected(let name): try c.encode("unexpected", forKey: .kind); try c.encode(name, forKey: .typeName)
            }
        }
    }

    enum Event: Encodable, Sendable {
        case launch(Facts)
        case passkeyDone(PasskeyOutcome)
        case created(library: String)
        case opened(Opened)
        case waitingForApproval
        case failed(Fault)
        case launchSyncFinished(SyncResult, removed: Removal?)
        case wake
        case foreground

        private enum Keys: String, CodingKey { case kind, facts, outcome, library, opened, fault, sync, removed }
        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            switch self {
            case .launch(let facts): try c.encode("launch", forKey: .kind); try c.encode(facts, forKey: .facts)
            case .passkeyDone(let outcome): try c.encode("passkeyDone", forKey: .kind); try c.encode(outcome, forKey: .outcome)
            case .created(let library): try c.encode("created", forKey: .kind); try c.encode(library, forKey: .library)
            case .opened(let opened): try c.encode("opened", forKey: .kind); try c.encode(opened, forKey: .opened)
            case .waitingForApproval: try c.encode("waitingForApproval", forKey: .kind)
            case .failed(let fault): try c.encode("failed", forKey: .kind); try c.encode(fault, forKey: .fault)
            case .launchSyncFinished(let sync, let removed):
                try c.encode("launchSyncFinished", forKey: .kind); try c.encode(sync, forKey: .sync)
                try c.encodeIfPresent(removed, forKey: .removed)
            case .wake: try c.encode("wake", forKey: .kind)
            case .foreground: try c.encode("foreground", forKey: .kind)
            }
        }
    }

    // MARK: Out

    struct Step: Decodable, Sendable {
        var state: State
        var notice: LibraryReason?
        var effects: [Effect]
    }

    enum Arrival: Decodable, Sendable, Equatable {
        case returning, created, welcomedBack
        case sharedWithOtherApps(apps: [String])

        private enum Keys: String, CodingKey { case kind, apps }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            switch try c.decode(String.self, forKey: .kind) {
            case "created": self = .created
            case "welcomedBack": self = .welcomedBack
            case "sharedWithOtherApps": self = .sharedWithOtherApps(apps: try c.decode([String].self, forKey: .apps))
            default: self = .returning
            }
        }
    }

    enum State: Decodable, Sendable, Equatable {
        case starting, signingIn
        case open(library: String, arrival: Arrival)
        case foundRecords
        case otherLibrary(earlier: String, kept: String)
        case waitingForDevice(cannotReachHome: Bool)
        case removed(sinceMs: Int64?, canStillRead: Bool)
        case cannotOpen(LibraryReason)

        private enum Keys: String, CodingKey {
            case kind, library, arrival, earlier, kept, sinceMs, canStillRead, reason, cannotReachHome
        }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            switch try c.decode(String.self, forKey: .kind) {
            case "signingIn": self = .signingIn
            case "open": self = .open(library: try c.decode(String.self, forKey: .library),
                                      arrival: try c.decode(Arrival.self, forKey: .arrival))
            case "foundRecords": self = .foundRecords
            case "otherLibrary": self = .otherLibrary(earlier: try c.decode(String.self, forKey: .earlier),
                                                      kept: try c.decode(String.self, forKey: .kept))
            case "waitingForDevice":
                self = .waitingForDevice(cannotReachHome: try c.decodeIfPresent(Bool.self, forKey: .cannotReachHome) ?? false)
            case "removed": self = .removed(sinceMs: try c.decodeIfPresent(Int64.self, forKey: .sinceMs),
                                            canStillRead: try c.decode(Bool.self, forKey: .canStillRead))
            case "cannotOpen": self = .cannotOpen(try c.decode(LibraryReason.self, forKey: .reason))
            default: self = .starting
            }
        }
    }

    enum Owner: String, Decodable, Sendable { case passkey, ownerKey, none }

    enum Trigger: Decodable, Sendable, Equatable {
        case atOrNetwork(atMs: Int64)
        case foreground
        case homeEventOrForeground

        private enum Keys: String, CodingKey { case kind, atMs }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            switch try c.decode(String.self, forKey: .kind) {
            case "atOrNetwork": self = .atOrNetwork(atMs: try c.decode(Int64.self, forKey: .atMs))
            case "homeEventOrForeground": self = .homeEventOrForeground
            default: self = .foreground
            }
        }
    }

    enum Effect: Decodable, Sendable {
        case tryQuietPasskey
        case makeLibrary(withHome: Bool)
        case openLibrary(library: String, owner: Owner, syncBrieflyMs: Int64?, syncFirstMs: Int64?, switchingFrom: String?)
        case finishNote(library: String)
        case discardStaleNote
        case arriveAtPair(earlier: String, kept: String)
        case askAtHome
        case registerApp(library: String)
        case acceptHistory
        case declareCatalog
        case lock
        case wake(Trigger)
        case gatherFacts
        case logBug(typeName: String)
        /// An effect this SDK doesn't know: a newer core. Logged, never performed.
        case unknown(String)

        private enum Keys: String, CodingKey {
            case kind, withHome, library, owner, syncBrieflyMs, syncFirstMs, switchingFrom, earlier, kept, trigger, typeName
        }
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            let kind = try c.decode(String.self, forKey: .kind)
            switch kind {
            case "tryQuietPasskey": self = .tryQuietPasskey
            case "makeLibrary": self = .makeLibrary(withHome: try c.decode(Bool.self, forKey: .withHome))
            case "openLibrary":
                self = .openLibrary(library: try c.decode(String.self, forKey: .library),
                                    owner: try c.decode(Owner.self, forKey: .owner),
                                    syncBrieflyMs: try c.decodeIfPresent(Int64.self, forKey: .syncBrieflyMs),
                                    syncFirstMs: try c.decodeIfPresent(Int64.self, forKey: .syncFirstMs),
                                    switchingFrom: try c.decodeIfPresent(String.self, forKey: .switchingFrom))
            case "finishNote": self = .finishNote(library: try c.decode(String.self, forKey: .library))
            case "discardStaleNote": self = .discardStaleNote
            case "arriveAtPair": self = .arriveAtPair(earlier: try c.decode(String.self, forKey: .earlier),
                                                      kept: try c.decode(String.self, forKey: .kept))
            case "askAtHome": self = .askAtHome
            case "registerApp": self = .registerApp(library: try c.decode(String.self, forKey: .library))
            case "acceptHistory": self = .acceptHistory
            case "declareCatalog": self = .declareCatalog
            case "lock": self = .lock
            case "wake": self = .wake(try c.decode(Trigger.self, forKey: .trigger))
            case "gatherFacts": self = .gatherFacts
            case "logBug": self = .logBug(typeName: try c.decode(String.self, forKey: .typeName))
            default: self = .unknown(kind)
            }
        }
    }
}

extension DeviceMachine {
    /// The core's fault for a platform error. Every error type this SDK knows maps to one; anything else is
    /// `unexpected` with its type and case for the log, never a catch-all reason the person can't act on.
    @MainActor static func fault(for error: any Error) -> Fault {
        switch error {
        case KeyProviderError.cancelled, is CancellationError:
            return .passkeyCancelled
        case HomeTransportError.offline, is URLError, SessionError.syncRequired, SessionError.publicationUncertain,
             JoinError.rejected(code: "unavailable", detail: _):
            return .offline
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _):
            return .homeBusy(retryAtMs: nil)
        case JoinError.rejected(code: "refused:rollback", detail: _):
            return .homeShowsLess
        case JoinError.rejected(code: "newerFormat", detail: _), JoinError.refused(status: _, code: "newerFormat"):
            return .newerFormat
        case let colophon as ColophonError where colophon.isNewerFormat:
            return .newerFormat
        case JoinError.refused(status: 404, code: _), JoinError.refused(status: 410, code: _):
            return .homeGone
        case is SessionKeyFailure, is KeyCustodyError, KeyProviderError.hardwareUnavailable, KeyProviderError.presenceFailed:
            return .keysUnavailable
        case StorageError.unavailable(let reason), StorageError.recorded(_, let reason):
            if DeviceLibraryFlow.isDiskFull(reason) { return .deviceFull }
            if reason.hasPrefix("Keychain") { return .keysUnavailable }
            return .storageUnavailable
        case StorageError.downloading, StorageError.suspended, StorageError.busy:
            return .storageUnavailable
        case let colophon as ColophonError where colophon.isStorageSuspended:
            return .storageUnavailable
        case SessionError.destinationChanged, SessionError.staleRevision, SessionError.changeRefused:
            return .libraryChanged
        case let refused as HomeProvisioning.Refused:
            switch refused.reason {
            case .full: return .homeRefused(.full)
            case .accessEnded: return .homeRefused(.accessEnded)
            case .needsAccess: return .homeRefused(.needsAccess)
            case .busy: return .homeBusy(retryAtMs: refused.retryAfterSeconds.map {
                Int64((Date().timeIntervalSince1970 + TimeInterval($0)) * 1000)
            })
            case .purchaseUsedElsewhere, .other: return .homeRefused(.unnamed)
            }
        default:
            return .unexpected(typeName: DeviceLibraryFlow.kind(of: error))
        }
    }
}

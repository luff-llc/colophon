import Foundation

/// Why something the person asked for did not happen. The closed list is the Rust core's (`colophon_core::device::Reason`,
/// `conformance/device/reasons.json`): this is its Swift face, read from and written as the core's JSON (tagged by
/// `code`, camelCase). No catch-all: an error the SDK cannot place is `unexpected`, an SDK bug logged with its type name.
/// Screens find their words by `code`; `stillWorks` and `wayOn` are the core's, carried with the reason when the core
/// sends them.
public enum LibraryReason: Error, Equatable, Hashable, Sendable {
    public enum HomeRefusal: String, Codable, Sendable, Hashable {
        case full, accessEnded, needsAccess, unnamed

        /// The core's one table from a home's refusal code (`refused:historyQuota`, with or without the prefix): nil when
        /// the code isn't a refusal of this device's changes.
        public init?(code: String) {
            guard let named = try? JSONDecoder().decode(String?.self, from: Data(deviceHomeRefusal(code: code).utf8)),
                  let refusal = HomeRefusal(rawValue: named) else { return nil }
            self = refusal
        }
    }

    case offline(retryAt: Date?)
    case homeBusy(retryAt: Date?)
    /// The home shows less of the library's history than this device knows it had. Nothing of it is taken.
    case homeShowsLess(retryAt: Date?)
    case notSyncing
    case homeRefusedChanges(HomeRefusal)
    case updateRequired
    /// The library has had changes this app can't read for a while. Everything here still works; an update usually helps.
    case cannotFollow(since: Date)
    /// The library is open on this device, but this app may no longer use its own part of it.
    case appAccessEnded(since: Date?, removed: Bool)
    case keysUnavailable
    case deviceFull
    case storageUnavailable
    case homeGone
    /// This device's copy of the library isn't what it was: its first record can be read, but doesn't verify. The library
    /// itself, at its home and on other devices, isn't touched. `homeHasIt`: this device can get a fresh copy from its home.
    case copyDamaged(homeHasIt: Bool)
    case testLibraryEnded(Date)
    case removed(since: Date?, canStillRead: Bool)
    case libraryChanged
    case passkeyCancelledMadeLibrary
    case passkeyLibraryNotReached
    case passkeyNotForLibrary
    case passkeyForAnotherLibrary
    case earlierHomeUnreachable
    case keptHomeUnreachable
    case bringInStopped
    // A change the outbox took and will never make (asked of the core's list, foundation lane 1).
    /// The library's rules refuse this change for this app or device.
    case writeRefused
    /// What the person saw when they made the change has changed since; it was not made over it.
    case changedSinceSeen
    /// The change was made for a library this device no longer has open.
    case forAnotherLibrary
    /// The change is not one this app can make: an app bug, never the person's.
    case invalidChange
    /// Too many changes wait on this device for the library to open.
    case tooManyWaiting
    /// An error the SDK has no reason for: a bug in the SDK.
    case unexpected(typeName: String)

    /// The stable name screens find their words by (the core's `code`).
    public var code: String {
        switch self {
        case .offline: "offline"
        case .homeBusy: "homeBusy"
        case .homeShowsLess: "homeShowsLess"
        case .notSyncing: "notSyncing"
        case .homeRefusedChanges: "homeRefusedChanges"
        case .updateRequired: "updateRequired"
        case .cannotFollow: "cannotFollow"
        case .appAccessEnded: "appAccessEnded"
        case .keysUnavailable: "keysUnavailable"
        case .deviceFull: "deviceFull"
        case .storageUnavailable: "storageUnavailable"
        case .homeGone: "homeGone"
        case .copyDamaged: "copyDamaged"
        case .testLibraryEnded: "testLibraryEnded"
        case .removed: "removed"
        case .libraryChanged: "libraryChanged"
        case .passkeyCancelledMadeLibrary: "passkeyCancelledMadeLibrary"
        case .passkeyLibraryNotReached: "passkeyLibraryNotReached"
        case .passkeyNotForLibrary: "passkeyNotForLibrary"
        case .passkeyForAnotherLibrary: "passkeyForAnotherLibrary"
        case .earlierHomeUnreachable: "earlierHomeUnreachable"
        case .keptHomeUnreachable: "keptHomeUnreachable"
        case .bringInStopped: "bringInStopped"
        case .writeRefused: "writeRefused"
        case .changedSinceSeen: "changedSinceSeen"
        case .forAnotherLibrary: "forAnotherLibrary"
        case .invalidChange: "invalidChange"
        case .tooManyWaiting: "tooManyWaiting"
        case .unexpected: "unexpected"
        }
    }

    /// Every code, for the check that each platform has words for each reason.
    public static let allCodes: [String] = [
        "offline", "homeBusy", "homeShowsLess", "notSyncing", "homeRefusedChanges", "updateRequired", "cannotFollow", "appAccessEnded",
        "keysUnavailable", "deviceFull",
        "storageUnavailable", "homeGone", "copyDamaged", "testLibraryEnded", "removed", "libraryChanged", "passkeyCancelledMadeLibrary",
        "passkeyLibraryNotReached", "passkeyNotForLibrary", "passkeyForAnotherLibrary", "earlierHomeUnreachable",
        "keptHomeUnreachable", "bringInStopped", "writeRefused", "changedSinceSeen", "forAnotherLibrary", "invalidChange",
        "tooManyWaiting", "unexpected",
    ]
}

extension LibraryReason: Codable {
    private enum Keys: String, CodingKey { case code, retryAtMs, refusal, endedMs, sinceMs, canStillRead, removed, typeName, homeHasIt }

    private static func date(_ ms: Int64?) -> Date? { ms.map { Date(timeIntervalSince1970: TimeInterval($0) / 1_000) } }
    private static func ms(_ date: Date?) -> Int64? { date.map { Int64(($0.timeIntervalSince1970 * 1_000).rounded()) } }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        let code = try c.decode(String.self, forKey: .code)
        switch code {
        case "offline": self = .offline(retryAt: Self.date(try c.decodeIfPresent(Int64.self, forKey: .retryAtMs)))
        case "homeBusy": self = .homeBusy(retryAt: Self.date(try c.decodeIfPresent(Int64.self, forKey: .retryAtMs)))
        case "homeShowsLess": self = .homeShowsLess(retryAt: Self.date(try c.decodeIfPresent(Int64.self, forKey: .retryAtMs)))
        case "notSyncing": self = .notSyncing
        case "homeRefusedChanges": self = .homeRefusedChanges(try c.decode(HomeRefusal.self, forKey: .refusal))
        case "updateRequired": self = .updateRequired
        case "cannotFollow":
            self = .cannotFollow(since: Self.date(try c.decode(Int64.self, forKey: .sinceMs)) ?? .distantPast)
        case "appAccessEnded":
            self = .appAccessEnded(since: Self.date(try c.decodeIfPresent(Int64.self, forKey: .sinceMs)),
                                   removed: try c.decode(Bool.self, forKey: .removed))
        case "keysUnavailable": self = .keysUnavailable
        case "deviceFull": self = .deviceFull
        case "storageUnavailable": self = .storageUnavailable
        case "homeGone": self = .homeGone
        case "copyDamaged": self = .copyDamaged(homeHasIt: try c.decode(Bool.self, forKey: .homeHasIt))
        case "testLibraryEnded":
            self = .testLibraryEnded(Self.date(try c.decode(Int64.self, forKey: .endedMs)) ?? .distantPast)
        case "removed":
            self = .removed(since: Self.date(try c.decodeIfPresent(Int64.self, forKey: .sinceMs)),
                            canStillRead: try c.decode(Bool.self, forKey: .canStillRead))
        case "libraryChanged": self = .libraryChanged
        case "passkeyCancelledMadeLibrary": self = .passkeyCancelledMadeLibrary
        case "passkeyLibraryNotReached": self = .passkeyLibraryNotReached
        case "passkeyNotForLibrary": self = .passkeyNotForLibrary
        case "passkeyForAnotherLibrary": self = .passkeyForAnotherLibrary
        case "earlierHomeUnreachable": self = .earlierHomeUnreachable
        case "keptHomeUnreachable": self = .keptHomeUnreachable
        case "bringInStopped": self = .bringInStopped
        case "writeRefused": self = .writeRefused
        case "changedSinceSeen": self = .changedSinceSeen
        case "forAnotherLibrary": self = .forAnotherLibrary
        case "invalidChange": self = .invalidChange
        case "tooManyWaiting": self = .tooManyWaiting
        case "unexpected": self = .unexpected(typeName: try c.decode(String.self, forKey: .typeName))
        default:
            // A reason this build doesn't know is a newer core's: an SDK mismatch, said honestly.
            self = .unexpected(typeName: "Reason." + code)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: Keys.self)
        try c.encode(code, forKey: .code)
        switch self {
        case .offline(let at), .homeBusy(let at), .homeShowsLess(let at): try c.encodeIfPresent(Self.ms(at), forKey: .retryAtMs)
        case .homeRefusedChanges(let refusal): try c.encode(refusal, forKey: .refusal)
        case .copyDamaged(let homeHasIt): try c.encode(homeHasIt, forKey: .homeHasIt)
        case .testLibraryEnded(let ended): try c.encode(Self.ms(ended), forKey: .endedMs)
        case .removed(let since, let canStillRead):
            try c.encodeIfPresent(Self.ms(since), forKey: .sinceMs)
            try c.encode(canStillRead, forKey: .canStillRead)
        case .cannotFollow(let since): try c.encode(Self.ms(since), forKey: .sinceMs)
        case .appAccessEnded(let since, let removed):
            try c.encodeIfPresent(Self.ms(since), forKey: .sinceMs)
            try c.encode(removed, forKey: .removed)
        case .unexpected(let typeName): try c.encode(typeName, forKey: .typeName)
        default: break
        }
    }
}

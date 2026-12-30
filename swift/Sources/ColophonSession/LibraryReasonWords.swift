import ColophonKit
import Foundation

/// What still works while a reason holds, and the way on, as the core says it (`device_reason_info`). The SDK keeps no
/// table of its own: every platform reads the same answer.
public struct LibraryReasonInfo: Sendable, Equatable, Decodable {
    public enum StillWorks: String, Sendable, Equatable, Decodable { case everything, readingOnDevice, nothing }

    public enum WayOn: Sendable, Equatable, Decodable {
        case waitsByItself(retryAt: Date?)
        case tryAgain, update, unlockDevice, freeSpace, seeHome, leaveLibrary, getFreshCopy, useExistingLibrary, askKeyHolder, nothing

        private enum Keys: String, CodingKey { case kind, retryAtMs }
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            switch try c.decode(String.self, forKey: .kind) {
            case "waitsByItself":
                self = .waitsByItself(retryAt: try c.decodeIfPresent(Int64.self, forKey: .retryAtMs).map {
                    Date(timeIntervalSince1970: TimeInterval($0) / 1_000)
                })
            case "tryAgain": self = .tryAgain
            case "update": self = .update
            case "unlockDevice": self = .unlockDevice
            case "freeSpace": self = .freeSpace
            case "seeHome": self = .seeHome
            case "leaveLibrary": self = .leaveLibrary
            case "getFreshCopy": self = .getFreshCopy
            case "useExistingLibrary": self = .useExistingLibrary
            case "askKeyHolder": self = .askKeyHolder
            // A way on this build doesn't know is a newer core's: Try Again is always safe.
            case "nothing": self = .nothing
            default: self = .tryAgain
            }
        }

        /// The kind, as the core names it.
        public var kind: String {
            switch self {
            case .waitsByItself: "waitsByItself"
            case .tryAgain: "tryAgain"
            case .update: "update"
            case .unlockDevice: "unlockDevice"
            case .freeSpace: "freeSpace"
            case .seeHome: "seeHome"
            case .leaveLibrary: "leaveLibrary"
            case .getFreshCopy: "getFreshCopy"
            case .useExistingLibrary: "useExistingLibrary"
            case .askKeyHolder: "askKeyHolder"
            case .nothing: "nothing"
            }
        }
    }

    public var stillWorks: StillWorks
    public var wayOn: WayOn
    /// A pill over the content, never a card.
    public var quiet: Bool
    /// A bug (the SDK's or the app's), logged with its type; the person still gets plain words.
    public var bug: Bool
}

extension LibraryReason {
    /// What still works and the way on, from the core.
    public var info: LibraryReasonInfo {
        do {
            let json = try String(decoding: JSONEncoder().encode(self), as: UTF8.self)
            return try JSONDecoder().decode(LibraryReasonInfo.self, from: Data(deviceReasonInfo(reasonJson: json).utf8))
        } catch {
            // The core refused a reason this SDK wrote: a bug, said as one.
            return LibraryReasonInfo(stillWorks: .nothing, wayOn: .tryAgain, quiet: false, bug: true)
        }
    }
}

/// The words for one reason: a title, a line that says what still works and what to do, and the button for the way on
/// (nil when the library goes on by itself, or nothing can be done).
public struct LibraryReasonWords: Sendable, Equatable {
    public var title: String
    public var line: String
    public var action: String?
}

extension LibraryFlowWords {
    /// Every reason has words here: `DeviceReasonsTests` checks each code the core lists.
    public func reason(_ reason: LibraryReason, info: LibraryReasonInfo? = nil, now: Date = Date()) -> LibraryReasonWords {
        let info = info ?? reason.info
        let still: String = switch info.stillWorks {
        case .everything: "Everything on \(thisDevice) still works."
        case .readingOnDevice: "What is on \(thisDevice) can still be read; nothing new is saved or sent."
        case .nothing: "Nothing here was changed."
        }
        let words = wayOnWords(info.wayOn, now: now), action = words.1
        var wayOn = words.0
        if case .copyDamaged(homeHasIt: false) = reason { wayOn = "\(noFreshCopy) \(wayOn)" }
        if case .homeShowsLess = reason { wayOn = "\(homeShowsLessLine) \(wayOn)" }
        return LibraryReasonWords(title: title(reason, now: now), line: [still, wayOn].filter { !$0.isEmpty }.joined(separator: " "),
                                  action: action)
    }

    private func wayOnWords(_ wayOn: LibraryReasonInfo.WayOn, now: Date) -> (String, String?) {
        switch wayOn {
        case .waitsByItself(let at):
            if let at { return ("\(appName) tries again by itself \(Self.when(at, now: now)).", nil) }
            return ("\(appName) tries again by itself.", nil)
        case .tryAgain: return ("Try again.", Controls.tryAgain)
        case .update: return ("Update \(appName) from the App Store.", Controls.update(appName))
        case .unlockDevice: return ("Unlock \(thisDevice), then try again.", Controls.tryAgain)
        case .freeSpace: return ("Free up space in Settings > General > \(device) Storage, then try again.", Controls.tryAgain)
        case .seeHome: return ("See your home in Settings > Library.", ReasonControls.seeHome)
        case .leaveLibrary: return ("Leave this library to start fresh: what is on \(thisDevice) is kept aside, not deleted.",
                                    ReasonControls.leave)
        case .getFreshCopy: return (freshCopyLine, Controls.freshCopy)
        case .useExistingLibrary: return ("To open your other library, choose \(Page.useExisting) in Settings > Library.",
                                          Page.useExisting)
        case .askKeyHolder: return ("Ask someone with a key to your library, such as the device that made it.", nil)
        case .nothing: return ("", nil)
        }
    }

    private func title(_ reason: LibraryReason, now: Date) -> String {
        switch reason {
        case .offline: "Can’t reach your library’s home"
        case .homeBusy: "Your library’s home is busy"
        case .homeShowsLess: homeShowsLessTitle
        case .notSyncing: "Not syncing"
        case .homeRefusedChanges(.full): "Your library’s home is full"
        case .homeRefusedChanges(.accessEnded): "Your home’s access ended"
        case .homeRefusedChanges(.needsAccess): "Your home needs access to keep this"
        case .homeRefusedChanges(.unnamed): "Your library’s home didn’t take the latest changes"
        case .updateRequired: "Update \(appName) to open your library"
        case .cannotFollow(let since): cannotFollow(since: since).title
        case .appAccessEnded(let since, let removed):
            ownAccessEnded(LibraryOwnAccessEnded(removed: removed, since: since, canGiveBack: false), now: now).title
        case .keysUnavailable: "\(appName) can’t use \(thisDevice)’s keys right now"
        case .deviceFull: "\(capitalThisDevice) is full"
        case .storageUnavailable: "\(appName) couldn’t read its storage"
        case .homeGone: "Your library’s home no longer has it"
        case .copyDamaged: "The copy of your library on \(thisDevice) is damaged"
        case .testLibraryEnded(let ended): "This test library ended \(Self.onDay(ended, now: now))"
        case .removed(let since, _):
            since.map { "\(capitalThisDevice) was removed from your library \(Self.onDay($0, now: now))" }
                ?? "\(capitalThisDevice) was removed from your library"
        case .libraryChanged: "Your library changed while this was open"
        case .passkeyCancelledMadeLibrary: "No passkey was used, so \(appName) made a new library"
        case .passkeyLibraryNotReached: "Your passkey’s library couldn’t be reached"
        case .passkeyNotForLibrary: "That passkey doesn’t open a library"
        case .passkeyForAnotherLibrary: "That passkey opens another library"
        case .earlierHomeUnreachable: "Can’t reach the home of the library \(thisDevice) had"
        case .keptHomeUnreachable: "Can’t reach the home of the library you’re bringing this into"
        case .bringInStopped: "Bringing your library in stopped"
        case .writeRefused: "Your library didn’t accept that change"
        case .changedSinceSeen: "This changed since you looked at it"
        case .forAnotherLibrary: "That change was for another library"
        case .invalidChange: "\(appName) couldn’t save that change"
        case .tooManyWaiting: "Too many changes are waiting to be sent"
        case .unexpected: "That didn’t finish"
        }
    }

    public enum ReasonControls {
        public static let seeHome = "See Home"
        public static let leave = "Leave This Library"
    }
}

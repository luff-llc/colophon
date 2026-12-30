import Foundation

/// Every sentence the shared library screens show, for one app on one device. The screens take their words from here, so
/// the tests can read all of them. Words used: library, key, passkey, security key, this iPhone, device, home, access,
/// remove; "sign in" only on the quiet welcome control.
public struct LibraryFlowWords: Sendable, Equatable {
    var appName: String
    var collection: String
    var items: String
    var device: String
    public init(appName: String, collection: String, items: String, device: String) {
        self.appName = appName; self.collection = collection; self.items = items; self.device = device
    }

    /// "this iPhone", "This iPhone".
    var thisDevice: String { "this \(device)" }
    var capitalThisDevice: String { "This \(device)" }
    /// The name this device's key goes by in the library, such as "iPhone".
    public var deviceName: String { device }

    /// "3 books", "1 book" (a plain English plural: the app gives the plural, the singular drops a final "s").
    func count(_ n: Int) -> String {
        if n == 1, items.hasSuffix("s") { return "1 \(items.dropLast())" }
        return "\(n) \(items)"
    }

    static func list(_ names: [String]) -> String { names.formatted(.list(type: .or)) }
    static func andList(_ names: [String]) -> String { names.formatted(.list(type: .and)) }

    /// A part of the library as a person names it, mid-sentence. Parts outside this list show their own name.
    public static func part(_ namespace: String) -> String {
        // A part this list doesn't know: its last word, never the dotted name.
        knownPart(namespace) ?? namespace.split(separator: ".").last.map { $0.replacingOccurrences(of: "_", with: " ") } ?? namespace
    }
    /// The same for the parts with a name of their own here, and nil for any other.
    static func knownPart(_ namespace: String) -> String? {
        switch namespace {
        case "listening.podcasts": "podcasts"
        case "reading.saved": "saved articles"
        case "reading.books": "books"
        case "notes": "notes"
        case "connections": "connections"
        case "library": "app settings"
        case "library.purchases": "purchases"
        case "library.names": "names"
        case "library.tiers": "access tiers"
        case "reading.projects": "reading projects"
        default: nil
        }
    }
    static func parts(_ namespaces: [String]) -> String { andList(namespaces.map(part)) }

    // MARK: Moments in the app (M2, M3, M5)

    public enum Arrival {
        public static let title = "You’re already in"
        public static let primary = "Add Passkey"
        public static let primaryHasPasskey = "Continue"
        public static let notNow = "Not now"
        public static let howItWorks = "How this works"
    }
    public func arrivalLines(otherApps: [String]) -> [String] {
        let first: String
        switch otherApps.count {
        // Where the library was made is not known here (another device, or the colophon command): only that it is open.
        case 0: first = "Your library is already open on \(thisDevice), and \(appName) just opened it."
        default: first = "Your library is already open in \(Self.andList(otherApps)) on \(thisDevice), and \(appName) just opened it."
        }
        return [first,
                "The difference: the library is yours, not ours. Later, apps from other makers can ask to use it, and you decide."]
    }

    public enum AddPasskey {
        public static let title = "Take your library with you"
        public static let line = "A passkey lets your other devices open your library. From now on a locked copy is kept at LUFF so they can reach it."
        public static let primary = "Continue"
        public static let cancel = "Not now"
        public static let doneTitle = "Done"
        public static let doneLine = "Your library opens on any device that has your passkey."
        public static let doneButton = "Done"
        public static let working = "Waiting for your passkey"
    }

    public func welcomeBack(itemsOnTheirWay: Int?) -> (title: String, line: String) {
        var line = "\(capitalThisDevice) now opens your library."
        if let n = itemsOnTheirWay, n > 0 { line += " \(count(n)) \(n == 1 ? "is" : "are") on their way." }
        return ("Welcome back", line)
    }

    public var nudgeTitle: String { "Your library lives on \(thisDevice) only" }
    public var nudgeLine: String {
        "Nothing has been sent anywhere. If \(thisDevice) is lost or replaced, the library goes with it. A passkey keeps it safe and takes a moment."
    }
    public static let nudgePrimary = "Add Passkey"
    public static let nudgeDismiss = "Hide"

    // MARK: The quiet welcome control

    public enum SignIn {
        public static let prompt = "Already have a library?"
        public static let action = "Sign in"
        /// While the passkey sign-in looks for the passkey and opens the library it names.
        public static let working = "Opening your library with your passkey…"
        public static let askAnother = "Use Another Device"
    }
    public var noPasskeyHere: String { "No passkey for a library is on \(thisDevice)." }

    // MARK: Full screens (states other than open)

    func foundRecords(_ found: FoundLibrary, canAskAnotherDevice: Bool = true) -> (title: String, lines: [String]) {
        var lines: [String] = []
        if found.canUsePasskey {
            lines.append(canAskAnotherDevice ? "Use your passkey to open it here, or let \(thisDevice) in from that device."
                         : "Use your passkey to open it here.")
        } else if canAskAnotherDevice {
            lines.append("Open \(appName) on that device to let \(thisDevice) in.")
        } else {
            lines.append("No passkey opens it. Set it aside to start fresh; nothing on \(thisDevice) is deleted.")
        }
        if !found.unsentItemsKnown {
            lines.append("Some \(items) written here may not have been sent. Setting them aside keeps them on \(thisDevice).")
        } else if found.unsentItems > 0 {
            lines.append("\(count(found.unsentItems)) written here \(found.unsentItems == 1 ? "has" : "have") not been sent yet. Setting them aside keeps them on \(thisDevice).")
        }
        return ("This is your library from another device", lines)
    }
    func removed(_ removed: RemovedDevice) -> (title: String, lines: [String]) {
        var title = "\(capitalThisDevice) was removed from your library"
        if let since = removed.since { title += " \(Self.onDay(since))" }
        var lines: [String] = []
        if removed.canUsePasskey {
            lines.append("If that was a mistake, use your library’s passkey to come back: \(thisDevice) gets a new key, and the passkey lets it in.")
        } else if removed.canAskAgain {
            lines.append("You can ask a device that has your library to let \(thisDevice) back in.")
        }
        let stays = removed.canStillRead ? "What is already here stays on \(thisDevice). " : ""
        lines.append(stays + "Or start a new, empty library here.")
        return (title, lines)
    }
    var unreachable: (title: String, lines: [String]) {
        ("Can’t reach your library yet", ["Check that \(thisDevice) is online. \(appName) tries again by itself, and nothing here is lost."])
    }
    var freshCopyLine: String { "Your library at its home and on your other devices isn’t touched. Get a fresh copy: this one is kept aside, not deleted." }
    var noFreshCopy: String { "\(appName) knows no home to get a fresh copy from. Without another device that has your library, it can’t be opened again on \(thisDevice)." }
    var homeShowsLessTitle: String { "Your library’s home shows an older version of it" }
    var homeShowsLessLine: String { "The home is missing changes your library already had, so \(appName) doesn’t open the older one. Another device that has your library can bring it up to date." }
    func cannotOpen(_ problem: LibraryProblem, now: Date = Date()) -> (title: String, lines: [String]) {
        switch problem {
        case .updateRequired:
            return ("Update \(appName) to open your library",
                    ["Your library was changed by a newer version of a LUFF app. Nothing is lost and nothing was changed.",
                     "Update \(appName) from the App Store, then open it again."])
        case .keysUnavailable:
            return ("\(appName) can’t use \(thisDevice)’s keys right now",
                    ["Unlock \(thisDevice), then try again. Nothing here was changed."])
        case .deviceFull:
            return ("\(capitalThisDevice) is full",
                    ["\(appName) needs a little space to open your library. Free up space in Settings > General > \(device) Storage, then try again. Nothing in your library is lost."])
        case .homeGone:
            return ("Your library’s home no longer has it",
                    ["Your devices can’t sync through it any more. Leave this library to start fresh: what is on \(thisDevice) is kept aside, not deleted.",
                     "To open a library you already have, leave first, then choose \(Page.useExisting) in Settings > Library."])
        case .homeShowsLess:
            return (homeShowsLessTitle, ["Nothing here was changed. \(homeShowsLessLine) \(appName) tries again by itself."])
        case .copyDamaged(let homeHasIt):
            return ("The copy of your library on \(thisDevice) is damaged",
                    ["Nothing here was changed. " + (homeHasIt ? freshCopyLine
                        : "\(noFreshCopy) Leave this library to start fresh: what is on \(thisDevice) is kept aside, not deleted.")])
        case .testLibraryEnded(let ended):
            let title = ended.map { "This test library ended \(Self.onDay($0, now: now))" } ?? "This test library has ended"
            return (title,
                    ["What is on \(thisDevice) stays here, but it no longer syncs. Leave it to start fresh; nothing is deleted.",
                     "To open a library you already have, leave first, then choose \(Page.useExisting) in Settings > Library."])
        case .choiceUnread(let choice):
            return ("\(appName) couldn’t read \(choice.unreadName)",
                    [choice.choiceKnown
                        ? "It’s the library you chose for \(appName) on \(thisDevice). Nothing was changed."
                        : "What you decided about the two libraries on \(thisDevice) may be in it, so \(appName) won’t choose for you. Nothing was changed.",
                     (choice.needsUpdate ? "It was changed by a newer version of a LUFF app: update \(appName), or" : "Try again, or")
                     + " open \(choice.otherName) without it. \(appName) tries again the next time it opens."])
        case .other:
            return ("\(appName) couldn’t open your library",
                    ["Nothing here was changed. Try again, or leave this library to start fresh: what is on \(thisDevice) is kept aside, not deleted."])
        }
    }
    public func waiting(_ waiting: WaitingForDevice, now: Date = Date()) -> (title: String, lines: [String]) {
        let library = waiting.keptLibraryLabel ?? "your library"
        if let declined = waiting.declined {
            return ("Not let in \(Self.onDay(declined, now: now))",
                    ["A device that has \(library) didn’t let \(thisDevice) in. If that was a mistake, ask again and allow the new request there. Or start over"
                     + (waiting.putsBackLibrary ? " with the library \(thisDevice) had before." : " with a new library on \(thisDevice).")])
        }
        if waiting.hasEnded {
            return ("Your other device didn’t let \(thisDevice) in",
                    ["The request ended before a device that has \(library) allowed it. Ask again for a new code, or stop asking."
                     + (waiting.putsBackLibrary ? " Stopping puts back the library \(thisDevice) had before." : "")])
        }
        if waiting.wasLetIn, let check = waiting.check {
            return (Check.title, [check, "A library answered and says it let \(thisDevice) in. It opens here once you say that your other device shows the same.",
                                  "If your other device shows anything else, or shows nothing like this, choose \(Check.differ)."])
        }
        // Only a device that can change the library's keys (the one that made it, or one with its passkey) lets another in.
        let on = waiting.approvers.isEmpty ? "a device that can change \(library)’s keys, such as the one that made it" : Self.list(waiting.approvers)
        var lines = waiting.atHome
            ? ["Open \(appName) on \(on) and choose Let a Device In in Library: \(thisDevice) is listed there. Or point it at this code."]
            : ["Open \(appName) on \(on), choose Let a Device In in Library, and point it at this code."]
        if let from = waiting.answeredBy { lines.insert("“\(from)” answered \(thisDevice)’s code.", at: 0) }
        if waiting.approvers.isEmpty {
            lines.append("If you made \(library) with the colophon command on a computer, copy the request and run colophon approve with it there.")
        }
        if let check = waiting.check {
            lines.append(waiting.comparesCheck
                ? "Your other device should show \(check) before it lets \(thisDevice) in. Choose \(Check.match) here when it does, and \(Check.differ) when it shows anything else."
                : "\(capitalThisDevice) is \(check). If your other device shows anything else, don’t allow it there.")
        }
        if let ends = waiting.ends { lines.append("This request ends \(Self.when(ends, now: now)).") }
        return ("Bring your library here", lines)
    }
    public func waitingFor(_ approvers: [String]) -> String {
        approvers.isEmpty ? "Waiting for your other device" : "Waiting for \(Self.list(approvers))"
    }
    /// Under the code: when the waiting screen last heard from the home.
    public func waitingChecked(_ at: Date?, now: Date = Date()) -> String? {
        guard let at else { return nil }
        if now.timeIntervalSince(at) < 60 { return "Checked just now" }
        return "Checked " + Self.when(at, now: now)
    }
    /// The waiting line while the library's home can't be reached.
    public var waitingOffline: String { "Not online. \(capitalThisDevice) keeps asking when it’s back." }
    /// The person compares what both devices show (`DeviceAsking.check`, `WaitingForDevice.check`): on the device that
    /// lets the other in, and on the one that joins by a short code.
    public enum Check {
        public static let title = "Do both devices show this?"
        public static let match = "They Match"
        public static let differ = "They Don’t Match"
    }
    public enum Waiting {
        public static let stopAsking = "Stop Asking"
        public static let askAgain = "Ask Again"
        /// After Don't Allow: give up on that library.
        public static let startOver = "Start Over"
    }

    // MARK: From Another Device, by a short code

    public enum AnotherDevice {
        public static let title = "From Another Device"
        public static let codeLabel = "Code"
        public static let stop = "Cancel"
        public static let newCode = "Show a New Code"
        public static let ended = "This code ended before a device typed it."
    }
    /// Under the short code: what to do with it on the other device, and when it ends.
    public func anotherDevice(_ code: AnotherDeviceCode, now: Date = Date()) -> [String] {
        if code.hasEnded { return [AnotherDevice.ended + " Show a new one, or cancel."] }
        var lines = ["On a device that has your library, open \(appName), choose Let a Device In in Library, and type this code.",
                     "The code ends \(Self.when(code.ends, now: now))."]
        if code.cannotReachHome { lines.append(waitingOffline) }
        return lines
    }
    /// A short code spelled out for VoiceOver, one character at a time.
    public static func spokenCode(_ code: String) -> String {
        code.filter { $0 != "-" }.map(String.init).joined(separator: " ")
    }
    /// Asked before Stop Asking when nothing is put back.
    public var stopAskingConfirmation: (title: String, message: String, button: String) {
        ("Stop asking to join?", "\(appName) starts a new library on \(thisDevice).", Waiting.stopAsking)
    }

    /// Asked before any way of using another library, when the one on this device holds anything.
    public func setAsideForAnotherConfirmation(_ contents: LibraryContents) -> (title: String, message: String, button: String) {
        let parts = contents.parts.filter { $0.value > 0 }.sorted { $0.value > $1.value }.map { Self.part($0.key) }
        let changes = contents.total == 1 ? "1 saved change" : "\(contents.total) saved changes"
        var message = "It holds \(Self.andList(parts)) (\(changes)). They stay on \(thisDevice), set aside, and don’t move into the other library."
        if !contents.otherApps.isEmpty {
            message += " \(Self.andList(contents.otherApps)) on \(thisDevice) \(contents.otherApps.count == 1 ? "opens" : "open") this library and \(contents.otherApps.count == 1 ? "closes" : "close") it too."
        }
        return ("Set aside the library on \(thisDevice)?", message, "Set Aside and Continue")
    }
    public var codeLabel: String { "Code for \(thisDevice)’s request" }

    public enum Controls {
        public static let usePasskey = "Use Passkey"
        public static let done = "Done"
        static let showCode = "Show Code"
        static let showCodeInstead = "Ask Another Device Instead"
        public static let setAside = "Set Aside and Start Fresh"
        static let keepAside = "Keep Them Aside and Continue"
        static let askToRejoin = "Ask to Rejoin"
        public static let comeBackWithPasskey = "Use Passkey to Come Back"
        public static let startNewHere = "Start a New Library Here"
        static let leaveLibrary = "Leave This Library"
        public static let freshCopy = "Get a Fresh Copy"
        public static func update(_ appName: String) -> String { "Update \(appName)" }
        public static let tryAgain = "Try Again"
        static let openWithoutUnread = "Open Without It"
        public static let shareLink = "Share Link"
        public static let cancel = "Cancel"
        public static let unlock = "Open Library"
        public static let keepOut = "Keep Out"
        public static let show = "Show"
        /// Beside the lines of `unsent` for changes that can't be picked: `ColophonSession.stopTelling`.
        public static let stopTelling = "Don’t Tell Me Again"
    }
    /// Before `LibraryFlowAction.getFreshCopy`.
    public var freshCopyConfirmation: (title: String, message: String, button: String) {
        ("Get a fresh copy of your library?",
         "Changes made on \(thisDevice) that weren’t sent yet stay in the damaged copy and won’t reach your other devices. The damaged copy is kept on \(thisDevice), not deleted.",
         Controls.freshCopy)
    }
    /// Before `LibraryFlowAction.leave` from `cannotOpen(.copyDamaged(homeHasIt: false))`.
    public var leaveDamagedConfirmation: (title: String, message: String, button: String) {
        ("Leave this library on \(thisDevice)?",
         "The damaged copy is kept on \(thisDevice), not deleted, but \(appName) can’t open it again. If another device has your library, use that device to come back to it.",
         Controls.leaveLibrary)
    }
    /// `unsent` nil: the count is not known.
    public func setAsideConfirmation(unsent: Int?) -> (title: String, message: String) {
        let message = "They stay on \(thisDevice), apart from your library. Nothing is deleted."
        guard let unsent else { return ("Set aside \(items) that may not have been sent?", message) }
        return ("Set aside \(count(unsent))?", message)
    }
    /// What an earlier key of this device left unsent. `lines`: what to do about each part. Offer Remove Device on the row
    /// of each `waiting` device with `canRemoveHere`, and the list to pick from when `count` isn't 0.
    public func unsent(_ unsent: LibraryUnsent, now: Date = Date()) -> (title: String, lines: [String]) {
        func changes(_ n: Int) -> String { n == 1 ? "1 change" : "\(n) changes" }
        var lines = unsent.waiting.map { waiting in
            let one = waiting.count == 1
            let name = waiting.name.isEmpty ? "an earlier device" : "“\(waiting.name)”"
            let days = [waiting.added.map { "added \(Self.onDay($0, now: now))" }, waiting.lastSeen.map { "last seen \(Self.onDay($0, now: now))" }].compactMap { $0 }
            return "\(changes(waiting.count)) on \(thisDevice) \(one ? "was" : "were") written with the key of \(name)\(days.isEmpty ? "" : " (\(days.joined(separator: ", ")))"), and \(one ? "hasn’t" : "haven’t") reached your library. "
                + "That may be \(thisDevice) before it got a new key, or a device still in use, which sends its own changes. "
                + (waiting.canRemoveHere ? "If you no longer use it, remove it here: \(thisDevice) sends what it can first, then shows what is left."
                    : "If you no longer use it, remove it on a device that can change your library’s devices. Then choose here what to add.")
        }
        if unsent.count > 0 {
            let one = unsent.count == 1
            lines.append("\(changes(unsent.count)) made here before \(thisDevice) got a new key never reached your library, and the earlier key was removed. "
                + "\(one ? "It is" : "They are") only on \(thisDevice). Choose what to add.")
        }
        if unsent.hidden > 0 {
            lines.append("\(changes(unsent.hidden)) from before can’t be shown here now.")
        }
        if unsent.unsettled > 0 {
            lines.append("\(changes(unsent.unsettled)) from before reached a home too late, or may still be taken. \(unsent.unsettled == 1 ? "It" : "They") can’t be added from here now.")
        }
        return ("Not in your library yet", lines)
    }
    /// Before `ColophonSession.keepOut`, from **Keep Out** beside the list to pick from.
    public func keepOutConfirmation(_ changes: [UnsentChange]) -> (title: String, message: String, button: String) {
        let one = changes.count == 1
        var message = one ? "It stays only on \(thisDevice). You can add it later." : "They stay only on \(thisDevice). You can add them later."
        if changes.contains(where: { $0.holdsBack }) {
            message += " Something you wrote later doesn’t show on your other devices without \(one ? "it" : "one of them")."
        }
        return ("Keep \(one ? "1 change" : "\(changes.count) changes") out of your library?", message, Controls.keepOut)
    }
    /// What is kept out (`LibraryFlow.unsentKeptOut`), for the library's settings, with `Controls.show`. Nil when nothing is.
    public func keptOut(_ count: Int) -> String? {
        count > 0 ? "\(count == 1 ? "1 change" : "\(count) changes") kept out of your library" : nil
    }
    public var signInConfirmation: (title: String, message: String, button: String) { signInConfirmation(unsent: nil) }
    /// Signing in opens the other library in place of the one on this device; nothing is merged.
    public func signInConfirmation(unsent: Int?) -> (title: String, message: String, button: String) {
        let kept = unsent.map { count($0) } ?? "What is on \(thisDevice) now"
        let verb = unsent == 1 ? "is" : unsent == nil ? "is" : "are"
        return ("Open your other library?",
                "\(kept) \(verb) kept aside on \(thisDevice), not moved into it.", "Open It")
    }
    public var leaveConfirmation: (title: String, message: String, button: String) {
        leaveConfirmation(unsent: nil)
    }
    public func leaveConfirmation(unsent: Int?) -> (title: String, message: String, button: String) {
        let message: String
        if let unsent {
            message = unsent == 0 ? "There are no unsent \(items) to set aside."
                : "\(count(unsent)) will be kept aside on \(thisDevice)."
        } else {
            message = "Anything not sent yet is kept aside on \(thisDevice)."
        }
        // The device holds one library for every app made by the same team: leaving here closes it in those apps too.
        return ("Leave the library on \(thisDevice)?", message + " Other apps on \(thisDevice) that open this library close it too. "
                + "Leaving doesn’t end \(thisDevice)’s access: to do that, remove it on another of your devices.", "Leave Library")
    }

    // MARK: Notices

    public func cause(_ cause: LibraryNotice.Cause) -> String {
        switch cause {
        case .libraryDidNotOpen: "The library on \(thisDevice) didn’t open. Your items are still there."
        case .changedMeanwhile: "The libraries changed while this ran. Try again."
        case .homeUnreachable: "Your home couldn’t be reached. Check the connection and try again."
        case .iCloudStopped: "iCloud hasn’t sent all of your library yet. Check that \(thisDevice) is online, is signed in to iCloud and has free storage, then try again. Your items are still in iCloud."
        case .historyUnclear: "The records on \(thisDevice) are incomplete, so it can’t ask again from here. Leave the library on \(thisDevice), then ask with the library’s address."
        case .earlierHomeUnreachable: "The home of \(appName)’s earlier library couldn’t be reached. Check the connection and try again."
        }
    }

    public func notice(_ kind: LibraryNotice.Kind, now: Date = Date()) -> String {
        switch kind {
        case .notSyncing: return "Not syncing. Changes stay on \(thisDevice) until your home answers."
        case .passkeyNotHere: return noPasskeyHere
        case .waitsForKeyChange(let due):
            return "A change to your library’s keys is waiting until \(Self.time(due, now: now)), and devices can be let in once it has taken effect. Nothing changed. Try again after that."
        case .keyFromDeviceNotYet(let device):
            return "\(capitalThisDevice) can’t become a key from \(device) yet. Nothing changed. \(device) and your passkey can still change your library’s keys."
        case .passkeyNotMade: return "Couldn’t make a passkey on \(thisDevice). Nothing changed. Try again on your iPhone."
        case .passkeyCancelled: return "No passkey was used. Nothing changed."
        case .passkeyCancelledMadeLibrary:
            return "No passkey was used, so \(appName) made a new library on \(thisDevice). To open your other library instead, go to Settings > Library > \(Page.useExisting)."
        case .homeRefusedChanges(let refusal): return refusalLine(refusal)
        case .homeNeedsAccess: return "That home needs paid access before it keeps your library. Nothing changed."
        case .homeAccessEnded: return "Your access to that home has ended. Renew it in your App Store subscriptions, then try again. Nothing changed."
        case .purchaseUsedElsewhere: return "That purchase already pays for another library, so it can’t pay for this one. Nothing changed."
        case .homeFull: return "That home has no room for another library right now. Try again later; nothing changed."
        case .passkeyLibraryNotReached:
            return "Your passkey’s library couldn’t be reached, so \(appName) made a new library on \(thisDevice). You can open your other library later from Settings > Library > \(Page.useExisting)."
        // The passkey carries no library ID: an older passkey, or a sign-in passkey of the same domain. It belongs to no
        // library at all, so naming another app's library would send the person looking for one that isn't there.
        case .passkeyNotForLibrary:
            return "That passkey isn’t a library passkey, so it can’t open a library. Library passkeys are named “LUFF library, made in …”. If your library has none, choose \(SignIn.askAnother) instead."
        case .passkeyForAnotherLibrary: return "That passkey opens a different library. Choose another, or set this one aside."
        case .couldNotFinish: return "That didn’t finish. Nothing changed."
        case .deviceFull: return "\(capitalThisDevice) is full. Free up space in Settings > General > \(device) Storage. Nothing in your library is lost."
        case .openedWithout(let name): return "Opened without \(name), which couldn’t be read. Nothing in it was changed."
        case .suggestionUnconfirmed: return "Your choice was saved here. The library’s decision couldn’t be confirmed."
        case .suggestionChanged(true): return "A suggestion you declined now shows as accepted."
        case .suggestionChanged(false): return "A suggestion you accepted now shows as declined."
        case .appChoiceSplit(true): return "The app’s details were accepted. The proposed change of default app was declined."
        case .appChoiceSplit(false): return "The proposed change of default app was accepted. The app’s details were declined."
        case .expiryHomeRequired: return LibraryExpiryFailure.home.message
        case .expiryDurationInvalid: return LibraryExpiryFailure.duration.message
        case .needsHomeFirst: return "Your library needs a home before you can add a security key."
        case .notAvailableYet: return "This key isn’t available on this device yet."
        case .ownerChangesKeys: return "Passkeys are added from a device that can change your library’s keys, such as the one that made it."
        case .keyPending: return "This change waits your library’s waiting period, so a stolen key can’t make it unseen. Try again after that to finish."
        case .keyWaiting(let name, let until):
            guard let until else {
                return "“\(name)” becomes a key once your home has checked the change. Library > Keys shows it as waiting until then."
            }
            if until <= now { return "“\(name)” can become a key now. Open Library > Keys and choose Finish Adding." }
            return "“\(name)” becomes a key \(Self.when(until, now: now)). Until then it waits, so a lost or stolen key can’t add keys unseen. Come back to Library > Keys then to finish."
        case .keyRemovalWaiting(let name, let until):
            guard let until, until > now else { return "Removing “\(name)” waits your library’s waiting period. It shows as being removed in Keys until then." }
            return "“\(name)” stops being a key \(Self.when(until, now: now)). The removal waits, so a stolen key can’t remove your others unseen."
        case .changeNeedsProposal(let until):
            let when = until.map { " It could take effect \(Self.when($0, now: now))." } ?? ""
            return "Your library’s own rules make this change wait, so it has to be proposed. On the computer that made your library, run colophon keys remove or colophon revoke with its name.\(when)"
        case .waitsToBeLetIn(let until, let again):
            let when = until.map { Self.when($0, now: now) } ?? "after your library’s waiting time"
            let why = again ? "The wait to let \(thisDevice) in starts over: it was stopped, or another change to your library came first."
                : "Your library’s own rules make a new device wait."
            return "\(why) \(thisDevice.prefix(1).uppercased() + thisDevice.dropFirst()) can open it \(when): sign in with your passkey again then."
        case .opensWithAnotherDevice(let exists):
            guard exists else {
                return "Your library let \(thisDevice) in, but it can’t open here yet: the library is opened only with your passkey, and a passkey can’t hand on its keys to a new device."
            }
            return "Your library let \(thisDevice) in. Once another device that can change your library has been online with the app open, sign in with your passkey again, and it opens here."
        case .accessWaiting(let name, let until):
            guard let until else { return "More access for “\(name)” is proposed and takes effect after your library’s waiting period." }
            return "More access for “\(name)” is proposed. It takes effect \(Self.when(until, now: now)), when the computer that made your library enacts it."
        case .keyRemovedWithMore(let name):
            return "“\(name)” is being removed with other changes. Read them all in \(Page.waitingChanges), then finish them there."
        case .deviceMayHoldKey(let name, let key, let isApp):
            return (isApp ? "Access for “\(name)” is removed." : "“\(name)” is removed.") + " The key named “\(key ?? name)” is still in your library, and “\(name)” may hold it. If you don’t know that key, remove it in Keys: whoever holds it can change your library."
        case .removedDeviceKeyStays(let device, let key, let isLastOwner, let wasChosen):
            return "“\(device)” is removed, but \(wasChosen ? "the key “\(key)”, which you chose to remove too," : "its key") can still change your library. "
                + (isLastOwner ? "Add another key first, then remove “\(key)” in Library > Keys." : "Open Library > Keys and remove “\(key)”.")
        case .changeWaiting(let until):
            guard let until, until > now else { return "This change takes effect after your library’s waiting period." }
            return "This change can take effect \(Self.when(until, now: now)), after your library’s waiting period."
        case .changeStaysWaiting:
            return "The change stays waiting. Finishing it now would take back what someone wrote while it waited, or put out someone let in since. To keep that, stop the change and make it again."
        case .changeReadsDifferently: return "Your library changed since you read this, so nothing was done. Read the change again, then finish it."
        case .waitingChanged: return NoticeWords.waitingChanged
        case .changeNoLongerWaits: return NoticeWords.noLongerWaits
        case .onlyBringInWaits: return NoticeWords.onlyBringInWaits
        case .changesStopped(let stopped): return NoticeWords.stopped(stopped)
        case .changeNotFinishedHere:
            return "\(capitalThisDevice) can’t finish this change, so it stays waiting. Finish it on another device that can change your library’s keys."
        case .becameKey: return "\(capitalThisDevice) is a key of your library now. It can let devices in and change your library’s keys."
        case .becameKeyAnd(let other, let stillIn):
            return [notice(.becameKey, now: now), stillIn.map { "“\($0)” still has access to your library." }, notice(other, now: now)]
                .compactMap { $0 }.joined(separator: " ")
        case .homeNeedsSecondKey: return "Add a passkey before a second home. With one key, a home that stops working could never be removed."
        case .homeAddressInvalid: return "No home can have that address. It is https:// and a name of letters, digits, dots and hyphens, or an IPv4 address written in full, such as https://home.example.org."
        case .homeNeedsUpdate(let name):
            return "\(name.isEmpty ? "Your library’s home" : "“\(name)”") needs an update first. Until then it couldn’t read your library, so nothing changed."
        case .homeRefused: return "That home didn’t accept the request. Check the address and setup code."
        case .homeCannotRemove: return "Make another home the main home before removing this one."
        case .notALibraryAddress:
            return "That isn’t a library address. It is a long code and a home, such as “3f…9a https://home.example.org”: copy it from Library > Copy Library Address on a device that has the library."
        case .joinFailed(let problem, let restored):
            let kept = restored ? " Your library on \(thisDevice) is as it was." : " Your library on \(thisDevice) was set aside; nothing in it is deleted."
            switch problem {
            case .offline: return "Not online. Try again when \(thisDevice) is online." + kept
            case .homeUnreachable: return "Couldn’t reach that library’s home. Check the address, or try again later." + kept
            case .homeBusy: return "That library’s home is busy. Try again in a few minutes." + kept
            case .other: return "Asking to join didn’t finish." + kept
            }
        case .joinStopped(let restored):
            return restored ? "Stopped asking. Your library on \(thisDevice) is back as it was." : "Stopped asking. \(appName) started a new library on \(thisDevice)."
        case .joiningCheckDiffered(let restored):
            return "The two devices didn’t show the same, so \(thisDevice) stopped asking. "
                + (restored ? "Your library here is back as it was. " : "\(appName) started a new library here. ")
                + "Don’t let \(thisDevice) in on the other device. To try again, scan \(thisDevice)’s code with the other device’s camera."
        case .checkNotCompared(let name):
            return "Not let in yet. First check that “\(name)” shows the same as \(thisDevice)."
        case .checkTooLate(let name):
            return "“\(name)” wasn’t let in: more than 10 minutes passed. Choose Let a Device In and start again."
        case .checkDiffered(let name, let kind):
            return "“\(name)” wasn’t let in: the two devices didn’t show the same. Don’t let it in if it asks again this way. Scan the code on the other device with this camera instead. If it showed nothing to compare, "
                + (kind == .agent ? "update the colophon command there and ask again." : "update it and ask again.")
        case .letInNotSent(let name):
            return "Allowed. \(name) gets its access once \(thisDevice) is online and syncs."
        case .letInWithLess(let name, let sent):
            return "“\(name)” was let in, but not with everything it asked for."
                + (sent ? "" : " It gets its access once \(thisDevice) is online and syncs.")
        case .letInWaits(let name, let due):
            return "“\(name)” isn’t in yet. Your library’s own rules make this change wait; it takes effect \(Self.when(due, now: now)). Until then you can stop it."
        case .noServiceAllowed(let name):
            return "“\(name)” wasn’t let in. It asks only to sign for services, and none was allowed."
        case .cannotLetIn:
            return Page.onlyKeysLetIn
        case .hostedLookup(let failure):
            switch failure {
            case .notFound: return "No library was found for that purchase. Try your library’s passkey. On a device that has your library, open Library and tap Copy Library Address, then paste it here."
            case .unreachable: return "Couldn’t reach LUFF to look for your library. Check that \(thisDevice) is online and try again."
            case .noPurchase: return "\(appName) found no purchase here that pays for a library. Try a passkey, or ask a device that has your library."
            case .codeUsed: return "That setup code has already been used. Ask for a new one where you got it."
            }
        case .homeBusy(let at):
            guard let at, at > now else { return "Your home is busy. Try again in a few minutes." }
            return "Your home is busy. \(appName) will try again \(Self.when(at, now: now))."
        }
    }
    /// The quiet line over an open test library, and on its Library page.
    public func testLibraryEnds(_ ends: Date, now: Date = Date()) -> String {
        "Test library: ends \(Self.when(ends, now: now)). After that it no longer syncs."
    }
    public static let noticeDismiss = "Dismiss"
    public static let notSyncing = "Not syncing"
    public var stopped: String { "Update \(appName) to keep syncing. You can still read what is here." }
    /// The line over an open library whose session can't be used as it should, by its phase. Nil when nothing is wrong.
    /// Never the SDK's own text (`unavailable(reason:)`, `failed(.other(detail:))`).
    public func phaseLine(_ phase: SessionPhase) -> String? {
        switch phase {
        case .stopped: self.stopped
        case .updateRequired: "Update \(appName) to keep using your library. Nothing is lost."
        case .failed(.keysUnavailable): "Unlock \(thisDevice) to open your library."
        case .failed(.other): "\(appName) couldn’t read your library just now. Nothing here was changed."
        case .unavailable, .retry: "Part of your library isn’t available from your home right now."
        case .denied: "\(appName) can’t use this library on \(thisDevice) any more. What is here stays on \(thisDevice)."
        default: nil
        }
    }

    // MARK: Settings: Library

    public enum Page {
        public static let row = "Library"
        public static let keys = "Keys"
        public static let devices = "Devices"
        public static let access = "Access"
        public static let letIn = "Let a Device In"
        public static let letAgentIn = "Give an App or Agent Access"
        public static let advanced = "Advanced"
        public static let home = "Home"
        public static let homes = "Homes"
        public static let waitingChanges = "Waiting Changes"
        public static let howItWorks = "How this works"
        public static let copyAddress = "Copy Library Address"
        public static let copied = "Copied"
        public static let leave = "Leave This Library"
        public static let useExisting = "Use a Library You Already Have"
        public static let useExistingLine = "Paste the library’s address. You can copy it from the library page on a device that has it, or with the colophon command."
        public static let addressField = "Library address"
        public static let passkeyAtHome = "Use Passkey at This Home"
        public static let homeOrAddress = "Home or library address"
        public static let homePasskeyLine = "Enter the home’s HTTPS address or the full library address to use your passkey."
        public static let homeOrAddressLine = "Enter the home’s HTTPS address to use a passkey. To ask another device for approval, paste the full library address."
        public static let join = "Ask to Join"
        public static let copyRequest = "Copy Request"
        // The ways back in, in this order: a passkey, what you bought or rent, another device, and the address last.
        public static let byPasskey = "With a Passkey"
        public static let byPasskeyLine = "Use your library’s passkey. If you run your own home, you can enter its address below."
        // No rented home is sold yet, so the words name only the purchase, and the screens show no setup-code field.
        public static let byPurchase = "From Your Purchase"
        public static let findLibrary = "Find My Library"
        /// While Find My Library asks; Cancel stays available.
        public static let findingLibrary = "Looking for the library your purchase pays for…"
        public static let byPurchaseLine = "Your purchase in this app finds the library it pays for. A device that has your library then lets this one in."
        /// Shown while Use a Library You Already Have looks for it (a passkey's library, or an address).
        public static let finding = "Looking for your library…"
        public static let asking = "Asking your library’s home…"
        public static let addressWrongShape = "A library address is a long code, a space, and its home (https://…)."
        public static let signInLeaveFirst = "This library is kept at a home, so it can’t be set aside here. To use another library with a passkey, leave this one first (Library > Leave This Library)."
        /// Instead of Copy Library Address while the library has no home.
        public static let noAddressYet = "To use this library on another device, add a passkey first. It keeps a locked copy at LUFF that your other devices can reach. Then choose Let a Device In."
        /// Who can let a device in: the notice after Allow from a device that can't, and the start of `letInOnlyOwners`.
        static let onlyKeysLetIn = "Only a device that can change your library’s keys, or one with its passkey, can let another device in."
        /// Never "make this device a key first" here: the Keys page offers that, and a device that is already a key of
        /// the library shown sees Let a Device In instead of this line.
        public static let letInOnlyOwners = onlyKeysLetIn
        public static let byDevice = "From Another Device"
        public static let byDeviceLine = "A device that has your library lets this one in."
        public static let byAddress = "By Its Address"
        // This device becomes a key of the library, from the computer that made it.
        public static let becomeKey = "Make This Device a Key"
        public static let becomeKeyLine = "On the computer that made your library, run colophon keys add with this request."
        public static let waitingForKey = "Waiting for this device to become a key. Keep this open, or come back to Keys later."
    }
    /// The Library row: where the library is kept, or what stops it syncing.
    public func rowStatus(_ status: LibrarySyncStatus, home: LibraryHome?) -> String {
        switch status {
        case .offline: return Self.notSyncing
        case .refused(.homeFull, _): return "Home full"
        case .refused(.accessEnded, _): return "Read-only at your home"
        case .updateNeeded: return updateToSync
        case .removed: return "Removed"
        case .refused, .notAccepted: return Self.notSyncing
        case .deviceOnly, .synced: break
        }
        // A library with a home is kept there, whoever holds its keys (a device let in to it isn't "this device only").
        guard let home else { return "On \(thisDevice) only" }
        return "Kept at \(home.name)"
    }

    /// One line under the Library page's header and over the content when something is wrong: when it last synced and
    /// what to do. Nil for a library on this device only.
    public func syncLine(_ status: LibrarySyncStatus, now: Date = Date()) -> String? {
        func since(_ last: Date?) -> String { last.map { "Not synced since \(Self.time($0, now: now)). " } ?? "" }
        switch status {
        case .deviceOnly: return nil
        case .synced(let at):
            guard let at else { return nil }
            return now.timeIntervalSince(at) < 60 ? "Synced just now" : "Synced \(Self.when(at, now: now))"
        case .offline(let last):
            return since(last) + "Changes stay on \(thisDevice) until your home answers; \(appName) tries again by itself."
        case .refused(let refusal, let last):
            return since(last) + refusalLine(refusal)
        case .notAccepted(let last):
            return since(last) + "Your home stopped accepting changes from \(thisDevice). They stay here. Open Settings > Library to check your keys and homes."
        case .updateNeeded(let last):
            return since(last) + updateLine
        case .removed(let last):
            return since(last) + "Your home says \(thisDevice) was removed from your library. What’s here can still be read, but new changes stay on \(thisDevice)."
        }
    }

    func refusalLine(_ refusal: LibraryRefusal) -> String {
        switch refusal {
        case .homeFull: "Your home is full, so new changes stay on \(thisDevice) only. Remove some \(items) or add a bigger home."
        case .notPaidFor: "Your library’s home isn’t paid for \(items) from \(appName), so they stay on \(thisDevice). Add access in \(appName) > Settings > Library."
        case .accessEnded: "Your home’s access ended, so your library can be read there but not changed. Renew it to sync again; changes stay on \(thisDevice) until then."
        case .other: "Your home didn’t accept \(thisDevice)’s latest changes. They stay on \(thisDevice)."
        }
    }

    private var updateToSync: String { "Update \(appName) to keep syncing" }
    private var updateLine: String { "This version of \(appName) can’t read your library’s latest changes. Yours stay on \(thisDevice) until you update \(appName)." }
    /// This app has been unable to read the library's newest changes since `since`.
    public func cannotFollow(since: Date) -> (title: String, message: String) {
        (updateToSync, updateLine)
    }

    // MARK: Devices that can't follow

    public enum LeavingBehind {
        public static var goAhead: String { "Go Ahead" }
        public static var cancel: String { "Cancel" }
    }
    /// Asked before a change some devices couldn't follow the library after, or wouldn't show.
    public func leavingBehind(_ change: LibraryLeavingBehind) -> (title: String, message: String) { leavingBehind(change, now: Date()) }
    func leavingBehind(_ change: LibraryLeavingBehind, now: Date) -> (title: String, message: String) {
        // Homes are named alone, for a change that only takes access away: no device holds such a change up.
        let homes = change.who.filter(\.isHome).map { "“\($0.name)”" }
        if !homes.isEmpty {
            let (it, takes, isUpdated) = homes.count == 1 ? ("it", "has an older version and won’t take", "it is")
                : ("they", "have an older version and won’t take", "they are")
            return ("Go ahead without \(Self.andList(homes))?",
                    "\(Self.andList(homes)) \(takes) this change, or any change after it, until \(isUpdated) updated. "
                        + "Until then \(it) may still answer whoever this takes access from. To wait, cancel and update the home first.")
        }
        // A device that really stops is what the question is about; one that only misses these changes comes after it.
        let stop = change.who.filter { !$0.stillFollows }, miss = change.who.filter(\.stillFollows)
        func title(_ who: [LibraryLeftBehind], _ what: String) -> String {
            let names = Set(who.map(\.name))
            return names.count == 1 ? "“\(who[0].name)” \(what)" : "\(names.count) devices \(what)"
        }
        // A long list hides the question: the first few, then how many more.
        func list(_ who: [LibraryLeftBehind]) -> String {
            let shown = who.prefix(4).map { Self.leftBehind($0, now: now) }
            let more = who.count - shown.count
            return Self.andList(shown + (more > 0 ? ["\(more) more"] : []))
        }
        var message: [String] = []
        if !stop.isEmpty {
            message.append("\(list(stop)) couldn’t read anything new in your library after this change until the app there is updated. What is already there stays.")
        }
        if !miss.isEmpty { message.append("\(list(miss)) won’t show these changes until the app there is updated. Other changes still arrive.") }
        message.append(stop.isEmpty ? "To wait, cancel, update the app there, then try again."
            : "To keep everyone, cancel, update the app there, then try again.")
        return (stop.isEmpty ? title(miss, "won’t show these changes") : title(stop, "would stop getting changes"), message.joined(separator: " "))
    }
    private static func leftBehind(_ one: LibraryLeftBehind, now: Date) -> String {
        // The build number says nothing to a person.
        let version = one.version.flatMap { $0.split(separator: " ").first }.map { " \($0)" } ?? ""
        let name = one.app.map { "\($0)\(version) on “\(one.name)”" } ?? "“\(one.name)”"
        return name + (one.lastSeen.map { " (last seen \(day($0, now: now)))" } ?? "")
    }

    /// Under a device, app or agent that stopped following the library. Nil when nothing is wrong: one that just hasn't been
    /// here for a while only has its last day shown.
    public func followingLine(_ following: LibraryFollowing?, app: String?) -> String? { followingLine(following, app: app, now: Date()) }
    func followingLine(_ following: LibraryFollowing?, app: String?, now: Date) -> String? {
        func missing(_ since: Date?) -> String {
            since.map { "It hasn’t had your library’s changes since \(Self.day($0, now: now))." } ?? "It isn’t getting your library’s changes."
        }
        switch following {
        case .needsUpdate(let since): return missing(since) + " Update \(app ?? "the app") there."
        case .stopped(let since): return missing(since) + " Open \(app ?? "the app") there, and update it if that doesn’t help."
        case .current, .away, nil: return nil
        }
    }

    /// This app can't use its own part of the library, though this device is still in it.
    public func ownAccessEnded(_ ended: LibraryOwnAccessEnded) -> (title: String, message: String, action: String?) {
        ownAccessEnded(ended, now: Date())
    }
    func ownAccessEnded(_ ended: LibraryOwnAccessEnded, now: Date) -> (title: String, message: String, action: String?) {
        let when = ended.since.map { " \(Self.onDay($0, now: now))" } ?? ""
        let title = "\(appName)’s access \(ended.removed ? "was removed" : "ended or was removed")\(when)"
        let kept = "\(appName) can’t use its part of your library now. What is already on \(thisDevice) stays here. "
        if ended.canGiveBack { return (title, kept + "You can give the access back from \(thisDevice).", "Give Access Back") }
        // A device that was removed can't learn that it was, so nothing here promises that giving it back works.
        return (title, kept + "On a device that holds a key to your library, open Library to see whether \(appName) can have access again.", nil)
    }

    public func pageLine(protection: LibraryProtection) -> String {
        switch protection {
        case .thisDeviceOnly: nudgeLine
        case .passkey: "Any device with one of your keys can open it."
        case .securityKeysOnly: "Only your security keys can change its keys."
        case .keyHeldElsewhere: "Another device or a computer holds the key that changes this library’s keys. To change keys from here, choose Make This Device a Key."
        }
    }

    public static let keysFooter = "Any one of these opens your library. More keys means losing one is not a problem."
    public static let addKey = "Add a Key"
    public static let anotherPasskey = "Passkey"
    public static let securityKey = "Security Key"
    public static let lastKey = "This is your only key. Add another first."
    public static let removeKey = "Remove Key"
    public static let replaceKey = "Replace Key"
    public static let finishAdding = "Finish Adding"
    public static let waitingFooter = "A new key waits your library’s waiting period before it takes effect, so a lost or stolen key can’t add keys unseen."
    public static let keyRequestFailed = "This device’s request couldn’t be made. Try again."
    public func removeKeyConfirmation(_ name: String) -> (title: String, message: String) {
        ("Remove “\(name)”?", "It will no longer open your library.")
    }
    public enum SecurityKeyName {
        public static let title = "Name your security key"
        public static let line = "A name you would say out loud, so you know which one it is."
        public static let field = "Name"
        public static let suggestion = "Security Key"
        public static let primary = "Continue"
        public static let working = "Insert or tap your security key"
    }

    public func keyLine(_ key: LibraryKey, now: Date = Date()) -> String {
        if key.isWaiting {
            guard let until = key.waitingUntil else { return "Waiting to become a key" }
            return until <= now ? "Ready to finish adding" : "Waiting: becomes a key \(Self.when(until, now: now))"
        }
        var parts: [String] = []
        let finish = key.isRemovedWithMore ? "being removed with other changes: finish them in \(Page.waitingChanges)" : "being removed: remove it again to finish"
        if key.isBeingRemoved { parts.append(key.removingAt.map { $0 <= now ? finish : "being removed: gone \(Self.when($0, now: now))" } ?? "being removed") }
        else if key.isOfRemovedDevice { parts.append("its device was removed") }
        else if key.mayBeOfRemovedDevice { parts.append(key.removedDeviceMayBeBack ? "may be a removed device’s, or another’s that is in your library" : "may be a removed device’s") }
        if let made = key.made { parts.append("made \(Self.day(made, now: now))") }
        if let used = key.lastUsed { parts.append("used \(Self.day(used, now: now))") }
        return Self.sentenceCase(parts.joined(separator: " · "))
    }
    public func deviceLine(_ device: LibraryDevice, now: Date = Date()) -> String {
        var parts: [String] = []
        if device.isThisDevice { parts.append(capitalThisDevice) }
        if let added = device.added { parts.append("added \(Self.day(added, now: now))") }
        if !device.isThisDevice, let seen = device.lastSeen { parts.append("seen \(Self.day(seen, now: now))") }
        if device.keyID != nil { parts.append("a key of your library") }
        if device.mayHoldKey { parts.append("may hold a key of your library") }
        if let services = device.services {
            parts += services.map { "signs for \(Self.service($0))" }
        } else {
            parts.append("may sign for services \(thisDevice) can’t list")
        }
        if let ends = device.ends { parts.append(ends > now ? "works until \(Self.day(ends, now: now))" : "stopped \(Self.day(ends, now: now))") }
        return Self.sentenceCase(parts.joined(separator: " · "))
    }
    public static let removeDevice = "Remove"
    /// Before the person's yes, not after it: their passkey's prompt can't say it.
    private func makesKey(_ it: Bool) -> String {
        it ? "To do this, \(thisDevice) becomes a key of your library, and stays one. It can then let devices in and change your library’s keys without your passkey. " : ""
    }
    /// Says what becomes of the device's key of the library too, and when this device becomes one.
    /// `unsent`: `LibraryFlow.unsent`, from which it says what waits on this device's key.
    public func removeDeviceConfirmation(_ device: LibraryDevice, unsent: LibraryUnsent?) -> (title: String, message: String) {
        let first = unsent?.waiting.first { $0.id == device.id }.map { waiting in
            "\(waiting.count == 1 ? "1 change" : "\(waiting.count) changes") written with its key \(waiting.count == 1 ? "is" : "are") on \(thisDevice), which sends what it can first. "
                + "If “\(device.name)” is still in use, it sends its own: don’t remove it. "
        } ?? ""
        let its = device.keyID == nil ? "" : " It is also a key of your library: its key is removed too, so it can’t change your library’s keys."
        let key = its + (!device.mayHoldKey ? "" : device.offeredKey != nil ? " It may also hold the key “\(device.offeredKey?.name ?? device.name)” of your library, which stays unless you choose to remove it too."
            : device.keyID != nil ? " It may also hold an older key of your library, which stays. Look in Keys afterwards, and remove it there if it is this device’s."
            : " It may also hold the key named “\(device.mayHoldKeyName ?? device.name)” in Keys, which stays. If that key is this device’s, remove it there too, or the device can still change your library.")
        return ("Remove “\(device.name)”?",
                first + makesKey(device.makesThisDeviceAKey) + "Once removal syncs, it can’t receive updates or change your library.\(key) Files it already downloaded stay on it.")
    }

    /// The choice to show beside `removeDeviceConfirmation`, off until the person turns it on. Nil when there is none.
    public func alsoRemoveKey(_ device: LibraryDevice, now: Date = Date()) -> String? {
        device.offeredKey.map { key in "Also remove the key “\(key.name)”" + (key.lastUsed.map { ", last used \(Self.day($0, now: now))" } ?? "") }
    }

    private static func suggestionLine(_ namespaces: [String]) -> String {
        "It can suggest changes to " + parts(namespaces) + ". Those changes need your approval."
    }

    public func accessLines(_ access: LibraryAccess, now: Date = Date()) -> [String] {
        var lines: [String] = []
        if !access.reads.isEmpty { lines.append("Reads " + Self.parts(access.reads)) }
        if !access.changes.isEmpty { lines.append("Changes " + Self.parts(access.changes)) }
        if !access.suggests.isEmpty { lines.append(Self.suggestionLine(access.suggests)) }
        if let services = access.services {
            lines += services.map { "Signs for \(Self.service($0))" }
        } else {
            lines.append("May sign for services \(thisDevice) can’t list")
        }
        if lines.isEmpty { lines.append("Nothing in your library") }
        if let seen = access.lastSeen { lines.append("Last seen \(Self.day(seen, now: now))") }
        if let ends = access.ends { lines.append(ends > now ? "Access ends \(Self.day(ends, now: now))" : "Access ended \(Self.day(ends, now: now))") }
        return lines
    }
    /// The follow-along switch, on Apps & agents.
    public enum FollowAlong {
        public static let title = "Let Agents Follow Along"
        public static func footer(device: String) -> String {
            "Agents you’ve let in know what you play or open in your apps on this \(device) as it happens. Each one still sees only the parts of your library it can read. Nothing about it is kept in your library."
        }
    }
    public static let noAccess = "No other apps or agents can use your library."
    public enum Suggestions {
        public static let title = "Waiting for you"
        public static let incomplete = "This device couldn’t check every suggestion. If trying again doesn’t help, reopen the library."
        public static let localCopy = "This device may be missing changes from other devices."
        public static let footer = "Apps and agents that can only suggest changes leave them here. Nothing changes until you accept."
        public static let accept = "Accept"
        public static let decline = "Don’t Accept"
        public static func from(_ name: String, part: String) -> String { "From \(name), in \(part)" }
        /// A suggester the library has no name for.
        public static let unknownSuggester = "an app or agent you let in"
        /// A chat app that asked through a device or agent. Its name is only what it says.
        public static func chatApp(_ name: String, through suggester: String) -> String {
            "a chat app that calls itself “\(name)”, through \(suggester)"
        }
        /// An app the library doesn't have yet. Its name and publisher are only what it says.
        public static func claimed(_ app: LibraryApp) -> String {
            "an app that calls itself " + quoted(app)
        }
        static func quoted(_ app: LibraryApp) -> String {
            "“\(accountShownName(name: app.name))”" + (app.publisher.isEmpty ? "" : " by “\(accountShownName(name: app.publisher))”")
        }
        /// An app the library has: "Reader by Example".
        static func known(_ app: LibraryApp) -> String {
            accountShownName(name: app.name) + (app.publisher.isEmpty ? "" : " by " + accountShownName(name: app.publisher))
        }
        /// A row that can't be accepted, with why.
        public static let cannotAccept = "You can decline this suggestion. It can’t be accepted here."
        public static func kind(_ kind: String) -> String {
            switch kind {
            case "capture": "A saved item"
            case "default": "Which app opens this kind of item"
            case "app": "An app to open items with"
            case "colophon.suggest": "Several changes at once"
            default: "A change"
            }
        }
    }
    public static let removeAccess = "Remove"
    /// Edit Access: give a device, app or agent more of the library, or a new end.
    public enum EditAccess {
        public static let button = "Edit Access"
        public static let giveAgain = "Give Access Again"
        public static let title = "Access"
        public static let reads = "Reads"
        public static let suggests = "Suggests changes"
        public static let changes = "Changes"
        public static let endTitle = "Ends"
        public static let endNever = "Until you remove it"
        public static let endMonth = "In 30 days"
        public static let endYear = "In a year"
        public static let save = "Save"
        public static let footer = "You can give more here. To give less, remove it and let it in again with less."
        public static let none = "Nothing yet"
        /// The end it has now, kept: "Until 12 January 2027".
        public static func until(_ date: Date) -> String {
            "Until \(date.formatted(.dateTime.day().month(.wide).year()))"
        }
    }

    // MARK: Changes that wait

    /// Asked before a waiting change is finished (`finishConfirmation`).
    public enum FinishChange {
        public static let title = "Finish this change?"
        public static let staysWaiting = "If finishing it would take back what someone wrote while it waited, it stays waiting instead."
        public static let button = "Finish This Change"
    }
    /// A waiting change, whole: everything it does, whose it is, and when it can take effect.
    public func waitingChange(_ change: LibraryWaitingChange, now: Date = Date()) -> (title: String, lines: [String]) {
        var lines = effects(change.does)
        lines.append(change.madeBy.isThisDevice ? "You made this change on \(thisDevice)." : "Made by \(Self.party(change.madeBy, or: NoticeWords.unnamedKey, thisDevice: thisDevice)).")
        if !change.isRecorded {
            lines.append("Your library’s home hasn’t recorded it yet, and its wait counts from then. It can take effect \(Self.when(change.due, now: now)) at the earliest.")
        } else {
            lines.append(change.due <= now ? "Its wait is over." : "It can take effect \(Self.when(change.due, now: now)).")
        }
        if change.finish == .elsewhere { lines.append("Finish it on another device that can change your library’s keys.") }
        let title = !change.does.addsKeys.isEmpty ? NoticeWords.keyBeingAdded
            : !change.does.removesKeys.isEmpty ? NoticeWords.keyBeingRemoved
            : NoticeWords.libraryChangeWaiting
        return (title, lines)
    }
    /// All the change does again, before it is finished.
    public func finishConfirmation(_ change: LibraryWaitingChange) -> (title: String, lines: [String], button: String) {
        (FinishChange.title, effects(change.does) + [FinishChange.staysWaiting], FinishChange.button)
    }
    /// Everything a waiting change does, a sentence each. What can't be told from here is said, never left out.
    public func effects(_ does: LibraryWaitingChange.Effects) -> [String] { Self.effects(does, thisDevice: thisDevice) }
    static func effects(_ does: LibraryWaitingChange.Effects, thisDevice: String) -> [String] {
        let someone = "a device, app or agent without a name"
        func names(_ parties: [LibraryWaitingChange.Party], or unnamed: String) -> String {
            andList(parties.map { party($0, or: unnamed, thisDevice: thisDevice) })
        }
        var lines: [String] = []
        if does.isRecovery { lines.append("Is a recovery, which can replace the keys that change your library.") }
        for new in does.addsKeys {
            let key = party(new.key, or: NoticeWords.unnamedKey, thisDevice: thisDevice)
            if new.changesRules { lines.append("Adds \(key) as a key that can change your library’s keys and rules."); continue }
            lines.append("Adds \(key) as a key.")
            lines.append("\(sentenceCase(key)) can only let others in\(new.hasLimits ? ", within limits" : "").")
        }
        if !does.removesKeys.isEmpty { lines.append("Removes \(names(does.removesKeys, or: NoticeWords.unnamedKey)) as a key.") }
        if !does.letsIn.isEmpty { lines.append("Lets in \(names(does.letsIn, or: someone)).") }
        if !does.putsOut.isEmpty { lines.append("Ends access for \(names(does.putsOut, or: someone)).") }
        else if does.takesWriting { lines.append("Someone can change less of your library than now. Who can’t be shown here.") }
        if !does.givesMore.isEmpty { lines.append("Gives more access to \(names(does.givesMore, or: someone)).") }
        if does.changesHomes { lines.append("Changes the homes that keep your library.") }
        if !does.newHomes.isEmpty { lines.append("Adds a home at \(andList(does.newHomes)).") }
        lines += does.rules.map { "Changes a rule: \($0)." }
        if does.mayDoMore {
            lines.append("It may change other rules of your library too, such as who may read or change each part and how long changes wait. That can’t be shown here.")
        }
        return lines
    }
    private static func party(_ party: LibraryWaitingChange.Party, or unnamed: String, thisDevice: String) -> String {
        if party.isThisDevice { return thisDevice }
        guard let name = party.name else { return unnamed }
        // The date without "today": the sentence reads the same whenever it is read.
        return "“\(name)”" + (party.made.map { " (made \($0.formatted(.dateTime.day().month().year())))" } ?? "")
    }

    /// Asked before a key on this device stops a change that is waiting to take effect.
    public enum StopChange {
        public static let title = "Stop this change?"
        /// `bringIn`: `LibraryFlow.stopsBringIn`, or `SessionNotices.stopsBringIn`.
        public static func message(bringIn: Bool) -> String {
            "It won’t take effect, and neither will any other change that is waiting. If you didn’t make it, check your keys and devices afterwards."
                + (bringIn ? " " + stopsBringIn : "")
        }
        static let stopsBringIn = "It also stops the permission you asked for here to bring your items in: you would have to ask again."
        public static let button = "Stop This Change"
    }
    /// Offered once something else waited than the person read (`LibraryNotice.Kind.waitingChanged`), and asked before it.
    public enum StopAllChanges {
        public static let title = "Stop everything that is waiting?"
        /// `bringIn`: as for `StopChange.message(bringIn:)`.
        public static func message(bringIn: Bool) -> String {
            "Nothing that is waiting will take effect, whether you read it or not. What you or your other devices are waiting for stops too, and has to be made again."
                + (bringIn ? " " + StopChange.stopsBringIn : "")
        }
        public static let button = "Stop Everything Waiting"
    }

    /// Asked before a device that was removed starts a new, empty library.
    public func startNewConfirmation() -> (title: String, message: String, button: String) {
        ("Start a new library on this \(device)?",
         "It starts empty. To use your library here again later, open it with your passkey or ask to rejoin from a device that has it.",
         "Start a New Library")
    }
    public func accessHeader(_ name: String) -> String { "What “\(name)” can use" }
    /// Says when this device becomes a key of the library too.
    public func removeAccessConfirmation(_ access: LibraryAccess) -> (title: String, message: String) {
        ("Remove access for “\(access.name)”?", makesKey(access.makesThisDeviceAKey) + "Once removal syncs, it can’t get new records or change your library.\(access.mayHoldKey ? " It may also hold the key named “\(access.mayHoldKeyName ?? access.name)” in Keys, which stays. If that key is its own, remove it there too, or it can still change your library." : "") It keeps what it already read.")
    }

    // MARK: Let a device in

    public enum LetIn {
        public static let title = "Let a Device In"
        public static let agentTitle = "Give an App or Agent Access"
        public static let agentScanLine = "Point this camera at the code the app or agent shows, or paste its line."
        public static let endTitle = "Access"
        public static let endDay = "For a day"
        public static let endMonth = "For 30 days"
        public static let endNever = "Until you remove it"
        public static let endAsked = "Until the time it asked for"
        public static let scanLine = "Point this camera at the code on the other device."
        public static let pasteLine = "Copy the code or a picture of it on the other device, then paste it here."
        public static let paste = "Paste Code"
        public static let notForThisLibrary = "Couldn’t read that code as a request for your library. Try again, or copy it on the other device and paste it here."
        public static let otherLibrary = "That code asks to join a different library."
        public static let ownRequest = "That’s this device’s own code. Scan it from the other device."
        public static let keyRequest = "That’s a request to become a key. Run colophon keys add with it on the computer that made your library."
        public static let working = "Letting it in…"
        public static let nothingToPaste = "There is no code to paste yet."
        public static let cameraUnavailable = "Camera unavailable"
        public static let cameraLine = "Letting a device in needs this device’s camera. You can paste the code instead."
        public static let agentCameraLine = "This device has no camera to read the code. Paste the line the app or agent printed instead."
        public static let allow = "Allow"
        public static let refuse = "Don’t Allow"
        public static let cancel = "Cancel"
        /// Devices waiting at the library's home.
        public static let waitingTitle = "Asking to join"
        public static let enterCode = "Enter a Code"
        public static let codePrompt = "K7Q4-MP2X"
        public static let codeLine = "If the other device shows a short code, type it here."
        public static let codeButton = "Continue"
        public static let scanOrPaste = "Scan or Paste a Code"
        public static let cannotAnswer = "Only a device that can change your library’s keys can let a device in. You can see who is asking here."
    }
    /// A row in Let a Device In and the Library page's notice: who asks, what for, when it asked and when it ends.
    public func joinRequest(_ request: LibraryJoinRequest, now: Date = Date()) -> (title: String, lines: [String]) {
        var lines: [String] = []
        if !request.reads.isEmpty { lines.append("Asks to read \(Self.parts(request.reads)).") }
        if !request.changes.isEmpty { lines.append("Asks to change \(Self.parts(request.changes)).") }
        if !request.suggests.isEmpty { lines.append(Self.suggestionLine(request.suggests)) }
        lines += request.services.map { "Asks to sign for \(Self.service($0))." }
        if request.asksForMore { lines.append("Asks for more than can be given here.") }
        if lines.isEmpty { lines.append("It asks for nothing in your library.") }
        lines.append("Asked \(Self.when(request.asked, now: now)). The request ends \(Self.when(request.ends, now: now)).")
        return ("“\(request.name)”", lines)
    }
    /// The Library page's notice while devices wait.
    public func joinRequestsNotice(_ requests: [LibraryJoinRequest]) -> String {
        requests.count == 1 ? "“\(requests[0].name)” is asking to join your library." : "\(requests.count) devices are asking to join your library."
    }
    public static let joinRequestsShow = "Show"
    /// While Let a Device In waits for the device that showed a code to send its request.
    public func awaitingCode(from name: String) -> String { "Waiting for “\(name)” to send its request…" }
    public func letIn(_ asking: DeviceAsking, now: Date = Date()) -> (title: String, lines: [String]) {
        var lines: [String] = []
        // Before anything the request itself says. Neither this line nor the title holds its name.
        if asking.comparesCheck, let check = asking.check {
            lines.append("The device that is asking must show \(check). Look at it there, and let it in only if it shows the same.")
            if asking.kind != .device {
                lines.append(asking.kind == .agent ? "If it shows nothing to compare, update the colophon command where it runs, then ask again."
                                                   : "If it shows nothing to compare, update it, then ask again.")
            }
        } else if let check = asking.check {
            lines.append("If the other device asks, both devices show \(check).")
        }
        switch asking.kind {
        case .device: lines.append("It calls itself “\(asking.name)”.")
        case .app: lines.append("An app that calls itself “\(asking.name)”.")
        case .agent: lines.append("An agent that calls itself “\(asking.name)”. It acts for you, wherever it runs.")
        }
        if !asking.reads.isEmpty { lines.append("It will read \(Self.parts(asking.reads)).") }
        if !asking.changes.isEmpty { lines.append("It will change \(Self.parts(asking.changes)).") }
        if !asking.suggests.isEmpty { lines.append(Self.suggestionLine(asking.suggests)) }
        for scope in asking.operations {
            let part = scope.namespace
            if scope.usual.isEmpty && scope.extra.isEmpty {
                lines.append(scope.suggests
                    ? "No operation limit for suggestions in \(part). Each suggestion still needs approval."
                    : "No operation limit for changes to \(part). This includes operations outside the usual permissions.")
            }
            if !scope.usual.isEmpty {
                let action = scope.suggests ? "Suggested operations" : "Direct changes"
                lines.append("\(action) for \(part) — \(Self.andList(scope.usual)).")
            }
            if !scope.extra.isEmpty {
                let level = scope.suggests ? "suggestion" : "write"
                lines.append("Outside the usual \(level) permissions for \(part) — \(Self.andList(scope.extra)).")
            }
        }
        if let writes = asking.writes { lines.append("It can make at most \(writes) \(writes == 1 ? "change" : "changes") in all.") }
        if asking.hasConditions { lines.append("Its request sets conditions on its own access. They can only limit it.") }
        lines += asking.allowedServices.map { "It can sign for \(Self.service($0))." }
        lines += asking.servicesLeftOut.map { "It asks to sign for \(Self.service($0)). It won’t get that." }
        if asking.asksForMore {
            lines.append("It asks for more than can be given here, such as letting sessions it starts sign for it. It won’t get that.")
        }
        if asking.reads.isEmpty && asking.changes.isEmpty && asking.suggests.isEmpty && asking.services.isEmpty && !asking.asksForMore {
            lines.append("It asks for nothing in your library.")
        }
        if let ends = asking.ends { lines.append("Its access ends \(Self.day(ends, now: now)).") }
        return ("Let this device in?", lines)
    }
    private static func service(_ terms: ServiceTerms) -> String {
        "\(terms.audience) — \(terms.purposes == ["*"] ? "all purposes" : andList(terms.purposes))"
    }
    /// Shown with `letIn(_:now:)` before the person allows it: a warning when the asking app is too old for the library, one
    /// calm line when it didn't say, and nil when there is nothing to say.
    public func appAge(_ asking: DeviceAsking) -> String? {
        appAge(asking.appAge, app: asking.kind == .device ? "the app on “\(asking.name)”" : "“\(asking.name)”")
    }
    /// The same for a device that waits at the library's home.
    public func appAge(_ request: LibraryJoinRequest) -> String? { appAge(request.appAge, app: "the app on “\(request.name)”") }
    private func appAge(_ age: LibraryAppAge, app: String) -> String? {
        switch age {
        case .fine: nil
        case .tooOld: "\(app.prefix(1).uppercased() + app.dropFirst()) is too old for your library. It won’t open your library until it’s updated."
        case .unknown: "Make sure \(app) is up to date. An older version can’t open your library."
        }
    }
    public func letInDone(_ name: String) -> String { "\(name) can now open your library." }
    /// The same, also for a request without records: it can't open the library, only sign for services.
    public func letInDone(_ asking: DeviceAsking) -> String {
        asking.reads.isEmpty ? "\(asking.name) can now sign for the services you allowed." : letInDone(asking.name)
    }
    public func letInProblem(_ problem: LetInProblem, now: Date = Date()) -> String {
        switch problem {
        case .notARequest: LetIn.notForThisLibrary
        case .otherLibrary: LetIn.otherLibrary
        case .thisDevice: LetIn.ownRequest
        case .keyRequest: LetIn.keyRequest
        case .ended(let at): "That request ended \(Self.when(at, now: now)). On the other device, choose Ask Again for a new code."
        case .codeNotFound: "No device is showing that code now. Check it on the other device, or show a new one there: codes last 10 minutes."
        case .comparingAnother: "Another request is being checked on this device. Finish that one first, or try again in 10 minutes."
        case .notPlain: "That request holds characters that can’t be shown safely, so it can’t be let in. Give the other device a plain name, then ask again."
        case .tooManyTries: "Too many requests were read here and not confirmed. Try again in an hour."
        case .cannotReachHome: "Couldn’t reach your library’s home to look up that code. Check that you’re online, then try again."
        }
    }

    // MARK: Advanced: home

    public static let homeLine = "Where your library is kept."
    public var homeNone: String { "None yet. Your library is on \(thisDevice) only, until you add a passkey." }
    public static let homesLine = "Each home keeps a full copy of your library, locked so only your devices can read it. If one stops working, your devices sync through another."
    public static let homeMain = "Main home"
    public static let homeUnreachable = "Not reached on the last sync"
    /// A home that wasn't reached, with when the library last synced (nil: not this session).
    public static func homeUnreachable(lastSynced: Date?, now: Date = Date()) -> String {
        guard let lastSynced else { return homeUnreachable }
        return "Not reached since " + time(lastSynced, now: now)
    }
    public static let homeTryNow = "Try Now"
    /// A home on an older Colophon that can't take the latest key change. A LUFF home is updated by LUFF.
    public static func homeNeedsUpdate(_ home: LibraryHome) -> String {
        let who = home.isDefault ? "\(home.name) is updating it." : "Update the home at \(home.address.host() ?? home.name)."
        return "Needs an update to take your latest key change. Nothing was lost, and your devices still sync through it. " + who
    }
    public static let homeAdd = "Add a Home"
    public static let homeAddTitle = "Add a Home"
    public static let homeAddAddress = "Address"
    public static let homeAddAddressPrompt = "https://home.example.org"
    public static let homeAddCode = "Setup code"
    public static let homeAddCodePrompt = "If your home printed one"
    public static let homeAddLine = "A home you run. It keeps a copy it cannot read, and learns when your devices sync."
    public static let homeAddButton = "Add Home"
    public static let homeAddChecking = "Checking the home…"
    public static let homeMakeMain = "Make Main Home"
    public static let homeRemove = "Remove"
    public static func homeRemoveConfirmation(_ name: String) -> (title: String, message: String, button: String) {
        ("Remove \(name)?", "Your library stays on your devices and your other homes. \(name) no longer receives changes.", "Remove Home")
    }

    // MARK: How this works

    public var howItWorks: [(title: String, line: String)] {
        [("One library for every app.", "Open another LUFF app and your things are there."),
         ("It’s yours.", "It starts on \(thisDevice) and stays there until you add a passkey. After that a locked copy is kept at LUFF, or wherever you choose."),
         ("Keys open it.", "\(capitalThisDevice) is a key. A passkey is a key that travels with you. With more than one, losing one is not a problem."),
         ("Others can ask.", "Apps from other makers can ask to use part of your library. You see exactly what, and you can remove them at any time.")]
    }
    public static let howItWorksFooter = "The way this works is open, so anyone can build apps for your library."

    // MARK: Dates

    static func sentenceCase(_ text: String) -> String { text.prefix(1).uppercased() + text.dropFirst() }

    static func day(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        if calendar.isDate(date, inSameDayAs: now) { return "today" }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(date, inSameDayAs: yesterday) { return "yesterday" }
        if calendar.isDate(date, equalTo: now, toGranularity: .year) { return date.formatted(.dateTime.day().month()) }
        return date.formatted(.dateTime.day().month().year())
    }
    /// "today", "yesterday" or "on 12 Dec": a day that follows a verb ("Not let in today", "ended on 12 Dec").
    static func onDay(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let text = day(date, now: now, calendar: calendar)
        return text == "today" || text == "yesterday" ? text : "on " + text
    }
    /// "09:14" today, "12 Dec, 09:14" on another day.
    static func time(_ date: Date, now: Date) -> String {
        if Calendar.current.isDate(date, inSameDayAs: now) { return date.formatted(date: .omitted, time: .shortened) }
        return date.formatted(.dateTime.day().month().hour().minute())
    }
    static func when(_ date: Date, now: Date) -> String {
        if Calendar.current.isDate(date, inSameDayAs: now) { return "at " + date.formatted(date: .omitted, time: .shortened) }
        return "on " + date.formatted(.dateTime.day().month().hour().minute())
    }
}

import Foundation

// The contract between the library flow (what the SDK finds on a device and does about it) and
// the app screens that show it. The SDK decides the state; the app renders it.
// A person is never shown an SDK error: every state names what they can do next, and an action
// that could not finish leaves a `LibraryNotice`, a sentence with at most one next step.
//
// Words a person sees: library, key, passkey, security key, this iPhone, device, home, access.
// Words they never see: account, member, controller, grant, namespace, invite, pair.

/// What an app shows about the person's library right now.
public enum LibraryState: Sendable, Equatable {
    /// Reading what is on the device. Shown as the app's own launch, never as a spinner with text.
    case starting
    /// The library is open; `LibraryFlow.session` is set. `arrival` says how the person got here,
    /// once: the screens use it for the one sheet or line that moment earns, then call
    /// `acknowledgeArrival()`.
    case open(LibraryArrival)
    /// A system passkey sheet is up, or the exchange after it is running.
    case signingIn
    /// This app holds records of a library, but the device has no key for it (a phone restored
    /// from a backup, or an update from an older build).
    case foundRecords(FoundLibrary)
    /// The device is in one library and this app's records belong to another.
    case otherLibrary(OtherLibrary)
    /// This device asked to be let in and waits for a device that already has the library.
    case waiting(WaitingForDevice)
    /// The home says this device was removed from the library.
    case removed(RemovedDevice)
    /// The home did not answer and there is nothing on the device to open.
    case unreachable
    /// The library can't be opened for a reason that waiting for the network won't fix. Each problem has its own words
    /// and ways on (`LibraryFlowScreen`).
    case cannotOpen(LibraryProblem)
}

/// Why a library that is not offline still can't open.
public enum LibraryProblem: Sendable, Equatable {
    /// The library was changed by a newer version of a LUFF app. Nothing is lost; this app needs an update.
    case updateRequired
    /// This device's keys can't be used right now (a locked device, or keys not restored yet).
    case keysUnavailable
    /// This device is out of space.
    case deviceFull
    /// The library's home answered that it no longer keeps this library.
    case homeGone
    /// The home shows less of the library than this device knows it had, so nothing opens. The app tries again by itself.
    case homeShowsLess
    /// This device's copy of the library doesn't check out any more, so nothing opens it. `homeHasIt`: its home has the
    /// library, and `LibraryFlow.getFreshCopy()` gets it from there; the damaged copy is kept aside. Otherwise leaving is the
    /// way on, and the library can't be opened here again without another device that has it.
    case copyDamaged(homeHasIt: Bool)
    /// A test library whose end date has passed (nil: the date isn't known). It no longer syncs.
    case testLibraryEnded(Date?)
    /// What the person decided about this device's two libraries is in a library that can't be read here. Nothing is
    /// decided for them: they can try again, or open the other library as it is.
    case choiceUnread(UnreadChoice)
    /// Anything else. Nothing on the device was changed.
    case other

    /// Whether leaving (records kept aside, a fresh library made) is offered: never for a problem that fixes itself.
    public var canLeave: Bool {
        switch self {
        case .homeGone, .testLibraryEnded, .other, .copyDamaged(homeHasIt: false): true
        // Leaving would set aside one library's records and forget the other.
        case .updateRequired, .keysUnavailable, .deviceFull, .choiceUnread, .homeShowsLess: false
        // The home has it: leaving would only cost the person the way back.
        case .copyDamaged(homeHasIt: true): false
        }
    }
}

/// The library whose copy on this device couldn't be read when a launch looked for the person's decision, and the one
/// that can be opened without it.
public struct UnreadChoice: Sendable, Equatable {
    public var pair: LibraryPair
    public var unread: LibrarySide
    public var unreadName: String
    public var otherName: String
    /// The copy was written by a newer version: updating the app reads it.
    public var needsUpdate: Bool
    /// The decision was read, and it names the library that can't be opened. False: the decision itself is what's missing.
    public var choiceKnown: Bool
}

/// How the open library's sync stands, for the Library row, the page header and the status line over the content.
public enum LibrarySyncStatus: Sendable, Equatable {
    /// No home: the library lives on this device only.
    case deviceOnly
    /// The last exchange finished (`at` nil: not yet this launch).
    case synced(at: Date?)
    /// The home did not answer. Changes stay on this device until it does; the app tries again by itself.
    case offline(lastSynced: Date?)
    /// The home answered and refused this device's changes, for a reason waiting won't fix.
    case refused(LibraryRefusal, lastSynced: Date?)
    /// The home stopped accepting this device's calls, or the exchange could not finish.
    case notAccepted(lastSynced: Date?)
    /// The library has a change this version of the app can't read. Changes stay on this device until the app is updated.
    case updateNeeded(lastSynced: Date?)
    /// The home says this device was removed from the library. What it holds stays readable; nothing new comes or goes.
    case removed(lastSynced: Date?)
}

/// Why a home refused this device's changes, as a person can act on it.
public enum LibraryRefusal: Sendable, Equatable {
    /// The library's place at the home is full.
    case homeFull
    /// The home's access doesn't cover what this app keeps.
    case notPaidFor
    /// The access that paid for the home ended: the library can be read there but not changed.
    case accessEnded
    /// Another refusal.
    case other

    /// The refusal a home's `refused:<reason>` result names, by the core's table (`LibraryReason.HomeRefusal(code:)`).
    public init(code: String) {
        switch LibraryReason.HomeRefusal(code: code) {
        case .full: self = .homeFull
        case .needsAccess: self = .notPaidFor
        case .accessEnded: self = .accessEnded
        case .unnamed, nil: self = .other
        }
    }
}

/// The kept library named by the open library's verified authority history.
public struct LibrarySuccessor: Decodable, Equatable, Sendable {
    public let into: String
    public let address: String
    public let at: String
    public let label: String?

    /// When the library was combined, read from `at` with or without fractional seconds (the core writes both).
    public var combinedAt: Date? {
        let iso = Date.ISO8601FormatStyle()
        return (try? Date(at, strategy: iso)) ?? (try? Date(at, strategy: iso.time(includingFractionalSeconds: true)))
    }
}

/// How the person arrived at an open library. Each value is reported once.
public enum LibraryArrival: Sendable, Equatable {
    /// Nothing to say: an ordinary launch.
    case returning
    /// First launch of the first app on this device: the library was made silently, on the
    /// device only. Nothing is shown.
    case created
    /// First launch of this app on a device whose other apps already opened the library.
    /// `otherApps` are the names a person would say ("Tawny"). The moment to explain that the
    /// apps share one library and to offer the passkey.
    case sharedWithOtherApps(otherApps: [String], protection: LibraryProtection)
    /// Just let in on this device by a passkey, a security key, or another device.
    case welcomedBack(itemsOnTheirWay: Int?)
}

/// How well the library survives the loss of this device.
public enum LibraryProtection: Sendable, Equatable {
    /// Only this device can open it and change its keys.
    case thisDeviceOnly
    /// A passkey (and possibly more keys) can open it elsewhere.
    case passkey
    /// Only security keys can change the library's keys.
    case securityKeysOnly
    /// Another device or a computer holds the key that changes the library's keys, not this device and no passkey (a
    /// library made with the `colophon` command, or by a device that let this one in).
    case keyHeldElsewhere
}

public struct FoundLibrary: Sendable, Equatable {
    /// A passkey for this library can be asked for on this device.
    public var canUsePasskey: Bool
    /// Items written on this device that never reached a home. Shown before anything is set aside.
    public var unsentItems: Int
    /// False when the stored records do not establish which items reached a home.
    public var unsentItemsKnown = true
    public init(canUsePasskey: Bool, unsentItems: Int) { self.canUsePasskey = canUsePasskey; self.unsentItems = unsentItems }
    public init(canUsePasskey: Bool, unsentItems: Int, unsentItemsKnown: Bool) {
        self.init(canUsePasskey: canUsePasskey, unsentItems: unsentItems)
        self.unsentItemsKnown = unsentItemsKnown
    }
}

public struct OtherLibrary: Sendable, Equatable {
    public var unsentItems: Int
    /// False when the stored records do not establish which items reached a home.
    public var unsentItemsKnown = true
    public init(unsentItems: Int) { self.unsentItems = unsentItems }
    public init(unsentItems: Int, unsentItemsKnown: Bool) {
        self.init(unsentItems: unsentItems)
        self.unsentItemsKnown = unsentItemsKnown
    }
}

public struct WaitingForDevice: Sendable, Equatable {
    /// The name in the source library's signed successor entry, when following a close.
    public var keptLibraryLabel: String?
    /// What the other device scans: one code that carries the request. Text for a QR code.
    public var code: String
    /// A link that opens the request on a device that has the library.
    public var link: URL?
    /// Devices that can let this one in, by the names a person gave them ("Mike's iPad").
    public var approvers: [String]
    /// A passkey can be used instead of another device.
    public var canUsePasskey: Bool
    /// When the request stops being one a device can allow (`DeviceLibraryFlow.requestLifetime` after it was made).
    public var ends: Date?
    /// The request ended unanswered: show "Ask Again" and "Stop Asking", not the code.
    public var hasEnded = false
    /// The last check could not reach the library's home. The code stays up; checking goes on.
    public var cannotReachHome = false
    /// Stopping puts back the library this device had before it asked. False: stopping starts a new, empty library.
    public var putsBackLibrary = false
    /// The request also waits at the library's home: the library's devices see it in Let a Device In without
    /// scanning anything (`HomeInbox`). False when the home keeps no inbox or couldn't be reached yet.
    public var atHome = false
    /// A device of the library answered "Don't Allow", at this time: show "Not let in on <date>" with Ask Again and
    /// Start Over, not the code.
    public var declined: Date?
    /// The device of the library that answered this device's short code ("Mike's iPad"), when it came that way.
    public var answeredBy: String?
    /// What this device shows of its own request: twelve characters in three groups, such as `K7QF 9M2T XC4D`. Show it as
    /// long as this device waits. The device that lets it in shows the same, unless its camera read the request.
    public var check: String?
    /// The library's address came by a short code, through a home: ask with `LibraryFlowWords.Check` whether the other
    /// device shows the same check, and answer `joiningCheckMatches(_:)` or `joiningCheckDiffers(_:)`. The library opens
    /// here in no app before They Match.
    public var comparesCheck = false
    /// This device was let in, and only `comparesCheck` keeps the library closed here: show the check, not the code.
    public var wasLetIn = false
    public init(code: String, link: URL?, approvers: [String], canUsePasskey: Bool) {
        self.code = code; self.link = link; self.approvers = approvers; self.canUsePasskey = canUsePasskey
    }
}

/// What is in the library on this device, said before it is set aside for another one.
public struct LibraryContents: Sendable, Equatable {
    /// Saved changes in each part of the library (by namespace), from every app on this device.
    public var parts: [String: Int]
    /// The other apps on this device that open this library and close it too.
    public var otherApps: [String]
    public var total: Int { parts.values.reduce(0, +) }
    public init(parts: [String: Int], otherApps: [String]) { self.parts = parts; self.otherApps = otherApps }
}

/// Why a join did not finish.
public enum JoinProblem: Sendable, Equatable {
    /// This device is not online.
    case offline
    /// The library's home did not answer, or does not hold that library.
    case homeUnreachable
    /// The home is busy; try again later.
    case homeBusy
    /// Anything else.
    case other
}

/// Why a code read in Let a Device In is not a request this device can allow.
public enum LetInProblem: Sendable, Equatable {
    /// It is no request at all, or it could not be read.
    case notARequest
    /// A request to join another library.
    case otherLibrary
    /// This device's own request.
    case thisDevice
    /// A request to become a key (Make This Device a Key), which the computer that made the library takes.
    case keyRequest
    /// The request ended unanswered at this time; the other device asks again.
    case ended(Date)
    /// No device shows that short code now: mistyped, ended (codes last 10 minutes) or answered by another library.
    case codeNotFound
    /// The library's home could not be asked about the code.
    case cannotReachHome
    /// Another request is being compared in this app, such as in another window: finish it there, or wait ten minutes.
    case comparingAnother
    /// Five requests were read in this app within the hour and not confirmed: the next one an hour after the first.
    case tooManyTries
    /// Its name or what it asks for holds line breaks or other characters that can change how the words beside them look.
    case notPlain
}

/// Where a code given to `read(code:from:)` came from. Say `.camera` only for a code this app's
/// own live camera has just read from the other device's screen; a picture, a link, a file or a list is `.relayed`.
public enum CodeSource: Sendable, Equatable {
    /// This device's camera read it off the asking device's own screen.
    case camera
    /// Anything else: pasted, opened as a link, or from the home (`LibraryJoinRequest.code`, `LibraryDeviceRequest.code`).
    /// The person compares the request's check on both devices before it can be allowed.
    case relayed
}

/// A device waiting at the library's home to be let in (its request posted to the home's inbox): who asks, what for,
/// when it asked and when the request ends. Shown in Let a Device In and as a notice on the Library page, with Allow
/// (`read(code:from:)` with `code` and `.relayed`, `confirmCheck(of:)`, then `allow`) and Don't Allow (`dontAllow(_:)`).
public struct LibraryJoinRequest: Sendable, Equatable, Identifiable {
    /// The asking device's member ID.
    public var id: String
    /// What the asking device calls itself, shown as its own claim.
    public var name: String
    public var reads: [String]
    public var changes: [String]
    public var suggests: [String]
    /// The services it asks to sign for. A row that names them allows none: that is `DeviceAsking.allowedServices`.
    public var services: [ServiceTerms]
    /// It also asks for something that is never given here (`DeviceAsking.asksForMore`).
    public var asksForMore: Bool
    public var asked: Date
    public var ends: Date
    /// Its request as one line, for `read(code:from:)` with `.relayed`.
    public var code: String
    /// Whether the asking app is new enough for this library; its words are `LibraryFlowWords.appAge(_:)`.
    public var appAge: LibraryAppAge = .fine
    /// What the asking app said it reads.
    var appReads: UInt32?
    public init(id: String, name: String, reads: [String], changes: [String], suggests: [String] = [], services: [ServiceTerms] = [],
                asksForMore: Bool = false, asked: Date, ends: Date, code: String) {
        self.id = id; self.name = name; self.reads = reads; self.changes = changes; self.suggests = suggests
        self.services = services; self.asksForMore = asksForMore
        self.asked = asked; self.ends = ends; self.code = code
    }
}

/// The short code a device with no library address shows ("From Another Device"), while a device of the library is
/// to type it in Let a Device In.
public struct AnotherDeviceCode: Sendable, Equatable {
    /// As shown and read aloud: `K7Q4-MP2X`.
    public var code: String
    /// Codes last 10 minutes.
    public var ends: Date
    /// The code ended unanswered: show "Show a New Code" and Cancel.
    public var hasEnded = false
    /// The last check could not reach the home; checking goes on and the code stays up.
    public var cannotReachHome = false
    public init(code: String, ends: Date) { self.code = code; self.ends = ends }
}

/// Why a lookup for a hosted library (`findHostedLibrary(setupCode:)`) found none, as
/// `HomeProvisioning.find(setupCode:)` answers it (`HostedLookup.failed`).
public enum HomeLookupFailure: Error, Sendable, Equatable {
    /// The service answered: it holds no library for this purchase or setup code.
    case notFound
    /// LUFF could not be asked: offline, or the service did not answer.
    case unreachable
    /// This Apple Account has no purchase in this app that pays for a library: nothing was asked.
    case noPurchase
    /// The setup code was used already.
    case codeUsed
}

public struct RemovedDevice: Sendable, Equatable {
    public var since: Date?
    /// What is on the device can still be read.
    public var canStillRead: Bool
    /// The library has a passkey this device could use to come back in (`signInWithPasskey()` from `.removed`): a fresh
    /// key for this device, let in by the passkey.
    public var canUsePasskey = false
    /// The library has a home, so this device can ask to be let in again (`askToBeLetInAgain(withPasskey:)`).
    public var canAskAgain = false
    public init(since: Date?, canStillRead: Bool) { self.since = since; self.canStillRead = canStillRead }
    public init(since: Date?, canStillRead: Bool, canUsePasskey: Bool) {
        self.init(since: since, canStillRead: canStillRead)
        self.canUsePasskey = canUsePasskey
    }
}

/// A sentence for the person when something could not finish. Never an SDK error's text.
public struct LibraryNotice: Sendable, Equatable, Identifiable {
    public enum Kind: Sendable, Equatable {
        case notSyncing, passkeyNotHere, passkeyCancelled, homeBusy(retryAt: Date?), couldNotFinish
        /// This device has no space left.
        case deviceFull
        case suggestionUnconfirmed, suggestionChanged(accepted: Bool)
        /// The library shows opposite decisions for the app details and the default selection.
        case appChoiceSplit(detailsAccepted: Bool)
        /// The system couldn't make a passkey here (no passkey support for the app's domain on this device, or the
        /// ceremony failed). Nothing changed.
        case passkeyNotMade
        /// Make This Device a Key while the library's other keys are another device with the app (and passkeys): no
        /// computer to run a command on, and that device can't approve a key yet. Nothing changed.
        case keyFromDeviceNotYet(device: String)
        /// A change to the library's keys is waiting until `due` (a key being added after the library's wait), and the
        /// core takes no other change to its keys or devices before it settles. Nothing changed.
        case waitsForKeyChange(due: Date)
        /// At first open the person closed a passkey sheet, so the app made a new library on this device instead.
        case passkeyCancelledMadeLibrary
        /// At first open the passkey's library could not be reached, so the app made a new library on this device instead.
        case passkeyLibraryNotReached
        /// The home answered and refused this device's changes; they stay on the device.
        case homeRefusedChanges(LibraryRefusal)
        /// A home asked to keep the library needs paid access first (`notSubscribed`).
        case homeNeedsAccess
        /// The access that paid for that home has ended (`lapsed`).
        case homeAccessEnded
        /// The purchase offered already pays for another library (`boundElsewhere`).
        case purchaseUsedElsewhere
        /// The home has no room for another library.
        case homeFull
        /// The chosen passkey opens no library (another app's, or made before libraries had IDs).
        case passkeyNotForLibrary
        /// The chosen passkey opens a different library than the one on this device.
        case passkeyForAnotherLibrary
        case expiryHomeRequired, expiryDurationInvalid
        case needsHomeFirst, notAvailableYet, keyPending
        /// This device was let in to use the library, not to change its keys: a key of the library adds passkeys.
        case ownerChangesKeys
        /// A second home needs a second key first (a passkey): with one key a lost home could never be removed.
        case homeNeedsSecondKey
        /// The address typed for a home is not one this app can reach (it must be `https://`).
        case homeAddressInvalid
        /// The home did not accept the setup code, or answered nothing usable.
        case homeRefused
        /// The home called `name` is too old for this library, or for the change: it has to be updated first. Nothing
        /// changed. `name` is empty when it isn't known.
        case homeNeedsUpdate(name: String)
        /// The main home, or the only home, cannot be removed; make another home the main one first.
        case homeCannotRemove
        /// What was typed is not a library address (`<library ID> <home>`).
        case notALibraryAddress
        /// Asking to join did not finish. `restored`: the library this device had is back as it was.
        case joinFailed(JoinProblem, restored: Bool)
        /// This device stopped asking. `restored`: the library it had before is back.
        case joinStopped(restored: Bool)
        /// The person said the device that answered this one's code shows another check: this device stopped asking.
        /// `restored`: the library it had before is back.
        case joiningCheckDiffered(restored: Bool)
        /// The device was let in, but the change has not reached the home yet: it gets in once this device syncs.
        case letInNotSent(name: String)
        /// It was let in without everything it asked for: a service the screen didn't allow, or something never given here.
        /// Not `sent`: it gets in once this device syncs.
        case letInWithLess(name: String, sent: Bool)
        /// The library's own rules make letting it in wait, until `due`. Until then it can be stopped with the changes that wait.
        case letInWaits(name: String, due: Date)
        /// It asks only for services, and none was allowed (`DeviceAsking.allowedServices`): it was not let in, and the
        /// request can still be answered.
        case noServiceAllowed(name: String)
        /// Opened as it is, without the other library on this device, whose copy couldn't be read (`openWithoutUnread`).
        case openedWithout(name: String)
        /// Find My Library found no library, or could not look: why (`HomeProvisioning.find(setupCode:)`).
        case hostedLookup(HomeLookupFailure)
        /// Only a device that can change the library's keys, or its passkey, lets another device in.
        case cannotLetIn
        /// The request's check has not been compared yet (`LibraryFlow.confirmCheck(of:)`), so it was not let in.
        case checkNotCompared(name: String)
        /// The person said the asking device shows another check: the request was turned away.
        case checkDiffered(name: String, kind: DeviceAsking.Kind)
        /// The request was read more than ten minutes ago: it has to be read again before it can be let in.
        case checkTooLate(name: String)
        /// A new key (`name`) waits the library's recovery delay before it takes effect: until `until`, when known.
        case keyWaiting(name: String, until: Date?)
        /// Removing a key waits the library's recovery delay: until `until`, when known.
        case keyRemovalWaiting(name: String, until: Date?)
        /// The library's own rules make this change wait (a law with a delay): the computer proposes it for `until`.
        case changeNeedsProposal(until: Date?)
        /// The passkey let this device in, and the library's own rules make that wait: signing in again after `until`, when
        /// known, opens it. `again`: it waited before, and that was stopped, or another change to the library came first.
        case waitsToBeLetIn(until: Date?, again: Bool)
        /// This device was let in and has none of the library's keys yet: a passkey hands out none. Signing in again opens
        /// it once another device with a key of its own was online. `exists`: the library has such a key. Where there is
        /// none, it stays closed.
        case opensWithAnotherDevice(exists: Bool)
        /// A change of access the library's rules hold: it takes effect at `until`, when known.
        case accessWaiting(name: String, until: Date?)
        /// This device became a key of the library (after Make This Device a Key).
        case becameKey
        /// This device became a key of the library to end someone's access, and there is more to say. `stillIn`: the one
        /// whose access was to end still has it, because the rest failed.
        indirect case becameKeyAnd(Kind, stillIn: String?)
        /// Removing the key `name` is part of a change that does more: the person sees all of it in Waiting Changes and
        /// finishes it there.
        case keyRemovedWithMore(name: String)
        /// The device `name` was removed, or the access of an app or agent (`isApp`), and a key that may be its own stays: `key` in Keys.
        case deviceMayHoldKey(name: String, key: String? = nil, isApp: Bool = false)
        /// The device `device` was removed, and its key, `key` in Keys, is still one of the library's: the second step failed or
        /// was called off, or it is the last key that changes keys (`isLastOwner`). It can still change the library.
        /// `wasChosen`: it is the key the device may have held, which the person chose to remove too.
        case removedDeviceKeyStays(device: String, key: String, isLastOwner: Bool, wasChosen: Bool = false)
        /// The change still waits: until `until`, when a home recorded it.
        case changeWaiting(until: Date?)
        /// Finishing the change would take back what someone wrote while it waited, or put out someone let in since: it
        /// stays waiting.
        case changeStaysWaiting
        /// The library moved on since the person read the change, which may do something else now. Nothing was done.
        case changeReadsDifferently
        /// What waits is not what the person read before they stopped it all. Nothing was stopped. The screen shows what
        /// waits now, and offers `stopAllChanges()`: someone who keeps making changes can't hold off a stop.
        case waitingChanged
        /// The change took effect meanwhile, or was called off.
        case changeNoLongerWaits
        /// As `changeNoLongerWaits`, and what still waits is this device's own permission to bring items in.
        case onlyBringInWaits
        /// What waited was stopped, and there is more to say: some of what the person read had taken effect or was called
        /// off before, the home doesn't have the stop yet, or something else waits by now. For the last, offer
        /// `stopAllChanges()` as after `waitingChanged`.
        case changesStopped(StoppedChanges)
        /// This device could not finish the change; another one that can change the library's keys may.
        case changeNotFinishedHere
    }
    /// Why it didn't finish, when the flow knows: shown under the notice in plain words.
    public enum Cause: Sendable, Equatable { case libraryDidNotOpen, changedMeanwhile, homeUnreachable, earlierHomeUnreachable, iCloudStopped, historyUnclear }
    public var id: UUID
    public var kind: Kind
    public var cause: Cause?
    public init(id: UUID = UUID(), kind: Kind, cause: Cause? = nil) { self.id = id; self.kind = kind; self.cause = cause }
}

/// One key that can open the library, as a person would name it.
public struct LibraryKey: Sendable, Equatable, Identifiable {
    /// `otherDevice`: another device with the app, which shows what to approve; `computer`: the `colophon` tool's key,
    /// where a person runs a command.
    public enum Kind: Sendable, Equatable { case thisDevice, otherDevice, computer, passkey, securityKey, printed }
    public var id: String
    public var kind: Kind
    /// "This iPhone", "Passkey (iCloud Keychain)", "Blue YubiKey".
    public var name: String
    public var made: Date?
    public var lastUsed: Date?
    /// It may change the library's keys (an owner key), not only open the library.
    public var changesKeys: Bool
    /// Removing it would leave no usable key that can change keys, so it cannot be removed.
    public var isLastOwner: Bool
    /// Added by a change that is still waiting the library's recovery delay: not a key yet.
    public var isWaiting = false
    /// When a waiting key becomes a key, when known.
    public var waitingUntil: Date?
    /// A removal of this key is waiting; it stops being a key at `removingAt`, when known.
    public var isBeingRemoved = false
    public var removingAt: Date?
    /// The change that removes it does more than that: it is finished from the list of waiting changes (`LibraryFlow.finishChange`), not by removing the key again.
    public var isRemovedWithMore = false
    /// The device this key was made for is no longer in the library, and the key still is: it can still change it.
    public var isOfRemovedDevice = false
    /// The library was made with this key, which doesn't say whose it is, and its first device (or app) was removed: that one may still hold it.
    public var mayBeOfRemovedDevice = false
    /// With `mayBeOfRemovedDevice`: another one with its name, or one let in since, is in the library. It may be the same one, back, that still uses the key.
    public var removedDeviceMayBeBack = false
    public init(id: String, kind: Kind, name: String, made: Date?, lastUsed: Date?, changesKeys: Bool, isLastOwner: Bool) {
        self.id = id; self.kind = kind; self.name = name; self.made = made; self.lastUsed = lastUsed
        self.changesKeys = changesKeys; self.isLastOwner = isLastOwner
    }
}

public struct LibraryDevice: Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var isThisDevice: Bool
    public var added: Date?
    public var lastSeen: Date?
    /// The key of the library this device holds (it was made a key), removed with it. Nil when it holds none.
    public var keyID: String?
    /// The library has a key that doesn't say whose it is, with this device's name, or made with the library when this was its
    /// first device. Removing the device leaves that key: say so before, and point to Keys.
    public var mayHoldKey = false
    /// That key's name in Keys. Nil when several could be meant.
    public var mayHoldKeyName: String?
    /// That key, where it is the one the library was made with and can go with the device if the person says so: a choice of its
    /// own beside the question (`LibraryFlowWords.alsoRemoveKey`), off until they turn it on, for `removeDevice(_:alsoKey:)`. Nil where the key is the last
    /// one that changes keys, is a computer's, or may be one's that is still in.
    public var offeredKey: LibraryKey?
    /// Removing it first makes this device a key of the library, for good: the question before the removal says so.
    public var makesThisDeviceAKey = false
    /// The parts it reads, changes and may only suggest changes to.
    public var reads: [String] = []
    public var changes: [String] = []
    public var suggests: [String] = []
    /// The services it may sign for; nil when this device can't list them (its access has conditions, or it may start
    /// sessions of its own).
    public var services: [ServiceTerms]? = []
    /// When its access ends, if it was let in for a while.
    public var ends: Date?
    /// How it keeps up with the library: the worst of its apps. Nil while no home has said.
    public var following: LibraryFollowing?
    /// The app `following` is about, when it said its name.
    public var followingApp: String?
    public init(id: String, name: String, isThisDevice: Bool, added: Date?, lastSeen: Date?) {
        self.id = id; self.name = name; self.isThisDevice = isThisDevice; self.added = added; self.lastSeen = lastSeen
    }
}

/// An app or agent that was given access, with what it may do in plain words.
public struct LibraryAccess: Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var reads: [String]
    public var changes: [String]
    /// The parts where changes need the person's approval.
    public var suggests: [String]
    /// The services it may sign for, none once its access ended; nil when this device can't list them (its access has
    /// conditions, or it may start sessions of its own).
    public var services: [ServiceTerms]? = []
    public var ends: Date?
    /// Its access ended (`ends` passed): it stays listed so it can be given access again.
    public var hasEnded = false
    /// When a home last saw it. Nil while none has.
    public var lastSeen: Date?
    /// How it keeps up with the library, and the app that is about: as `LibraryDevice` has them.
    public var following: LibraryFollowing?
    public var followingApp: String?
    var account: String?
    public internal(set) var isAgent = false
    /// Ending its access first makes this device a key of the library, for good: the question before that says so.
    public var makesThisDeviceAKey = false
    /// It made the library, with a key that doesn't say whose it is. Ending its access leaves that key: say so before, and point to Keys.
    public var mayHoldKey = false
    /// That key's name in Keys.
    public var mayHoldKeyName: String?
    var grantSequence: UInt64?
    public init(id: String, name: String, reads: [String], changes: [String], suggests: [String] = [], ends: Date?) {
        self.id = id; self.name = name; self.reads = reads; self.changes = changes
        self.suggests = suggests; self.ends = ends
    }
}

/// Review of one grant under the current law. While expired these are the rights
/// that would return, never evidence of current access.
public struct LibraryRenewal: Sendable, Equatable, Decodable {
    /// `waiting`: signed, and in force once the library's own delay is over.
    public enum Result: Sendable, Equatable { case confirmed, waiting, reviewAgain, unconfirmed }
    public struct Record: Sendable, Equatable, Decodable {
        public enum Level: String, Sendable, Decodable { case read = "Read", propose = "Propose", write = "Write" }
        public let namespace: String
        public let access: Level
        public let kinds: [String]?
    }
    public struct Service: Sendable, Equatable, Decodable {
        public let audience: String
        public let purposes: [String]?
    }
    let account: String
    let member: String
    let name: String
    let since: UInt64
    let expires: Int64?
    let limit: Int64?
    public let records: [Record]
    public let services: [Service]
    public let remaining: UInt64?
    public let agentOptions: [Record]

    public func operations(for part: String, level: Record.Level) -> [String]? {
        agentOptions.first { $0.namespace == part && $0.access == level }?.kinds
    }

    public var latestEnd: Date? { limit.map { Date(timeIntervalSince1970: Double($0) / 1000) } }

    /// The same access, whatever its end: a renewal moves that, and the library's own limit with it.
    func sameGrant(as other: Self) -> Bool {
        account == other.account && member == other.member && name == other.name && since == other.since
            && records == other.records && services == other.services && remaining == other.remaining
    }
}

public struct LibraryHome: Sendable, Equatable, Identifiable {
    /// "LUFF", or the host of a home the person runs.
    public var name: String
    public var address: URL
    public var isDefault: Bool
    /// The home's own ID in the library (empty for a home known only from the device note).
    public var id: String = ""
    /// The main home: it puts changes to the library's keys and homes in order.
    public var isMain = false
    /// The last sync could not reach it.
    public var unreachable = false
    /// It answered, but runs an older Colophon that can't take the latest change to the library's keys or homes. The
    /// change waits; the devices still sync through it.
    public var needsUpdate = false
    public init(name: String, address: URL, isDefault: Bool) { self.name = name; self.address = address; self.isDefault = isDefault }
    public init(id: String, name: String, address: URL, isDefault: Bool, isMain: Bool, unreachable: Bool) {
        self.init(name: name, address: address, isDefault: isDefault)
        self.id = id; self.isMain = isMain; self.unreachable = unreachable
    }
}

/// A change to the library that waits out its delay, with everything it is known to do. `LibraryFlowWords.waitingChange`
/// says it; `LibraryFlow.finishChange` takes the one the person read.
public struct LibraryWaitingChange: Sendable, Equatable, Identifiable {
    /// Whether the person read all that waits `now`, with what each does: one they read that waits no more makes no
    /// difference, nor does a wait that ended meanwhile. An `id` is made from all its change says and who signed it.
    public static func same(_ shown: [Self], _ now: [Self]) -> Bool {
        now.allSatisfy { change in shown.contains { $0.id == change.id && $0.does == change.does } }
    }
    /// A key, device, app or agent. `name` is nil when the library has none for it.
    public struct Party: Sendable, Equatable {
        public var name: String?
        public var isThisDevice: Bool
        /// When a passkey or security key was made, which tells it from another of its kind.
        public var made: Date?
        public init(name: String?, isThisDevice: Bool = false, made: Date? = nil) {
            self.name = name; self.isThisDevice = isThisDevice; self.made = made
        }
    }
    /// `changesRules`: it may change the library's keys and rules. Otherwise it only lets others in, `hasLimits`: within
    /// limits of its own.
    public struct NewKey: Sendable, Equatable {
        public var key: Party
        public var changesRules: Bool
        public var hasLimits: Bool
        public init(key: Party, changesRules: Bool, hasLimits: Bool = false) {
            self.key = key; self.changesRules = changesRules; self.hasLimits = hasLimits
        }
    }
    public struct Effects: Sendable, Equatable {
        public var letsIn: [Party] = []
        public var putsOut: [Party] = []
        public var givesMore: [Party] = []
        /// Someone can change less than now, as far as this device can tell.
        public var takesWriting = false
        public var addsKeys: [NewKey] = []
        public var removesKeys: [Party] = []
        /// It changes which homes keep the library, or which one is the main one.
        public var changesHomes = false
        /// The hosts of the homes it lets in.
        public var newHomes: [String] = []
        /// What it does to the library's rules beside that, each in words.
        public var rules: [String] = []
        public var isRecovery = false
        /// Nothing here proves that this is all: it may change other rules of the library too.
        public var mayDoMore = true
        public init() {}
        /// What `change` does, its keys, devices, apps and agents named by `party` (an ID, and the label the change gives).
        init(_ change: WaitingChange, party: (String, String?) -> Party) {
            letsIn = change.admits.map { party($0.id, $0.label) }
            putsOut = change.removes.map { party($0, nil) }
            givesMore = change.widens.map { party($0, nil) }
            takesWriting = change.endsWriting
            addsKeys = change.addsKeys.map {
                NewKey(key: party($0.id, $0.label), changesRules: change.addsOwners.contains($0.id), hasLimits: change.addsLimited.contains($0.id))
            }
            removesKeys = change.dropsKeys.map { party($0, nil) }
            changesHomes = change.homes
            for endpoint in change.homeEndpoints {
                let host = URL(string: endpoint)?.host() ?? endpoint
                if !newHomes.contains(host) { newHomes.append(host) }
            }
            rules = change.rules
            isRecovery = change.recovery
            // The one proof the core gives that a change does nothing beside what its fields name.
            mayDoMore = !change.removesKeyOnly
        }
    }
    public enum Finish: Sendable, Equatable {
        /// Its wait is over, and this device can finish it.
        case now
        /// It still waits: for its date, or for a home to record it.
        case later
        /// This device can't: its key may not change the library's keys, or is one the change removes.
        case elsewhere
    }
    public var id: String
    /// Whose key signed it.
    public var madeBy: Party
    public var does: Effects
    /// A home recorded it, which its wait counts from. Before that `due` is the earliest it can take effect.
    public var isRecorded: Bool
    public var due: Date
    public var finish: Finish
    public init(id: String, madeBy: Party, does: Effects, isRecorded: Bool, due: Date, finish: Finish) {
        self.id = id; self.madeBy = madeBy; self.does = does; self.isRecorded = isRecorded; self.due = due; self.finish = finish
    }
}

/// A request another device showed, read and checked, for the person to allow or refuse.
public struct DeviceAsking: Sendable, Equatable, Identifiable {
    /// What is asking: another device of the person's, an app from another maker, or an agent (a program acting for them).
    public enum Kind: Sendable, Equatable { case device, app, agent }
    public var id: String
    /// What the asking device, app or agent calls itself. Shown as its own claim.
    public var name: String
    public var kind: Kind
    public var reads: [String]
    public var changes: [String]
    /// The parts it may only suggest changes to: each change waits for the person (propose access).
    public var suggests: [String]
    /// Scanning a new envelope replaces the pending pairing, even for the same member key.
    let reviewID = UUID()
    struct OperationScope: Sendable, Equatable {
        let namespace: String
        let suggests: Bool
        let usual: [String]
        let extra: [String]
    }
    var operations: [OperationScope] = []
    /// How many changes it may make in all; nil: no limit.
    var writes: UInt64?
    /// Its request sets conditions on its own access. They only limit it.
    var hasConditions = false
    /// Whether the asking app is new enough for this library, to say before the person allows it. It stops nothing: `allow`
    /// works all the same. Its words are `LibraryFlowWords.appAge(_:)`.
    public var appAge: LibraryAppAge = .fine
    /// The services it asks to sign for.
    public var services: [ServiceTerms]
    /// The services Allow gives it. None until the screen sets this to those of `services` it shows the person, each with the
    /// purposes it shows (all of them, or fewer). `LibraryFlowWords.letIn` says which are given and which are not, so set it
    /// before asking for those words.
    public var allowedServices: [ServiceTerms] = []
    /// It also asks for something that is never given here: to let sessions it starts sign for its services, to bring
    /// another library in, or something this version doesn't know.
    public internal(set) var asksForMore = false
    /// What Allow leaves out of the services it asks for.
    var servicesLeftOut: [ServiceTerms] {
        services.compactMap { asked in
            let given = allowedServices.filter { $0.audience == asked.audience }.flatMap(\.purposes)
            let left = given.contains("*") ? [] : asked.purposes.filter { !given.contains($0) }
            return left.isEmpty ? nil : ServiceTerms(audience: asked.audience, purposes: left)
        }
    }
    /// The end of its access. Starts as the end the request asks for (nil: none); the approving screen may set an earlier
    /// one before `allow`, never a later one.
    public var ends: Date?
    /// The end the request itself asked for, kept so the screen cannot offer a later one.
    public let askedEnd: Date?
    /// The check of the request, as the asking device shows its own: twelve characters in three groups, such as
    /// `K7QF 9M2T XC4D`. Shown for a device also when the camera read it, as the other device may ask its person.
    public internal(set) var check: String?
    /// The request came another way than the camera: `allow` refuses it until the person says that the asking device
    /// shows the same `check` (`confirmCheck(of:)`). When it doesn't, `checkDoesNotMatch(of:)`.
    public internal(set) var comparesCheck = false
    public init(id: String, name: String, kind: Kind = .device, reads: [String], changes: [String],
                suggests: [String] = [], services: [ServiceTerms] = [], ends: Date? = nil) {
        self.id = id; self.name = name; self.kind = kind; self.reads = reads; self.changes = changes; self.services = services
        self.suggests = suggests; self.ends = ends; self.askedEnd = ends
    }
}

/// A key this device registered whose addition to the library is not finished: it waits the library's recovery delay
/// (`until`), or it is ready for this device to finish (`canFinish`, one more passkey or security key prompt). Kept on the
/// device, so it survives a relaunch.
public struct LibraryPendingKey: Sendable, Equatable {
    public enum Kind: Sendable, Equatable { case passkey, securityKey }
    public var name: String
    public var kind: Kind
    public var until: Date?
    public var canFinish: Bool
    public init(name: String, kind: Kind, until: Date?, canFinish: Bool) {
        self.name = name; self.kind = kind; self.until = until; self.canFinish = canFinish
    }
}

/// A change an app or agent suggested, waiting for the person: who suggested it (its own name), which part of the
/// library, what kind of change, and a short line of what it says when the change carries text.
public struct LibrarySuggestion: Sendable, Equatable, Identifiable {
    public var id: String
    public var namespace: String
    public var from: String
    public var kind: String
    public var line: String?
    // Bind the decision to the exact app and registration shown, even if another
    // proposal for the same name arrives before the person answers.
    var registrationID: String?
    /// The app a yes is about, in a suggestion for `library`. Its ID is the suggester's own, or one the library knows.
    public internal(set) var destination: LibraryApp?
    /// The name, publisher and link of `destination` are only what the suggester says: the library doesn't have them yet.
    /// Don't show or open its link before the person said yes.
    public internal(set) var destinationIsClaimed = false
    /// What the library has of `destination` now, which a yes would replace.
    public internal(set) var replaces: LibraryApp?
    // The identity and component revisions are part of the decision rechecked before signing.
    var reviewContext: UUID?
    var reviewedHeads: [String] = []
    var bookReviewed = false
    /// Whether the full change could be shown and its target is available.
    public var canAccept: Bool {
        // Several records at once are shown by the app whose they are, not in one line here.
        if kind == "colophon.suggest" { return false }
        if namespace == "reading.books" { return bookReviewed }
        // In `library` only an app and a default say what a yes would do, and they name their app.
        return namespace != "library" || (["app", "default"].contains(kind) && destination != nil)
    }
    public init(id: String, namespace: String, from: String, kind: String, line: String?) {
        self.id = id; self.namespace = namespace; self.from = from; self.kind = kind; self.line = line
    }
}

/// What became of a person's answer to one suggestion.
public enum SuggestionAnswer: Sendable, Equatable {
    /// The library holds it.
    case settled
    /// Another device had answered the other way, and that stands.
    case differs(accepted: Bool)
    /// An app's details and its place as the default were answered in opposite ways.
    case split(detailsAccepted: Bool)
    /// Saved on this device. The library’s decision couldn’t be confirmed yet.
    case unconfirmed
    /// Nothing was signed. With no notice, it can’t be accepted here, is gone, or is no longer
    /// what the person was shown: read the suggestions again. While `LibraryFlow.leavingBehind`
    /// asks, a yes there answers it.
    case notAnswered(LibraryNotice?)
}

/// What an earlier key of this device wrote and the library never got (`LibraryFlow.unsent`).
public struct LibraryUnsent: Sendable, Equatable {
    /// A key that this device noted as its own earlier one, and that the library still lets in: its row in Devices, by ID,
    /// and how many changes here wait on it. Whoever has the key may still send them, so they can't be written again. It may
    /// be another device by now, as when a backup came back on a second one: ask, don't tell. Removing that device here
    /// (`removeDevice`) sends what it can first.
    public struct Waiting: Sendable, Equatable, Identifiable {
        public let id: String
        public let name: String
        public let count: Int
        public let added: Date?
        public let lastSeen: Date?
        /// Whether this device can remove it now: not where the library's changes wait, nor when its access has ended.
        public let canRemoveHere: Bool
        public init(id: String, name: String, count: Int, added: Date? = nil, lastSeen: Date? = nil, canRemoveHere: Bool = true) {
            self.id = id; self.name = name; self.count = count; self.added = added; self.lastSeen = lastSeen; self.canRemoveHere = canRemoveHere
        }
    }
    public var waiting: [Waiting]
    /// How many changes of keys that were removed the person can pick from (`ColophonSession.unsentChanges`).
    public var count: Int
    /// How many more of those this device can't show now.
    public var hidden: Int
    /// How many more a home got too late, or may still take: they can't be picked.
    public var unsettled: Int
    public init(waiting: [Waiting] = [], count: Int = 0, hidden: Int = 0, unsettled: Int = 0) {
        self.waiting = waiting; self.count = count; self.hidden = hidden; self.unsettled = unsettled
    }
    /// Nil when nothing is left that the person hasn't kept out or said not to be told of.
    init?(_ changes: UnsentChanges, waiting row: (String, Int) -> Waiting) {
        self.init(waiting: changes.waiting.filter { $0.value > 0 }.sorted { $0.key < $1.key }.map { row($0.key, $0.value) },
                  count: changes.changes.count, hidden: changes.restIsKnown ? 0 : changes.unreadable.values.reduce(0, +),
                  unsettled: changes.restIsKnown ? 0 : changes.unsettled.values.reduce(0, +))
        if waiting.isEmpty, count == 0, hidden == 0, unsettled == 0 { return nil }
    }
}

/// The flow an app holds for the life of its process. Implemented in `ColophonSession`
/// (`DeviceLibraryFlow`); app screens take `any LibraryFlow`.
/// Actions return when the state has settled. The app can preview, close or undo a bring-in separately.
@MainActor public protocol LibraryFlow: AnyObject, Observable {
    var state: LibraryState { get }
    /// Set while `state` is `.open`.
    var session: ColophonSession? { get }
    var isWorking: Bool { get }
    var notice: LibraryNotice? { get }
    var protection: LibraryProtection { get }
    /// The library is open but the home is not answering.
    var isOffline: Bool { get }
    /// How the open library's sync stands, with when it last synced.
    var syncStatus: LibrarySyncStatus { get }
    /// A change the person started that waits for their word, because some devices couldn't follow the library after it.
    /// Nothing changed yet.
    var leavingBehind: LibraryLeavingBehind? { get }
    /// The person said go ahead: runs that change again.
    func continueLeavingBehind() async
    /// The person said no: nothing changed.
    func keepEveryone()
    /// This app's own access to its data was removed or ran out, while this device is still in the library.
    var ownAccessEnded: LibraryOwnAccessEnded? { get }
    /// Gives this app its access back. Only when `ownAccessEnded` says it can.
    func giveOwnAccessBack() async
    /// Since when the library has had changes this version of the app can't read. Set only after an hour of it, and
    /// only on evidence that this version is too old: a home that hands over nothing, or something broken, never sets it.
    var cannotFollowSince: Date? { get }
    /// The one-key nudge is due (enough items or days, not asked too often).
    var passkeyNudgeDue: Bool { get }
    /// Whether a device can ask to be let in with a code.
    var canAskAnotherDevice: Bool { get }
    /// Items that have never reached a home, when the flow can establish the count.
    var unsentItemsIfLeft: Int? { get }
    /// What this device wrote with a key it no longer has, as after a restore from a backup, and that never reached the
    /// library. Show it (`LibraryFlowWords.unsent`) until it is nil: nothing else says it. Nil when there is nothing.
    var unsent: LibraryUnsent? { get }
    /// How many changes the person keeps out of the library (`ColophonSession.keepOut`). Show it in the library's settings
    /// (`LibraryFlowWords.keptOut`), with a way to the list.
    var unsentKeptOut: Int { get }

    var keys: [LibraryKey] { get }
    var devices: [LibraryDevice] { get }
    var access: [LibraryAccess] { get }
    /// A key this device is still adding (see `LibraryPendingKey`). Nil when none.
    var pendingKey: LibraryPendingKey? { get }
    /// The changes that wait out the library's delay, each with all it does.
    var waitingChanges: [LibraryWaitingChange] { get }
    /// Stopping the changes that wait also stops this device's own permission to bring items in, which `waitingChanges`
    /// leaves out. Say so before (`LibraryFlowWords.StopChange.message(bringIn:)`).
    var stopsBringIn: Bool { get }
    /// The keys this device holds or is adding, for notices to tell the person's own change from another's.
    var ownKeyIDs: Set<String> { get }
    /// The parts of the library this app can give a device, app or agent access to, for the Edit Access screen.
    var accessParts: [String] { get }
    /// Nil while the library lives on this device only.
    var home: LibraryHome? { get }
    /// When the open library ends, for a test library; nil for a library that lasts.
    var testLibraryEnds: Date? { get }
    /// Every home the library names, the main one first. Empty while the library lives on this device only.
    var homes: [LibraryHome] { get }
    /// The library's address as one line, `<library ID> <home address>`, for an app from another maker or an agent
    /// (`colophon request --account <ID> --home <address>`) to name this library. Nil without an open library and a home.
    var libraryAddress: String? { get }
    /// The kept library named by the verified history.
    var combinedInto: LibrarySuccessor? { get }
    /// Open the kept library through the ordinary device join.
    @discardableResult func openKeptLibrary() async -> LibraryState
    var combineState: LibraryCombineState { get }
    /// Capture this pair when opening review. Use the same pair for confirmation.
    var asideLibraries: LibraryPair? { get }
    var importedLibraries: LibraryPair? { get }
    var pendingClosePublication: LibraryPair? { get }
    func previewCombineAside(_ pair: LibraryPair) async throws -> CombinePlan
    /// Set up only the reviewed missing collections and return a fresh review without copying records.
    func prepareCatalog(_ pair: LibraryPair, reviewed: CombinePlan) async throws -> CombinePlan
    /// Ask the kept library for separate, temporary import access. Does not import records.
    func requestImportAccess(_ pair: LibraryPair) async throws
    /// Bring in the items this app can write. The original library stays open.
    func combineAside(_ pair: LibraryPair) async
    /// Permanently close the original library under its own rule.
    func closeAside(_ pair: LibraryPair) async throws
    /// Send the already signed closure. Does not authorize a new close.
    func retryClosePublication(_ pair: LibraryPair) async throws
    /// The verified publication counts to show before a separate undo confirmation.
    func previewRemoveImported(_ pair: LibraryPair) async throws -> [String: Int]
    func removeImported(_ pair: LibraryPair) async throws
    /// Finish an interrupted return after a fresh empty preview. Never removes records.
    func finishReturn(_ pair: LibraryPair) async throws
    /// Not Now: the app keeps working on its earlier library on this device, and is not asked again on launch.
    func continueWithoutCombining() async
    /// Where the person is in bringing another library's records in, and which library the app opens. Nil when this
    /// device has no other library's records for this app.
    var journey: LibraryJourney? { get }
    /// Keep Them Separate: the app opens `side` on this device; the other library stays here, to bring in later.
    func keepSeparate(using side: LibrarySide) async
    /// Bring Them In from the review: brings the records in, or first asks the kept library to allow this device.
    func bringIn(_ pair: LibraryPair) async
    /// Reads both libraries again and moves `journey` to the step their history gives; resumes a confirmed bring-in.
    func refreshJourney() async
    /// Report the request a person is actively watching. Clear it when the screen is obscured or leaves.
    /// This affects scheduling only. It never accepts a request.
    func showApproval(_ request: String?, on screen: UUID)
    /// Stop the bring-in on this device only: this app stops bringing the records in by itself and stays on its own
    /// library. It does not end the access the kept library already gave this device; that access ends at its own
    /// expiry, or earlier when a key of the kept library removes it. Nothing is written to either library.
    func stopBringingInHere() async
    /// This device's request to become a key of the kept library, inside the approval step.
    func keptKeyRequest(named name: String) async -> String?
    /// Devices asking to open this library now, for a prompt the key's device shows unasked.
    var devicesAsking: [LibraryDeviceRequest] { get }
    /// Whether this device may switch to a library it already has elsewhere (`useLibrary(address:)`): while no other
    /// device, app or agent uses the library open here. Every way to another library confirms first
    /// (`contentsIfSetAside()`).
    /// A requirement, not only an extension member: screens hold `any LibraryFlow`, and an extension-only member
    /// would always answer the default there.
    var canUseAnotherLibrary: Bool { get }
    /// Whether this device holds a key that can change the library's keys (add a passkey, a security key or a home).
    /// A device let in to read or write only can't; the screens hide those rows there and say who can.
    var canChangeKeys: Bool { get }
    /// Whether the app can find a library it hosts from the person's purchase or a rented home's setup code
    /// (`findHostedLibrary(setupCode:)`). Only where `canUseAnotherLibrary`.
    var canFindHostedLibrary: Bool { get }
    /// Whether agents the person let in may know what they do in the apps on this device as it happens (what plays, what is
    /// open), before anything is saved. One switch for every app on the device, off until the person turns it on. Nil while
    /// this app tells nothing, so its screens show no switch.
    var followAlong: Bool? { get }
    func setFollowAlong(_ on: Bool)

    /// Reads the device and settles `state`. On a device with nothing, makes the library
    /// silently and ends in `.open(.created)`. If a passkey for a library is immediately
    /// available, the system sheet appears by itself.
    func start() async
    #if DEBUG
    /// Opens a copied library using an already admitted CLI member. Call before `start()`.
    func openRehearsal(address: String, keyFile: URL, scratch: URL) async throws
    #endif
    func acknowledgeArrival()
    func dismissNotice()
    func passkeyNudgeShown() async

    /// Makes a passkey, adds it as a key of the library, and gives the library a home.
    /// Registration creates the credential. A second, challenge-bound assertion proves possession
    /// and supplies the PRF output for its unlock slot.
    func addPasskey() async
    /// Whether the device can open another library using a passkey.
    var canSignInWithPasskey: Bool { get }
    /// Asks for a passkey of an existing library and lets this device in with it.
    func signInWithPasskey() async
    /// Use this HTTPS home or full library address instead of looking up a home.
    /// The passkey still identifies the library. The home supplies its history.
    func signInWithPasskey(home: String) async
    /// Adds a hardware security key as a key of the library.
    func addSecurityKey(named name: String) async
    /// Adds and proves a key of the same kind before removing the old key.
    func replaceKey(_ id: String) async
    /// Removes a key. Refused, with a notice, for the last usable owner key.
    func removeKey(_ id: String) async
    /// Finishes adding `pendingKey` once its wait is over: one more prompt for that key, then it opens the library alone.
    func finishPendingKey() async
    /// Finishes the waiting change the person read whole (`shown`), once its wait is over: with the passkeys and security
    /// keys that stay, where it removes a key. One the library moved on from, or that would take back what someone wrote
    /// while it waited, stays waiting, with a notice.
    func finishChange(_ shown: LibraryWaitingChange) async
    /// Calls off every change that waits, not one alone. `shown` is all of `waitingChanges` as it was when the person was
    /// asked, not as it is when they answer: when something else waits by then, nothing is stopped, with a notice, and
    /// `waitingChanges` has it to read. It has no default: an app's own flow that still has `stopChanges()` must change.
    func stopChanges(_ shown: [LibraryWaitingChange]) async
    /// Calls off whatever waits, read or not, at once: this call checks nothing and asks nothing. Call it only after the
    /// person was told that something else waits (the notice `.waitingChanged`, or `.changesStopped` with `moreWaits`) and
    /// then said yes to `LibraryFlowWords.StopAllChanges`, title and message. No default either.
    func stopAllChanges() async

    /// From Another Device, for a device with no library address: shows a short code (`anotherDevice`) that a device
    /// of the library types in Let a Device In. Once that device answers, this one asks to join its library and ends in
    /// `.waiting`, where the request appears on the library's devices without scanning. Confirm setting aside first.
    func askAnotherDevice() async
    func checkAgain() async
    /// When the last check while waiting reached the home; nil before the first.
    var waitingCheckedAt: Date? { get }
    func stopWaiting() async
    /// After the request ended unanswered: makes a new request and waits again.
    func askAgain() async
    /// They Match, on the device that joins by a short code (`WaitingForDevice.comparesCheck`): the other device shows the
    /// check of `shown`, the screen the person answered on.
    func joiningCheckMatches(_ shown: WaitingForDevice) async
    /// They Don’t Match there: this device stops asking and opens nothing of that library.
    func joiningCheckDiffers(_ shown: WaitingForDevice) async

    /// Whether this device can let another in (it can change the library's keys, itself or with its passkey).
    var canLetDevicesIn: Bool { get }
    /// Devices waiting at the library's home to be let in, as last read (`refreshRequests()`), oldest first. Every device
    /// of the library sees them; only one that `canLetDevicesIn` offers Allow and Don't Allow.
    var waitingRequests: [LibraryJoinRequest] { get }
    /// Reads the devices waiting at the library's home again.
    func refreshRequests() async
    /// Reads them every `interval` while the calling task runs (a screen's `.task`).
    func watchRequests(every interval: Duration) async
    /// Don't Allow: the home records it, and the asking device shows "Not let in on <date>" with Ask Again.
    func dontAllow(_ request: LibraryJoinRequest) async
    /// The short code this device shows while asking from another device (`askAnotherDevice()`); nil otherwise.
    var anotherDevice: AnotherDeviceCode? { get }
    /// Checks the code every `interval` while the calling task runs; when a device of the library answers, asks to
    /// join its library (ends in `.waiting`).
    func watchAnotherDevice(every interval: Duration) async
    /// Stops showing the code. Nothing was set aside yet.
    func stopAskingAnotherDevice() async
    /// Let a Device In by the short code another device shows: tells that device which library this is, then waits
    /// (while the calling task runs, until the code ends) for its request and reads it as `read(code:from:)` does. Nil when
    /// none came; `letInProblem` says why.
    func letIn(shortCode: String) async -> DeviceAsking?
    /// The device that showed the code `letIn(shortCode:)` answered, while its request is awaited.
    var awaitingCodeFrom: String? { get }
    /// Reads a code or link another device shows. Nil when it is not a request for this library; `letInProblem` says why.
    /// `source` decides whether the person has to compare the request's check first.
    func read(code: String, from source: CodeSource) async -> DeviceAsking?
    /// Why the last `read(code:from:)` gave nil.
    var letInProblem: LetInProblem? { get }
    /// What setting aside the library on this device would set aside: nil when nothing is in it. Every way to use
    /// another library sets it aside, so a screen confirms with these words first.
    func contentsIfSetAside() async -> LibraryContents?
    /// Passkey sign-in is not offered because this device's library has a home: it is left first.
    var signInNeedsLeaveFirst: Bool { get }
    /// They Match: the asking device shows the same check. The result is the request `allow` now takes, to show in place
    /// of `asking`; nil when it is no longer the one being reviewed: a notice says
    /// why, unless the person turned it away meanwhile or the library is no longer open.
    func confirmCheck(of asking: DeviceAsking) async -> DeviceAsking?
    /// They Don’t Match: the request is turned away, and a notice says not to let it in.
    func checkDoesNotMatch(of asking: DeviceAsking) async
    /// Lets it in with the records it asks for, and of its services with `asking.allowedServices` only. A request whose
    /// check still has to be compared (`DeviceAsking.comparesCheck`) is refused. Whether the access was saved in the
    /// library: when it wasn't, `notice` says why, unless the person turned the request away meanwhile.
    @discardableResult func allow(_ asking: DeviceAsking) async -> Bool
    /// Whether this very request was allowed and saved: `allow` can end before the person gave their word on a change that
    /// leaves a device behind (`leavingBehind`), so a screen that waited for that word asks here. When it wasn't saved,
    /// `notice` says why.
    func wasAllowed(_ asking: DeviceAsking) -> Bool
    func refuse(_ asking: DeviceAsking) async
    /// Removes a device and, when it holds one, its key of the library. `shown` is its row as the person saw it when they
    /// were asked: when its key reads differently by now, nothing is removed.
    /// `alsoKey`: the person chose to remove the key it may hold too, `offeredKey` of the row they saw.
    func removeDevice(_ shown: LibraryDevice, alsoKey: Bool) async
    func renewalReview(for access: LibraryAccess) async -> LibraryRenewal?
    func giveAccessAgain(_ review: LibraryRenewal, until end: Date?) async -> LibraryRenewal.Result
    /// Ends an app's or agent's access. `shown` as for `removeDevice`.
    func removeAccess(_ shown: LibraryAccess) async
    /// Gives a device, app or agent more: the parts it may read, suggest to or change (never less; remove it to give
    /// less), and its end (`nil`: none). Access that ended starts again with a new end. A library whose rules make
    /// changes wait proposes it, with a notice that says when.
    func changeAccess(_ id: String, reads: [String], suggests: [String], changes: [String], ends: Date?, reviewed: LibraryRenewal?) async
    /// What apps and agents with propose access suggested in the parts this app changes, waiting for the person.
    /// A partial local read cannot establish that no suggestions are waiting.
    func suggestions() async -> (rows: [LibrarySuggestion], complete: Bool)
    /// Accept: the change is made, as the suggester's own. Decline: it is not. Either way it stops waiting.
    func accept(_ suggestion: LibrarySuggestion) async
    func decline(_ suggestion: LibrarySuggestion) async
    /// Accepts or declines several, one after another, and syncs once. It gives an answer for each row and shows no
    /// notice for one that went another way. A row that is missing was not answered.
    func answer(_ suggestions: [LibrarySuggestion], accept: Bool) async -> [LibrarySuggestion.ID: SuggestionAnswer]

    /// Adds a home the person runs or rents, by its address (`https://host`) and the setup code it printed, if its door
    /// asks for one. Needs a second key (a passkey) first. Signed with every key this device can use, so it takes effect
    /// at once when those are all the library's keys; otherwise the home checks it for the library's waiting period.
    /// Pass the address as it was typed, not a `URL` made from it: `URL` changes letters that no home's name may have.
    func addHome(address: String, setupCode: String?) async
    /// Makes `id` the main home.
    func makeMainHome(_ id: String) async
    /// Removes a home. Refused for the main home and for the only home. Works while the home is down when every key of
    /// the library signs.
    func removeHome(_ id: String) async

    /// Moves this app's records of another or keyless library aside (never deletes them) and
    /// opens the device's library, making one if the device has none.
    func setAsideAndContinue() async
    /// From `cannotOpen(.copyDamaged(homeHasIt: true))`: sets this app's damaged copy of the library aside, deleting nothing,
    /// and gets the library from its home again. What wasn't sent from here stays in the copy set aside: ask
    /// `LibraryFlowWords.freshCopyConfirmation` first.
    func getFreshCopy() async
    /// Leaves the library on this device. Records that never reached a home are kept aside.
    func leave() async
    /// This device was removed, and asks the same library to let it in again, with a new key: from `.removed`, or from the
    /// open library once its home says so (`ColophonSession.removedAtHome`). It ends in `.waiting`, or with the library
    /// open when `withPasskey` and the person's passkey lets it in at once. Nothing written here is deleted.
    func askToBeLetInAgain(withPasskey: Bool) async
    /// From `cannotOpen(.choiceUnread)`: opens the library that can be read and records nothing.
    func openWithoutUnread() async
    /// Asks to join the library named by `address` (`<library ID> <home address>`, as Copy Library Address and the
    /// `colophon` CLI give it). The library open here is set aside, and the flow ends in `.waiting`: its `code` is the
    /// request, one line that a device or the CLI that has the library approves (`colophon approve <code>`).
    func useLibrary(address: String) async
    /// Finds the library the person's purchase pays for (no setup code), or a rented home's setup code sets up, and asks
    /// to join it, as `useLibrary(address:)` does.
    func findHostedLibrary(setupCode: String?) async
    /// This device's request to become a key of the library, as one line; see `DeviceLibraryFlow.keyRequest(named:)`.
    func keyRequest(named name: String) async -> String?
    /// "Keys for <library>": the open library's keys and the next step to offer (`LibraryKeySetup`). Nil without one.
    var keySetup: LibraryKeySetup? { get }
    /// The card for the computer that makes this device a key, after `makeThisDeviceAKey()`.
    var keyApproval: LibraryKeyApproval? { get }
    func makeThisDeviceAKey() async
    /// Reads the library again after the computer ran the card's command.
    func checkKeys() async
    /// Retires the computers' keys once this device and a passkey are checked keys (`keySetup.retirable`).
    func retireComputerKeys() async
    /// Before Bring Them In: what allowing the bring-in gives this device, until when, and whether it waits.
    func bringInTerms(for plan: CombinePlan) -> LibraryApproval?
    /// The bring-in's key path (`journey.bringInKeys`): the computer makes this device a key of the kept library with one
    /// command (`keyApproval`); `checkBringInKeys()` reads it again after.
    func makeThisDeviceAKeyForBringIn() async
    func checkBringInKeys() async
    /// A passkey for the kept library, made on this device once it is a key.
    func makePasskeyForBringIn() async
    /// This device allows it alone; it takes effect after the library's delay.
    func bringInAfterTheWait() async
    /// The person names a library once (`journey.keptNeedsName`). Kept on this device at once; written into the
    /// library's own names too when this device may write them (a key of that library), so every app sees it.
    func nameLibrary(_ id: String, _ name: String) async
}

/// What `PreviewLibraryFlow` does not act out. `DeviceLibraryFlow` implements every requirement itself; a default here
/// that both flows implement is dead and goes.
public extension LibraryFlow {
    // extension-only: only the required call without its choice; every flow answers that one.
    func removeDevice(_ shown: LibraryDevice) async { await removeDevice(shown, alsoKey: false) }

    var testLibraryEnds: Date? { nil }
    var unsentKeptOut: Int { 0 }
    var syncStatus: LibrarySyncStatus { isOffline ? .offline(lastSynced: nil) : home == nil ? .deviceOnly : .synced(at: nil) }
    var ownAccessEnded: LibraryOwnAccessEnded? { nil }
    func giveOwnAccessBack() async {}
    var cannotFollowSince: Date? { nil }
    var waitingCheckedAt: Date? { nil }
    var keySetup: LibraryKeySetup? { nil }
    var keyApproval: LibraryKeyApproval? { nil }
    func makeThisDeviceAKey() async {}
    func openWithoutUnread() async {}
    func getFreshCopy() async {}
    func checkKeys() async {}
    func retireComputerKeys() async {}
    func bringInTerms(for plan: CombinePlan) -> LibraryApproval? { nil }
    func makeThisDeviceAKeyForBringIn() async {}
    func checkBringInKeys() async {}
    func makePasskeyForBringIn() async {}
    func bringInAfterTheWait() async {}
    var combinedInto: LibrarySuccessor? { nil }
    @discardableResult func openKeptLibrary() async -> LibraryState { state }
    var combineState: LibraryCombineState { .idle }
    var asideLibraries: LibraryPair? { nil }
    var importedLibraries: LibraryPair? { nil }
    var pendingClosePublication: LibraryPair? { nil }
    func previewCombineAside(_ pair: LibraryPair) async throws -> CombinePlan { throw SessionError.notReady }
    func prepareCatalog(_ pair: LibraryPair, reviewed: CombinePlan) async throws -> CombinePlan { throw SessionError.notReady }
    func requestImportAccess(_ pair: LibraryPair) async throws { throw SessionError.notReady }
    func combineAside(_ pair: LibraryPair) async {}
    func closeAside(_ pair: LibraryPair) async throws { throw SessionError.notReady }
    func retryClosePublication(_ pair: LibraryPair) async throws { throw SessionError.notReady }
    func previewRemoveImported(_ pair: LibraryPair) async throws -> [String: Int] { throw SessionError.notReady }
    func removeImported(_ pair: LibraryPair) async throws { throw SessionError.notReady }
    func finishReturn(_ pair: LibraryPair) async throws { throw SessionError.notReady }
    func continueWithoutCombining() async {}
    var journey: LibraryJourney? { nil }
    func keepSeparate(using side: LibrarySide) async {}
    func bringIn(_ pair: LibraryPair) async {}
    func refreshJourney() async {}
    func showApproval(_ request: String?, on screen: UUID) {}
    func stopBringingInHere() async {}
    func keptKeyRequest(named name: String) async -> String? { nil }
    var devicesAsking: [LibraryDeviceRequest] { [] }
    func refreshRequests() async {}
    func watchRequests(every interval: Duration) async {}
    func watchAnotherDevice(every interval: Duration) async {}

    #if DEBUG
    func openRehearsal(address: String, keyFile: URL, scratch: URL) async throws { throw SessionError.notReady }
    #endif
    var libraryAddress: String? { nil }
    var canUseAnotherLibrary: Bool { false }
    var canChangeKeys: Bool { true }
    var canFindHostedLibrary: Bool { false }
    var followAlong: Bool? { nil }
    func setFollowAlong(_ on: Bool) {}
    var canLetDevicesIn: Bool { canChangeKeys }
    func contentsIfSetAside() async -> LibraryContents? { nil }
    var signInNeedsLeaveFirst: Bool { false }
    func askAgain() async {}
    func useLibrary(address: String) async {}
    func findHostedLibrary(setupCode: String?) async {}
    func keyRequest(named name: String) async -> String? { nil }
    var pendingKey: LibraryPendingKey? { nil }
    var ownKeyIDs: Set<String> { [] }
    var accessParts: [String] { [] }
    func finishPendingKey() async {}
    var waitingChanges: [LibraryWaitingChange] { [] }
    func finishChange(_ shown: LibraryWaitingChange) async {}
    func renewalReview(for access: LibraryAccess) async -> LibraryRenewal? { nil }
    func giveAccessAgain(_ review: LibraryRenewal, until end: Date?) async -> LibraryRenewal.Result { .reviewAgain }
    func changeAccess(_ id: String, reads: [String], suggests: [String], changes: [String], ends: Date?, reviewed: LibraryRenewal?) async {}
    func accept(_ suggestion: LibrarySuggestion) async {}
    func decline(_ suggestion: LibrarySuggestion) async {}
    func answer(_ suggestions: [LibrarySuggestion], accept: Bool) async -> [LibrarySuggestion.ID: SuggestionAnswer] { [:] }
}

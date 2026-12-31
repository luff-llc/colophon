import ColophonKit
import ColophonKeys
import ColophonKitStorage
import Foundation
import Observation
import os

/// The device's library for one app: opening, making and leaving it, passkeys, and the journey for another library's
/// records. The rest lives beside it, one part per file: `+SyncStatus`, `+Keys` (keys, devices, access), `+Homes`,
/// `+Join` (another library, waiting, put-back), `+LetIn` (devices asking to join) and `+Suggestions`.
@MainActor @Observable public final class DeviceLibraryFlow: LibraryFlow {
    public internal(set) var state: LibraryState = .starting {
        // Another library's records always come with the journey's Found screen (`arrive(at:records:)`).
        didSet {
            if case .otherLibrary = state { assert(journey != nil, "otherLibrary without a journey") }
            // Every change of what the app shows, by case name only, so a log says which step moved the screen.
            if Self.label(oldValue) != Self.label(state) {
                Self.trace("flow state \(Self.label(oldValue)) -> \(Self.label(state))\(journey.map { " (journey \(Self.label($0.step)))" } ?? "")")
            }
            // The kept rows are for one launch of one library: they stay only from its start until the app takes over.
            switch state {
            case .open: break
            case .starting where oldValue == .starting: break
            default: openingScreen = nil
            }
        }
    }
    public internal(set) var session: ColophonSession? {
        didSet {
            oldValue?.onVerifiedRemoval = nil
            session?.onVerifiedRemoval = { [weak self] in self?.memberWasRemoved() }
            oldValue?.openingScreen = nil
            if let make = settings.openingScreen {
                session?.openingScreen = { [weak session] in session.flatMap { $0.hasUsableContent ? make($0) : nil } }
            }
            // Every finished pass of the app's library, at launch, behind it or later, counts as this device's last sync.
            oldValue?.onSynced = nil
            session?.onSynced = { [weak self, weak session] in if let self, let session { self.noteSynced(session) } }
            if oldValue !== session { watchKeys(); observedRevision = nil; observeOpenLibrary(); readFollowAlong() }
            // Once the app works on the kept library, its session is what a preview reads: the kept reader goes. (The
            // earlier library's reader stays: it opens every collection, which the app's own session doesn't.)
            if let id = session?.libraryID, id == asideLibraries?.kept, let held = asideReaders.removeValue(forKey: id),
               held !== session {
                held.stopSync()
                Task { await held.lock() }
            }
        }
    }
    public internal(set) var isWorking = false
    public internal(set) var notice: LibraryNotice? { didSet { if notice != nil { openingScreen = nil } } }
    /// The app's first rows as this device last saved them (`LibraryFlowSettings.openingScreen`), from the moment the
    /// launch decides to open that library until the app dismisses them (`dismissOpeningScreen`). Nil when anything else
    /// decides what shows: another library, a wait for iCloud, a removal, a notice. A picture: never the library's state.
    public private(set) var openingScreen: Data? { didSet { if openingScreen == nil { openingScreenOf = nil } } }
    /// The library whose kept rows are shown, or still being read. Whatever takes the rows away also stops a late read.
    @ObservationIgnored private(set) var openingScreenOf: String?
    /// The app shows the library itself now.
    public func dismissOpeningScreen() { openingScreen = nil }
    #if DEBUG
    func showForTests(_ rows: Data) { openingScreen = rows }
    #endif
    /// How many of the app's files iCloud still holds, while the flow waits for them; nil when it isn't waiting.
    public private(set) var downloading: Int? { didSet { if downloading != nil { openingScreen = nil } } }
    /// Called when files iCloud had moved off this device are all back, from any entry point, so an app can say later how to
    /// keep them here. Not called when none was missing, nor when iCloud stopped sending.
    @ObservationIgnored public var recordsArrived: (@MainActor () -> Void)?
    /// The library opens from the records the app started with, not from a library those were brought into.
    public var opensStartingRecords: Bool { app.privateContainer == originalApp.privateContainer }
    /// The card for the computer that makes this device a key, after `makeThisDeviceAKey()`; nil once it did.
    public internal(set) var keyApproval: LibraryKeyApproval?
    public private(set) var combineState: LibraryCombineState = .idle
    /// The journey for another library's records on this device: where the person is and which library the app opens.
    public private(set) var journey: LibraryJourney?
    public var combinedInto: LibrarySuccessor? { session?.combinedInto }
    /// From Another Device needs a library to set aside on this device and a meeting place at the app's default home.
    public var canAskAnotherDevice: Bool { canUseAnotherLibrary && HomeInbox.meetingPlace(settings.defaultHomeBase) != nil }
    public var unsentItemsIfLeft: Int? {
        guard allowsDeviceLibraryActions, let session, session.hasUsableContent else { return nil }
        // Screens read this from their bodies (a confirmation's message is built with the view), so it comes from what the
        // session holds: listing the folder here held the main thread 0.4 s at 40,000 episodes.
        guard session.hasItems else { return 0 }
        guard session.homes.isEmpty else { return nil }
        // The app's own count of its items (a book, not its operation and state files), when the app gives one.
        if let count = settings.itemCount?(session) { return count }
        // Only an app with no count of its own lists the folder. It changes only with the session's records, so the
        // answer is kept until the session or its revision changes.
        let key = UnsentKey(session: ObjectIdentifier(session), revision: session.revision)
        if let cached = unsentItemsCache, cached.key == key { return cached.value }
        guard let entries = try? app.records.resolve().listing() else { return nil }
        let value = LibraryRecords.itemCount(entries)
        unsentItemsCache = (key, value)
        return value
    }
    private struct UnsentKey: Equatable { let session: ObjectIdentifier; let revision: UInt64 }
    @ObservationIgnored private var unsentItemsCache: (key: UnsentKey, value: Int)?
    public var protection: LibraryProtection { protection(for: session?.libraryKeys ?? []) }

    /// A key held on this device changes the library's keys: the device's own key, or a passkey stored for it here.
    /// Asked of the library shown: during a bring-in the device's selected library is the kept one, and the page may
    /// show the earlier one, whose keys are its own.
    public var canChangeKeys: Bool {
        guard allowsDeviceLibraryActions, let session, let shown = session.libraryID else { return false }
        let control = Set(session.libraryKeys.filter {
            $0.roles.contains(.control) && !$0.suspended && !$0.provisional
        }.map(\.id))
        if [deviceOwnerID, deviceKeyID].contains(where: { $0.map(control.contains) == true }) { return true }
        // Passkey sign-in stores the passkey for its library only after checking it can change that library's keys.
        guard let stored = (try? app.keychain.savedLibrary(shown))?.ownerPasskey,
              let id = (try? KeyDescriptor(stored: stored)).flatMap({ try? accountKeyId(signing: $0.signing) }) else { return false }
        return control.contains(id)
    }

    public var passkeyNudgeDue: Bool {
        // The nudge says the library lives on this device only and nothing was sent anywhere: true only without a home,
        // and only where this device can add the passkey.
        guard let session, session.hasUsableContent, protection == .thisDeviceOnly, home == nil, homes.isEmpty, canChangeKeys,
              nudgeLoaded, nudge.count < 3 else { return false }
        let now = settings.now()
        if let last = nudge.last {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = .gmt
            return calendar.date(byAdding: .month, value: 1, to: last).map { now >= $0 } ?? false
        }
        return settings.itemCount.map { $0(session) >= settings.nudgeItemCount } == true
            || created.map { now.timeIntervalSince($0) >= settings.nudgeAge } == true
    }

    /// When each authority entry was signed, by its seq: what dates keys ("made 3 Dec") and devices ("added 3 Dec").
    /// Read from the verified history once per change to the library's keys and members, never from a view.
    var entryDates: [UInt64: Date] = [:]
    @ObservationIgnored var entryDatesHead: UInt64?
    @ObservationIgnored var keyWatch: Task<Void, Never>?

    @ObservationIgnored var requestedDeviceKey: String?
    @ObservationIgnored var deviceKeyAdopted = false
    /// Libraries and keys this process already tried to write the app's everyday use for (`keepEverydayUse`).
    @ObservationIgnored var everydayUseTried: [String: Task<Bool, Never>] = [:]
    /// Why the last everyday-use attempt wrote nothing, for tests and the developer's console.
    @ObservationIgnored var everydayUseWhyNot: String?
    public internal(set) var leavingBehind: LibraryLeavingBehind?
    public internal(set) var unsent: LibraryUnsent?
    public internal(set) var unsentKeptOut = 0
    /// The last look at it failed, so the next change of any kind brings another.
    @ObservationIgnored var unsentUnread = false
    /// An earlier key of this device left something unsent, also when `unsent` says nothing of it because the person knows.
    @ObservationIgnored var unsentLeft = false
    /// The last request `allow` saved.
    @ObservationIgnored var allowedReview: UUID?
    /// The change `leavingBehind` asks about, to run again when the person goes ahead.
    @ObservationIgnored var changeLeavingBehind: (@MainActor () async -> Void)?
    /// What stays undone when they don't, for a change whose first part is made.
    @ObservationIgnored var undoneLeavingBehind: (@MainActor () -> LibraryNotice?)?

    struct HeldKey: Equatable {
        let note: PendingLibraryKey
        let id: String
        let kind: LibraryPendingKey.Kind
    }
    /// `DeviceAccount.pendingLibraryKey`, read from the keychain when it can change, not from a view.
    var pendingKeyHeld: HeldKey?

    /// The library's passkey this device signs with, when it opened the library with one (`DeviceAccount.ownerPasskey`).
    @ObservationIgnored var ownerPasskeyID: String?
    /// The passkey the open session was found to sign with, where `ownerPasskeyID` didn't say.
    var signingPasskeyID: String?
    /// Whether the library's changes wait, as of the last look (`refreshDates`).
    var changesWait = false
    /// What `endingAccessFile` said when the library opened: the app was stopped in that step.
    @ObservationIgnored var cutShort: EndingAccess?
    var endingAccessFile: URL { originalApp.privateContainer.appendingPathComponent("library-ending-access.json") }

    public internal(set) var home: LibraryHome?
    /// The end of the open test library, while it lasts; nil for a library that lasts.
    public private(set) var testLibraryEnds: Date?

    /// The device's follow-along switch, for the library this app has open; nil until this app has something to tell
    /// (`offerFollowAlong`).
    public private(set) var followAlong: Bool?

    public func setFollowAlong(_ on: Bool) {
        guard followAlong != nil, followAlong != on else { return }
        // Off holds in this app even when the keychain refuses; on only once it is kept.
        do {
            try originalApp.keychain.setFollowsAlong(on, in: session?.libraryID)
            followAlong = on
            offNotKept = false
        } catch {
            if !on { followAlong = false; offNotKept = true }
        }
    }
    /// The person turned it off here and the keychain still says on: that isn't read back as their word.
    @ObservationIgnored private var offNotKept = false

    /// This app tells what the person does (`Library.onFollowAlong`), so its screens show the switch.
    package func offerFollowAlong() { followAlong = (try? originalApp.keychain.followsAlong(in: session?.libraryID)) ?? false }

    /// Another app on the device may have turned it on or off meanwhile. What can't be read (a device locked since it
    /// started) leaves it as it was.
    package func readFollowAlong() {
        guard followAlong != nil else { return }
        if offNotKept {
            do { try originalApp.keychain.setFollowsAlong(false) } catch { return }
            offNotKept = false
        }
        guard let on = try? originalApp.keychain.followsAlong(in: session?.libraryID), on != followAlong else { return }
        followAlong = on
    }

    private let originalApp: DeviceApp
    /// The app as it opens its own library, in its own container: where the earlier library's records stay.
    var ownApp: DeviceApp { originalApp }
    var app: DeviceApp
    /// The last change made in a collection this app doesn't open (`add`), until it is sent and closed.
    @ObservationIgnored var adding: Task<Void, Never>?
    /// The session `adding` has open on the library beside the app's own, locked wherever that one is before its library is
    /// left or its records move; and how many calls of `add` wait for their turn.
    @ObservationIgnored var addingSession: ColophonSession?
    @ObservationIgnored var addsWaiting = 0
    /// What an earlier `add` left unsent is being sent, or waits its turn to be (`sendAdded`). For each collection's mark:
    /// how often in a row a home didn't take what it holds, and when to try again.
    @ObservationIgnored var sendsAdded = false
    @ObservationIgnored var addedRefusals: [URL: (times: Int, again: ContinuousClock.Instant)] = [:]
    /// The question `add(_:askingPerson:)` has on screen, and how it is asked: always by the SDK, except in a test.
    @ObservationIgnored var askingPerson: Task<Bool, any Error>?
    @ObservationIgnored var finishesAdding = false
    @ObservationIgnored var asksPerson: @MainActor @Sendable (PersonQuestion) async throws -> Bool = {
        try await WebAuthnPresentationContext.ask($0)
    }
    /// The bring-in whose kept library this app opened in place of its earlier one.
    private var continued: LibraryPair?
    /// The earlier library whose records are all in the open one, which this app opened in its place; nil otherwise. Set
    /// together with `session`: an app that shows an item of that library, or plays it, goes on in this one instead of
    /// starting over. Any other change of library is another library.
    public var continuedLibrary: String? {
        guard let continued, session?.libraryID == continued.kept else { return nil }
        return continued.source
    }
    public internal(set) var asideLibraries: LibraryPair? {
        didSet {
            if oldValue != asideLibraries {
                if journey?.pair != asideLibraries { journey = nil }
                pendingClose = nil
                reviewedAside = nil
                confirmedRemoval = nil
                importedReview = nil
                choiceCheck?.cancel()
                dropAsideReaders()
            }
        }
    }
    /// The libraries read for a bring-in (the earlier one with every collection, the kept one when it is not open), kept
    /// open while their pair stands so a preview, the watch every 30 seconds and the copy each load them once, not every
    /// time. Locked by `enteredBackground()` when the app leaves the foreground; unlocked again on next use.
    private var asideReaders: [String: ColophonSession] = [:]

    /// While this app writes to the earlier library, only the kept home sees an owner approve there.
    /// Follow an existing reader for the confirmed request. Never open a library to watch it.
    package var approvalReader: ColophonSession? {
        guard let journey, journey.pair == asideLibraries, journey.working == .earlier,
              session?.libraryID == journey.pair.source,
              case .approval(let approval) = journey.step, case .anotherDevice = approval.route,
              approval.request != nil, !approval.expired,
              let reader = asideReaders[journey.pair.kept], reader.libraryID == journey.pair.kept,
              reader.hasUsableContent else { return nil }
        return reader
    }

    @ObservationIgnored private var visibleApprovals: [UUID: String] = [:]

    public func showApproval(_ request: String?, on screen: UUID) {
        visibleApprovals[screen] = request
    }

    package func approvalChanged(in reader: ColophonSession, receivedNotice: Bool) async {
        guard approvalReader === reader, case .approval(let approval) = journey?.step,
              let request = approval.request else { return }
        // A stream notice is a hint, never permission. Give the first one a single interactive
        // refresh across all windows watching this request. Reconnects and repeats keep the budget.
        let visible = receivedNotice && visibleApprovals.values.contains(request)
        if visible { visibleApprovals = visibleApprovals.filter { $0.value != request } }
        await scheduler.approvalChanged(journeyJob, visible: visible)
    }
    /// The journey's read after a launch or an adoption: runs after the library is open, never before.
    @ObservationIgnored private var journeyRefresh: Task<Void, Never>?
    /// An arrival's check of what Found would bring, while it reads on behind Found (`askOnlyWithSomethingToBring`).
    @ObservationIgnored private var foundCheck: (pair: LibraryPair, task: Task<CombinePlan?, Never>)?

    /// The kept library read from its home for a choice that waits on this device, behind the open library.
    @ObservationIgnored private var choiceCheck: Task<Void, Never>?

    private func dropAsideReaders() {
        let readers = asideReaders.values
        asideReaders = [:]
        lastJourneyRead = nil
        for reader in readers {
            reader.stopSync()
            Task { await reader.lock() }
        }
        if let worker = session?.worker { Task { await worker.dropCombineReader() } }
    }

    /// Locks the libraries held for a bring-in, lets go of the open library's full reader, and stops the journey's
    /// background read: iOS ends an app suspended holding their files. `Library` calls it when the app enters the
    /// background; the open library itself stays open.
    package func enteredBackground() async {
        journeyRefresh?.cancel()
        journeyRefresh = nil
        await endChoiceCheck()
        for reader in asideReaders.values { await reader.lock() }
        await session?.worker.dropCombineReader()
    }

    /// A held reader for `id`, unlocked if the app locked it, or nil when none is held or it can't be used any more.
    private func heldReader(_ id: String) async -> ColophonSession? {
        guard let reader = asideReaders[id] else { return nil }
        if reader.phase == .locked { await reader.unlock() }
        guard reader.libraryID == id, reader.hasUsableContent || reader.combinedInto != nil else {
            asideReaders[id] = nil
            return nil
        }
        return reader
    }
    public var importedLibraries: LibraryPair? {
        guard let pair = asideLibraries, importedReview != nil, session?.libraryID == pair.kept else { return nil }
        return pair
    }
    /// The source is frozen locally, but its home or shared device copy may still need the signed change.
    public var pendingClosePublication: LibraryPair? {
        guard let pendingClose, session?.libraryID == pendingClose.pair.kept else { return nil }
        return pendingClose.pair
    }
    private var pendingClose: (pair: LibraryPair, head: String)?
    private var importedReview: SessionWorker.TakeBackPlan?
    private enum RemovalReview {
        case remove(String)
        case finish
    }
    @ObservationIgnored private var confirmedRemoval: RemovalReview?
    @ObservationIgnored private var reviewedAside: CombinePlan?
    let settings: LibraryFlowSettings
    let ceremonies: any WebAuthnCeremonies
    var deviceOwnerID: String?
    /// This device's own key, whichever library is open: read once (never made just to compare).
    var deviceKeyID: String?
    private var created: Date?
    /// The passkey nudge as recorded in the open library (`library.devices`); held here when it can't be kept there.
    private var nudge = DeviceNudge()
    /// The nudge's record was read from the open library: until then it isn't due (a count of 0 is only a default).
    private var nudgeLoaded = false
    /// What this device decided for each pair of libraries this run, read from and kept in the libraries
    /// (`library.devices`). A choice the libraries can't keep yet (the namespace isn't declared, or the device wasn't
    /// let in with it) also waits in a file on this device (`unkeptFile`) until one can.
    @ObservationIgnored private var heldDecisions: [String: PairDecisions] = [:]
    var pendingApproval: (asking: DeviceAsking, request: AccessRequest, pairing: AccountPairing, context: UUID)?
    /// When the request under review was read.
    var reviewStarted = Date.distantPast
    /// The review the person last ended with They Don't Match or Don't Allow.
    var turnedAway: UUID?
    public internal(set) var waitingRequests: [LibraryJoinRequest] = []
    public internal(set) var anotherDevice: AnotherDeviceCode?
    public internal(set) var awaitingCodeFrom: String?
    /// This device's request at its library's home, while it waits: whether the home keeps it, and its Don't Allow.
    @ObservationIgnored var atHome: (member: String, kept: Bool, declined: Date?)?
    /// The meeting this device opened for From Another Device, while its code shows.
    @ObservationIgnored var meeting: (id: String, place: String)?
    /// The meeting a device of the library answered: this device's request goes there once it is made.
    @ObservationIgnored var answeredMeeting: (id: String, place: String, from: String, delivered: Bool)?
    /// The inbox and the meeting place go over the app's transport, as sync does.
    var inboxTransport: any HomeTransport { app.homeTransport ?? URLSessionHomeTransport() }
    @ObservationIgnored private var removalLock: Task<Void, Never>?
    @ObservationIgnored private var removedSelection: (account: String, member: String, revision: UUID)?
    @ObservationIgnored private var pendingAdoption: ExistingLibrary?
    /// The session that holds the earlier library with the app's own key, for an app that kept its library before
    /// libraries were shared on the device (Taupe 65-68). Set once, when `adopt` finds the pair; nil when the device's
    /// key holds the earlier library. Every reader of the earlier library uses it: opening, previewing, copying.
    @ObservationIgnored private var adoptedEarlier: (account: String, session: ColophonSession)?

    #if DEBUG
    private var isRehearsal = false
    #endif
    var allowsDeviceLibraryActions: Bool {
        #if DEBUG
        !isRehearsal
        #else
        true
        #endif
    }

    public init(app: DeviceApp, settings: LibraryFlowSettings,
                ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies()) {
        var app = app
        app.now = settings.now
        app.appName = settings.appName
        // A device asks for what this app writes in the shared catalog too (app settings, purchases), not only the
        // content parts: a device let in without them could never keep a purchase or read the library's defaults.
        let catalog = Set(LibraryCatalog.defaultNamespaces.map(\.namespace))
        // Every device reads and keeps its own decisions in the library it opens (`library.devices`), whichever app it is,
        // and asks for them. An approver drops that one namespace from the grant while the library doesn't declare it
        // (`SessionWorker.droppingUndeclaredDeviceRecords`); `SessionWorker.catalogPlan` says which devices get it later.
        let decisions = ColophonSession.deviceNamespace
        if !app.namespaces.contains(decisions) { app.namespaces.append(decisions) }
        app.deviceNamespaces += app.namespaces.filter { catalog.contains($0) && !app.deviceNamespaces.contains($0) }
        self.originalApp = app
        self.app = app
        self.settings = settings
        self.ceremonies = ceremonies
        registerJobs()
    }

    // MARK: Background work (jobs of the app's `LibraryScheduler`)

    /// Opening again where something outside the app may have changed: the network, a lock, free space. Runs on a return
    /// to the foreground and when the network changes, and after the wait a busy home asked for; never on a timer.
    @ObservationIgnored let launchJob = JobID("launch.retry")
    /// The journey's check while it waits for approval elsewhere, for the safety period or for a bring-in to finish.
    /// Runs when the open library changes (a home's event or a pass that brought something), on a return to the
    /// foreground, and when the safety period ends; never every 30 seconds.
    @ObservationIgnored let journeyJob = JobID("journey")
    @ObservationIgnored private var observedRevision: (session: ObjectIdentifier, revision: UInt64)?

    var scheduler: LibraryScheduler { originalApp.scheduler }

    private func registerJobs() {
        let scheduler = self.scheduler, launchJob = launchJob, journeyJob = journeyJob
        let launch: @Sendable (JobTrigger) async -> JobNext = { [weak self] trigger in await self?.launchPass(trigger) ?? .idle }
        let journey: @Sendable () async -> JobNext = { [weak self] in await self?.journeyPass() ?? .idle }
        Task {
            await scheduler.register(launchJob, on: [.foreground, .networkChange], trigger: launch)
            await scheduler.register(journeyJob, on: [.foreground, .homeEvent], run: journey)
        }
    }

    /// The machine's wake (a timer or the network) or a return to the app: the machine decides whether that tries
    /// again, and from where.
    func launchPass(_ trigger: JobTrigger) async -> JobNext {
        guard allowsDeviceLibraryActions else { return .idle }
        // The machine's own time came while something else runs: later, or nothing would try again.
        // Any other reason took that time's place, so it stands for it too.
        guard !isWorking, downloading == nil else { return trigger == .time || wakesByItself ? .after(.seconds(30), inBackground: true) : .idle }
        // iCloud had stopped sending the library's files: coming back to the app asks again, as Try Again does.
        if trigger == .foreground, iCloudStopped {
            await performLaunch(quietPasskey: false)
            return .idle
        }
        // Another library's records are the journey's (`arrive`), not the launch machine's: the machine still stands
        // where the launch handed them over, so a return to the front would show the opening screen over Found and
        // never finish it (gate, Dec 16: Found withdrawn to Taupe's opening screen 10 s after the return).
        // Not where the machine rests and named a time to try again: an app that switched to another library keeps its
        // earlier one beside it, and still waits for that library to open.
        if pendingAdoption != nil || (asideLibraries != nil && !(wakesByItself && restsUnopened)) {
            Self.trace("launch pass skipped on \(trigger): the journey owns this screen")
            return .idle
        }
        isWorking = true
        defer { isWorking = false }
        // Found records stay in front of the person, with what was said over them, unless the launch ends elsewhere.
        if case .foundRecords = state { launchChecking = state }
        defer { launchChecking = nil }
        wakesByItself = false
        // Whoever comes back hears again what is wrong with the device, also after closing it.
        if trigger == .foreground, notice != behindFound?.machine { behindFound = nil }
        await drive(trigger == .foreground ? .foreground : .wake)
        return .idle
    }

    private var restsUnopened: Bool {
        switch state {
        case .unreachable, .cannotOpen(.other): true
        default: false
        }
    }

    private func journeyPass() async -> JobNext {
        switch journey?.step {
        case .approval, .waiting, .bringing: break
        default: return .idle
        }
        if let session, session.phase.isStopped || session.phase == .denied { return .idle }
        await refreshJourney()
        if case .waiting(let wait) = journey?.step {
            let seconds = wait.due.timeIntervalSince(settings.now())
            if seconds > 0 { return .after(.milliseconds(Int64(seconds * 1_000) + 50), inBackground: true) }
        }
        return .idle
    }

    /// The open library changed (a sync pass or a home's event brought something): a waiting journey looks again.
    private func observeOpenLibrary() {
        guard let session else { observedRevision = nil; return }
        withObservationTracking {
            _ = session.revision
        } onChange: { [weak self] in
            Task { @MainActor in self?.openLibraryChanged() }
        }
    }

    private func openLibraryChanged() {
        guard let session else { observedRevision = nil; return }
        let mark = (ObjectIdentifier(session), session.revision)
        defer { observeOpenLibrary() }
        guard observedRevision.map({ $0.session != mark.0 || $0.revision != mark.1 }) ?? true else { return }
        observedRevision = mark
        // The earlier library is the one the app writes to while it waits: its changes (a playing position every few
        // seconds) say nothing about an approval or a safety period, which are the kept library's. Looking again at each
        // one read both libraries over and over: 1.7 s of CPU a minute playing in the background (gate, Dec 17). The
        // safety period ends on its own time, and a return to the foreground looks again.
        if let pair = journey?.pair, session.libraryID == pair.source {
            switch journey?.step {
            case .approval, .waiting: return
            default: break
            }
        }
        switch journey?.step {
        case .approval, .waiting, .bringing:
            let job = journeyJob, scheduler = self.scheduler
            Task { await scheduler.fire(job, .homeEvent) }
        default: break
        }
    }

    /// Opens this device's library.
    public func start() async {
        guard allowsDeviceLibraryActions, !isWorking, session == nil, pendingAdoption == nil else { return }
        // The system passkey sheet comes up by itself once per process. Try Again, and coming back to the app, never
        // raise it again: signing in stays one tap away in Use a Library You Already Have.
        let quiet = !quietPasskeyTried
        quietPasskeyTried = true
        await OpenTiming.measure("launch") { await performLaunch(quietPasskey: quiet, expires: testLibraryExpiry) }
        scheduleRestoredJourneyRefresh()
    }

    /// A journey restored at launch past Found reads both libraries once, whether or not a journey screen is open: an
    /// interrupted copy resumes, and approval or the safety period shows its real step instead of the restored one. It
    /// runs after the library is open, in the background, so launch never waits for it (build 71 read both libraries
    /// before the app showed anything). The journey's step shows when the read finishes.
    private func scheduleRestoredJourneyRefresh() {
        guard let pair = journey?.pair, let record = decisions(pair), record.choice == .bringIn, !record.broughtIn
        else { return }
        journeyRefresh?.cancel()
        journeyRefresh = Task { [weak self] in
            // One background activity for the whole read, so its many short locks don't each ask for one.
            let activity = LockActivity.hold("Colophon library journey")
            defer { activity.release() }
            guard !Task.isCancelled else { return }
            await OpenTiming.measure("journey.launchRead") { await self?.refreshJourney() }
        }
    }
    @ObservationIgnored private var quietPasskeyTried = false
    /// The last launch ended because iCloud stopped sending files.
    @ObservationIgnored private var iCloudStopped = false
    /// The library an arrival couldn't read the person's decision from (`readingChoice`).
    @ObservationIgnored private var unreadChoice: UnreadChoice?
    /// iCloud stopped sending the files an arrival waited for.
    @ObservationIgnored private var arrivalWaitsForICloud: StorageError?

    // The launch in progress, for the core's device machine (`drive`).
    @ObservationIgnored var machine = DeviceMachine()
    /// The engine an effect opened, until the machine says whether it is shown.
    @ObservationIgnored private var pendingCandidate: ColophonSession? {
        didSet { if let pendingCandidate { candidateForTests?(pendingCandidate) } }
    }
    /// Test hook: called with a library as soon as an effect has it, before it is read or shown.
    @ObservationIgnored var candidateForTests: (@MainActor (ColophonSession) -> Void)?
    /// An open the passkey already did, reported when the machine asks to open.
    @ObservationIgnored private var pendingOpened: DeviceMachine.Opened?
    /// This device's request while it waits to be let in.
    @ObservationIgnored private var pendingRequest: DeviceRequest?
    @ObservationIgnored private var launchRecords: LibraryRecords?
    /// The listing `launchRecords` was read from, until the launch opens the library or does anything else to the records.
    @ObservationIgnored private var launchListing: [MediumEntry]?
    @ObservationIgnored private var launchMember: String?
    @ObservationIgnored private var launchExpiry: Duration?
    @ObservationIgnored private var launchQuietPasskey = true
    @ObservationIgnored private var launchSelected: String?
    /// The waiting screen a check started from: a check that can't reach the home leaves it waiting.
    @ObservationIgnored private var launchChecking: LibraryState?
    /// The library that takes the open one's place at the end of a bring-in, while it opens.
    @ObservationIgnored private var replacingOpen: String?
    /// The records looked like this device's own unfinished library but weren't: launch treats them as found records.
    @ObservationIgnored private var unfinishedRejected = false
    /// An effect opened an engine in this launch: the next Open the machine names is a new arrival.
    @ObservationIgnored private var openedNow = false

    /// Waits for the journey's background read after a launch or an adoption, for tests and hosts that must see its step.
    public func journeyRefreshFinished() async { await journeyRefresh?.value }

    private var testLibraryExpiry: Duration? {
        #if DEBUG
        settings.testLibraryExpiry
        #else
        nil
        #endif
    }

    /// A test home on this machine over plain `http`: only when the app gave the flow a transport that sends there
    /// (`DeviceApp.homeTransport`, set by a debug build). Every other home must be `https`.
    var allowsLoopbackHome: Bool { app.homeTransport?.allowsLoopbackHTTP == true }

    private func provisionedHome() -> HomeConfiguration? {
        guard let homeRequest = settings.homeRequest else { return nil }
        let base = settings.defaultHomeBase
        return HomeConfiguration(endpoint: base, label: settings.defaultHomeLabel, request: { id in
            let address = base.appendingPathComponent(id)
            let bytes = try await homeRequest(id, address)
            let body = SessionWorker.requestBody(bytes)
            guard body.account == id,
                  body.endpoints.contains(where: { SessionWorker.base($0) == SessionWorker.base(address.absoluteString) })
            else { throw CombineFailure.homeRequired }
            return bytes
        }, transport: app.homeTransport)
    }

    /// The source stays in the app's original store. The selected library has its own replica and journal.
    func keptApp(_ account: String) throws -> DeviceApp {
        guard account.count == 64, account.allSatisfy(\.isHexDigit) else { throw SessionError.destinationChanged }
        var kept = originalApp
        kept.privateContainer = originalApp.privateContainer.appendingPathComponent("Libraries", isDirectory: true)
            .appendingPathComponent(account, isDirectory: true)
        kept.records = .privateContainer(kept.privateContainer)
        return kept
    }

    @discardableResult
    private func checkAside(_ pair: LibraryPair, publishing: Bool = false) async throws -> LibraryRecords {
        func current() -> Bool { (publishing ? pendingClosePublication : asideLibraries) == pair }
        guard allowsDeviceLibraryActions, pair.source != pair.kept, current()
        else { throw SessionError.destinationChanged }
        let records = try await LibraryRecords.inspect(originalApp.records, now: settings.now())
        guard records.account == pair.source, current(),
              try originalApp.keychain.selected()?.account == pair.kept,
              session == nil || session?.libraryID == pair.kept || session?.libraryID == pair.source
        else { throw SessionError.destinationChanged }
        return records
    }

    /// The app switched to the kept library at the end of a bring-in (the pair's decisions say kept and brought in):
    /// open it, and finish what the switch left: a close to publish, or a return to the earlier library the person
    /// started (the kept library's own record then says earlier, written before its take-back).
    private func reopenKept(_ pair: LibraryPair) async throws -> Bool {
        // Brought in: on the kept library, or returning from it (a return keeps `broughtIn` until the take-back is done).
        guard let decided = decisions(pair), decided.broughtIn else {
            Self.trace("reopen kept: the record isn't brought in (\(Self.describe(decisions(pair))))")
            return false
        }
        let continuedBefore = continued
        continued = pair
        do { try await showKept(pair.kept) } catch { continued = continuedBefore; throw error }
        // The kept library's own record is the newer side: a return the person started is written there first.
        // Unread, what is held stays: it says brought in, which is this library.
        do { try await loadDecisions(pair, from: session) }
        catch { Self.trace("reopen kept: its record couldn't be read, keeping \(Self.describe(decisions(pair)))") }
        let records = try await checkAside(pair)
        let head = records.verifiedHead
        combineState = .idle
        importedReview = nil
        let returning = decisions(pair)?.side == .earlier
        // Read the local copy only. A freeze can reach disk before publication.
        guard let source = try? await openAsideSource(pair.source, localOnly: true) else {
            Self.trace("reopen kept: the earlier library's local copy didn't open")
            if returning {
                setJourney(pair, working: .kept, step: .broughtIn)
                journey?.returnPending = true
                journey?.failure = .earlierUnreadable
            }
            return true
        }
        if let successor = source.combinedInto {
            guard successor.into == pair.kept, let head,
                  let frozen = try? await LibraryCombine.frozen(source, at: head) else {
                asideLibraries = nil
                notice = LibraryNotice(kind: .couldNotFinish)
                return true
            }
            Self.trace("reopen kept: the earlier library closed into the kept one; frozen \(frozen)")
            if frozen {
                asideLibraries = nil
                // The earlier library's history says it closed into the kept one: only its publication can be left.
                if !closePublished(pair: pair, head: head) { pendingClose = (pair, head) }
                return true
            }
        }
        if returning {
            // A return started and not finished (its last step writes `broughtIn` false): the app stays on the kept
            // library and the screen offers to finish it, whether or not the take-back reached the home.
            try await checkAside(pair)
            importedReview = try? await session?.worker.importedReview(from: pair.source)
            combineState = .done(successor: nil)
            setJourney(pair, working: .kept, step: .broughtIn)
            journey?.returnPending = true
            return true
        }
        try await checkAside(pair)
        importedReview = try? await session?.worker.importedReview(from: pair.source)
        combineState = importedReview == nil ? .idle : .done(successor: nil)
        setJourney(pair, working: .kept, step: .broughtIn)
        return true
    }

    /// Whether the earlier library's close reached where its other devices read it. Only the mark that publishing wrote
    /// says so: a check never publishes (a freeze can reach disk before its publication, and the person finishes it).
    private func closePublished(pair: LibraryPair, head: String) -> Bool {
        decisions(pair)?.closed == head
    }

    private func openAsideSource(_ id: String, localOnly: Bool = false) async throws -> ColophonSession {
        if let held = await heldReader(id) {
            if !localOnly {
                do { try await Self.syncForCombine(held) }
                catch CombineFailure.homeRequired { throw EarlierHomeUnreachable() }
            }
            return held
        }
        let source = try await openAsideSourceAnew(id, localOnly: localOnly)
        if asideLibraries?.source == id { asideReaders[id] = source }
        return source
    }

    /// Fails the read of a library's copy on this device, by its ID, as a full disk or a newer format would.
    #if DEBUG
    static var copyFailuresForTests: [String: any Error] = [:]
    #endif
    private static func failForTests(_ library: String) throws {
        #if DEBUG
        if let failure = copyFailuresForTests[library] { throw failure }
        #endif
    }

    private func openAsideSourceAnew(_ id: String, localOnly: Bool) async throws -> ColophonSession {
        try Self.failForTests(id)
        let note = try originalApp.keychain.savedLibrary(id)
        let credentials = adoptedEarlier?.account == id ? adoptedEarlier?.session.worker.configuration : nil
        if credentials == nil, try !originalApp.keychain.hasMemberKey() { throw NoAccessToEarlier() }
        let home = credentials?.homes.first?.endpoint ?? note?.home
        let folder = originalApp.privateContainer.appendingPathComponent("Sources", isDirectory: true)
            .appendingPathComponent(id, isDirectory: true)
        func read(home: URL?) async throws -> ColophonSession {
            let configured = home.map {
                HomeConfiguration(endpoint: $0, transport: credentials?.homes.first?.transport ?? originalApp.homeTransport)
            }
            // An empty engine scope reads every collection this source key can open, including
            // the ones the destination will list under items it cannot bring in.
            var config = SessionConfiguration(memberLabel: originalApp.deviceLabel, namespaces: [], access: [.read],
                location: originalApp.records, privateContainer: folder, keys: try credentials?.keys ?? originalApp.keychain.keys(of: id),
                ownerController: NoOwnerHere(), homes: configured.map { [$0] } ?? [],
                deviceSecrets: credentials?.deviceSecrets ?? originalApp.keychain.secrets, now: settings.now)
            config.combineSourceOnly = true
            config.scheduler = originalApp.scheduler
            config.appName = originalApp.appName
            let source = ColophonSession(configuration: config, expectedAccount: id)
            source.stopSync()
            await source.restore()
            guard source.libraryID == id, source.hasUsableContent || source.combinedInto != nil else {
                Self.trace("earlier library didn't open: \(Self.label(source.phase))")
                if [.waitingForApproval, .denied].contains(source.phase) { throw NoAccessToEarlier() }
                if source.phase == .updateRequired { throw ColophonError.newerFormat(code: "newerFormat", detail: "") }
                throw source.lastFailure ?? SessionError.notReady
            }
            return source
        }
        var source = try await read(home: home)
        // A local note can predate a home added by another device. Use the endpoint in verified history.
        if home == nil, !source.homes.isEmpty {
            guard let address = (source.homes.first(where: { $0.primary }) ?? source.homes.first)?.endpoints.first,
                  let endpoint = URL(string: address) else { throw EarlierHomeUnreachable() }
            source = try await read(home: endpoint)
        }
        if !localOnly {
            do { try await Self.syncForCombine(source) }
            catch CombineFailure.homeRequired { throw EarlierHomeUnreachable() }
        }
        return source
    }

    /// The earlier library's own history says this device's key reads nothing in it, so it holds nothing this device
    /// recorded either. Any other failure to open says neither.
    struct NoAccessToEarlier: Error {}

    /// The earlier library's verified history says it was closed into the kept one.
    struct ClosedIntoKept: Error {}

    /// The earlier library's home didn't answer while it was read for a bring-in (not the kept library's home).
    struct EarlierHomeUnreachable: Error {}

    private static func passStoppedShort(_ library: ColophonSession) -> Bool {
        let faults = library.homeFaults, issues = library.homeIssues
        guard !faults.isEmpty || !issues.isEmpty else { return false }
        return faults.allSatisfy { $0.fault.kind == .more } && issues.allSatisfy { $0.problem.isPassLimit }
    }
    private static func syncForCombine(_ library: ColophonSession) async throws {
        if library.hasConfiguredHomes {
            var synced = await OpenTiming.measure("preview.sync") { await library.syncNow() }
            // A large library doesn't fit in one pass: a pass that stopped only at its own step limit, or with the home
            // saying it has more to send (`.more`), moved forward, so the next one carries on. The home is unreachable
            // only when a pass fails for another reason.
            var passes = 1
            while passes < HomeLimits.combinePasses, Self.passStoppedShort(library) {
                passes += 1
                synced = await OpenTiming.measure("preview.sync") { await library.syncNow() }
            }
            guard synced, library.homeFaults.isEmpty, library.homeIssues.isEmpty
            else { throw CombineFailure.homeRequired }
        }
        guard library.hasUsableContent || library.combinedInto != nil else { throw SessionError.notReady }
    }

    private func openAsideKept(_ id: String, localOnly: Bool = false) async throws -> ColophonSession {
        if let session, session.libraryID == id {
            if !localOnly { try await Self.syncForCombine(session) }
            return session
        }
        if let held = await heldReader(id) {
            if !localOnly { try await Self.syncForCombine(held) }
            return held
        }
        let library = try await openAsideKeptAnew(id, localOnly: localOnly)
        if asideLibraries?.kept == id { asideReaders[id] = library }
        return library
    }

    private func openAsideKeptAnew(_ id: String, localOnly: Bool) async throws -> ColophonSession {
        // Local only means this device's copy: never made, fetched or caught up here. A kept library this device has no
        // copy of yet is read once it opens for real.
        // An interrupted fetch can leave its empty folder behind, so the history is what counts, not the folder.
        if localOnly {
            let kept = try keptApp(id)
            guard FileManager.default.fileExists(atPath: kept.privateContainer.path),
                  try !kept.records.resolve().listing(prefix: "authority/").isEmpty else { throw SessionError.notReady }
        }
        let library = try await openKeptReader(id)
        if !localOnly { try await Self.syncForCombine(library) }
        return library
    }

    /// A reader of the kept library, not caught up yet. Its records come from its home only when this device has none.
    private func openKeptReader(_ id: String) async throws -> ColophonSession {
        let kept = try keptApp(id)
        var owner: any AsyncKeyProvider
        if let descriptor = try kept.keychain.selected()?.ownerPasskey {
            owner = PasskeyProvider(descriptor: try KeyDescriptor(stored: descriptor), ceremonies: ceremonies)
        } else {
            owner = try kept.keychain.hasOwnerKey() ? kept.keychain.ownerKeys : NoOwnerHere()
        }
        guard case .opened(var library) = try await ColophonDevice.open(kept, owner: owner),
              library.libraryID == id else { throw SessionError.notReady }
        // This device is not a key, but a passkey of this app's relying party is (6c): it signs the import permission
        // with one Face ID, asked only when the person confirms.
        // Never make an owner key just to compare it.
        let deviceOwner = (try? kept.keychain.hasOwnerKey()) == true ? try? await KeyCustody.keyID(of: kept.keychain.ownerKeys) : nil
        let controls = library.libraryKeys.filter { $0.roles.contains(.control) && !$0.suspended && !$0.provisional }
        if !(owner is PasskeyProvider), !controls.contains(where: { $0.id == deviceOwner }),
           let passkey = controls.first(where: { $0.form == .webauthn && $0.key.rp == settings.relyingParty }),
           let descriptor = try? KeyDescriptor(view: passkey.key) {
            library.stopSync()
            owner = PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
            guard case .opened(let reopened) = try await ColophonDevice.open(kept, owner: owner),
                  reopened.libraryID == id else { throw SessionError.notReady }
            library = reopened
        }
        library.stopSync()
        return library
    }

    private func openedPair(_ pair: LibraryPair) async throws -> (ColophonSession, ColophonSession) {
        try await checkAside(pair)
        let source = try await OpenTiming.measure("preview.openEarlier", detail: asideReaders[pair.source] == nil ? "new" : "held") {
            try await openAsideSource(pair.source)
        }
        let kept = try await OpenTiming.measure("preview.openKept", detail: asideReaders[pair.kept] == nil ? "new" : "held") {
            try await openAsideKept(pair.kept)
        }
        try await checkAside(pair)
        return (source, kept)
    }

    private func importerScope(_ pair: LibraryPair, namespaces: [String]) -> String {
        let names = SessionWorker.base64url(Data(namespaces.joined(separator: "\n").utf8))
        return "bring-in.\(pair.source).\(pair.kept).\(names)"
    }

    /// A retry may have fewer collections left than the owner approved. Match the
    /// original pair and approved key, then limit this attempt to the remaining work.
    private func importKey(_ pair: LibraryPair, kept: ColophonSession, for requested: [String]) async throws -> (key: KeychainKeys, id: String)? {
        guard !requested.isEmpty else { return nil }
        let now = Int64(settings.now().timeIntervalSince1970 * 1_000)
        for member in kept.members {
            guard member.revokedAt == nil, !member.provisional, member.grant?.import == true,
                  let end = member.expiresMs, end > now,
                  // The key's scope names what it was asked for; the decisions namespace a key adds later isn't in it.
                  let granted = member.grant?.writable.filter({ $0 != ColophonSession.deviceNamespace }),
                  Set(requested).isSubset(of: granted) else { continue }
            let scope = importerScope(pair, namespaces: granted.sorted())
            guard try originalApp.keychain.hasCombineKey(for: scope) else { continue }
            let key = originalApp.keychain.combineKey(for: scope)
            if try await KeyCustody.keyID(of: key) == member.id { return (key, member.id) }
        }
        return nil
    }

    /// What a bring-in carries: the app's collections, never the device's own decisions (`library.devices`), which each
    /// library keeps for itself. Writing a decision between a review and its apply must not change what was reviewed.
    private var broughtInNamespaces: [String] {
        originalApp.namespaces.filter { $0 != ColophonSession.deviceNamespace }
    }

    /// Importer access can be narrower than this app. Completion must still account for every
    /// source collection in the app's scope, including items that appeared during the copy.
    private func checkingCatalog(_ plan: CombinePlan, in kept: ColophonSession) async throws -> CombinePlan {
        let scope = broughtInNamespaces
        let names = LibraryCatalog.defaultNamespaces.map(\.namespace).filter { name in
            scope.contains(name) && plan.items[name]?.values.contains(where: { $0 > 0 }) == true
        }
        guard !names.isEmpty else { return plan }
        let declared = try await kept.worker.declaredNamespaces()
        var checked = plan
        checked.needsCatalogForItems = !Set(names).isSubset(of: declared)
        return checked
    }

    private func withImportReader<T>(
        _ pair: LibraryPair, source: ColophonSession, kept: ColophonSession,
        _ body: (CombinePlan, SessionWorker?, [String]) async throws -> T
    ) async throws -> T {
        let spaces = broughtInNamespaces
        let device = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces)
        let requested = device.importAccessNamespaces
        guard let grant = try await importKey(pair, kept: kept, for: requested),
              try await kept.worker.importAccessReady(member: grant.id, spaces: requested) else {
            var review = device
            let scope = importerScope(pair, namespaces: requested.sorted())
            if !requested.isEmpty, try originalApp.keychain.hasCombineKey(for: scope) {
                let key = originalApp.keychain.combineKey(for: scope)
                review.importRequest = try await kept.worker.importRequest(key: key, spaces: requested)
            }
            return try await body(checkingCatalog(review, in: kept), nil, spaces)
        }
        let importer = try await kept.worker.makeCombineImporter(key: grant.key, spaces: requested, account: pair.kept, label: importerLabel)
        do {
            guard try await importer.restore().phase == .ready else { throw SessionError.notReady }
            let plan = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: requested, importer: importer)
            let result = try await body(checkingCatalog(plan, in: kept), importer, requested)
            await importer.closeCombineImporter()
            return result
        } catch {
            await importer.closeCombineImporter()
            throw error
        }
    }

    // Both approval routes must still be for the exact pair and collections on screen.
    // New records can arrive while waiting. A different request needs another decision.
    private func checkedImportDestination(_ pair: LibraryPair, reviewed plan: CombinePlan) async throws -> ColophonSession {
        guard journey?.pair == pair, asideLibraries == pair, plan.catalogToSetUp.isEmpty else {
            throw SessionError.destinationChanged
        }
        let (source, kept) = try await openedPair(pair)
        let current = try await withImportReader(pair, source: source, kept: kept) { plan, _, _ in plan }
        try await checkAside(pair)
        guard current.importAccessNamespaces == plan.importAccessNamespaces, current.importRequest == plan.importRequest
        else { throw SessionError.destinationChanged }
        return kept
    }

    /// The key to ask with. The library keeps an ended permission's member ended, so allowing it again after a review
    /// asks as a new member, with a new key.
    private func requestKey(_ pair: LibraryPair, kept: ColophonSession, for spaces: [String],
                            after earlier: CombinePlan.ImportRequest?) async throws -> KeychainKeys {
        let scope = importerScope(pair, namespaces: spaces.sorted())
        if earlier?.state == .ended {
            try await checkAside(pair)
            try originalApp.keychain.replaceCombineKey(for: scope)
        }
        return try await importKey(pair, kept: kept, for: spaces)?.key ?? originalApp.keychain.combineKey(for: scope)
    }

    public func requestImportAccess(_ pair: LibraryPair) async throws {
        guard !isWorking, let plan = reviewedAside, !plan.importAccessNamespaces.isEmpty
        else { throw SessionError.notReady }
        settleFoundCheck(pair)
        isWorking = true
        defer { isWorking = false }
        reviewedAside = nil
        let kept = try await checkedImportDestination(pair, reviewed: plan)
        // Resuming a stopped wait only restores the choice. Keep the exact grant
        // and its deadline. A separate owner must still sign on their own device.
        let waiting = plan.importRequest?.state == .pending
            && (plan.importRequest?.due.map { $0 > settings.now() } ?? true)
        if plan.importRequest?.code == nil && !waiting {
            let spaces = plan.importAccessNamespaces
            let key = try await requestKey(pair, kept: kept, for: spaces, after: plan.importRequest)
            try await checkAside(pair)
            do {
                try await kept.worker.requestImportAccess(key: key, spaces: spaces, label: importerLabel)
            } catch CombineFailure.pendingAccess {
                // The request reached the home. Only a fresh preview can confirm activation.
            }
        }
        // Only a saved request or an accepted grant can carry the choice across launch.
        try await checkAside(pair)
        var record = decisions(pair) ?? PairDecisions(working: .earlier)
        record.choice = .bringIn
        await keepDecisions(record, for: pair)
        await kept.refresh()
    }

    public func previewCombineAside(_ pair: LibraryPair) async throws -> CombinePlan {
        // The arrival's check is this same read: the Found screen takes its answer rather than reading both libraries
        // again beside it.
        if let check = foundCheck, check.pair == pair, let plan = await check.task.value { return plan }
        return try await previewCombineAside(pair, insideWork: false)
    }

    /// `insideWork`: called by a step that already holds `isWorking` (an arrival during an adoption), which this
    /// preview neither waits for nor releases.
    private func previewCombineAside(_ pair: LibraryPair, insideWork: Bool) async throws -> CombinePlan {
        do {
            let plan = try await preview(pair, insideWork: insideWork)
            if !plan.canBringIn || !plan.canCloseSource {
                Self.trace("plan \(pair.source.prefix(8))->\(pair.kept.prefix(8)): canBringIn \(plan.canBringIn); review \(plan.review == nil ? "nil" : "set"), blockers \(plan.blockers), operations blocked \(plan.operationsBlocked), counts \(plan.countsByCollection), already \(plan.alreadyImported), import access \(plan.importAccessNamespaces), canClose \(plan.canCloseSource)")
            }
            return plan
        }
        catch {
            if journey?.pair == pair, !(error is CancellationError) { journey?.failure = journeyFailed(error) }
            throw error
        }
    }

    /// What the last full read of a pair saw of the kept library: the session it read and that session's revision.
    @ObservationIgnored private var lastJourneyRead: (pair: LibraryPair, kept: ObjectIdentifier, mark: String)?

    /// What can move a waiting step, as one comparable mark: the kept library's records revisions, its accepted
    /// authority head (an approval, a key added, a stop recorded) and its pending changes (a permission signed and
    /// waiting). The records revision alone misses an approval made on another device.
    private static func journeyMark(_ kept: ColophonSession) async -> String? {
        guard let head = try? await kept.acceptedAuthorityHead() else { return nil }
        let pending = (kept.notices.pending.map(\.digest) + kept.notices.waiting.map(\.id)).sorted().joined(separator: ",")
        // The records by their published revisions, not `kept.revision`: that counter also moves when the reader locks
        // and opens again, which made the first poll back in the foreground always read in full.
        let records = kept.namespaceRevisions.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        return "\(records) \(head.sequence) \(head.digest) \(pending)"
    }

    /// The journey's poll while it waits out the kept library's safety period: true
    /// when one sync of the kept library brings nothing new since the last full read, so the step that read gave still
    /// stands and the full read of both libraries is skipped. While waiting only the kept library's history can move
    /// the step (an approval, a stop, a key added); the earlier library's own writes change counts, not the step. Any
    /// other step, a wait that has ended, a kept library not held, or a sync that fails reads in full. A held reader
    /// locked in the background is unlocked first, so the first poll back in the foreground stays cheap too.
    private func journeyUnchanged(_ pair: LibraryPair) async -> Bool {
        guard let last = lastJourneyRead, last.pair == pair, let step = journey?.step else { return false }
        switch step {
        case .waiting(let wait): guard wait.due > settings.now() else { return false }
        // Not while approval waits: another device's approval arrives as a pending change this device's reader of
        // the kept library doesn't show until a full read, so a skipped poll would keep showing approval.
        default: return false
        }
        // A held reader the app locked when it left the foreground opens again from its own checkpoint, which costs
        // far less than the full read of both libraries a locked reader used to send this poll to.
        let kept: ColophonSession? = if asideReaders[pair.kept] != nil {
            await heldReader(pair.kept)
        } else {
            session?.libraryID == pair.kept ? session : nil
        }
        guard let kept, ObjectIdentifier(kept) == last.kept, kept.phase != .locked, kept.libraryID == pair.kept,
              (try? await Self.syncForCombine(kept)) != nil else { return false }
        guard let mark = await Self.journeyMark(kept) else { return false }
        return mark == last.mark && lastJourneyRead?.pair == pair && journey?.step == step
    }

    private func preview(_ pair: LibraryPair, insideWork: Bool = false) async throws -> CombinePlan {
        try Task.checkCancellation()
        if !insideWork {
            guard !isWorking else { throw SessionError.notReady }
            isWorking = true
        }
        defer { if !insideWork { isWorking = false } }
        reviewedAside = nil
        let (source, kept) = try await openedPair(pair)
        let facts = await OpenTiming.measure("preview.keptFacts") { await keptFacts(kept) }
        let keptCounts = await OpenTiming.measure("preview.keptCounts") { (try? await kept.worker.operationCounts()) ?? [:] }
        var plan = try await OpenTiming.measure("preview.plan") {
            try await withImportReader(pair, source: source, kept: kept) { plan, _, _ in plan }
        }
        try await checkAside(pair)
        if facts.thisDeviceIsKey, facts.catalogMissing, let member = facts.member,
           let grant = kept.members.first(where: { $0.id == member && $0.revokedAt == nil && !$0.provisional })?.grant,
           !grant.limited, !grant.import, grant.writeBudget == nil {
            plan.catalogToSetUp = facts.missingCatalog
            plan.catalogDevice = member
        }
        let keyPath = await OpenTiming.measure("preview.keys") { await bringInKeys(kept, facts: facts, plan: plan) }
        let mark = await Self.journeyMark(kept)
        try Task.checkCancellation()
        guard asideLibraries == pair else { throw SessionError.destinationChanged }
        reviewedAside = plan
        lastKeptFacts = facts
        lastJourneyRead = mark.map { (pair, ObjectIdentifier(kept), $0) }
        updateJourney(pair, plan: plan)
        journey?.keptCounts = keptCounts
        journey?.bringInKeys = keyPath
        journey?.keptDelay = facts.delay
        if keyPath?.setup.next != .makeThisDeviceAKey { keyApproval = nil }
        return plan
    }

    // MARK: The journey's steps

    /// What the kept library says about this device, read at each preview.
    struct KeptFacts: Equatable {
        var thisDeviceIsKey = false
        /// What the other keys that are devices call themselves.
        var keyDevices: [String] = []
        var hasPasskey = false
        /// A passkey of this app's relying party is a key of the kept library: this device confirms with it (6c).
        var passkeyIsKey = false
        /// The kept library's declared collections were read and lack the catalog. A failed read leaves this false.
        var missingCatalog: [String] = []
        var catalogMissing: Bool { !missingCatalog.isEmpty }
        /// This device in the kept library.
        var member: String?
        /// This device can sign for the kept library, whose rules make no change wait: a permission takes effect at once.
        var keysHereSignAtOnce = false
        /// How long the kept library's rules make a change wait, in seconds: an importer's access ends this long plus 7 days after it is
        /// allowed.
        var delay: TimeInterval?
        /// When each temporary key the kept library let in ends, by member.
        var accessEnds: [String: Date] = [:]
    }
    @ObservationIgnored private var lastKeptFacts: KeptFacts?

    private func keptFacts(_ kept: ColophonSession) async -> KeptFacts {
        var facts = KeptFacts(member: kept.memberID)
        let owner = await thisDeviceKeyID()
        let keys = kept.libraryKeys.filter { $0.roles.contains(.control) && !$0.suspended && !$0.provisional }
        facts.thisDeviceIsKey = owner.map { id in keys.contains { $0.id == id && $0.hasSlot } } ?? false
        // Each computer by its name among the library's devices, never by its key's label (which may be the library's).
        var names: [String] = []
        for key in keys where key.form != .webauthn && key.id != owner {
            let name = computerName(of: key, in: kept)
            if !names.contains(name) { names.append(name) }
        }
        facts.keyDevices = names
        facts.hasPasskey = keys.contains { $0.form == .webauthn }
        facts.passkeyIsKey = keys.contains { $0.form == .webauthn && $0.key.rp == settings.relyingParty }
        facts.delay = try? await kept.worker.lawDelay()
        facts.keysHereSignAtOnce = (facts.thisDeviceIsKey || facts.passkeyIsKey) && facts.delay == 0
        for member in kept.members where member.grant?.import == true {
            if let ms = member.expiresMs { facts.accessEnds[member.id] = Date(timeIntervalSince1970: Double(ms) / 1000) }
        }
        // A lookup that failed says nothing about the catalog: only a read that succeeded can call it missing.
        if let declared = try? await kept.worker.declaredNamespaces() {
            facts.missingCatalog = LibraryCatalog.defaultNamespaces.map(\.namespace).filter { !declared.contains($0) }
        }
        return facts
    }

    /// A computer by its own name: "MacBook", never a tool's "MacBook's device". A label that is only a tool's default
    /// names no computer, so it is "the computer that made your library".
    nonisolated static func deviceName(_ label: String) -> String {
        var name = label.trimmingCharacters(in: .whitespacesAndNewlines)
        for suffix in ["’s device", "'s device", "’s computer", "'s computer", "’s", "'s"] where name.lowercased().hasSuffix(suffix) {
            name = String(name.dropLast(suffix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            break
        }
        let generic = ["", "owner", "device", "key", "library key", "colophon", "computer", "this computer"]
        return generic.contains(name.lowercased()) ? "the computer that made your library" : name
    }

    /// The step a fresh preview and this app's recorded choice put the person on. The kept library's history decides
    /// what was allowed; the record only says what the person chose here.
    private func updateJourney(_ pair: LibraryPair, plan: CombinePlan) {
        let record = decisions(pair)
        let working: LibrarySide = session?.libraryID == pair.kept ? .kept : .earlier
        let step = Self.step(plan: plan, choice: record?.choice, bringing: record?.bringing == true,
                             facts: lastKeptFacts ?? KeptFacts(), now: settings.now(), current: journey?.step)
        setJourney(pair, working: working, step: step)
        journey?.plan = plan
        journey?.earlierCounts = plan.countsByCollection
        applyNames(pair, plan: plan)
        journey?.failure = nil
    }

    /// What allowing the bring-in gives and when it takes effect: the collections, the access's end (the one the kept
    /// library recorded, else the one it gets when allowed now) and whether it needs no wait.
    nonisolated static func terms(_ approval: inout LibraryApproval, plan: CombinePlan, request: CombinePlan.ImportRequest?,
                                  facts: KeptFacts, now: Date) {
        approval.collections = plan.importAccessNamespaces.sorted()
        approval.atOnce = facts.keysHereSignAtOnce
        // An ended permission says nothing about the next one: the person would be allowing a new one from now.
        let standing = request.flatMap { $0.state == .ended ? nil : $0 }
        approval.accessEnds = standing.flatMap { facts.accessEnds[$0.member] }
            ?? facts.delay.map { now.addingTimeInterval($0 + 7 * 86_400) }
    }

    /// Before the person confirms Bring Them In: what allowing it will give this device and whether it waits, for the
    /// review to say. Nil when no allowing is needed (the access is in place) or the kept library wasn't read yet.
    public func bringInTerms(for plan: CombinePlan) -> LibraryApproval? {
        guard !plan.canBringIn, let facts = lastKeptFacts else { return nil }
        let route: LibraryApproval.Route = facts.thisDeviceIsKey ? .thisDevice
            : facts.passkeyIsKey ? .passkey : .anotherDevice(names: facts.keyDevices)
        var approval = LibraryApproval(route: route, request: nil)
        Self.terms(&approval, plan: plan, request: plan.importRequest, facts: facts, now: settings.now())
        return approval
    }

    // MARK: Bringing in when the kept library's keys are on a computer

    /// The key path of a bring-in, from the kept library as just read: offered while the access isn't in place and a
    /// computer is among the kept library's keys, and no key here can allow it.
    private func bringInKeys(_ kept: ColophonSession, facts: KeptFacts, plan: CombinePlan) async -> LibraryBringInKeys? {
        guard !plan.canBringIn, !plan.importAccessNamespaces.isEmpty, !facts.keysHereSignAtOnce else { return nil }
        if case .finishing = plan.importRequest?.state { return nil }
        if case .ended = plan.importRequest?.state { return nil }
        // The wait is over: a key here puts the permission in force itself (`refreshJourney`), with no choice left to make.
        if case .pending = plan.importRequest?.state, let due = plan.importRequest?.due, due <= settings.now(),
           facts.thisDeviceIsKey || facts.passkeyIsKey { return nil }
        let owner = (try? originalApp.keychain.hasOwnerKey()) == true
            ? try? await KeyCustody.keyID(of: originalApp.keychain.ownerKeys) : nil
        let computers = kept.libraryKeys.filter {
            $0.roles.contains(.control) && !$0.suspended && !$0.provisional && $0.form != .webauthn && $0.id != owner
        }
        guard let first = computers.first else { return nil }
        let setup = keySetup(in: kept)
        let now = settings.now()
        let delay = facts.delay
        return LibraryBringInKeys(setup: setup, computer: computerName(of: first, in: kept),
                                  waitEnds: delay.map { now.addingTimeInterval($0) },
                                  pendingDue: plan.importRequest?.state == .pending ? plan.importRequest?.due : nil)
    }

    /// The card for the computer: one command makes this device a key of the kept library. Nothing comes back here.
    public func makeThisDeviceAKeyForBringIn() async {
        guard let keyPath = journey?.bringInKeys, keyPath.setup.next == .makeThisDeviceAKey else {
            Self.log.error("make key for bring-in refused: no key step (\(self.journey?.bringInKeys == nil ? "no key path" : "already a key", privacy: .public))")
            return unavailableAction()
        }
        guard keyPath.setup.computerCanApprove else {
            Self.log.error("make key for bring-in refused: no computer holds a key")
            notice = LibraryNotice(kind: .keyFromDeviceNotYet(device: keyPath.setup.keys.first { $0.kind == .device }?.name ?? Self.deviceName("")))
            return
        }
        guard let line = await keptKeyRequest(named: app.deviceLabel) else {
            // Never nothing (Taupe from the Found screen at launch, Dec 13): the reason in the log, a notice on screen.
            Self.log.error("make key for bring-in refused: no request (\(self.lastFailure ?? "-", privacy: .public))")
            if notice == nil { notice = LibraryNotice(kind: .couldNotFinish) }
            return
        }
        keyApproval = LibraryKeyApproval(computer: keyPath.computer, command: "colophon keys add \(line)")
    }

    /// This device's one owner key (the same for every library on it), from the device's own keychain: the single
    /// source for "is this key this device's", whichever library is open. Nil while the device has none.
    func thisDeviceKeyID() async -> String? {
        if let deviceKeyID { return deviceKeyID }
        guard (try? originalApp.keychain.hasOwnerKey()) == true,
              let id = try? await KeyCustody.keyID(of: originalApp.keychain.ownerKeys) else { return nil }
        deviceKeyID = id
        return id
    }

    /// Reads the kept library again after the computer ran the card's command: once this device is a key, the card goes
    /// and the next step shows.
    /// After the computer ran `colophon keys add`: reads the kept library again, on its reader when the earlier library
    /// is open, and once this device's key is a current key there, that reader signs with it. Then the journey's keys.
    public func checkBringInKeys() async {
        guard let pair = journey?.pair else { return }
        if session?.libraryID == pair.kept {
            await checkKeys()
        } else if !isWorking, let id = await thisDeviceKeyID(), let kept = try? await openAsideKept(pair.kept) {
            if ColophonDevice.hasControl(id, in: kept) {
                await kept.worker.useLibraryOwner(originalApp.keychain.ownerKeys)
                keyApproval = nil
            }
        }
        _ = try? await previewCombineAside(pair)
    }

    /// A passkey for the kept library, made here once this device is its key.
    public func makePasskeyForBringIn() async {
        guard !isWorking, let pair = journey?.pair, journey?.bringInKeys?.setup.next == .makePasskey else { return }
        isWorking = true
        notice = nil
        do {
            try await checkAside(pair)
            let kept = try await openAsideKept(pair.kept)
            try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(for: pair.kept), to: kept)
        } catch {
            if !asks(error, toRun: { [weak self] in await self?.makePasskeyForBringIn() }) { notice = failed(error) }
        }
        isWorking = false
        _ = try? await previewCombineAside(pair)
    }

    /// Forgets the kept library's held reader, so the next read opens it again with its keys as they are now.
    func dropAsideReader(_ id: String) async {
        guard let held = asideReaders.removeValue(forKey: id), held !== session else { return }
        held.stopSync()
        await held.lock()
    }

    /// What the library's keys see a bring-in request as: "Taupe on iPhone".
    var importerLabel: String { "\(settings.appName) on \(settings.deviceKind ?? Self.platformDeviceKind)" }

    /// Keep the computer's key and wait: this device allows it alone; it takes effect after the library's delay, and
    /// the computer approves once more after that.
    public func bringInAfterTheWait() async {
        guard let pair = journey?.pair else { return }
        await bringIn(pair)
    }

    nonisolated static func step(plan: CombinePlan, choice: PairDecisions.Choice?, bringing: Bool, facts: KeptFacts,
                                 now: Date, current: LibraryJourney.Step?) -> LibraryJourney.Step {
        if case .broughtIn = current { return .broughtIn }
        if bringing {
            // A copy cut off until its permission ended can't go on by itself: the person allows it again, and the copy
            // goes on once that is in place. Until then every state of the request shows, also one that waits for its
            // last approval: the approval step is what finishes it.
            guard choice == .bringIn, plan.importRequest != nil, !plan.canBringIn, !plan.everythingIn else { return .bringing }
        }
        // Everything the earlier library holds is already in the kept one: the bring-in is done, whatever became of
        // the permission it used (it ends after the copy). A record from a build before `broughtIn` lands here too.
        if choice == .bringIn, plan.alreadyImported > 0, plan.everythingIn { return .broughtIn }
        func approval(_ request: CombinePlan.ImportRequest?, expired: Bool = false) -> LibraryJourney.Step {
            let route: LibraryApproval.Route = facts.thisDeviceIsKey ? .thisDevice
                : facts.passkeyIsKey ? .passkey : .anotherDevice(names: facts.keyDevices)
            var approval = LibraryApproval(route: route, request: request?.code.flatMap { approvalCode($0, member: facts.member) },
                                           catalogMissing: facts.catalogMissing, expired: expired,
                                           finishing: request?.state == .finishing)
            terms(&approval, plan: plan, request: request, facts: facts, now: now)
            return .approval(approval)
        }
        guard choice == .bringIn else {
            return switch choice {
            case .notNow: .notNow
            case .separate: .separate
            default: .found
            }
        }
        if plan.canBringIn { return .bringing }
        if let request = plan.importRequest {
            switch request.state {
            case .pending:
                if let due = request.due, due > now {
                    // A key here finishes by itself after the wait; otherwise the key's device runs the approval again.
                    let finishOn = facts.thisDeviceIsKey || facts.passkeyIsKey ? [] : facts.keyDevices
                    return .waiting(LibraryWait(due: due, finishOn: finishOn))
                }
                return approval(request)
            case .needsOwner, .finishing: return approval(request)
            case .ended: return approval(request, expired: true)
            }
        }
        return approval(nil)
    }

    /// The code the key's device approves with, `colophon approve <code>`: the saved request and this device in the kept
    /// library, so one command on that device lets this one add the records and write the catalog. The CLI's
    /// `bring_in_code` reads exactly this: unpadded base64url, `bringIn` 1, the saved request line, and a 32-hex device ID.
    nonisolated static func approvalCode(_ request: String, member: String?) -> String? {
        guard let member, member.count == 32, member.allSatisfy(\.isHexDigit) else { return nil }
        guard let bytes = try? JSONSerialization.data(withJSONObject: ["bringIn": 1, "request": request, "for": member],
                                                      options: [.sortedKeys]) else { return nil }
        return SessionWorker.base64url(bytes)
    }

    private static func failure(for error: any Error) -> LibraryJourneyFailure {
        switch error {
        case is EarlierHomeUnreachable: .earlierUnreachable
        case CombineFailure.homeRequired, HomeTransportError.offline, SessionError.syncRequired: .keptUnreachable
        case SessionError.destinationChanged, SessionError.staleRevision, SessionError.changeRefused: .changed
        default: .couldNotFinish
        }
    }

    /// Reads both libraries again and moves the journey to the step their history gives: after a relaunch, while a
    /// screen waits for approval elsewhere, and when the safety period ends. Resumes a confirmed bring-in by itself.
    public func refreshJourney() async {
        guard !isWorking, let pair = journey?.pair, asideLibraries == pair, journey?.step != .broughtIn else { return }
        if await OpenTiming.measure("journey.check", { await journeyUnchanged(pair) }) { return }
        do {
            var plan = try await OpenTiming.measure("journey.preview") { try await previewCombineAside(pair) }
            // Finish a recorded grant when it comes due. A choice alone is not permission
            // to sign a new request after interruption, a scope change or a change of keys.
            if case .approval(let approval) = journey?.step, approval.route == .thisDevice || approval.route == .passkey,
               approval.request == nil, journey?.bringInKeys == nil, decisions(pair)?.choice == .bringIn, !plan.importAccessNamespaces.isEmpty,
               let request = plan.importRequest, request.state == .pending || request.state == .finishing {
                guard await mayGoOnAlone(pair) else { return }
                try await requestImportAccess(pair)
                plan = try await previewCombineAside(pair)
            }
            if case .bringing = journey?.step {
                if plan.canBringIn || decisions(pair)?.canFinish(plan) == true {
                    guard await mayGoOnAlone(pair) else { return }
                    await combineAside(pair, automatic: true)
                } else {
                    journey?.failure = .couldNotFinish
                }
            }
        } catch is CancellationError {
        } catch {
            journey?.failure = journeyFailed(error)
        }
        if case .waiting(let wait) = journey?.step, wait.due > settings.now() { await releaseForWait(pair) }
    }

    /// While the safety period runs only the kept library can move the step, and the poll reads it alone
    /// (`journeyUnchanged`): the earlier library's reader and every held whole-library reader are let go, each about as
    /// large as the library. The read when the wait ends opens them again from their checkpoints.
    private func releaseForWait(_ pair: LibraryPair) async {
        if let earlier = asideReaders.removeValue(forKey: pair.source) {
            earlier.stopSync()
            await earlier.lock()
        }
        for reader in asideReaders.values { await reader.worker.dropCombineReader() }
        await session?.worker.dropCombineReader()
    }

    public func prepareCatalog(_ pair: LibraryPair, reviewed: CombinePlan) async throws -> CombinePlan {
        guard !isWorking, asideLibraries == pair, reviewedAside == reviewed,
              let member = reviewed.catalogDevice, !reviewed.catalogToSetUp.isEmpty else {
            throw SessionError.destinationChanged
        }
        settleFoundCheck(pair)
        isWorking = true
        defer { isWorking = false }
        reviewedAside = nil
        let kept = try await openAsideKept(pair.kept)
        let facts = await keptFacts(kept)
        let additions = LibraryCatalog.defaultNamespaces.filter { reviewed.catalogToSetUp.contains($0.namespace) }
        guard facts.thisDeviceIsKey, facts.member == member, facts.missingCatalog == reviewed.catalogToSetUp,
              additions.map(\.namespace) == reviewed.catalogToSetUp else { throw SessionError.destinationChanged }
        try await checkAside(pair)
        try Task.checkCancellation()
        do {
            guard try await kept.worker.ensureCatalog(additions, reviewedMember: member) != nil else {
                throw SessionError.destinationChanged
            }
        } catch SessionError.leavesBehind(let who) {
            // Nothing changed, so the review the person just agreed to still stands for the second run.
            reviewedAside = reviewed
            _ = asks(SessionError.leavesBehind(who), toRun: { [weak self] in
                do { _ = try await self?.prepareCatalog(pair, reviewed: reviewed) } catch { self?.notice = self?.failed(error) }
            })
            throw SessionError.leavesBehind(who)
        }
        await kept.refresh()
        try await Self.syncForCombine(kept)
        guard kept.memberID == member,
              let grant = kept.members.first(where: { $0.id == member && $0.revokedAt == nil && !$0.provisional })?.grant,
              !grant.limited, !grant.import, grant.writeBudget == nil,
              Set(reviewed.catalogToSetUp).isSubset(of: grant.writable) else { throw SessionError.ownerRequired }
        let fresh = try await previewCombineAside(pair, insideWork: true)
        guard fresh.catalogToSetUp.isEmpty, lastKeptFacts?.member == member else {
            reviewedAside = nil
            throw SessionError.destinationChanged
        }
        return fresh
    }

    /// Only a fresh review can start a transfer after setup.
    public func bringIn(_ pair: LibraryPair) async {
        guard !isWorking, let plan = reviewedAside, plan.catalogToSetUp.isEmpty, asideLibraries == pair else {
            journey?.failure = .changed
            return
        }
        if plan.canBringIn {
            await combineAside(pair)
            if case .failed = combineState, journey?.failure == nil { journey?.failure = .couldNotFinish }
            return
        }
        do {
            try await requestImportAccess(pair)
            // Asked from the gate: the app goes on with its own library while the kept one decides.
            if case .otherLibrary = state {
                isWorking = true
                defer { isWorking = false }
                try await openEarlier(pair)
                asideLibraries = pair
            }
            await refreshJourney()
        } catch is CancellationError {
        } catch {
            // Nothing changed, so the review the person agreed to still stands for the second run.
            if asks(error, toRun: { [weak self] in await self?.bringIn(pair) }) {
                reviewedAside = plan
                return
            }
            journey?.failure = journeyFailed(error)
            notice = failed(error)
        }
    }

    /// Stop on this device, during the wait: the records will not come in by themselves, and the app stays on its own
    /// library. Only this app's record changes. The kept library's access for this device is a separate thing: it is
    /// signed into that library's history, ends at its expiry, and only a key of that library removes it sooner.
    public func stopBringingInHere() async {
        guard !isWorking, let pair = journey?.pair, var record = decisions(pair), record.choice == .bringIn,
              !record.bringing else { return }
        record.choice = .notNow
        await keepDecisions(record, for: pair)
        setJourney(pair, working: record.side, step: .notNow)
    }

    /// The one-line request for this device to become a key of the kept library, inside the approval step
    /// (`colophon keys add <line>` on the device that holds the key). Nil once it is one.
    public func keptKeyRequest(named name: String) async -> String? {
        guard allowsDeviceLibraryActions, let pair = journey?.pair, lastKeptFacts?.thisDeviceIsKey != true else { return nil }
        // The request names this device as the kept library knows it (its member there), not the earlier library's.
        let kept = session?.libraryID == pair.kept ? session : try? await openAsideKept(pair.kept)
        return await keyRequestLine(account: pair.kept, named: name, in: kept)
    }

    public func combineAside(_ pair: LibraryPair) async {
        await combineAside(pair, automatic: false)
    }

    private func combineAside(_ pair: LibraryPair, automatic: Bool) async {
        guard !isWorking else {
            Self.trace("bring-in: another step holds the flow; this one doesn't start")
            return
        }
        settleFoundCheck(pair)
        Self.trace("bring-in: starts (journey step \(journey.map { "\($0.step)" } ?? "-"), automatic \(automatic))")
        isWorking = true
        defer { isWorking = false }
        combineState = .running(progress: nil)
        do {
            guard let plan = reviewedAside, plan.catalogToSetUp.isEmpty, asideLibraries == pair else {
                Self.trace("bring-in: no review (\(reviewedAside == nil)) or another pair (\(asideLibraries != pair))")
                throw SessionError.destinationChanged
            }
            reviewedAside = nil
            let (source, kept) = try await openedPair(pair)
            var record = decisions(pair) ?? PairDecisions(working: .earlier)
            try await withImportReader(pair, source: source, kept: kept) { current, importer, spaces in
                // The person reviewed what comes in. A library's history moving for something else meanwhile (a key's
                // catalog step at open) changes the review's digest, not what was shown: go on with the fresh plan.
                guard current == plan || current.showsTheSame(as: plan) else {
                    Self.trace("bring-in: the plan changed since the review")
                    throw ReviewChanged()
                }
                // The signed choice can outlive its preview. A fresh preview during a refresh
                // cannot establish that the person saw these warnings before the interruption.
                if automatic && current.canBringIn {
                    guard current.itemsPresentInBoth == 0, current.conflictsExpected == 0,
                          current.itemsThatCannotBeCarried.isEmpty, !current.needsCatalogForItems
                    else { throw ReviewChanged() }
                }
                let plan = current
                guard plan.canBringIn || record.canFinish(plan) else {
                    Self.trace("bring-in: nothing to bring and the record can't finish")
                    throw SessionError.destinationChanged
                }
                try await checkAside(pair)
                // Record the confirmed bring-in before the first write: an interrupted copy resumes on launch,
                // on the library the app was using.
                record.choice = .bringIn
                record.bringing = true
                await keepDecisions(record, for: pair)
                setJourney(pair, working: record.side, step: .bringing)
                confirmedRemoval = nil
                if plan.canBringIn {
                    // Records still arriving in the earlier library (it stays in use until the switch) can move the plan
                    // between this check and the copy. What the person was warned about can't change unseen; more
                    // records to bring in is what they asked for, and the catch-up below takes any that come later.
                    var copying = plan
                    var moved = 0
                    while true {
                        do {
                            try await LibraryCombine.bringIn(from: source, into: kept, spaces: spaces,
                                                             reviewed: copying, importer: importer)
                            break
                        } catch SessionError.destinationChanged {
                            guard moved < 2 else { throw ReviewChanged() }
                            moved += 1
                            let fresh = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces, importer: importer)
                            let checked = try await checkingCatalog(fresh, in: kept)
                            guard checked.canContinueCopy(reviewed: plan, afterCopy: false) else { throw ReviewChanged() }
                            Self.trace("bring-in: the plan moved during the copy (\(moved)); copying the fresh plan")
                            guard fresh.canBringIn else { break }
                            copying = fresh
                        }
                    }
                }
                // Catch-up right before the switch: the app stops writing to its earlier library, and whatever it
                // wrote during the copy comes in too. Copying is by operation, so only new ones are added. The earlier
                // library stays open to read, so what the person has on screen stays there until the kept one opens.
                let earlier = session?.libraryID == pair.source ? session : nil
                // An approval under review ends first: the library must still take that.
                if let earlier { await dropApproval(in: earlier) }
                do {
                    // A record being added to a collection the app doesn't open lands first; a later one is refused.
                    await finishAdding()
                    try await earlier?.holdWrites()
                    await source.refresh()
                    // Nobody reviews the catch-up: when either library moves between its plan and its copy (the kept
                    // library syncing an approval, a catalog step), plan it again rather than fail the bring-in.
                    var moved = 0
                    while true {
                        let rest = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces, importer: importer)
                        guard rest.canBringIn else { break }
                        let checked = try await checkingCatalog(rest, in: kept)
                        guard checked.canContinueCopy(reviewed: plan, afterCopy: true) else { throw ReviewChanged() }
                        do {
                            try await LibraryCombine.bringIn(from: source, into: kept, spaces: spaces, reviewed: rest, importer: importer)
                            break
                        } catch SessionError.destinationChanged {
                            guard moved < 2 else { throw ReviewChanged() }
                            moved += 1
                            Self.trace("bring-in: the catch-up plan moved (\(moved)); planning again")
                        }
                    }
                    // Explicit completion: everything the earlier library holds in these collections is in the kept
                    // one. Anything still blocked keeps the app on its earlier library, writable.
                    let final = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces, importer: importer)
                    let checked = try await checkingCatalog(final, in: kept)
                    guard record.canFinish(checked) else { throw JourneyIncomplete() }
                } catch {
                    await earlier?.releaseWrites()
                    throw error
                }
            }
            try await switchToKept(pair, kept: kept)
            combineState = .done(successor: nil)
        } catch is ReviewChanged {
            combineState = .failed(message: CombineFailure.message(for: SessionError.destinationChanged))
            guard asideLibraries == pair, journey?.pair == pair else { return }
            if var record = decisions(pair), record.choice == .bringIn {
                record.choice = .notNow
                record.bringing = false
                await keepDecisions(record, for: pair)
                guard asideLibraries == pair, journey?.pair == pair, decisions(pair) == record else { return }
                setJourney(pair, working: record.side, step: .notNow)
            }
            journey?.failure = .changed
        } catch {
            Self.trace("bring-in \(pair.source.prefix(8))->\(pair.kept.prefix(8)) failed: \(Self.kind(of: error)) (record \(Self.describe(decisions(pair))), open \(session?.libraryID == pair.kept ? "kept" : "earlier"))")
            // Another run already brought everything in and switched: this one lost a race on the moved libraries, and
            // the journey stays where the finished run left it.
            if decisions(pair)?.broughtIn == true, session?.libraryID == pair.kept {
                Self.trace("bring-in: an earlier run already brought them in; this failure changes nothing")
                return
            }
            combineState = .failed(message: CombineFailure.message(for: error))
            journey?.failure = journeyFailed(error)
        }
    }

    public func closeAside(_ pair: LibraryPair) async throws {
        guard journey?.returnPending != true else { throw SessionError.destinationChanged }
        guard !isWorking else { throw SessionError.notReady }
        settleFoundCheck(pair)
        isWorking = true
        defer { isWorking = false }
        guard let reviewed = reviewedAside, reviewed.canCloseSource else { throw CloseAsideFailure.notAllowed }
        reviewedAside = nil
        let (source, kept) = try await openedPair(pair)
        let current = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: broughtInNamespaces)
        guard current.canCloseSource, current.review == reviewed.review else { throw SessionError.destinationChanged }
        var keys: [any AsyncKeyProvider] = [try originalApp.keychain.keys(of: pair.source)]
        if try originalApp.keychain.hasOwnerKey() { keys.append(originalApp.keychain.ownerKeys) }
        if let old = adoptedEarlier?.session {
            let owner = old.worker.configuration.ownerController
            if !(owner is NoOwnerHere) { keys.append(owner) }
            keys.append(old.worker.configuration.keys)
            if let recovery = old.worker.configuration.recoveryKeys { keys.append(recovery) }
        }
        // A key descriptor identifies which credential the system must ask for. Only its verified
        // assertion counts. The core prefers an available device key when the passkey is optional.
        let securityKeyRP = settings.securityKeyRelyingParty ?? settings.defaultHomeBase.host()
        for key in source.libraryKeys where key.form == .webauthn && !key.provisional && !key.suspended {
            let descriptor = try KeyDescriptor(view: key.key)
            if descriptor.relyingParty == settings.relyingParty ||
                (descriptor.relyingParty == securityKeyRP && ceremonies.supportsSecurityKeys) {
                keys.append(webAuthnProvider(descriptor))
            }
        }
        try await checkAside(pair)
        confirmedRemoval = nil
        do {
            let closed = try await LibraryCombine.closeAside(source, into: kept, keys: keys)
            try await recordClose(source, pair: pair, head: closed)
        } catch {
            Self.trace("close: failed (\(Self.kind(of: error))); reading the earlier library again for a freeze left on disk")
            // A close writes the earlier library even when it fails (its successor, or a freeze the home has already
            // taken): a reader held from before doesn't see that, so the next read opens anew. If the freeze is on
            // disk, offer only its retry.
            dropAsideReaders()
            _ = try? await reopenKept(pair)
            throw error
        }
    }

    /// Publish the existing signed freeze only. Never start or sign a close here.
    public func retryClosePublication(_ pair: LibraryPair) async throws {
        guard !isWorking, let pendingClose, pendingClose.pair == pair else { throw SessionError.destinationChanged }
        isWorking = true
        defer { isWorking = false }
        let head = pendingClose.head
        let records = try await checkAside(pair, publishing: true)
        guard records.verifiedHead == head else { throw SessionError.destinationChanged }
        let source = try await openAsideSource(pair.source, localOnly: true)
        guard source.combinedInto?.into == pair.kept, try await LibraryCombine.frozen(source, at: head),
              try await checkAside(pair, publishing: true).verifiedHead == head
        else { throw SessionError.destinationChanged }
        guard source.hasConfiguredHomes || records.localOnly else { throw CombineFailure.homeRequired }
        if source.hasConfiguredHomes {
            let result = try await source.worker.exchange()
            guard result.passes > 0, result.clean, !result.deferred else { throw CombineFailure.homeRequired }
        }
        try await recordClose(source, pair: pair, head: head, publishing: true)
    }

    private func recordClose(_ source: ColophonSession, pair: LibraryPair, head: String, publishing: Bool = false) async throws {
        guard try await checkAside(pair, publishing: publishing).verifiedHead == head else { throw SessionError.destinationChanged }
        if !source.hasConfiguredHomes {
            try await source.worker.publishClosedSource(account: pair.source, to: originalApp.keychain)
        }
        // The close itself is in the earlier library's history (`combinedInto`); the pair's record only says where the
        // app works now.
        var record = decisions(pair) ?? PairDecisions(choice: .bringIn)
        record.working = .kept
        record.bringing = false
        record.broughtIn = true
        forgetSynced()
        record.closed = head
        await keepDecisions(record, for: pair)
        pendingClose = nil
        asideLibraries = nil
        combineState = .idle
    }

    private func undoDestination(_ pair: LibraryPair) async throws -> ColophonSession {
        let (source, kept) = try await openedPair(pair)
        guard source.combinedInto == nil, !source.phase.isStopped, !kept.phase.isStopped, kept === session else {
            importedReview = nil
            throw SessionError.destinationChanged
        }
        return kept
    }

    public func previewRemoveImported(_ pair: LibraryPair) async throws -> [String: Int] {
        guard !isWorking else { throw SessionError.notReady }
        isWorking = true
        defer { isWorking = false }
        confirmedRemoval = nil
        let kept = try await undoDestination(pair)
        let plan = try await kept.worker.importedReview(from: pair.source)
        try await checkAside(pair)
        importedReview = plan
        if let plan {
            confirmedRemoval = .remove(plan.review)
        } else if journey?.returnPending == true {
            guard decisions(pair)?.side == .earlier else { throw SessionError.destinationChanged }
            confirmedRemoval = .finish
        }
        return plan?.counts ?? [:]
    }

    public func removeImported(_ pair: LibraryPair) async throws {
        guard case .remove = confirmedRemoval else { throw SessionError.destinationChanged }
        try await completeReturn(pair)
    }

    public func finishReturn(_ pair: LibraryPair) async throws {
        guard case .finish = confirmedRemoval else { throw SessionError.destinationChanged }
        try await completeReturn(pair)
    }

    private func completeReturn(_ pair: LibraryPair) async throws {
        guard !isWorking, asideLibraries == pair, let action = confirmedRemoval
        else { throw SessionError.destinationChanged }
        isWorking = true
        defer { isWorking = false }
        confirmedRemoval = nil
        // Re-open both sides and require a clean exchange even when only the switch remains.
        let kept = try await undoDestination(pair)
        reviewedAside = nil
        switch action {
        case .remove(let review):
            guard importedLibraries == pair, let before = decisions(pair), before.side == .kept
            else { throw SessionError.destinationChanged }
            // The return is a choice of this device: signed into the kept library before its first take-back, so a
            // stop anywhere after relaunches onto the earlier library, which finishes the return.
            // Still brought in until the take-back is done: a launch opens the kept library and finishes the return.
            var returning = PairDecisions(choice: .notNow, working: .earlier)
            returning.broughtIn = true
            await keepDecisions(returning, for: pair)
            do {
                try await kept.worker.takeBack(pair.source, reviewed: review)
            } catch {
                // Nothing was taken back when the plan no longer matched: the app stays where it was.
                if (error as? SessionError) == .destinationChanged { await keepDecisions(before, for: pair) }
                journey?.returnPending = decisions(pair)?.side == .earlier
                throw error
            }
            await kept.refresh()
        case .finish:
            // A kept choice can only finish a return. Never retract anything on this path.
            break
        }
        guard kept === session, kept.hasUsableContent, !kept.phase.isStopped, decisions(pair)?.side == .earlier,
              try await kept.worker.importedReview(from: pair.source) == nil else { throw SessionError.destinationChanged }
        try await checkAside(pair)
        importedReview = nil
        combineState = .idle
        // The return is done: the kept library's record no longer says brought in, so a launch stays on the earlier one.
        await keepDecisions(PairDecisions(choice: .notNow, working: .earlier), for: pair)
        do {
            try await openEarlier(pair)
            setJourney(pair, working: .earlier, step: .notNow)
            journey?.returnPending = false
            journey?.failure = nil
        } catch {
            journey?.failure = .earlierUnreadable
            throw error
        }
    }

    // MARK: The journey's working library

    /// The catch-up found records it could not bring in: the switch waits.
    private struct ReviewChanged: Error {}
    struct JourneyIncomplete: Error {}

    /// What this device decided for the pair this run (read from the libraries at arrival, or chosen since).
    func decisions(_ pair: LibraryPair) -> PairDecisions? { heldDecisions[Self.pairKey(pair)] }

    private nonisolated static func pairKey(_ pair: LibraryPair) -> String { pair.source + "\u{1F}" + pair.kept }

    /// A record for a trace line: the choice and the journey's flags, nothing else.
    nonisolated static func describe(_ record: PairDecisions?) -> String {
        guard let record else { return "none" }
        let choice = record.choice.map { "\($0)" } ?? "-"
        let working = record.working.map { "\($0)" } ?? "-"
        return "\(choice) working \(working) bringing \(record.bringing) broughtIn \(record.broughtIn) closed \(record.closed != nil)"
    }

    /// This device's record for the pair in its own copy of the kept library (`keptApp`), read without opening that
    /// library for use: a read-only reader of the decisions namespace, with its own journal, no home and no owner.
    /// None when the device has no copy yet (no bring-in or switch happened) or the record isn't there; unreadable when
    /// something of this device is there and doesn't say what; throws when the copy couldn't be read.
    private func keptCopyDecisions(_ pair: LibraryPair) async throws -> KnownDecisions {
        guard let kept = try? keptApp(pair.kept) else { return .unreadable }
        guard FileManager.default.fileExists(atPath: kept.privateContainer.path) else { return .none }
        // A fetch that ended before the library's history arrived left nothing to read.
        if try kept.records.resolve().listing(prefix: "authority/").isEmpty { return .none }
        var config = SessionConfiguration(memberLabel: kept.deviceLabel, namespaces: [ColophonSession.deviceNamespace],
            access: [.read], location: kept.records,
            privateContainer: kept.privateContainer.deletingLastPathComponent()
                .appendingPathComponent(pair.kept + ".decisions", isDirectory: true),
            keys: (try? kept.keychain.keys(of: pair.kept)) ?? kept.keychain.keys, ownerController: NoOwnerHere(), homes: [], deviceSecrets: kept.keychain.secrets,
            now: settings.now)
        config.combineSourceOnly = true
        config.scheduler = kept.scheduler
        config.appName = kept.appName
        let reader = ColophonSession(configuration: config, expectedAccount: pair.kept)
        reader.stopSync()
        await reader.restore()
        let read: KnownDecisions
        do {
            try Self.failForTests(pair.kept)
            switch reader.phase {
            case .noLibrary, .denied, .waitingForApproval: break // no failure: `knownDecisions` says what that leaves
            case .updateRequired: throw ColophonError.newerFormat(code: "newerFormat", detail: "")
            default:
                if !reader.hasUsableContent, let failure = reader.lastFailure { throw failure }
                // Read here for its failure, which says more than "unreadable".
                _ = try await reader.pairDecisions(pair)
            }
            read = reader.libraryID == pair.kept ? await reader.knownDecisions(pair) : .unreadable
        } catch {
            await reader.lock()
            Self.trace("kept copy of \(pair.kept.prefix(8)): pair decisions couldn't be read: \(Self.kind(of: error))")
            throw error
        }
        await reader.lock()
        Self.trace("kept copy of \(pair.kept.prefix(8)): pair decisions \(read.trace)")
        return read
    }

    /// Whether every place this device keeps the pair's choice in agrees that a copy may start by itself: the kept
    /// library's copy here, the earlier library's, and the waiting file. In doubt it may not.
    private func agreesToCopy(_ pair: LibraryPair, kept: KnownDecisions) async -> Bool {
        guard kept.allowsCopy, waitingDecisions(pair).allowsCopy,
              let source = try? await openAsideSource(pair.source, localOnly: true) else { return false }
        return await source.knownDecisions(pair).allowsCopy
    }

    /// The same question right before a step of the journey starts by itself. If it may not, the person chooses again.
    private func mayGoOnAlone(_ pair: LibraryPair) async -> Bool {
        let agreed = await agreesToCopy(pair, kept: (try? await keptCopyDecisions(pair)) ?? .unreadable)
        // The person can have stopped it while this was read.
        guard decisions(pair)?.choice == .bringIn else { return false }
        if agreed { return true }
        guard asideLibraries == pair, journey?.pair == pair, !isWorking else { return false }
        Self.trace("journey: the choice isn't clear, so nothing starts by itself")
        heldDecisions[Self.pairKey(pair)] = PairDecisions(working: .earlier)
        setJourney(pair, working: .earlier, step: .found)
        return false
    }

    /// The earlier library's local copy, for this device's record in it. Nil when this device has no access there; throws
    /// when it couldn't be opened, after a second try.
    private func earlierRecords(_ pair: LibraryPair) async throws -> ColophonSession? {
        do {
            do { return try await openAsideSource(pair.source, localOnly: true) }
            catch let error where !(error is NoAccessToEarlier || error is CancellationError) {
                try await Task.sleep(for: .milliseconds(400))
                return try await openAsideSource(pair.source, localOnly: true)
            }
        } catch is NoAccessToEarlier { return nil }
    }

    /// Reads this device's record for the pair from `library` (the earlier library's local copy at arrival, the kept one
    /// once it is open). The kept library's record wins: it is the newer side, and a return is written there first.
    private func loadDecisions(_ pair: LibraryPair, from library: ColophonSession?) async throws {
        guard let library, library.libraryID == pair.source || library.libraryID == pair.kept,
              let read = try await library.pairDecisions(pair) else { return }
        if library.libraryID == pair.kept || heldDecisions[Self.pairKey(pair)] == nil {
            if read != heldDecisions[Self.pairKey(pair)] {
                Self.trace("pair decisions read from \(library.libraryID == pair.kept ? "kept" : "earlier"): \(Self.describe(read)), held \(Self.describe(heldDecisions[Self.pairKey(pair)]))")
            }
            heldDecisions[Self.pairKey(pair)] = read
        }
    }

    /// Keeps the decisions: held here at once, then signed into the kept library (when this device has it open) and,
    /// before the switch, into the earlier one (its local copy), so that whichever opens first at the next launch knows
    /// them. Once the kept library is this device's library, only it is written. A library
    /// that keeps no device records yet leaves the choice held here only.
    private func keepDecisions(_ decided: PairDecisions, for pair: LibraryPair,
                               recordedIn destination: ColophonSession? = nil) async {
        Self.trace("pair decisions held: \(Self.describe(decided))")
        heldDecisions[Self.pairKey(pair)] = decided
        // A replay of an earlier choice ends before this one is written, so it can't land after it.
        await endChoiceCheck()
        guard decisions(pair) == decided else { return }
        var libraries: [ColophonSession] = []
        if let session, session.libraryID == pair.kept {
            // After the switch the kept library is the one record: never the earlier one through its aside reader.
            let saved = session === destination ? true
                : await session.keepPairDecisions(decided, pair: pair, declaring: canChangeKeys)
            guard decisions(pair) == decided else { return }
            if saved { forgetUnkeptDecisions(pair) }
            else { keepUnkeptDecisions(decided, for: pair) }
            return
        }
        if let session, session.libraryID == pair.source { libraries.append(session) }
        for id in [pair.kept, pair.source] {
            if let held = asideReaders[id], !libraries.contains(where: { $0 === held }) { libraries.append(held) }
        }
        // The kept library's local copy is what the next launch reads first (`keptCopyDecisions`), and it is often the
        // only one that keeps device records: an earlier library made before them (Taupe 1.2) has no key on this device
        // to declare them. Opened here when no reader holds it, and let go after the write.
        var openedKept: ColophonSession?
        if !libraries.contains(where: { $0.libraryID == pair.kept }),
           let kept = try? await openAsideKeptAnew(pair.kept, localOnly: true) {
            // A reader of its own, never one another step holds: it is locked again after the write.
            libraries.append(kept)
            openedKept = kept
        }
        var written = destination != nil
        for library in libraries.sorted(by: { first, _ in first.libraryID == pair.kept }) {
            guard decisions(pair) == decided else { break }
            if library === destination { continue }
            if await library.keepPairDecisions(decided, pair: pair, declaring: library === session && canChangeKeys) {
                written = true
            }
        }
        // Publish behind the open library. A later choice owns its own deferred record.
        if let openedKept { Task { [weak self] in await self?.letGo(openedKept) } }
        guard decisions(pair) == decided else { return }
        if written {
            forgetUnkeptDecisions(pair)
            return
        }
        // No library here keeps it now: the choice waits on this device at once, and the kept library is fetched from its
        // home behind the open library (another app on the device joined it, so this app has no copy). The person never
        // waits on that home: a silent one held the app for 94 s (gate, Dec 16).
        Self.trace("pair decisions wait on this device: no library of the pair here keeps device records now")
        keepUnkeptDecisions(decided, for: pair)
        guard openedKept == nil, !libraries.contains(where: { $0.libraryID == pair.kept }) else { return }
        checkChoice(decided, for: pair, replaying: false)
    }

    private func checkChoice(_ decided: PairDecisions, for pair: LibraryPair, replaying: Bool) {
        choiceCheck?.cancel()
        choiceCheck = Task(priority: .utility) { [weak self] in
            // One background activity for the whole read, as the journey's read holds.
            let activity = LockActivity.hold("Colophon waiting choice")
            defer { activity.release() }
            await self?.keepDecisionsFromHome(decided, for: pair, replaying: replaying)
        }
    }

    private func endChoiceCheck() async {
        guard let check = choiceCheck else { return }
        check.cancel()
        await check.value
        if choiceCheck == check { choiceCheck = nil }
    }

    /// Waits for the check of a waiting choice behind the open library, for tests.
    func choiceCheckFinished() async { await choiceCheck?.value }

    /// Writes a waiting choice into the kept library read from its home, then lets that reader go. The choice stays on
    /// this device (`pair-decisions-unkept.json`) until a write lands; a later one wins over it.
    ///
    /// `replaying`: a choice from an earlier run. It is signed only where the kept library still has no record. A record
    /// found there changes nothing in this run: the reader left it in this device's copy, which the next launch reads
    /// first (`arrive`), so the open library never switches under the person.
    private func keepDecisionsFromHome(_ decided: PairDecisions, for pair: LibraryPair, replaying: Bool) async {
        func current() -> Bool {
            !Task.isCancelled && decisions(pair) == decided && unkeptDecisions(pair) == decided && asideLibraries == pair
        }
        /// Whether it wrote the choice.
        @discardableResult func write(into kept: ColophonSession) async -> Bool {
            guard current() else { return false }
            var missing: ObservedRevision?
            if replaying {
                guard let read = try? await kept.pairDecisions(pair) as PairDecisions?? else { return false }
                if let signed = read {
                    Self.trace("pair decisions: the kept library already has a record (\(Self.describe(signed)))")
                    if signed == decided, current() { forgetUnkeptDecisions(pair) }
                    return false
                }
                guard let empty = await kept.missingPairRevision(pair) else { return false }
                missing = empty
            }
            guard current() else { return false }
            let written = await kept.keepPairDecisions(decided, pair: pair, declaring: false, missingAt: missing)
            // Only the choice that was written is forgotten: one the person made meanwhile waits for its own write.
            if written, current() { forgetUnkeptDecisions(pair) }
            return written
        }
        guard current() else { return }
        if let session, session.libraryID == pair.kept {
            // The kept library is the open one: read as its last pass left it, never through a second reader.
            await write(into: session)
            return
        }
        Self.trace("pair decisions: opening the kept library behind the open one")
        guard let kept = try? await openKeptReader(pair.kept) else {
            Self.trace("pair decisions: the kept library could not be opened")
            return
        }
        // A pass waiting on a silent home ends when its reader locks, not when this task is cancelled.
        await withTaskCancellationHandler {
            // A reader's own exchange is stopped, so a write is sent here.
            if current(), (try? await Self.syncForCombine(kept)) != nil, await write(into: kept), !Task.isCancelled {
                _ = await kept.syncNow()
            }
            kept.stopSync()
            await kept.lock()
        } onCancel: {
            Task { @MainActor in kept.stopSync(); await kept.lock() }
        }
    }

    private func letGo(_ reader: ColophonSession) async {
        if !reader.isSyncPaused { _ = await reader.syncNow() }
        reader.stopSync()
        await reader.lock()
    }

    /// A choice made while no library of the pair could keep it: on this device only until one does, then deleted. It is
    /// the outbox of one record, never a second place a decision lives: a library's record always wins over it.
    private struct UnkeptDecisions: Codable { var pair: String; var decisions: PairDecisions }
    private var unkeptFile: URL { originalApp.privateContainer.appendingPathComponent("pair-decisions-unkept.json") }

    private func unkeptDecisions(_ pair: LibraryPair) -> PairDecisions? {
        unsentDecisions(pair) ?? earlierJourneyDecisions(pair)
    }

    private func unsentDecisions(_ pair: LibraryPair) -> PairDecisions? {
        guard let bytes = try? AtomicFile.read(unkeptFile, maximumBytes: 64 * 1024),
              let held = try? JSONDecoder().decode([UnkeptDecisions].self, from: bytes) else { return nil }
        return held.first { $0.pair == Self.pairKey(pair) }?.decisions
    }

    private func waitingDecisions(_ pair: LibraryPair) -> KnownDecisions {
        guard FileManager.default.fileExists(atPath: unkeptFile.path) else { return .none }
        guard let bytes = try? AtomicFile.read(unkeptFile, maximumBytes: 64 * 1024),
              let held = try? JSONDecoder().decode([UnkeptDecisions].self, from: bytes) else { return .unreadable }
        return held.first { $0.pair == Self.pairKey(pair) }.map { .made($0.decisions) } ?? .none
    }

    /// The choice as builds before the libraries kept it wrote it: one record beside the library. An update must not
    /// ask the person again, so it waits like any choice no library has kept yet, and is deleted once one does.
    private struct EarlierJourneyRecord: Decodable {
        let source: String, kept: String
        let working: LibrarySide
        let choice: PairDecisions.Choice
        let bringing: Bool?, broughtIn: Bool?
    }
    private var earlierJourneyFile: URL { originalApp.privateContainer.appendingPathComponent("library-journey.json") }

    private func earlierJourneyDecisions(_ pair: LibraryPair) -> PairDecisions? {
        guard let bytes = try? AtomicFile.read(earlierJourneyFile, maximumBytes: 4096),
              let record = try? JSONDecoder().decode(EarlierJourneyRecord.self, from: bytes),
              record.source == pair.source, record.kept == pair.kept else { return nil }
        var decided = PairDecisions(choice: record.choice, working: record.working)
        decided.bringing = record.bringing ?? false
        decided.broughtIn = record.broughtIn ?? false
        return decided
    }

    private func forgetEarlierJourney(_ pair: LibraryPair) {
        guard earlierJourneyDecisions(pair) != nil else { return }
        try? FileManager.default.removeItem(at: earlierJourneyFile)
    }

    private func keepUnkeptDecisions(_ decided: PairDecisions, for pair: LibraryPair) {
        var held = (try? AtomicFile.read(unkeptFile, maximumBytes: 64 * 1024))
            .flatMap { try? JSONDecoder().decode([UnkeptDecisions].self, from: $0) } ?? []
        held.removeAll { $0.pair == Self.pairKey(pair) }
        held.append(UnkeptDecisions(pair: Self.pairKey(pair), decisions: decided))
        do {
            try AtomicFile.write(JSONEncoder().encode(held), to: unkeptFile)
            forgetEarlierJourney(pair)
        } catch { Self.trace("pair decisions: the waiting choice was not kept: \(Self.kind(of: error))") }
    }

    private func forgetUnkeptDecisions(_ pair: LibraryPair) {
        forgetEarlierJourney(pair)
        guard var held = (try? AtomicFile.read(unkeptFile, maximumBytes: 64 * 1024))
            .flatMap({ try? JSONDecoder().decode([UnkeptDecisions].self, from: $0) }) else { return }
        held.removeAll { $0.pair == Self.pairKey(pair) }
        if held.isEmpty { try? FileManager.default.removeItem(at: unkeptFile) }
        else { try? AtomicFile.write(JSONEncoder().encode(held), to: unkeptFile) }
    }

    #if DEBUG
    /// Signs `decided` into both libraries of the pair, as a stop between two steps would leave them.
    func keepDecisionsForTesting(_ decided: PairDecisions, for pair: LibraryPair) async {
        _ = try? await openAsideSource(pair.source, localOnly: true)
        await keepDecisions(decided, for: pair)
    }
    #endif

    /// The libraries' names: their verified names once a preview read them (`plan`), until then what the device knows.
    private func names(_ pair: LibraryPair, plan: CombinePlan? = nil) -> (earlier: String, kept: String) {
        LibraryJourneyWords.names(earlier: plan?.closingLibraryName ?? lastVerifiedNames[pair.source],
                                  kept: plan?.keptLibraryName ?? lastVerifiedNames[pair.kept], pair: pair,
                                  given: originalApp.keychain.libraryNames(), app: settings.appName,
                                  made: LibraryRecords.creationDate(in: originalApp.records))
    }

    /// The names the last preview read from each library's history, so a later rename keeps them.
    var lastVerifiedNames: [String: String] = [:]

    private func applyNames(_ pair: LibraryPair, plan: CombinePlan? = nil) {
        if let plan {
            lastVerifiedNames[pair.source] = plan.closingLibraryName
            if let kept = plan.keptLibraryName { lastVerifiedNames[pair.kept] = kept }
        }
        let named = names(pair, plan: plan)
        journey?.earlierName = named.earlier
        journey?.keptName = named.kept
        journey?.keptNeedsName = named.kept == LibraryJourneyWords.unnamedKept
    }

    public func nameLibrary(_ id: String, _ name: String) async {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 80, id.count == 64, id.allSatisfy(\.isHexDigit) else { return }
        // Kept where every LUFF app on this device reads it, not in this app's own container.
        do { try originalApp.keychain.setLibraryName(trimmed, for: id) }
        catch { notice = failed(error); return }
        if let session, session.libraryID == id, let owner = deviceOwnerID,
           session.libraryKeys.contains(where: { $0.id == owner && $0.roles.contains(.control) && !$0.suspended }) {
            // A name in the library's own history is what every app and the CLI show. Only a key may write it; on a
            // device that isn't one yet, the name stays here until it is.
            do { try await session.rename(id, trimmed) } catch { recordFailure(error) }
        }
        if let pair = journey?.pair { applyNames(pair) }
    }

    private func setJourney(_ pair: LibraryPair, working: LibrarySide, step: LibraryJourney.Step) {
        if var current = journey, current.pair == pair {
            current.working = working
            current.step = step
            journey = current
            return
        }
        let named = names(pair)
        var started = LibraryJourney(pair: pair, working: working, step: step, earlierName: named.earlier, keptName: named.kept)
        started.keptNeedsName = named.kept == LibraryJourneyWords.unnamedKept
        let keychain = originalApp.keychain
        // Each home by the same line Settings uses (`libraryHome`): "LUFF" for the app's own, else its label or host.
        func home(_ id: String) -> String? {
            guard let saved = try? keychain.savedLibrary(id), let address = saved.home else { return nil }
            return libraryHome(address, account: id, label: saved.homeLabel).name
        }
        started.earlierHome = home(pair.source)
        started.keptHome = home(pair.kept)
        journey = started
    }

    /// Opens the app's earlier library, read-write, as the library the app works on. The device keeps the kept library
    /// selected for its other apps; this app opens the kept library only to preview, ask for access and copy. It opens
    /// with the key that holds it: the app's own session from `adopt` when there is one (never a second session on
    /// the same records), otherwise the device's key.
    private func openEarlier(_ pair: LibraryPair) async throws {
        continued = nil
        if session?.libraryID == pair.source { return }
        let keychain = originalApp.keychain
        try Self.failForTests(pair.source)
        guard try keychain.selected()?.account == pair.kept else { throw SessionError.destinationChanged }
        let note = try keychain.savedLibrary(pair.source)
        let candidate: ColophonSession
        let address: URL?
        let ownerID: String?
        if let adopted = adoptedEarlier, adopted.account == pair.source {
            candidate = adopted.session
            if candidate.phase == .locked { await candidate.unlock() } else if candidate.libraryID != pair.source { await candidate.restore() }
            try await Self.checkEarlier(candidate, pair, member: KeyCustody.keyID(of: candidate.worker.configuration.keys))
            address = candidate.worker.configuration.homes.first?.endpoint ?? note?.home
            ownerID = nil
        } else {
            let hasOwner = try keychain.hasOwnerKey()
            let owner: any AsyncKeyProvider = hasOwner ? keychain.ownerKeys : NoOwnerHere()
            let keys = try keychain.keys(of: pair.source)
            let member = try await KeyCustody.keyID(of: keys)
            func open(_ address: URL?) async throws -> ColophonSession {
                let configured = address.map {
                    HomeConfiguration(endpoint: $0, label: note?.homeLabel ?? ($0.host() ?? ""), transport: originalApp.homeTransport)
                }
                let opened = ColophonSession(configuration: originalApp.configuration(home: configured, owner: owner, keys: keys),
                                             expectedAccount: pair.source)
                await opened.restore()
                do { try Self.checkEarlier(opened, pair, member: member) } catch { opened.stopSync(); throw error }
                return opened
            }
            var opened = try await open(note?.home)
            var listedAddress = note?.home
            // A note can predate a home another device added: the verified history names it.
            if listedAddress == nil, let listed = (opened.homes.first(where: { $0.primary }) ?? opened.homes.first)?.endpoints.first,
               let endpoint = URL(string: listed) {
                opened.stopSync()
                await opened.lock()
                opened = try await open(endpoint)
                listedAddress = endpoint
            }
            do { ownerID = hasOwner ? try await KeyCustody.keyID(of: keychain.ownerKeys) : nil }
            catch { opened.stopSync(); throw error }
            candidate = opened
            address = listedAddress
        }
        if let previous = session, previous !== candidate {
            await dropApproval(in: previous)
            previous.stopSync()
            await previous.lock()
        }
        app = originalApp
        deviceOwnerID = ownerID
        home = address.map { libraryHome($0, account: pair.source, label: note?.homeLabel ?? pendingAdoption?.homeLabel) }
        session = candidate
        await loadNudge(from: candidate)
        // The earlier library is now the one the app works on: it syncs like any open library. A session handed over by
        // the app, or one an earlier step paused, would otherwise stay paused and show Not Syncing.
        candidate.startSync()
        state = .open(.returning)
    }

    private static func checkEarlier(_ candidate: ColophonSession, _ pair: LibraryPair, member: String) throws {
        guard candidate.libraryID == pair.source, candidate.memberID == member, candidate.hasUsableContent else {
            trace("earlier library did not open: right library \(candidate.libraryID == pair.source), key matches \(candidate.memberID == member), usable \(candidate.hasUsableContent)")
            if candidate.combinedInto?.into == pair.kept { throw ClosedIntoKept() }
            if candidate.phase == .updateRequired { throw ColophonError.newerFormat(code: "newerFormat", detail: "") }
            throw candidate.lastFailure ?? SessionError.notReady
        }
    }

    /// The switch at the end of a bring-in: from now on the app opens the kept library on this device, and its earlier
    /// library is not opened here again. If the kept library can't open yet, the app stays on its earlier library and
    /// the next refresh tries the switch again.
    private func switchToKept(_ pair: LibraryPair, kept: ColophonSession) async throws {
        // The records reach the home before this device stops using the earlier library and before the import's
        // access narrows: a switch never leaves them only in this device's copy.
        let before = decisions(pair) ?? PairDecisions(choice: .bringIn, working: .earlier)
        var switched = before
        switched.working = .kept
        switched.bringing = false
        switched.broughtIn = true
        forgetSynced()
        var recorded = false
        // An app already showing the earlier library keeps it on screen until the kept one, which now holds the same
        // records, takes its place in one step.
        if case .open = state, let session, session.libraryID == pair.source, session.hasUsableContent { replacingOpen = pair.kept }
        defer { replacingOpen = nil }
        do {
            if kept.homesConfigured, await kept.sync() != .synced { throw SessionError.syncRequired }
            try await checkAside(pair)
            // The kept record wins on reopen. If it still says "bringing", a
            // source-only save would look like a return the person never started.
            let canRecord = kept.keepsDeviceRecords
            if canRecord {
                guard await kept.keepPairDecisions(switched, pair: pair, declaring: false)
                else { throw SessionError.notReady }
            } else if let previous = try await kept.pairDecisions(pair), previous != switched {
                // A reader can see a signed choice before it can write device records.
                throw SessionError.notReady
            }
            await keepDecisions(switched, for: pair, recordedIn: canRecord ? kept : nil)
            recorded = true
            guard try await reopenKept(pair) else { throw SessionError.destinationChanged }
        } catch {
            if recorded { await keepDecisions(before, for: pair) }
            if let earlier = session, earlier.libraryID == pair.source { await earlier.releaseWrites() }
            throw error
        }
        setJourney(pair, working: .kept, step: .broughtIn)
    }

    /// Opens the library the pair's decisions name as the one this app works on, and restores the journey's step.
    private func resume(_ record: PairDecisions, for pair: LibraryPair) async throws {
        switch record.side {
        case .earlier: try await openEarlier(pair)
        case .kept: try await showKept(pair.kept)
        }
        asideLibraries = pair
        setJourney(pair, working: record.side, step: Self.restoredStep(record))
    }

    /// The device's records belong to `pair.source` while its key note names `pair.kept`, from a launch or from `adopt`.
    /// The one place that decides what opens: the kept library the person chose, the journey they began, or the
    /// journey's Found screen. `.otherLibrary` always carries that Found journey.
    /// Asked by its address (`useLibrary`) and now let in: the library opened beside this app's own records, which
    /// belong to the library it had. When those hold something, the journey starts at Found, as at any launch that
    /// finds another library's records, so they can be brought in (Sepia, Dec 13: they were set aside unseen, with no
    /// way back). An empty library it had stays beside it, unasked.
    private func raiseFoundAfterAddressJoin() async throws {
        guard case .open = state, let pair = asideLibraries, decisions(pair) == nil,
              let note = try app.keychain.selected(), note.account == pair.kept, note.joiningInsteadOf != nil,
              let parts = try? await LibraryRecords.contents(originalApp.records), !parts.isEmpty else { return }
        try app.keychain.updateAccount(note.account) { $0.joiningKeptFrom = nil; $0.joiningInsteadOf = nil }
        session?.stopSync()
        await session?.lock()
        await addingSession?.lock()
        session = nil
        app = originalApp
        asideLibraries = nil
        state = .starting
        try await launch(tryQuietPasskey: false, expires: nil)
    }

    /// An empty local copy can predate a signed Stop Here. Read the kept library before
    /// resuming or signing a waiting choice. Never turn a failed read into consent.
    private func restoreWaitingChoice(_ waiting: PairDecisions, for pair: LibraryPair) async {
        func current() -> Bool {
            !Task.isCancelled && asideLibraries == pair && decisions(pair) == nil && unkeptDecisions(pair) == waiting
        }
        // Race only the read against the timer. A late response can release its reader,
        // but it cannot start a write after the app has moved on.
        let opening = Task { [weak self] in try? await self?.openAsideKeptAnew(pair.kept, localOnly: false) }
        let ready = Task { await opening.value != nil }
        guard await Self.finishes(ready, within: Self.foundCheckWait) else {
            opening.cancel()
            Task { if let late = await opening.value { await self.letGo(late) } }
            return
        }
        guard let kept = await opening.value else { return }
        defer { Task { await self.letGo(kept) } }
        guard current() else { return }
        guard let read = try? await kept.pairDecisions(pair) as PairDecisions?? else { return }
        if let signed = read {
            guard current() else { return }
            heldDecisions[Self.pairKey(pair)] = signed
            forgetUnkeptDecisions(pair)
            return
        }
        guard let empty = await kept.missingPairRevision(pair), current(),
              await kept.keepPairDecisions(waiting, pair: pair, declaring: false, missingAt: empty),
              current() else { return }
        heldDecisions[Self.pairKey(pair)] = waiting
        forgetUnkeptDecisions(pair)
    }

    /// A waiting choice that can open its library before the kept library's home is asked.
    private nonisolated static func opensAtOnce(_ waiting: PairDecisions) -> Bool {
        (waiting.choice == .separate || waiting.choice == .notNow) && !waiting.bringing && !waiting.broughtIn
    }

    /// Signs a choice from an earlier run into the kept library, once the library it opened is open.
    private func replayWaitingChoice(_ pair: LibraryPair) {
        guard asideLibraries == pair, let waiting = unkeptDecisions(pair), Self.opensAtOnce(waiting),
              decisions(pair) == waiting else { return }
        checkChoice(waiting, for: pair, replaying: true)
    }

    /// Reads the person's decision from one side. When iCloud holds some of its files, waits for them and reads once
    /// more; a copy that still doesn't read is named, so the stop can offer the other library.
    /// `known`: the decision itself was read, and names the library being opened.
    private func readingChoice<T>(in side: LibrarySide, of pair: LibraryPair, known: Bool = false, _ read: () async throws -> T) async throws -> T {
        do {
            do { return try await read() }
            catch let error where side == .earlier && !(error is CancellationError) {
                var waited = false
                do {
                    defer { downloading = nil }
                    try await RecordsDownload.wait(for: originalApp.records, patience: settings.downloadPatience) { [weak self] in
                        waited = true
                        self?.downloading = $0
                    }
                } catch StorageError.downloading(let files) {
                    arrivalWaitsForICloud = StorageError.downloading(files)
                    throw StorageError.downloading(files)
                }
                guard waited else { throw error }
                recordsArrived?()
                return try await read()
            }
        } catch {
            switch error {
            case is CancellationError, StorageError.downloading: break
            default:
                switch DeviceMachine.fault(for: error) {
                case .deviceFull: break // the person can put it right, and its screen says how
                // A locked device stops a launch before it gets here, so a key failure is about this copy.
                case let fault:
                    let named = names(pair)
                    unreadChoice = UnreadChoice(pair: pair, unread: side, unreadName: side == .earlier ? named.earlier : named.kept,
                                                otherName: side == .earlier ? named.kept : named.earlier, needsUpdate: fault == .newerFormat,
                                                choiceKnown: known)
                }
            }
            throw error
        }
    }

    /// Opens the library that can be read, when the one that may hold the person's decision can't be. Records nothing, so
    /// the next launch looks for the decision again.
    public func openWithoutUnread() async {
        guard allowsDeviceLibraryActions, !isWorking, session == nil,
              case .cannotOpen(.choiceUnread(let choice)) = state else { return }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            switch choice.unread {
            case .earlier: try await showKept(choice.pair.kept)
            case .kept: try await openEarlier(choice.pair)
            }
            // The pair stays known: an app reads "open with nothing beside it" as settled for good, and this settles nothing.
            asideLibraries = choice.pair
            journey = nil
            heldDecisions[Self.pairKey(choice.pair)] = nil
            notice = LibraryNotice(kind: .openedWithout(name: choice.unreadName))
        } catch {
            state = .cannotOpen(.choiceUnread(choice))
            notice = failed(error)
        }
    }

    private func arrive(at pair: LibraryPair, records: LibraryRecords) async throws {
        // An adoption arrives while it holds `isWorking`: the quiet check below runs inside that step, not after it.
        let insideWork = isWorking
        asideLibraries = pair
        // What this device decided is in the libraries: first the earlier one's local copy, the device's own records,
        // readable before anything else opens. The kept library's record, the newer side, is read once it opens.
        // After a switch the decisions are only in the kept library: read this device's copy of it, when it has one.
        let waiting = unkeptDecisions(pair)
        // A record that couldn't be read stops the open with Try Again (`cannotOpen`): never the question again, and never
        // a library picked without it.
        let kept = try await readingChoice(in: .kept, of: pair) { try await self.keptCopyDecisions(pair) }
        if case .made(let recorded) = kept { heldDecisions[Self.pairKey(pair)] = recorded }
        if decisions(pair) == nil {
            try await readingChoice(in: .earlier, of: pair) { try await self.loadDecisions(pair, from: try await self.earlierRecords(pair)) }
        }
        // A Bring Them In can start copying by itself. The places a choice is kept in have no shared order, so where one of
        // them says otherwise or holds what can't be told, nothing is chosen until the person chooses again, and nothing is
        // written. An earlier build's file is older than any record: it is never such a stop.
        var stopped = false
        if let found = decisions(pair) ?? waiting, found.choice == .bringIn, !found.broughtIn {
            // The earlier library's copy not opening is no answer either: the same stop as above.
            _ = try await readingChoice(in: .earlier, of: pair) { try await self.earlierRecords(pair) }
            if !(await agreesToCopy(pair, kept: kept)) {
                stopped = true
                heldDecisions[Self.pairKey(pair)] = PairDecisions(working: .earlier)
            }
        }
        if let waiting, !stopped {
            if decisions(pair) != nil { forgetUnkeptDecisions(pair) }
            else if waiting.broughtIn {
                // The copy finished and the app already works on the kept library: open that one, copy nothing.
                heldDecisions[Self.pairKey(pair)] = waiting
            } else if Self.opensAtOnce(waiting) {
                // Neither side copies anything, so the library the person chose opens now; its home is asked after.
                heldDecisions[Self.pairKey(pair)] = waiting
            } else {
                await restoreWaitingChoice(waiting, for: pair)
                // Offline, a pause or separation can open its chosen side. A transfer needs confirmation.
                // Unconfirmed, the app stays on the library a bring-in works from: nothing is signed or copied, the question
                // isn't asked again, and the choice waits on this device for the next launch.
                if decisions(pair) == nil, asideLibraries == pair, unkeptDecisions(pair) == waiting {
                    heldDecisions[Self.pairKey(pair)] = waiting.choice == .bringIn ? PairDecisions(working: .earlier) : waiting
                }
            }
        }
        // The library they chose may be the one that can't be read: the same stop, saying so.
        let chosen = decisions(pair)?.side ?? .earlier
        showOpeningScreen(answered: pair)
        let opened = try await readingChoice(in: chosen, of: pair, known: true) { () -> (kept: Bool, resumed: Bool) in
            if try await self.reopenKept(pair) { return (true, false) }
            return (false, try await self.resumeJourney(pair))
        }
        if opened.kept { return }
        if opened.resumed {
            // With the kept library open, its own first finished pass replays the choice (`noteSynced`).
            if session?.libraryID == pair.source { replayWaitingChoice(pair) }
            return
        }
        setJourney(pair, working: .earlier, step: .found)
        state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
        await askOnlyWithSomethingToBring(pair, insideWork: insideWork)
    }

    /// Found only when the earlier library holds something the kept one lacks. With nothing to bring (an empty earlier
    /// library, or everything already in), the kept library opens quietly, the earlier one stays aside and the question
    /// isn't asked (Wave 4d: Sepia showed Found with nothing in it after a join).
    ///
    /// Knowing that reads both libraries, the kept one often from its home. A home that takes the connection and never
    /// answers held the app on its opening screen for 94 s (gate, Dec 16, Taupe on a 1.2-shape phone), so the check waits
    /// `foundCheckWait`, as a launch waits for its sync. Past that Found shows and can be answered; the check reads on,
    /// and one that then finds nothing to bring still opens the kept library quietly, unless the person chose first.
    private func askOnlyWithSomethingToBring(_ pair: LibraryPair, insideWork: Bool) async {
        foundCheck?.task.cancel()
        // The check never takes `isWorking`: past the wait it runs beside the Found screen the person may answer.
        let task = Task { [weak self] () -> CombinePlan? in try? await self?.previewCombineAside(pair, insideWork: true) }
        foundCheck = (pair, task)
        let settled = Task { await task.value.map(Self.foundAnswer) ?? .ask }
        if await Self.finishes(settled, within: Self.foundCheckWait) {
            let answer = await settled.value
            guard foundCheck?.task == task else { return }
            foundCheck = nil
            if case .otherLibrary = state, asideLibraries == pair, decisions(pair) == nil {
                await answerFound(answer, pair: pair, insideWork: insideWork)
            }
            return
        }
        Self.trace("found: still reading what there is to bring; Found shows meanwhile")
        Task { [weak self] in
            let answer = await settled.value
            // A step the person started (`settleFoundCheck`) took the check over: its late answer decides nothing.
            guard let self, self.foundCheck?.task == task else { return }
            self.foundCheck = nil
            guard case .otherLibrary = self.state, self.asideLibraries == pair, self.decisions(pair) == nil, !self.isWorking
            else {
                Self.trace("found: a late answer (\(answer)) is dropped: the person or another step already acts")
                return
            }
            Self.trace("found: a late answer (\(answer)) acts")
            await self.answerFound(answer, pair: pair, insideWork: false)
        }
    }

    /// What an arrival's read of both libraries says Found should do.
    enum FoundAnswer: Equatable, Sendable {
        /// The earlier library holds something the kept one lacks, and nothing says what the person chose: ask.
        case ask
        /// Nothing to bring: the kept library opens quietly, the earlier one stays aside.
        case nothingToBring
        /// The kept library's history already holds this device's bring-in: its import request, or records it copied.
        /// The person chose Bring Them In before, on a build that kept that choice beside the library (Taupe 1.3's
        /// library-journey.json) or in a file since lost: the journey goes on from there, never asked again.
        case bringingIn
    }

    nonisolated static func foundAnswer(_ plan: CombinePlan) -> FoundAnswer {
        if let request = plan.importRequest, request.state != .ended { return .bringingIn }
        if plan.alreadyImported > 0, !plan.everythingIn { return .bringingIn }
        return hasSomethingToBring(plan) ? .ask : .nothingToBring
    }

    private func answerFound(_ answer: FoundAnswer, pair: LibraryPair, insideWork: Bool) async {
        switch answer {
        case .ask: return
        case .nothingToBring: await choose(.separate, working: .kept, insideWork: insideWork)
        case .bringingIn:
            Self.trace("found: the kept library's history holds this device's bring-in; going on with it")
            await choose(.bringIn, working: .earlier, insideWork: insideWork)
            scheduleRestoredJourneyRefresh()
        }
    }

    /// How long an arrival waits to learn whether Found has anything to ask, before it shows Found: the launch's own
    /// wait for a sync (`syncBrieflyMs`).
    static let foundCheckWait: Duration = .seconds(2)

    // The person has taken over this pair. A late preview must not replace their choice.
    private func settleFoundCheck(_ pair: LibraryPair) {
        guard let check = foundCheck, check.pair == pair else { return }
        foundCheck = nil
        check.task.cancel()
        Self.trace("found: the person acts; the arrival's check decides nothing more")
    }

    /// Waits for the check an arrival left reading behind Found, for tests and hosts that must see what it decided.
    public func foundCheckFinished() async { _ = await foundCheck?.task.value }

    /// Whether a bring-in would bring anything: the earlier library holds items and not all are in the kept one.
    nonisolated static func hasSomethingToBring(_ plan: CombinePlan) -> Bool {
        let items = plan.items.values.reduce(0) { $0 + $1.values.reduce(0, +) }
        return items > 0 && !plan.everythingIn
    }

    /// The device's records belong to `pair.source` while its key note names `pair.kept`. A journey the person already
    /// began for this pair decides which library opens: never the gate again (Taupe 70 showed the journey over the app on
    /// every launch). Returns false when there is no journey, so the gate asks.
    private func resumeJourney(_ pair: LibraryPair) async throws -> Bool {
        guard let record = decisions(pair) else { return false }
        do { try await resume(record, for: pair) }
        catch let error as ClosedIntoKept {
            // The earlier library's own history says it closed into the kept one, so that is the one to open. Any other
            // failure (a full disk, a damaged copy) never picks the library they didn't choose: the launch stops and says so.
            recordFailure(error)
            openingScreen = nil
            try await showKept(pair.kept)
            asideLibraries = pair
            setJourney(pair, working: .kept, step: Self.restoredStep(record))
            journey?.failure = .earlierUnreadable
        }
        return true
    }

    /// The step the record gives before both libraries are read: the person's choice, and Bringing only when a copy
    /// really started (a screen resumes it). After Bring Them In, until the first read, the journey stands at Found,
    /// which the open library shows nothing for; `scheduleRestoredJourneyRefresh` gives approval, the safety period or the copy.
    nonisolated static func restoredStep(_ record: PairDecisions) -> LibraryJourney.Step {
        if record.broughtIn { return .broughtIn }
        switch record.choice {
        case .notNow: return .notNow
        case .separate: return .separate
        case .bringIn: return record.bringing ? .bringing : .found
        case nil: return .found
        }
    }

    /// Not Now (state 3) or Keep Them Separate (state 4): the app opens `side` on this device and the question is not
    /// asked again on launch. Only this device's own record of the choice is written (`library.devices`).
    private func choose(_ choice: PairDecisions.Choice, working side: LibrarySide, insideWork: Bool = false) async {
        guard insideWork || !isWorking, let pair = asideLibraries else { return }
        if case .otherLibrary = state {} else if journey?.pair != pair { return }
        if !insideWork { isWorking = true }
        notice = nil
        defer { if !insideWork { isWorking = false } }
        if !insideWork { settleFoundCheck(pair) }
        do {
            try await checkAside(pair)
            var record = decisions(pair) ?? PairDecisions(choice: choice, working: side)
            guard !record.bringing else { throw SessionError.destinationChanged }
            record.working = side
            record.choice = choice
            // The choice is kept only once its library is open: a failed open leaves the device as it was.
            try await resume(record, for: pair)
            await keepDecisions(record, for: pair)
        } catch {
            notice = failed(error)
        }
    }

    public func keepSeparate(using side: LibrarySide) async { await choose(.separate, working: side) }

    private func showKept(_ id: String) async throws {
        if session?.libraryID == id { return }
        let previous = app
        let earlier = session
        app = try keptApp(id)
        do {
            guard try app.keychain.selected()?.account == id else { throw SessionError.destinationChanged }
            try await launch(tryQuietPasskey: false, expires: nil, selectedLibrary: id)
            guard session?.libraryID == id else { throw SessionError.destinationChanged }
        } catch { app = previous; throw error }
        // The library the app worked on until now stops here: one working library per app per device.
        if let earlier, earlier !== session {
            await dropApproval(in: earlier)
            earlier.stopSync()
            await earlier.lock()
            // Locked and paused, it takes nothing; a return may use this session again, and must find it writable.
            await earlier.releaseWrites()
            earlier.stopSync()
        }
    }

    /// Not Now: the app opens its earlier library, fully working, and Settings offers the journey again.
    public func continueWithoutCombining() async { await choose(.notNow, working: .earlier) }

    #if DEBUG
    /// Opens a hosted copy with an existing CLI member. Use a dedicated scratch directory for the run.
    public func openRehearsal(address: String, keyFile: URL, scratch: URL) async throws {
        guard !isWorking, session == nil, state == .starting || isRehearsal else {
            throw SessionError.destinationChanged
        }
        isRehearsal = true
        isWorking = true
        notice = nil
        defer {
            isWorking = false
            if session == nil { state = .unreachable }
        }

        guard keyFile.isFileURL, scratch.isFileURL else { throw SessionError.invalidCommand }
        let memberFile = keyFile.deletingLastPathComponent().appendingPathComponent("member.json")
        let member = try RehearsalMember(file: memberFile)
        guard let target = Self.parseAddress(address, allowingLoopbackHTTP: allowsLoopbackHome) ?? member.namedPlace(address) else {
            throw SessionError.invalidCommand
        }
        guard member.account == target.account else { throw SessionError.destinationChanged }
        let keys = try RehearsalMember.keys(file: keyFile)
        let request = try accountRequestInfo(raw: member.request)
        guard try accountKeyId(signing: keys.signingPublicKey()) == member.member,
              request.member == member.member, OwnRequest.account(member.request) == target.account else {
            throw SessionError.destinationChanged
        }

        let run = scratch.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let home = HomeConfiguration(endpoint: target.home, label: target.home.host() ?? "Home", transport: app.homeTransport)
        var configuration = SessionConfiguration(memberLabel: request.label, memberKind: request.kind,
            namespaces: member.namespaces, location: .privateContainer(run), privateContainer: run,
            keys: keys, ownerController: NoOwnerHere(), homes: [home], deviceSecrets: MemoryDeviceSecrets(), now: settings.now)
        configuration.scheduler = originalApp.scheduler
        configuration.appName = originalApp.appName
        configuration.rehearsal = true
        let reader = ColophonJoin(configuration: configuration, account: target.account, home: target.home,
                                  seq: member.seq, head: member.head)
        let history = try await reader.fetchExistingMemberHistory(request: member.request)
        try Task.checkCancellation()
        try FileManager.default.createDirectory(at: run, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try configuration.location.resolve().write(history.map { MediumWrite(path: $0.key, bytes: $0.value) })

        let candidate = ColophonSession(configuration: configuration, expectedAccount: target.account)
        candidate.stopSync()
        await candidate.restore()
        guard candidate.libraryID == target.account, candidate.memberID == member.member, candidate.hasUsableContent,
              await candidate.syncNow(), candidate.hasUsableContent else {
            throw SessionError.notReady
        }
        await acceptHistory(candidate)
        try Task.checkCancellation()
        self.home = libraryHome(home.endpoint, account: target.account, label: home.label)
        session = candidate
        state = .open(.returning)
        candidate.startSync()
    }
    #endif

    public func adopt(_ existing: ExistingLibrary) async {
        guard allowsDeviceLibraryActions, !isWorking, session == nil else { return }
        pendingAdoption = nil
        adoptedEarlier = nil
        await OpenTiming.measure("adopt") { await performAdoption(existing) }
        scheduleRestoredJourneyRefresh()
    }

    private func performAdoption(_ existing: ExistingLibrary) async {
        isWorking = true
        notice = nil
        unreadChoice = nil
        defer { isWorking = false }
        do {
            let note = try app.keychain.selected()
            if let note, note.account != existing.account {
                // The device belongs to another library, which its other apps use. An app adopts on every launch until
                // the journey settles, so this runs mid-journey too.
                let records = try await arrivedRecords().records
                guard records.account == existing.account else {
                    // None of the app's earlier records are on this device: it opens the device's library like any app.
                    state = .starting
                    try await launch(tryQuietPasskey: false, expires: nil)
                    return
                }
                pendingAdoption = existing
                adoptedEarlier = existing.sourceSession.map { (existing.account, $0) }
                try await arrive(at: LibraryPair(source: existing.account, kept: note.account), records: records)
                return
            }
            let ownerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
            let candidate: ColophonSession
            if let note {
                // Admission may have finished before registration or retirement of the old member.
                guard note.home == existing.home,
                      case .opened(let opened) = try await ColophonDevice.open(app, owner: app.keychain.ownerKeys)
                else { throw SessionError.destinationChanged }
                candidate = opened
            } else {
                candidate = try await ColophonDevice.adopt(app, account: existing.account, home: existing.home,
                                                           homeLabel: existing.homeLabel, admit: existing.admit)
            }
            var keepSession = false
            defer { if !keepSession { candidate.stopSync() } }
            // An earlier attempt may have saved retirement just before the app closed.
            if existing.home != nil, candidate.members.contains(where: { $0.id == existing.oldMemberID && $0.revokedAt != nil }) {
                // A completed pass can still report an unsuccessful upload.
                let synced = await candidate.syncNow()
                if !synced || !candidate.homeFaults.isEmpty || !candidate.homeIssues.isEmpty {
                    notice = LibraryNotice(kind: .notSyncing)
                }
                _ = try await candidate.acceptedAuthorityHead()
                guard candidate.members.contains(where: { $0.id == existing.oldMemberID && $0.revokedAt != nil })
                else { throw SessionError.staleRevision }
            }
            guard let note = try app.keychain.selected(), note.account == existing.account, note.home == existing.home,
                  candidate.libraryID == note.account, candidate.memberID == note.memberID, candidate.hasUsableContent,
                  ColophonDevice.hasControl(ownerID, in: candidate),
                  let oldMember = candidate.members.first(where: { $0.id == existing.oldMemberID && $0.kind == .app })
            else { throw SessionError.notReady }
            if oldMember.revokedAt == nil {
                // The old app member may have been widened to the shared catalog by a key's catalog step; the device
                // that takes over gets the same from its own key before coverage is compared.
                if oldMember.grant.map({ !Set($0.namespaces).isSubset(of: Set(candidate.members.first { $0.id == note.memberID }?.grant?.readable ?? [])) }) == true {
                    do { try await candidate.ensureCatalog() }
                    catch { Self.trace("adoption: catalog widen before coverage: \(Self.kind(of: error))") }
                }
                guard let grant = oldMember.grant,
                      let deviceGrant = candidate.members.first(where: { $0.id == note.memberID && $0.kind == .device })?.grant,
                      // Retirement requires coverage of the old terms even if a later law limited their use.
                      Set(grant.namespaces).isSubset(of: deviceGrant.readable),
                      Set(grant.declaredWritable).isSubset(of: deviceGrant.writable)
                else { throw SessionError.notReady }
            }
            try Task.checkCancellation()
            _ = try registerApp(in: existing.account)
            if oldMember.revokedAt == nil {
                do { try await candidate.removeMember(oldMember.id, mode: .retireApp) }
                catch let pending as SessionWorker.PendingRetirement {
                    // Only resume the exact retirement we signed, even if another branch also retired the app.
                    guard let verified = try? await candidate.acceptedAuthorityHead(), verified.digest == pending.digest,
                          let current = try app.keychain.selected(),
                          current.account == note.account, current.home == note.home, current.memberID == note.memberID,
                          candidate.hasUsableContent, candidate.libraryID == current.account, candidate.memberID == current.memberID,
                          ColophonDevice.hasControl(ownerID, in: candidate),
                          candidate.members.contains(where: { $0.id == oldMember.id && $0.revokedAt != nil })
                    else { throw SessionError.publicationUncertain }
                    notice = LibraryNotice(kind: .notSyncing)
                }
            }
            // The adoption's own key changes (this device let in, its owner added, the app member retired) are not news.
            await acceptHistory(candidate)
            deviceOwnerID = ownerID
            if let address = existing.home {
                home = libraryHome(address, account: existing.account, label: existing.homeLabel)
            }
            session = candidate
            await loadNudge(from: candidate)
            state = .open(.returning)
            if isOffline || candidate.settledSyncState == .unauthorized { notice = LibraryNotice(kind: .notSyncing) }
            keepSession = true
        } catch {
            if let unreadChoice { state = .cannotOpen(.choiceUnread(unreadChoice)); return }
            if pendingAdoption == nil || state == .starting { state = .unreachable }
            notice = failed(error)
        }
    }

    public func acknowledgeArrival() {
        if case .open = state { state = .open(.returning) }
    }

    public func dismissNotice() {
        // What the device's fault took the place of was not what the person closed.
        if let behindFound, notice == behindFound.machine { notice = behindFound.before } else { notice = nil }
    }

    /// Found records this device can't open (`.foundRecords`): moves them aside and opens the device's library.
    /// Another library's records (`.otherLibrary`) are never set aside from here: the journey decides for them, and
    /// Keep Them Separate only chooses the library this app uses.
    public func setAsideAndContinue() async {
        guard allowsDeviceLibraryActions, !isWorking, case .foundRecords = state else { return }
        await performLaunch(settingAside: true)
    }

    public func getFreshCopy() async {
        guard case .cannotOpen(.copyDamaged(homeHasIt: true)) = state else { return }
        await setDamagedCopyAside()
    }

    /// And opens what this device's note names, or starts over where there is none.
    private func setDamagedCopyAside() async {
        guard allowsDeviceLibraryActions, !isWorking, case .cannotOpen(.copyDamaged(let homeHasIt)) = state else { return }
        // The copy here may have been put right since the screen came up (iCloud brought it again): then it is opened.
        let damaged: Bool
        do { damaged = try await LibraryRecords.inspect(app.records, now: settings.now()).damaged } catch { notice = failed(error); return }
        guard !isWorking, case .cannotOpen(.copyDamaged(homeHasIt: homeHasIt)) = state else { return }
        await performLaunch(settingAside: damaged, quietPasskey: false)
    }

    /// `checking`: the waiting screen asks whether this device was let in. The screen stays as it is until the answer
    /// arrives, and a check that can't reach the home leaves it waiting.
    func performLaunch(settingAside: Bool = false, quietPasskey: Bool = true, expires: Duration? = nil,
                       checking: Bool = false) async {
        do {
            if try leftWaiting() { return await performLaunch(quietPasskey: false) }
        } catch { Self.trace(error) }
        let previous = state
        isWorking = true
        notice = nil
        iCloudStopped = false
        defer { isWorking = false }
        await removalLock?.value
        removalLock = nil
        launchChecking = checking ? previous : nil
        defer { launchChecking = nil }
        do {
            if settingAside {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now())
            }
            if !checking { state = .starting }
            try await launch(tryQuietPasskey: quietPasskey && !settingAside && expires == nil, expires: expires)
            try await raiseFoundAfterAddressJoin()
            if checking, case .waiting = state { waitingCheckedAt = settings.now() }
        } catch {
            // Only what comes before the machine (reading the device's own storage and keychain) or a step the core
            // refuses lands here: everything an effect meets is the machine's to decide.
            let resting = previous != .starting && previous != .signingIn
            if settingAside, resting { state = previous }
            await drive(.failed(DeviceMachine.fault(for: error)))
            if case .starting = state, resting { state = previous }
            // The machine only knows that storage didn't answer; the person can do something about iCloud.
            if case StorageError.downloading = error {
                notice = failed(error)
                iCloudStopped = true
            }
        }
    }

    // MARK: Records iCloud holds

    /// Waits until every file of the app's records is on this device, asking iCloud for the missing ones; returns at
    /// once when none is. `downloading` says how many are left meanwhile. Throws `StorageError.downloading` when nothing
    /// arrives for `settings.downloadPatience`: offline, signed out, or no room.
    public func downloadRecords() async throws {
        defer { downloading = nil }
        try await RecordsDownload.wait(for: app.records, patience: settings.downloadPatience) { [weak self] in self?.downloading = $0 }
        if downloading != nil { recordsArrived?() }
    }

    /// True once `opening` ends, false as soon as it waits for iCloud's files: for an entry point that can't wait minutes.
    public func finishes(_ opening: Task<Void, Never>) async -> Bool {
        let (first, answer) = AsyncStream<Bool>.makeStream()
        Task { await opening.value; answer.yield(true); answer.finish() }
        let watch = Task {
            while downloading == nil {
                do { try await Task.sleep(for: .milliseconds(50)) } catch { return }
            }
            answer.yield(false); answer.finish()
        }
        defer { watch.cancel() }
        for await finished in first { return finished }
        return false
    }

    /// Starts reading the records now, while the app sets itself up: call it first thing in the app's initializer. The
    /// launch takes the answer once, and only a fresh one; what is written in between is found as for any launch, by the
    /// look at the folder after the first rows (`ColophonSession.restore`).
    public func readAhead() {
        guard readingAhead == nil, session == nil else { return }
        let location = app.records, now = settings.now()
        readingAhead = (app.privateContainer, .now, Task.detached(priority: .userInitiated) {
            try await LibraryRecords.inspectListed(location, now: now)
        })
    }
    private static let readAheadLife: Duration = .seconds(5)
    @ObservationIgnored private var readingAhead: (container: URL, started: ContinuousClock.Instant,
                                                   read: Task<(records: LibraryRecords, listing: [MediumEntry]), any Error>)?

    /// The app's records, once all of them are here. Everything a launch or adoption decides follows from this read, so
    /// a file iCloud holds is never taken for a library that isn't there.
    private func arrivedRecords() async throws -> (records: LibraryRecords, listing: [MediumEntry]) {
        // Any failure of the read ahead is read again here, and answered as ever.
        if let ahead = readingAhead {
            readingAhead = nil
            if ahead.container == app.privateContainer, ahead.started.duration(to: .now) < Self.readAheadLife,
               let read = try? await ahead.read.value { return read }
        }
        do { return try await LibraryRecords.inspectListed(app.records, now: settings.now()) }
        catch StorageError.downloading {
            try await downloadRecords()
            return try await LibraryRecords.inspectListed(app.records, now: settings.now())
        }
    }

    // MARK: Launch, as the core decides it

    /// Launch: the device's facts go to the core's device machine (`colophon_core::device`), which decides what opens
    /// and what the app shows; this flow performs the effects it asks for, in order, and reports how each went. The
    /// decisions are the same on every platform. What stays here is how each effect is done on this device.
    ///
    /// `selectedLibrary`: the caller switched the app to that library's storage (a bring-in or a return): the launch
    /// must open it, and its reads must answer before the app is handed it.
    func launch(tryQuietPasskey: Bool, expires: Duration?, selectedLibrary: String? = nil) async throws {
        testLibraryEnds = nil
        launchExpiry = expires
        launchQuietPasskey = tryQuietPasskey
        launchSelected = selectedLibrary
        unfinishedRejected = false
        launchListing = nil
        unreadChoice = nil
        arrivalWaitsForICloud = nil
        var (records, listing) = try await OpenTiming.measure("launch.inspect") { try await arrivedRecords() }
        // This app's own records are gone, and this device has a copy of its library beside them: that copy is what opens,
        // also after Not Now. The device's note names that library already, so without the copy the launch would open the
        // same one from its home. Files iCloud still holds don't look gone: reading them waits (`arrivedRecords`). Nothing
        // is written about the choice, and the earlier library opens again at the next launch that finds its records.
        let earlierGone = try selectedLibrary == nil && app.privateContainer == originalApp.privateContainer && !records.hasRecords && heldKeptCopy() != nil
        if earlierGone, let kept = try heldKeptCopy() {
            Self.trace("launch: the earlier library's records are gone; opening this device's copy of the kept one")
            app = kept
            (records, listing) = try await arrivedRecords()
        }
        launchListing = listing
        defer { launchListing = nil }
        let facts = try await deviceFacts(records)
        if let selectedLibrary {
            guard facts.note?.library == selectedLibrary, records.account == nil || records.account == selectedLibrary
            else { throw SessionError.destinationChanged }
        }
        await drive(.launch(facts))
        if earlierGone, case .open = state, notice == nil {
            notice = LibraryNotice(kind: .openedWithout(name: "\(settings.appName)’s earlier library"))
        }
        // The launch's caller says what the person can do about iCloud.
        if let held = arrivalWaitsForICloud { arrivalWaitsForICloud = nil; throw held }
    }

    /// This device's own copy of the library its note names, kept beside the app's earlier records, when it holds one.
    private func heldKeptCopy() throws -> DeviceApp? {
        guard let note = try originalApp.keychain.account(), let kept = try? keptApp(note.account),
              FileManager.default.fileExists(atPath: kept.privateContainer.path),
              try kept.records.resolve().listing().contains(where: { !$0.path.hasPrefix("requests/") }) else { return nil }
        return kept
    }

    /// What the device holds, for the machine: keychain and a file listing, no network and no engine.
    private func deviceFacts(_ records: LibraryRecords) async throws -> DeviceMachine.Facts {
        launchRecords = records
        try await app.keychain.finishReplacingKey()
        let hasKey = try app.keychain.hasMemberKey()
        let note = try app.keychain.selected()
        let keys = try note.map { try app.keychain.keys(for: $0) } ?? app.keychain.keys
        let memberID: String? = hasKey ? try await KeyCustody.keyID(of: keys) : nil
        let hasOwner = try app.keychain.hasOwnerKey()
        deviceOwnerID = hasOwner ? try await KeyCustody.keyID(of: app.keychain.ownerKeys) : nil
        // Beside this device's copy of another library, setting the damaged one aside opens that one: `.foundRecords` offers it.
        let damaged = try records.damaged && (app.privateContainer != originalApp.privateContainer || heldKeptCopy() == nil)
        return DeviceMachine.Facts(
            records: .init(present: records.hasRecords, library: records.account, damaged: damaged),
            note: note.map { .init(library: $0.account, member: $0.memberID, hasHome: $0.home != nil,
                                   joiningKeptFrom: $0.joiningKeptFrom, ownerPasskey: $0.ownerPasskey != nil) },
            memberKey: memberID,
            hasOwnerKey: hasOwner,
            testLibrary: launchExpiry != nil,
            unfinishedLibrary: note == nil && records.hasRecords && records.localOnly && hasKey && hasOwner && !unfinishedRejected)
    }

    /// Steps the machine with `first` and every event its effects answer with, until it rests.
    func drive(_ first: DeviceMachine.Event) async {
        var events = [first]
        var turns = 0
        while !events.isEmpty, turns < 16 {
            turns += 1
            let event = events.removeFirst()
            let step: DeviceMachine.Step
            do { step = try machine.step(event, now: settings.now()) }
            catch {
                // The core refused its own input: an SDK bug, never the person's problem to solve.
                Self.log.fault("device machine refused a step: \(Self.kind(of: error), privacy: .public)")
                lastFailure = Self.kind(of: error)
                if session == nil { state = .cannotOpen(.other) }
                return
            }
            // What the app shows comes first where the effects need it (an open library for the catalog, the waiting
            // screen while the request goes to the home); a library that won't be shown is locked before it goes.
            let showsFirst: Bool = switch step.state {
            case .open, .waitingForDevice: true
            default: false
            }
            if showsFirst { await OpenTiming.measure("flow.show", detail: Self.label(step.state)) { await show(step) } }
            var answers: [DeviceMachine.Event] = []
            for effect in step.effects {
                // Each effect is a stage of the launch's timing, so a slow one is named.
                if let answer = await OpenTiming.measure("flow.effect", detail: Self.label(effect), { await perform(effect) }) {
                    answers.append(answer)
                }
            }
            if !showsFirst { await OpenTiming.measure("flow.show", detail: Self.label(step.state)) { await show(step) } }
            // The quiet passkey opened the library itself: the machine waits in starting for that open, which no effect
            // asks for, so it is told now.
            if answers.contains(where: { if case .passkeyDone(.opened) = $0 { true } else { false } }), let opened = pendingOpened {
                pendingOpened = nil
                answers.append(.opened(opened))
            }
            events = answers + events
        }
    }

    /// A state's or an effect's case name, for the timing lines (no library IDs).
    private static func label(_ value: Any) -> String {
        let text = String(describing: value)
        return String(text.prefix { $0 != "(" })
    }

    /// What the machine decided, on screen.
    private func show(_ step: DeviceMachine.Step) async {
        if let replacingOpen {
            // The open library stays on screen until the other one is open. When that one can't open, the caller hears
            // of it and nothing on screen changed.
            switch step.state {
            case .open(let library, _) where library == replacingOpen: break
            case .starting: return
            default:
                Self.trace("the kept library didn't open (\(Self.label(step.state))); the open one stays")
                dropPendingCandidate()
                return
            }
        }
        let shown = step.notice.map { reason in
            let kind = Self.noticeKind(for: reason)
            return LibraryNotice(kind: kind == .passkeyLibraryNotReached ? quietPasskeyWaits ?? kind : kind)
        }
        switch step.state {
        case .foundRecords, .starting, .signingIn: break
        default: behindFound = nil
        }
        switch step.state {
        // Nothing is left to try, and the machine names no time from here.
        case .open, .removed: wakesByItself = false
        default: break
        }
        switch step.state {
        case .starting:
            // Never over the journey's screens: the machine knows nothing of them.
            if case .otherLibrary = state { return }
            if launchChecking != nil { return }
            state = .starting
        case .signingIn:
            state = .signingIn
        case .open(let library, let arrival):
            if let candidate = pendingCandidate {
                pendingCandidate = nil
                if session !== candidate { session = candidate }
            }
            guard session?.libraryID == library else { return }
            if let note = try? app.keychain.selected(), note.account == library, let address = note.home {
                home = libraryHome(address, account: library, label: note.homeLabel)
            }
            if let session { await readTestLibraryEnd(session) }
            if let session { await loadNudge(from: session) }
            // The machine names the open library again on later steps (the launch's sync ending): the arrival the
            // screens already took stays taken.
            var alreadyOpen = false
            if case .open = state { alreadyOpen = !openedNow }
            if !alreadyOpen {
                state = .open(await libraryArrival(arrival))
            }
            openedNow = false
            let before = notice
            notice = alreadyOpen ? joined(shown) : shown
            // One that stayed is still not the machine's.
            if !alreadyOpen || notice != before { machineNotice = notice }
        case .foundRecords:
            dropPendingCandidate()
            if let records = launchRecords {
                let note = try? app.keychain.selected()
                logFoundRecords(records, hasKey: (try? app.keychain.hasMemberKey()) ?? false, note: note,
                                memberID: note?.memberID)
                await foundRecords(records)
            }
            if case .foundRecords? = launchChecking {
                // The try only begins: what is wrong with the device is known once it was read.
                if step.effects.contains(where: { if case .gatherFacts = $0 { true } else { false } }) { return }
                if let shown {
                    // Only until a try can read the device again: what it takes the place of comes back then.
                    // Said once: the next tries say it again only to someone who came back to the app.
                    if behindFound?.machine.kind == shown.kind { return }
                    if behindFound == nil || notice != behindFound?.machine { behindFound = (notice, shown) }
                    behindFound?.machine = shown
                } else {
                    if let behindFound, notice == behindFound.machine { notice = behindFound.before }
                    behindFound = nil
                    return
                }
            } else {
                behindFound = nil
            }
        case .otherLibrary:
            // `arriveAtPair` showed the journey's screen.
            dropPendingCandidate()
        case .waitingForDevice(let cannotReachHome):
            dropPendingCandidate()
            var waiting: WaitingForDevice
            if let request = pendingRequest {
                waiting = waitingScreen(for: request, note: try? app.keychain.selected())
            } else if case .waiting(let shown) = state {
                waiting = shown
            } else {
                return
            }
            // Offline or busy while waiting: the code stays on screen and its line says the home can't be reached.
            waiting.cannotReachHome = cannotReachHome || pendingRequest?.cannotReachHome == true
            state = .waiting(waiting)
        case .removed(let sinceMs, let canStillRead):
            if case .open = state {
                // The launch's sync, behind the open library, brought this device's removal.
                memberWasRemoved()
                return
            }
            dropPendingCandidate()
            guard let note = try? app.keychain.selected(), let member = note.memberID ?? launchMember else {
                state = .cannotOpen(.other)
                return
            }
            let since = sinceMs.map(Self.date)
            var removed = RemovedDevice(since: since, canStillRead: canStillRead, canUsePasskey: await libraryHasPasskey())
            removed.canAskAgain = note.home != nil
            do { try showRemoval(removed, account: note.account, member: member) }
            catch { state = .cannotOpen(.other) }
        case .cannotOpen(let reason):
            dropPendingCandidate()
            switch reason {
            case .offline:
                state = .unreachable
                notice = nil
            case .homeBusy(let at):
                state = .unreachable
                notice = LibraryNotice(kind: .homeBusy(retryAt: at))
            default:
                var problem = Self.problem(for: reason)
                if let unreadChoice, [.other, .updateRequired, .keysUnavailable, .deviceFull].contains(problem) { problem = .choiceUnread(unreadChoice) }
                state = .cannotOpen(problem)
                // A problem with no screen of its own (an unexpected fault) also says that nothing was changed and
                // it can be tried again; the others' screens say it themselves.
                notice = problem == .other ? LibraryNotice(kind: .couldNotFinish) : nil
            }
            return
        }
        if case .open = step.state { return }
        notice = shown
    }

    /// What a try behind found records said over them, and what was said there before it.
    @ObservationIgnored private var behindFound: (before: LibraryNotice?, machine: LibraryNotice)?

    /// The notice the machine last had for the open library. Any other is of something done in it.
    @ObservationIgnored private var machineNotice: LibraryNotice?

    /// What the machine says of the open library, and still what was said of something done in it, as that this device
    /// became a key: the machine doesn't know of that, and names the open library again when the launch's sync ends.
    private func joined(_ said: LibraryNotice?) -> LibraryNotice? {
        if let notice, notice != machineNotice, notice.kind != .notSyncing, said == nil || said?.kind == .notSyncing {
            switch notice.kind {
            case .becameKey, .becameKeyAnd: break
            default: return notice
            }
        }
        let still: String?, before: LibraryNotice.Kind?
        switch notice?.kind {
        case .becameKey?: (still, before) = (nil, nil)
        case .becameKeyAnd(let more, let stillIn)?: (still, before) = (stillIn, more)
        default: return said
        }
        guard let said else {
            // Once this open library finished a sync, "not syncing" is over, and only that.
            guard before == .notSyncing, session?.lastSynced != nil else { return notice }
            return LibraryNotice(kind: still == nil ? .becameKey : .becameKeyAnd(.couldNotFinish, stillIn: still))
        }
        return LibraryNotice(kind: .becameKeyAnd(said.kind, stillIn: still), cause: said.cause)
    }

    /// One effect, done on this device. Returns the event that reports how it went, or nil for an effect with nothing
    /// to report.
    private func perform(_ effect: DeviceMachine.Effect) async -> DeviceMachine.Event? {
        // Only an open that comes first may use the launch's listing: any other effect can write records.
        let listing = launchListing
        launchListing = nil
        do {
            switch effect {
            case .tryQuietPasskey:
                return .passkeyDone(await quietPasskey())
            case .makeLibrary(let withHome):
                let created = try await ColophonDevice.create(app, home: withHome ? provisionedHome() : nil,
                                                              owner: app.keychain.ownerKeys, expires: launchExpiry)
                guard let library = created.libraryID else {
                    created.stopSync()
                    throw SessionError.notReady
                }
                deviceOwnerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
                pendingCandidate = created
                openedNow = true
                return .created(library: library)
            case .openLibrary(let library, let owner, let syncBrieflyMs, let syncFirstMs, let switchingFrom):
                // A launch into a library a saved answer chose shows its rows already (`showOpeningScreen(answered:)`).
                if switchingFrom != nil || (openingScreenOf != library && launchSelected != nil) { openingScreen = nil }
                else if launchSelected == nil { showOpeningScreen(of: library, in: app, selected: library) }
                return try await openLibrary(library, owner: owner, syncBrieflyMs: syncBrieflyMs, syncFirstMs: syncFirstMs, switchingFrom: switchingFrom,
                                             listing: switchingFrom == nil ? listing : nil)
            case .finishNote(let library):
                guard let candidate = try await finishUnfinishedLibrary(library) else {
                    unfinishedRejected = true
                    let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                    return .launch(try await deviceFacts(records))
                }
                pendingCandidate = candidate
                openedNow = true
                return .created(library: library)
            case .discardStaleNote:
                try app.keychain.discardStaleAccount(try app.keychain.selected())
            case .arriveAtPair(let earlier, let kept):
                guard let records = launchRecords else { throw SessionError.notReady }
                try await arrive(at: LibraryPair(source: earlier, kept: kept), records: records)
            case .askAtHome:
                if let request = pendingRequest { await askAtHome(request) }
            case .registerApp(let library):
                _ = try registerApp(in: library)
            case .acceptHistory:
                if let target = pendingCandidate ?? session { await acceptHistory(target) }
            case .declareCatalog:
                if let session { declareCatalog(in: session) }
            case .lock:
                if let candidate = pendingCandidate { await candidate.lock() }
                // Mid-switch the open session is the library the app keeps when the other one can't open.
                else if replacingOpen == nil || session?.libraryID == replacingOpen { await session?.lock() }
            case .wake(let trigger):
                await wake(on: trigger)
            case .gatherFacts:
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                return .launch(try await deviceFacts(records))
            case .logBug(let typeName):
                Self.log.fault("unexpected failure: \(typeName, privacy: .public)")
                lastFailure = typeName
            case .unknown(let kind):
                Self.log.fault("device machine asked for an effect this SDK doesn't know: \(kind, privacy: .public)")
            }
            return nil
        } catch {
            recordFailure(error)
            // The found records on the screen were read when they could be: they are shown as they are.
            if case .foundRecords? = launchChecking { launchRecords = nil }
            return .failed(DeviceMachine.fault(for: error))
        }
    }

    /// Reads the first rows kept beside this library's saved state, beside the open. Only for the app's own launch of the
    /// library its device note names, and only while nothing else is on the screen.
    private func showOpeningScreen(of library: String, in app: DeviceApp, selected: String) {
        showOpeningScreen(of: library) { await Self.keptScreen(of: library, in: app, selected: selected) }
    }
    private func showOpeningScreen(of library: String, read: @escaping @Sendable () async -> Data?) {
        openingScreen = nil
        guard settings.openingScreen != nil, pendingOpened == nil, state == .starting, notice == nil,
              downloading == nil, journey == nil, session == nil else { return }
        openingScreenOf = library
        Task { [weak self] in
            let rows = await Task.detached(priority: .userInitiated) { await read() }.value
            guard let self, let rows, self.openingScreenOf == library, self.session == nil, self.state == .starting else { return }
            self.openingScreen = rows
        }
    }
    /// The app's records belong to its earlier library while the device keeps another. Only the person's own saved answer
    /// names the one to show: with none, or one that still waits to be confirmed, nothing is shown before it opens.
    private func showOpeningScreen(answered pair: LibraryPair) {
        guard let answer = decisions(pair), answer.choice != nil else { return }
        if answer.broughtIn || answer.side == .kept {
            guard let kept = try? keptApp(pair.kept) else { return }
            showOpeningScreen(of: pair.kept, in: kept, selected: pair.kept)
        } else if let adopted = adoptedEarlier, adopted.account == pair.source {
            // The app's own session of it opens with that session's key, not the device's.
            let library = pair.source, configuration = adopted.session.worker.configuration
            showOpeningScreen(of: library) { await Self.keptScreen(of: library, as: configuration) }
        } else {
            showOpeningScreen(of: pair.source, in: originalApp, selected: pair.kept)
        }
    }
    /// `selected`: the library this device's note must name, when it isn't `library` itself (an earlier library's app).
    nonisolated static func keptScreen(of library: String, in app: DeviceApp, selected: String? = nil) async -> Data? {
        // Never by asking a missing key for its id: that would make one.
        guard let note = try? app.keychain.account(), note.account == selected ?? library,
              (try? app.keychain.hasMemberKey()) == true else { return nil }
        return await keptScreen(of: library, as: app.configuration(home: nil))
    }
    /// The rows `configuration`'s own session kept for this library, or nil. The log says why there are none.
    nonisolated static func keptScreen(of library: String, as configuration: SessionConfiguration) async -> Data? {
        let start = ContinuousClock.now
        guard let kept = try? await CheckpointCache(privateContainer: configuration.privateContainer)
            .loadScreen(libraryID: library, maximumBytes: OpeningScreen.maximumBytes + 1024) else {
            OpenTiming.note("launch.screen", since: start, detail: "none kept")
            return nil
        }
        guard let member = try? await KeyCustody.keyID(of: configuration.keys),
              let key = try? configuration.deviceSecrets.key(for: library),
              let rows = OpeningScreenSeal.open(kept.sealed, for: .init(library: library, member: member,
                  scope: configuration.openedNamespaces, checkpoint: kept.checkpointEnd), key: key) else {
            OpenTiming.note("launch.screen", since: start, detail: "refused: kept with another saving")
            return nil
        }
        OpenTiming.note("launch.screen", since: start, detail: "found")
        return rows
    }

    /// The system passkey sheet, once and quietly. It never stops the app opening: whatever happens, the machine makes
    /// the app's own library next and says why the passkey didn't open one.
    private func quietPasskey() async -> DeviceMachine.PasskeyOutcome {
        quietPasskeyWaits = nil
        guard launchQuietPasskey else { return .noPasskey }
        do {
            guard try await openWithPasskey(immediatelyAvailable: true) else { return .noPasskey }
            // `openWithPasskey` opened the library and let this device in: the machine hears about it as an open.
            pendingCandidate = session
            pendingOpened = session.map(openedFacts(_:))
            return .opened
        } catch PasskeySignInRefusal.notALibraryPasskey {
            return .notForLibrary
        } catch PasskeySignInRefusal.anotherLibrary {
            return .forAnotherLibrary
        } catch {
            Self.log.notice("quiet passkey did not finish: \(Self.kind(of: error), privacy: .public)")
            if case .passkeyCancelled = DeviceMachine.fault(for: error) { return .cancelled }
            let kind = Self.notice(for: error)
            switch kind {
            case .waitsToBeLetIn, .opensWithAnotherDevice: quietPasskeyWaits = kind
            default: break
            }
            return .notReached
        }
    }

    /// Why the launch's passkey didn't open its library yet, where the library was reached and it only takes time.
    @ObservationIgnored private var quietPasskeyWaits: LibraryNotice.Kind?

    /// An open the passkey already did, in the machine's words.
    private func openedFacts(_ session: ColophonSession) -> DeviceMachine.Opened {
        DeviceMachine.Opened(library: session.libraryID ?? "", member: session.memberID, usable: session.hasUsableContent,
                             phase: .ready, removed: nil, combinedInto: false, testEndsMs: nil,
                             sync: .init(finished: true), otherApps: [], firstOpenHere: false)
    }

    /// Opens the engine for the device's library and runs the launch's short sync. Opening never waits on the home past
    /// `syncBrieflyMs`: a home that takes the connection and never answers held launch on the skeleton for 40 s and
    /// more. Past it the app opens from this device's copy, and the pass goes on behind it. A copy from before the device
    /// got its key opens nothing: then it waits `syncFirstMs`.
    private func openLibrary(_ library: String, owner: DeviceMachine.Owner, syncBrieflyMs: Int64?, syncFirstMs: Int64?,
                             switchingFrom: String?, listing: [MediumEntry]?) async throws -> DeviceMachine.Event {
        if let opened = pendingOpened {
            // The passkey opened it already.
            pendingOpened = nil
            return .opened(opened)
        }
        if let switchingFrom {
            // The app's storage moved to the kept library mid-switch: open it there.
            asideLibraries = LibraryPair(source: switchingFrom, kept: library)
            app = try keptApp(library)
            launchSelected = library
        }
        guard let note = try app.keychain.selected(), note.account == library else { throw SessionError.destinationChanged }
        let provider: any AsyncKeyProvider
        switch owner {
        case .passkey:
            if let descriptor = note.ownerPasskey {
                provider = PasskeyProvider(descriptor: try KeyDescriptor(stored: descriptor), ceremonies: ceremonies)
            } else {
                provider = NoOwnerHere()
            }
        case .ownerKey: provider = app.keychain.ownerKeys
        case .none: provider = NoOwnerHere()
        }
        launchMember = try await KeyCustody.keyID(of: app.keychain.keys(for: note))
        let opening: DeviceOpening
        do {
            opening = try await OpenTiming.measure("launch.deviceOpen") { try await ColophonDevice.open(app, owner: provider, listing: listing) }
        } catch where !(error is CancellationError) {
            // While the check isn't compared, whatever that home answers or doesn't, the person keeps the check, both
            // answers and Stop Asking: it may not be the home of their library at all.
            guard let member = launchMember, let request = Self.uncomparedRequest(try app.keychain.selected(), member: member, library: library)
            else { throw error }
            recordFailure(error)
            opening = .waiting(request)
        }
        switch opening {
        case .noAccount:
            throw SessionError.destinationChanged
        case .waiting(let request):
            pendingRequest = request
            return .waitingForApproval
        case .opened(let candidate):
            pendingCandidate = candidate
            openedNow = true
            var sync = DeviceMachine.SyncResult()
            // The library opens from this device's saved copy without loading it (`hasDeferredLoad`), and the pass
            // would load it first: waiting for it is waiting for the load. It runs behind the open library instead.
            let deferred = await candidate.worker.hasDeferredLoad
            // What this app synced minutes ago can be from before the device got the key it has now: then its copy opens
            // nothing yet, and what the home has is waited for.
            let recent = recentlySynced(library) && candidate.hasUsableContent
            if syncBrieflyMs != nil, recent || deferred {
                let waited = ContinuousClock.now
                let pass = Task { await candidate.syncNow() }
                if recent {
                    // This device finished a sync of this library minutes ago: its copy is what the home had. A removal
                    // or a refusal still shows when the pass ends (launchSyncFinished), with no notice meanwhile.
                    sync.finished = true
                    OpenTiming.note("launch.syncWait", since: waited, detail: "skipped: synced recently")
                } else {
                    sync.behind = true
                    OpenTiming.note("launch.syncWait", since: waited, detail: "behind: load deferred")
                }
                finishLaunchSync(pass, for: candidate)
            } else if let syncBrieflyMs {
                let waited = ContinuousClock.now
                // One that lacks its keys opens nothing before its home was heard; one that was removed knows that here.
                var lacksKeys = candidate.phase == .waitingForApproval
                if !lacksKeys, !candidate.hasUsableContent { lacksKeys = (try? await candidate.worker.isOwedKeys()) ?? false }
                let limit = lacksKeys ? syncFirstMs ?? syncBrieflyMs : syncBrieflyMs
                let pass = Task { await candidate.syncNow() }
                let inTime = await Self.finishes(pass, within: .milliseconds(limit))
                OpenTiming.note("launch.syncWait", since: waited, detail: inTime ? "finished" : "behind")
                if inTime {
                    sync = Self.syncResult(of: candidate, passed: await pass.value)
                    if !candidate.hasUsableContent { sync.keysOwed = (try? await candidate.worker.isOwedKeys()) ?? false }
                } else {
                    sync.behind = true
                    finishLaunchSync(pass, for: candidate)
                }
            }
            var removed: DeviceMachine.Removal?
            if let member = launchMember, let revoked = candidate.members.first(where: { $0.id == member && $0.revokedAt != nil }) {
                var since: Date?
                if let seq = revoked.revokedAt { since = await Self.entryDates(of: candidate)[seq] }
                removed = DeviceMachine.Removal(sinceMs: since.map { Int64($0.timeIntervalSince1970 * 1000) })
            }
            let usable = candidate.hasUsableContent
            if usable, removed == nil, launchSelected != nil {
                // The kept library's own copy on this device must answer reads before the app is handed it, or the
                // app's first read fails ("Couldn't open your library").
                let declared = try await candidate.worker.declaredNamespaces()
                for space in app.namespaces where declared.contains(space) { try await Self.answersReads(candidate, space) }
            }
            // An app whose own access ended still opens: the open library is where it says so and can give it back.
            let opens = usable || candidate.ownAccess != nil
            // It opens nothing because the device couldn't be read: that is why, and not anything about the library.
            if !opens, removed == nil, candidate.combinedInto == nil, let fault = candidate.deviceFault {
                pendingCandidate = nil
                await candidate.lock()
                throw fault
            }
            let firstOpenHere = !(launchRecords?.hasRecords ?? false) && !note.apps.contains(settings.appName)
            // A test library's end is read from the loaded library: with the load deferred, after it (`open`).
            let ends = deferred ? nil : await candidate.testLibraryEnd()
            return .opened(DeviceMachine.Opened(
                library: candidate.libraryID ?? "", member: candidate.memberID, usable: opens,
                phase: Self.openPhase(candidate.phase, usable: opens), removed: removed,
                combinedInto: candidate.combinedInto != nil,
                testEndsMs: ends.map { Int64($0.timeIntervalSince1970 * 1000) }, sync: sync,
                // Only the apps that registered with this library on this device: a sibling that is not installed
                // (or never opened it here) is not "already using" it.
                otherApps: note.apps.filter { $0 != settings.appName }, firstOpenHere: firstOpenHere))
        }
    }

    /// Whether `session` answers a read of `namespace`. One that something new arrived under, such as another device's
    /// item, is read again: that is no reason not to open.
    private static func answersReads(_ session: ColophonSession, _ namespace: String) async throws {
        for _ in 0..<8 {
            do { _ = try await session.view(namespace: namespace); return }
            catch SessionError.staleRevision { continue }
        }
        throw SessionError.staleRevision
    }

    /// A test library's end. With the load deferred it is read once the library loads, and the first screen doesn't
    /// wait for it; an end already past then relaunches, which shows it.
    private func readTestLibraryEnd(_ session: ColophonSession) async {
        guard await session.worker.hasDeferredLoad else {
            testLibraryEnds = await session.testLibraryEnd()
            return
        }
        Task { [weak self] in
            let ends = await session.testLibraryEnd()
            guard let self, self.session === session else { return }
            self.testLibraryEnds = ends
            if let ends, ends <= self.settings.now(), !self.isWorking { await self.performLaunch(quietPasskey: false) }
        }
    }

    // MARK: A recent sync

    /// How long after this device's last finished sync a launch opens without waiting for the home.
    nonisolated static let recentSyncWindow: TimeInterval = 300
    private struct SyncedRecord: Codable { var account: String; var at: Date }
    private var syncedFile: URL { originalApp.privateContainer.appendingPathComponent("library-synced.json") }

    /// This device finished a sync of `account` within `recentSyncWindow`, by the record a pass kept.
    func recentlySynced(_ account: String) -> Bool {
        guard let bytes = try? AtomicFile.read(syncedFile, maximumBytes: 1024),
              let record = try? JSONDecoder().decode(SyncedRecord.self, from: bytes), record.account == account else { return false }
        let age = settings.now().timeIntervalSince(record.at)
        return age >= 0 && age < Self.recentSyncWindow
    }

    /// Keeps when `session` last finished a sync, so the next launch knows. Its own clock says how long ago that was.
    /// Only the app's own library, while it is the open one: a rehearsal leaves no device file, and a pass that ends after
    /// a leave must not write the device's state back.
    func noteSynced(_ session: ColophonSession) {
        guard allowsDeviceLibraryActions, self.session === session,
              let account = session.libraryID, let last = session.lastSynced else { return }
        let at = settings.now().addingTimeInterval(min(0, last.timeIntervalSinceNow))
        try? AtomicFile.write(JSONEncoder().encode(SyncedRecord(account: account, at: at)), to: syncedFile)
        if let pair = asideLibraries, pair.kept == account { replayWaitingChoice(pair) }
        sendAdded()
    }

    /// After a bring-in the next launch waits for the home again: what the device holds just changed.
    func forgetSynced() { try? FileManager.default.removeItem(at: syncedFile) }

    /// How many times a passkey sign-in signs its grant when the library keeps moving under it (`signInWithPasskey`).
    nonisolated static let passkeyAdmissionAttempts = 3

    /// The launch pass that outlasted its allowance: when it ends, the machine hears how it went.
    private func finishLaunchSync(_ pass: Task<Bool, Never>, for candidate: ColophonSession) {
        let member = launchMember
        launchSyncReport = Task { [weak self] in
            var passed = await pass.value
            // Turned away by a change the person made meanwhile, it says nothing of the home: it runs again after that.
            while !passed, await candidate.worker.waitIfTurnedAway() {
                guard let self, self.session === candidate || self.pendingCandidate === candidate else { return }
                passed = await candidate.syncNow()
            }
            guard let self, self.session === candidate || self.pendingCandidate === candidate else { return }
            var removed: DeviceMachine.Removal?
            if let member, candidate.members.contains(where: { $0.id == member && $0.revokedAt != nil }) {
                removed = DeviceMachine.Removal(sinceMs: nil)
            }
            await self.drive(.launchSyncFinished(Self.syncResult(of: candidate, passed: passed), removed: removed))
        }
    }

    @ObservationIgnored private var launchSyncReport: Task<Void, Never>?
    /// Waits until the launch's pass that runs behind the open library has ended and the machine heard how it went.
    package func launchSyncSettled() async { await launchSyncReport?.value }

    /// How a finished sync pass went, in the machine's words.
    private static func syncResult(of session: ColophonSession, passed: Bool) -> DeviceMachine.SyncResult {
        var result = DeviceMachine.SyncResult()
        result.finished = passed
        if let refusal = refusal(in: session) {
            result.refused = switch refusal {
            case .homeFull: .full
            case .notPaidFor: .needsAccess
            case .accessEnded: .accessEnded
            case .other: .unnamed
            }
        }
        result.unauthorized = session.settledSyncState == .unauthorized
        if case .offline = session.settledSyncState { result.finished = false }
        return result
    }

    /// Whether `pass` ends within `limit`.
    private static func finishes<T: Sendable>(_ pass: Task<T, Never>, within limit: Duration) async -> Bool {
        let (finished, signal) = AsyncStream.makeStream(of: Bool.self)
        let watcher = Task { _ = await pass.value; signal.yield(true); signal.finish() }
        let timer = Task { try? await Task.sleep(for: limit); signal.yield(false); signal.finish() }
        var first = finished.makeAsyncIterator()
        let inTime = await first.next() ?? false
        timer.cancel()
        _ = watcher
        return inTime
    }

    private static func openPhase(_ phase: SessionPhase, usable: Bool) -> DeviceMachine.OpenPhase {
        if usable { return .ready }
        switch phase {
        case .waitingForApproval: return .waitingForApproval
        case .updateRequired, .stopped: return .updateRequired
        case .failed(.keysUnavailable): return .keysUnavailable
        default: return .other
        }
    }

    /// A wake the machine asked for, on the one scheduler: never a fixed period.
    /// The machine named a time to try again, and no try began since.
    @ObservationIgnored private var wakesByItself = false
    private func wake(on trigger: DeviceMachine.Trigger) async {
        let job = launchJob, scheduler = self.scheduler
        wakesByItself = false
        switch trigger {
        case .atOrNetwork(let atMs):
            wakesByItself = true
            // The network coming back fires the job too (it listens for `.networkChange`).
            let seconds = max(0, Double(atMs) / 1000 - settings.now().timeIntervalSince1970)
            await scheduler.wake(job, after: .milliseconds(Int64(seconds * 1000)), inBackground: true)
        case .foreground, .homeEventOrForeground:
            // The launch job listens for the foreground; a waiting device also hears its home through the open
            // request's check on return. Nothing to schedule.
            break
        }
    }

    private func dropPendingCandidate() {
        guard let candidate = pendingCandidate else { return }
        pendingCandidate = nil
        if candidate !== session { candidate.stopSync() }
    }

    /// The arrival the screens show, with what only this device knows (how well the library survives its loss).
    private func libraryArrival(_ arrival: DeviceMachine.Arrival) async -> LibraryArrival {
        switch arrival {
        case .returning: .returning
        case .created: .created
        case .welcomedBack: .welcomedBack(itemsOnTheirWay: nil)
        case .sharedWithOtherApps(let apps):
            .sharedWithOtherApps(otherApps: apps, protection: protection(for: session?.libraryKeys ?? []))
        }
    }

    /// The screen for a library that can't open, by the core's reason.
    nonisolated static func problem(for reason: LibraryReason) -> LibraryProblem {
        switch reason {
        case .updateRequired: .updateRequired
        case .keysUnavailable: .keysUnavailable
        case .deviceFull: .deviceFull
        case .homeGone: .homeGone
        case .homeShowsLess: .homeShowsLess
        case .copyDamaged(let homeHasIt): .copyDamaged(homeHasIt: homeHasIt)
        case .testLibraryEnded(let ended): .testLibraryEnded(ended)
        default: .other
        }
    }

    /// The notice over an open library, by the core's reason.
    nonisolated static func noticeKind(for reason: LibraryReason) -> LibraryNotice.Kind {
        switch reason {
        case .notSyncing, .offline: .notSyncing
        case .homeBusy(let at): .homeBusy(retryAt: at)
        case .homeRefusedChanges(.full): .homeRefusedChanges(.homeFull)
        case .homeRefusedChanges(.needsAccess): .homeRefusedChanges(.notPaidFor)
        case .homeRefusedChanges(.accessEnded): .homeRefusedChanges(.accessEnded)
        case .homeRefusedChanges(.unnamed): .homeRefusedChanges(.other)
        case .passkeyCancelledMadeLibrary: .passkeyCancelledMadeLibrary
        case .passkeyLibraryNotReached: .passkeyLibraryNotReached
        case .passkeyNotForLibrary: .passkeyNotForLibrary
        case .passkeyForAnotherLibrary: .passkeyForAnotherLibrary
        case .deviceFull: .deviceFull
        default: .couldNotFinish
        }
    }

    /// The device's storage reports a full disk with the system's own text for `ENOSPC`.
    nonisolated static func isDiskFull(_ reason: String) -> Bool {
        reason.hasSuffix(String(cString: strerror(ENOSPC)))
    }

    /// A first open that stopped between writing the new library's records and storing the device's note (the app was
    /// closed or killed): the records are this device's own library, made by its keys, which are still here. Finish the
    /// note and open it as the first open would have, instead of calling it "your library from another device".
    /// The core asks for this (`FinishNote`) when the facts say so; this checks the records really are this device's own
    /// before it writes the note. Nil when they aren't: launch then treats them as found records.
    private func finishUnfinishedLibrary(_ account: String) async throws -> ColophonSession? {
        guard try app.keychain.selected() == nil, try app.keychain.hasMemberKey(), try app.keychain.hasOwnerKey() else { return nil }
        let member = try await KeyCustody.keyID(of: app.keychain.keys)
        let ownerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        let candidate = ColophonSession(configuration: app.configuration(home: nil, owner: app.keychain.ownerKeys),
                                        expectedAccount: account, deviceKeychain: app.keychain)
        await candidate.restore()
        guard candidate.libraryID == account, candidate.memberID == member, candidate.hasUsableContent,
              candidate.homes.isEmpty, ColophonDevice.hasControl(ownerID, in: candidate) else {
            candidate.stopSync()
            return nil
        }
        do {
            var note = DeviceAccount(account: account, home: nil, homeLabel: "")
            note.memberID = member
            note.history = try await candidate.worker.saveDeviceAuthority(to: app.keychain)
            try app.keychain.setAccountForOpening(note)
        } catch {
            candidate.stopSync()
            throw error
        }
        Self.log.notice("finished a library this device began making")
        deviceOwnerID = ownerID
        return candidate
    }

    /// An app that opens a library for the first time takes its history as it stands: the key changes made before
    /// this moment are not news to it. Changes after it still raise their notice.
    private func acceptHistory(_ session: ColophonSession) async {
        for activation in session.notices.unseenActivations { await session.acknowledgeActivation(seq: activation.seq) }
    }

    /// The library's home as the app names it: the app's default home by its own name (LUFF) wherever the address came
    /// from (made here, joined by address, let in, adopted), any other by the label it was given or its host.
    func libraryHome(_ address: URL, account: String, label: String?) -> LibraryHome {
        let expected = settings.defaultHomeBase.appendingPathComponent(account)
        let isDefault = normalizedAddress(address) == normalizedAddress(expected)
        return LibraryHome(name: homeName(address, isDefault: isDefault, label: label), address: address, isDefault: isDefault)
    }

    /// Where a library is kept, as its line says it: the app's default home by its own name (LUFF) only when it is that
    /// home; any other by the label the library gives it, else its host. A label that is the default home's name on
    /// another home is a leftover of how the library was made (Taupe's walk, Dec 13: "Kept at LUFF" on a loopback
    /// home), so the host is said instead.
    func homeName(_ address: URL, isDefault: Bool, label: String?) -> String {
        if isDefault { return settings.defaultHomeLabel }
        let given = label?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !given.isEmpty, given != settings.defaultHomeLabel { return given }
        return address.host() ?? address.absoluteString
    }

    private func normalizedAddress(_ url: URL) -> String {
        var address = url.absoluteString
        while address.hasSuffix("/") { address.removeLast() }
        return address
    }

    /// Declares the shared catalog (`LibraryCatalog`) once this device holds the library's own key as a device key: the
    /// first LUFF app to open a library that lacks it adds it, so one app's data can point at another's. In the
    /// background; a failure is logged and tried again on the next open.
    ///
    /// Only a key of this library declares it. A device that holds an owner key of its own earlier library (a phone after
    /// a bring-in) is a device here: the catalog is the kept library's keys' to add (`colophon approve` adds it with the
    /// bring-in), so the device doesn't try and fail with `ownerRequired`.
    private func declareCatalog(in session: ColophonSession) {
        guard session === self.session, canChangeKeys else {
            Self.log.notice("catalog left to a key of this library: this device can't change its keys")
            return
        }
        Task { [weak session] in
            guard let session else { return }
            do { try await session.ensureCatalog() }
            catch {
                Self.log.notice("catalog not declared: \(Self.kind(of: error), privacy: .public)")
                Self.trace("catalog not declared: \(String(reflecting: error))")
            }
        }
    }

    private func registerApp(in account: String) throws -> [String] {
        var previous: [String] = []
        try app.keychain.updateAccount(account) { note in
            previous = note.apps
            if !note.apps.contains(settings.appName) { note.apps.append(settings.appName) }
        }
        return previous
    }

    /// Why this device shows a library's records without opening them, in the unified log (Console, sysdiagnose), so a
    /// lockout on a release build can be traced. No library or key IDs are logged.
    private func logFoundRecords(_ records: LibraryRecords, hasKey: Bool, note: DeviceAccount?, memberID: String?) {
        let member = note?.memberID == nil ? "unset" : (note?.memberID == memberID ? "yes" : "no")
        Self.log.notice("found records: member key \(hasKey, privacy: .public), library note \(note != nil, privacy: .public), note names this member \(member, privacy: .public), note is this library \(note?.account == records.account, privacy: .public), records name a home \(!records.localOnly, privacy: .public)")
    }

    /// Offers "Use Passkey" only when this device's copy of the history names a passkey that could open the library:
    /// otherwise every passkey the system offers belongs elsewhere (another app's library) and can only fail.
    private func foundRecords(_ records: LibraryRecords) async {
        do { try app.noteUnknownKey() }
        catch { Self.log.error("the key of found records could not be noted as unknown") }
        var hasPasskey = false
        if records.account != nil, !records.localOnly {
            let credentials = await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now())
            hasPasskey = !credentials.isEmpty
        }
        state = .foundRecords(FoundLibrary(canUsePasskey: hasPasskey, unsentItems: records.unsentItems,
                                           unsentItemsKnown: records.unsentItemsKnown))
    }

    /// A change that a waiting key change holds back: the core says "held: the transition is due at <time>" (Taupe's
    /// walk, Wave 4c: letting a device in after Make This iPhone a Key). The time it can go on, or nil for another error.
    nonisolated static func keyChangeDue(in error: any Error) -> Date? {
        let text = String(describing: error)
        guard let marker = text.range(of: "the transition is due at ") else { return nil }
        let rest = text[marker.upperBound...].prefix { !$0.isWhitespace && $0 != ";" && $0 != ")" && $0 != "\"" }
        return coreDate(String(rest))
    }

    /// A time as the core writes it: `2026-12-13T19:02:27Z`, with or without milliseconds.
    nonisolated static func coreDate(_ text: String) -> Date? {
        let format = ISO8601DateFormatter()
        format.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = format.date(from: text) { return date }
        format.formatOptions = [.withInternetDateTime]
        return format.date(from: text)
    }

    static func notice(for error: any Error) -> LibraryNotice.Kind {
        if let due = keyChangeDue(in: error) { return .waitsForKeyChange(due: due) }
        switch error {
        case LibraryExpiryFailure.home:
            return .expiryHomeRequired
        case LibraryExpiryFailure.duration:
            return .expiryDurationInvalid
        case KeyProviderError.cancelled, is CancellationError:
            return .passkeyCancelled
        case is PasskeyNotMade:
            return .passkeyNotMade
        case JoinError.waits(let until, let again):
            return .waitsToBeLetIn(until: until, again: again)
        case let error as KeysNotHandedOn:
            return .opensWithAnotherDevice(exists: error.anotherCan)
        case KeyProviderError.credentialMissing, KeyProviderError.unsupportedHere:
            return .passkeyNotHere
        case PasskeySignInRefusal.notALibraryPasskey:
            return .passkeyNotForLibrary
        case PasskeySignInRefusal.anotherLibrary:
            return .passkeyForAnotherLibrary
        case SessionError.syncRequired, SessionError.publicationUncertain, HomeTransportError.offline, JoinError.rejected(code: "unavailable", detail: _):
            return .notSyncing
        case SessionError.homeNeedsUpdate(let home):
            return .homeNeedsUpdate(name: home)
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _):
            return .homeBusy(retryAt: nil)
        case let refused as HomeProvisioning.Refused:
            // The home's own reason, never "That didn't finish".
            switch refused.reason {
            case .needsAccess: return .homeNeedsAccess
            case .accessEnded: return .homeAccessEnded
            case .purchaseUsedElsewhere: return .purchaseUsedElsewhere
            case .full: return .homeFull
            case .busy: return .homeBusy(retryAt: refused.retryAfterSeconds.map { Date(timeIntervalSinceNow: TimeInterval($0)) })
            case .other: return .homeRefused
            }
        default:
            return .couldNotFinish
        }
    }

    private func protection(for controllers: [Controller]) -> LibraryProtection {
        // A lock it shares with another key doesn't bring the library back.
        let alone = session?.libraryOwnerSlots ?? []
        let recovery = controllers.filter { $0.form == .webauthn && alone.contains([$0.id]) && $0.roles.contains(.recover)
            && !$0.provisional && !$0.suspended }
        if recovery.contains(where: { $0.key.rp == settings.relyingParty }) { return .passkey }
        let raw = controllers.filter { $0.form != .webauthn && $0.roles.contains(.control) && !$0.suspended && !$0.provisional }
        guard !raw.isEmpty || recovery.isEmpty else { return .securityKeysOnly }
        // A key that changes the library's keys and is neither a passkey nor this device's own: a computer's (the
        // `colophon` command) or another device's. "On this device only" would be wrong there.
        if !raw.isEmpty, !raw.contains(where: { $0.id == deviceOwnerID }) { return .keyHeldElsewhere }
        return .thisDeviceOnly
    }

    /// Reads the nudge this device recorded in `account` once that library is the open one (every caller sets the
    /// session right after, on the main actor).
    /// Reads the nudge this device recorded in the library just opened, before the open is shown, so a reopened
    /// library never shows a nudge it already showed.
    private func loadNudge(from library: ColophonSession) async {
        nudge = DeviceNudge()
        nudgeLoaded = false
        // With the load deferred, the device records aren't in a saved fold: reading them waits for the load, and the
        // first screen doesn't. The nudge shows only once its record is read.
        if await library.worker.hasDeferredLoad {
            nudgeRead = Task { [weak self] in await self?.readNudge(from: library) }
        } else {
            await readNudge(from: library)
        }
    }

    @ObservationIgnored private var nudgeRead: Task<Void, Never>?
    /// Waits until the nudge's record, read behind the open library, is read.
    package func nudgeSettled() async { await nudgeRead?.value }

    private func readNudge(from library: ColophonSession) async {
        // The library's first entry, read from the records (a pack read at 40,000 records): with the nudge, off the first screen.
        let records = app.records
        let made = await Task.detached { LibraryRecords.creationDate(in: records) }.value
        // Unread is not "never shown": the nudge stays off for this run rather than come back.
        guard let recorded = try? await library.deviceNudge(), session === library else { return }
        created = made
        nudge = recorded
        nudgeLoaded = true
    }

    /// Records that the nudge was shown. Held here at once; the record is signed into the library before this returns,
    /// so a lock right after it keeps it.
    public func passkeyNudgeShown() async {
        guard passkeyNudgeDue, let session else { return }
        let shown = DeviceNudge(count: nudge.count + 1, last: settings.now())
        nudge = shown
        await session.keepDeviceNudge(shown, declaring: true)
    }
    public func addPasskey() async {
        if keysShowKept { return await makePasskeyForBringIn() }
        // Never nothing: a tap while the library is busy or not open says so.
        guard allowsDeviceLibraryActions, !isWorking, session != nil else { return unavailableAction() }
        await manage { [self] session in
            guard let account = session.libraryID else { throw SessionError.notReady }
            guard canChangeKeys else {
                notice = LibraryNotice(kind: .ownerChangesKeys)
                return
            }
            // A library kept at a home other than the app's default (made with the colophon CLI, say): the passkey is
            // added as a key there, and no home is asked for.
            if home?.isDefault == false {
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(for: session.libraryID), to: session)
                return
            }
            let address = settings.defaultHomeBase.appendingPathComponent(account)
            guard let request = settings.homeRequest else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            let context = session.context
            let endpoint = HomeConfiguration(endpoint: address, label: settings.defaultHomeLabel, transport: app.homeTransport)
            guard endpoint.isAllowed else { throw SessionError.insecureHome }
            // Before the home is asked to keep anything, and before a passkey is made for it.
            try await session.worker.checkNewHomes([endpoint])
            let bytes = try await request(account, address)
            let body = SessionWorker.requestBody(bytes)
            guard body.account == account, body.endpoints.contains(where: { SessionWorker.base($0) == SessionWorker.base(address.absoluteString) })
            else { throw SessionError.invalidCommand }
            let info = try accountRequestInfo(raw: bytes)
            guard info.kind == .server else { throw SessionError.invalidCommand }
            _ = try SessionWorker.homeTerms(info.termsJson)
            guard session.context == context, session.hasUsableContent else { throw SessionError.destinationChanged }
            let configuration = HomeConfiguration(endpoint: address, label: settings.defaultHomeLabel, request: { requestedAccount in
                guard requestedAccount == account else { throw SessionError.destinationChanged }
                return bytes
            }, transport: app.homeTransport)

            let label = passkeyName(for: account)
            if home != nil {
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: label, to: session, homes: [configuration])
                return
            }
            let descriptor = try await registerKey(.passkey, relyingParty: settings.relyingParty, account: account, name: label)
            let key = PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
            Self.trace("registered: same context \(session.context == context) usable \(session.hasUsableContent) phase \(session.phase)")
            guard session.context == context, session.hasUsableContent,
                  let note = try app.keychain.selected(), note.account == account, note.home == nil
            else { throw SessionError.destinationChanged }
            let outcome = try await session.appointHomes([configuration], adding: (key, label, Self.ownerRoles))
            Self.trace("appointed: \(outcome) phase \(session.phase) usable \(session.hasUsableContent) keys \(session.libraryKeys.count)")
            guard outcome == .done else { throw SessionError.notReady }

            let synced = await session.sync() == .synced
            Self.trace("synced \(synced): phase \(session.phase) usable \(session.hasUsableContent) keys \(session.libraryKeys.count) state \(session.settledSyncState)")
            try app.keychain.updateAccount(account) { note in
                guard note.home == nil || note.home == address else { throw SessionError.destinationChanged }
                note.home = address
                note.homeLabel = settings.defaultHomeLabel
            }
            home = libraryHome(address, account: account, label: settings.defaultHomeLabel)
            if !synced { notice = LibraryNotice(kind: .notSyncing) }
        }
    }

    static let ownerRoles: [ControllerRole] = [.approve, .control, .recover]

    /// What the passkey is called in the system's passkey list: the library's own name ("Reading library") when it has
    /// one, verified or given here; else the app and the month it was made.
    func passkeyName(for library: String?) -> String {
        if let library {
            let given = ownApp.keychain.libraryNames()[library]
            for name in [lastVerifiedNames[library], given] {
                if let name = name?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty,
                   name.caseInsensitiveCompare("Library") != .orderedSame { return name }
            }
        }
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.calendar = Calendar(identifier: .gregorian)
        format.timeZone = .gmt
        format.dateFormat = "MMMM yyyy"
        return "LUFF library, made in \(settings.appName), " + format.string(from: settings.now())
    }

    /// This device's key was let in to `library` before it left, and was removed there since.
    private struct KeyRemoved: Error { let library: String, member: String }
    /// The library let this device in after a wait, and no device with a key of its own handed it the library's keys yet.
    /// `anotherCan`: the library has such a device.
    private struct KeysNotHandedOn: Error { let anotherCan: Bool }

    /// The passkey the person chose was not one that opens this library.
    private enum PasskeySignInRefusal: Error {
        /// Its user handle is not a library ID.
        case notALibraryPasskey
        /// It belongs to a different library than the records on this device.
        case anotherLibrary
    }

    /// A passkey the system couldn't make (not a person's cancel): its kind is in the library-flow log.
    struct PasskeyNotMade: Error { let cause: KeyProviderError }

    func registerKey(_ kind: CredentialKind, relyingParty: String, account: String,
                     name: String) async throws -> KeyDescriptor {
        guard ceremonies.supportsPRF(kind: kind) else {
            Self.log.error("passkey not made: no PRF support here for \(String(describing: kind), privacy: .public)")
            throw kind == .passkey ? PasskeyNotMade(cause: .unsupportedHere) : KeyProviderError.unsupportedHere
        }
        let challenge = try withEntropy(32) { $0.withUnsafeBytes { Data($0) } }
        let registration: Registration
        do {
            try Task.checkCancellation()
            registration = try await ceremonies.register(kind: kind, rpID: relyingParty,
                                                        userID: PasskeyProvider.userID(account: account),
                                                        userName: name, challenge: challenge)
            try Task.checkCancellation()
        } catch {
            Self.trace(error)
            let mapped = KeyProviderError.map(error)
            guard kind == .passkey, mapped != .cancelled, !(error is CancellationError) else { throw mapped }
            // Never a silent no-op (Taupe's walk on the simulator, Dec 13): the cause in the log, a plain failure on screen.
            Self.log.error("passkey not made: \(Self.kind(of: mapped), privacy: .public)")
            throw PasskeyNotMade(cause: mapped)
        }
        return try KeyDescriptor(registration: registration, relyingParty: relyingParty)
    }
    public var canSignInWithPasskey: Bool {
        guard allowsDeviceLibraryActions else { return false }
        if case .waiting(let waiting) = state { return waiting.canUsePasskey }
        // A removed device comes back with a fresh key that the library's passkey lets in (`prepareComeBack`).
        if case .removed(let removed) = state { return removed.canUsePasskey }
        // With no library open, a passkey opens a library only on a device that holds no library of its own yet:
        // one that knows its library (offline, or can't open it) opens that one, or leaves it first.
        guard let session else { return (try? app.keychain.selected()) == nil }
        // Only a local library can be set aside for the one the passkey opens.
        return home == nil && session.homes.isEmpty && session.hasUsableContent
    }

    public func signInWithPasskey() async { await signInWithPasskey(typedHome: nil) }

    public func signInWithPasskey(home: String) async {
        let text = home.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.parseHome(text, account: String(repeating: "0", count: 64), allowingLoopbackHTTP: allowsLoopbackHome) != nil else {
            notice = LibraryNotice(kind: .homeAddressInvalid)
            return
        }
        await signInWithPasskey(typedHome: text)
    }

    /// `comingBackWith`: the passkeys of the library this device was removed from and now asks (`askToBeLetInAgain`): no
    /// other passkey is taken. `renewed`: the device's key was replaced on the way, once.
    private func signInWithPasskey(typedHome: String?, comingBackWith passkeys: [Data]? = nil, renewed: Bool = false) async {
        guard canSignInWithPasskey, !isWorking else { return }
        // From `.removed`: this device comes back with a fresh key, which the passkey lets in.
        var comingBack = false
        if case .removed = state {
            guard await prepareComeBack() else { return }
            comingBack = true
        }
        let replacing = session
        let previous = state
        isWorking = true
        notice = nil
        // While waiting to be let in, the passkey is the other way in: step out of the request, and back into it if the
        // passkey doesn't open a library.
        var waitingFor: DeviceAccount?
        if case .waiting = previous, let note = try? app.keychain.selected() {
            do { try app.keychain.deselect(note.account) } catch {
                isWorking = false
                notice = failed(error)
                return
            }
            waitingFor = note
        }
        if replacing == nil { state = .signingIn }
        defer { isWorking = false }
        passkeySetAside = nil
        do {
            _ = try await openWithPasskey(immediatelyAvailable: false, replacing: replacing, typedHome: typedHome,
                                          asking: waitingFor, passkeys: passkeys)
        } catch let gone as KeyRemoved where !renewed {
            // Nothing was let in or moved yet. The library open here stays this device's, with the key that opened it.
            if let replacing {
                await dropApproval(in: replacing)
                await replacing.lock()
                await addingSession?.lock()
                replacing.stopSync()
                session = nil
            }
            do {
                try app.keychain.oweNewKey(insteadOf: gone.member, in: gone.library)
                try await app.keychain.finishReplacingKey()
            } catch {
                recordFailure(error)
            }
            if let waitingFor { try? app.keychain.setAccountForOpening(waitingFor) }
            state = previous
            if replacing != nil { await performLaunch(quietPasskey: false) }
            isWorking = false
            await signInWithPasskey(typedHome: typedHome, comingBackWith: passkeys, renewed: true)
        } catch {
            Self.trace(error)
            Self.log.notice("passkey sign-in failed: \(Self.kind(of: error), privacy: .public)")
            recordFailure(error)
            let kind = Self.notice(for: error)
            if let waitingFor, (try? app.keychain.selected()) == nil {
                try? app.keychain.setAccountForOpening(waitingFor)
                state = previous
                notice = LibraryNotice(kind: kind)
            } else if comingBack {
                // This removed device already has its fresh key: the launch shows what is here, with the passkey still
                // offered.
                await performLaunch(quietPasskey: false)
                notice = LibraryNotice(kind: kind)
            } else if replacing != nil, session == nil {
                // The old library was already set aside when the last step failed: put it back as it was.
                var restored = false
                if let aside = passkeySetAside, let old = replacing?.libraryID {
                    restored = await putBack(aside, library: old, abandoning: (try? app.keychain.selected())?.account,
                                             discarding: ["authority/", "receipts/", "heads/"])
                }
                await performLaunch(quietPasskey: false)
                notice = LibraryNotice(kind: .joinFailed(Self.joinProblem(for: error), restored: restored))
            } else {
                state = previous
                notice = LibraryNotice(kind: kind)
            }
            if asks(error, toRun: { [weak self] in await self?.signInWithPasskey(typedHome: typedHome, comingBackWith: passkeys, renewed: renewed) }) { notice = nil }
        }
        passkeySetAside = nil
    }
    /// The library passkey sign-in set aside on its way to another, until that one opened.
    @ObservationIgnored private var passkeySetAside: SetAsideRecords?

    @discardableResult
    private func openWithPasskey(immediatelyAvailable: Bool, replacing: ColophonSession? = nil, typedHome: String? = nil,
                                 asking: DeviceAccount? = nil, passkeys only: [Data]? = nil) async throws -> Bool {
        // A device that holds a library's records but not its keys knows which library it is and which passkeys open
        // it: offer only those, so another app's or another library's passkey is not offered at all.
        let found = replacing == nil ? try await LibraryRecords.inspect(app.records, now: settings.now()).account : nil
        let comingBackTo = only == nil ? nil : asking?.account
        let allowed: [Data] = if let only { only } else if found == nil { [] } else {
            await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now())
        }
        let passkeys = DiscoverablePasskeys(rp: settings.relyingParty, ceremonies: ceremonies,
                                           preferImmediatelyAvailableCredentials: immediatelyAvailable,
                                           allowedCredentials: allowed)
        let discovery: (body: Data, get: PasskeyGet)
        do { discovery = try await ColophonJoin.discover(passkeys) }
        // A quiet request never stops the app opening. The system answers it with "cancelled" both when no passkey is
        // on the device and when the person closes the sheet, and with other failures where passkeys can't work at all
        // (a simulator without iCloud Keychain, a build without the relying party's association). Either way the app
        // opens; signing in stays one tap away.
        catch let error as KeyProviderError where immediatelyAvailable {
            Self.log.notice("quiet passkey unavailable: \(error.rawValue, privacy: .public)")
            return false
        }
        // A library's passkey carries the library ID as its user handle. Any other passkey of this relying party (one
        // made before libraries had IDs, or by another app) cannot open a library. iOS returns no user handle when the
        // request names its credentials (WebAuthn lets an authenticator omit it then): a passkey picked from the found
        // library's own list opens that library, and the home's history read below still checks that it is a current
        // controller there.
        let handle = discovery.get.userHandle.flatMap { $0.isEmpty ? nil : $0 }
        let pickedFromList = !allowed.isEmpty && allowed.contains(discovery.get.credential)
        Self.log.notice("passkey sign-in: found library \(found != nil, privacy: .public), offered \(allowed.count, privacy: .public), picked from list \(pickedFromList, privacy: .public), handle bytes \(handle?.count ?? 0, privacy: .public)")
        let account: String
        if let handle {
            guard handle.count == 64, handle.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  let named = String(data: handle, encoding: .utf8) else {
                throw PasskeySignInRefusal.notALibraryPasskey
            }
            account = named
        } else if let known = found ?? comingBackTo, pickedFromList {
            account = known
        } else {
            throw PasskeySignInRefusal.notALibraryPasskey
        }
        if let known = found ?? comingBackTo, known != account { throw PasskeySignInRefusal.anotherLibrary }

        if let replacing {
            guard let old = replacing.libraryID, old != account, try app.keychain.selected()?.account == old else {
                throw SessionError.destinationChanged
            }
        } else {
            let records = try await LibraryRecords.inspect(app.records, now: settings.now())
            guard try app.keychain.selected() == nil, !records.hasRecords || records.account == account else {
                throw SessionError.destinationChanged
            }
        }
        state = .signingIn
        let defaultAddress = settings.defaultHomeBase.appendingPathComponent(account)
        // A home the person typed (one they run, which the app's service does not know), else where the service says the
        // library lives, else the app's default home. None of these is trusted: the history read there is checked with
        // the passkey, so a wrong place only fails to open.
        let typed: URL?
        if let typedHome {
            guard let place = Self.parseHome(typedHome, account: account, allowingLoopbackHTTP: allowsLoopbackHome) else { throw SessionError.insecureHome }
            guard place.account == account else { throw PasskeySignInRefusal.anotherLibrary }
            typed = place.home
        } else {
            typed = nil
        }
        // The home this device already asks for the same library.
        let asked = asking.flatMap { $0.account == account && $0.comparesCheck != true ? $0 : nil }
        let located: URL? = typed == nil && asked?.home == nil ? await settings.locate?(account) : nil
        let address = typed ?? asked?.home ?? located ?? defaultAddress
        let isDefaultHome = SessionWorker.base(address.absoluteString) == SessionWorker.base(defaultAddress.absoluteString)
        let homeLabel = isDefaultHome ? settings.defaultHomeLabel : (address.host() ?? settings.defaultHomeLabel)
        let configuration = HomeConfiguration(endpoint: address, label: homeLabel, transport: app.homeTransport)
        guard configuration.isAllowed else { throw SessionError.insecureHome }

        // A cancelled or refused ceremony must leave the app’s previous records and note alone.
        // The admission runs in memory. Another device can write between the history read and the grant (its everyday
        // use, a key change). Restart only when the sole home's verified history extends the grant's parent,
        // occupies its slot without this member and anchors the next read:
        // at most `passkeyAdmissionAttempts` in all. Each new try asks for the passkey again (each history page and the grant).
        let deviceOwner = try app.keychain.hasOwnerKey() ? try await KeyCustody.keyID(of: app.keychain.ownerKeys) : nil
        var attempt = 0
        var admitted: (history: PasskeyHistory, descriptor: KeyDescriptor, owner: PasskeyProvider, member: String,
                       accepted: AdmittedHistory, deviceOwns: Bool)?
        // How far the history went is known of the library, wherever the address came from.
        let notes = [asking, try app.keychain.selected(), try app.keychain.savedLibrary(account)]
        let known = notes.compactMap { $0 }.filter { $0.account == account }.map(\.knownHead)
            .reduce(try app.keychain.historyMark(of: account), KnownHead.further)
        var anchor = (seq: known?.seq ?? 1, digest: known?.digest ?? account)
        while admitted == nil {
            attempt += 1
            var staging = app
            staging.records = .memory(MemoryMedium())
            staging.privateContainer = app.privateContainer.appendingPathComponent("Passkey sign-in " + UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: staging.privateContainer) }
            var join = ColophonJoin(configuration: staging.configuration(home: configuration), account: account,
                                    home: address, seq: anchor.seq, head: anchor.digest)
            join.homeHadIt = known != nil
            let history = try await join.readHistoryWithPasskey(passkeys, first: discovery)
            guard history.signerController.roles.contains(.control), history.signerController.ownSlot else {
                throw SessionError.ownerRequired
            }

            let descriptor = try KeyDescriptor(passkey: history.signer)
            let owner = PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
            let member = try await join.memberID()
            let admissionSession = ColophonSession(configuration: staging.configuration(home: configuration, owner: owner),
                                                   expectedAccount: account)
            // This temporary session has a bounded exchange below. Background sync
            // must not race the signature or overwrite its exchange result.
            admissionSession.stopSync()
            let accepted: AdmittedHistory
            do {
                switch try await join.fetchDeviceHistory() {
                case .notAdmitted:
                    if try app.keychain.savedLibrary(account)?.letInWith == member {
                        throw KeyRemoved(library: account, member: member)
                    }
                    accepted = try await join.approveOwnJoinWithPasskey(
                        history: history, retryWith: attempt < Self.passkeyAdmissionAttempts ? passkeys : nil
                    ) { _ in admissionSession }.history
                case .admitted(let existing):
                    try await ColophonJoin.store(existing.files, request: existing.request, member: member,
                                                 medium: staging.records.resolve())
                    await admissionSession.restore()
                    // This device's key is already let in: by the passkey in an earlier attempt, or by the device itself
                    // before it left. The history was verified with the passkey; a removed device stays removed.
                    guard admissionSession.members.contains(where: { $0.id == member && $0.revokedAt == nil }) else {
                        throw SessionError.ownerRequired
                    }
                    accepted = existing
                }
            } catch JoinError.rejected(code: "refused:revoked", detail: _)
                where (try? app.keychain.savedLibrary(account))?.letInWith == member {
                await admissionSession.lock()
                throw KeyRemoved(library: account, member: member)
            } catch let fork as ColophonJoin.StagedGrantFork {
                await admissionSession.lock()
                anchor = fork.anchor
                // Recheck with the device key before requesting a new signature.
                guard case .notAdmitted = try await join.fetchDeviceHistory() else {
                    throw JoinError.rejected(code: "unavailable", detail: "membership changed during sign-in; sign in again")
                }
                Self.log.notice("passkey sign-in: the library moved under the grant; reading it again (attempt \(attempt + 1, privacy: .public))")
                continue
            } catch {
                await admissionSession.lock()
                throw error
            }
            // A device that was in this library before may still hold a key the library lets change its keys. That key
            // stays in charge here, as it was; the passkey is not asked for again on this device.
            let deviceOwns = admissionSession.libraryKeys.contains {
                $0.id == deviceOwner && $0.roles.contains(.control) && $0.hasSlot && !$0.suspended && !$0.provisional
            }
            // Nothing here has stepped aside yet, so the app stays as it was until the library can open.
            var owed = false
            if !admissionSession.hasUsableContent {
                do { owed = try await admissionSession.worker.isOwedKeys() } catch {
                    await admissionSession.lock()
                    throw error
                }
            }
            // Another device's or a computer's own key reads, so it can hand the library's keys on.
            let anotherCan = admissionSession.libraryKeys.contains {
                $0.id != deviceOwner && $0.form != .webauthn && $0.roles.contains(.control) && !$0.suspended && !$0.provisional
            }
            await admissionSession.lock()
            if owed { throw KeysNotHandedOn(anotherCan: anotherCan) }
            admitted = (history, descriptor, owner, member, accepted, deviceOwns)
        }
        guard let (_, descriptor, owner, member, accepted, deviceOwns) = admitted else { throw SessionError.notReady }
        try Task.checkCancellation()

        if let replacing, let old = replacing.libraryID {
            // Everything that could be refused has been checked: only now does the device's own library step aside.
            guard replacing === session, replacing.homes.isEmpty else { throw SessionError.destinationChanged }
            await dropApproval(in: replacing)
            await replacing.lock()
            await addingSession?.lock()
            let keychain = app.keychain
            do {
                passkeySetAside = try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer,
                                                                    now: settings.now()) {
                    try keychain.deselect(old)
                }
            } catch {
                await replacing.unlock()
                throw error
            }
            replacing.stopSync()
            session = nil
            pendingApproval = nil
        }
        let latest = try await LibraryRecords.inspect(app.records, now: settings.now())
        guard try app.keychain.selected() == nil, !latest.hasRecords || latest.account == account else {
            throw SessionError.destinationChanged
        }
        try app.keychain.keepShownHistory(of: account, accepted.files, at: address)
        try await ColophonJoin.store(accepted.files, request: accepted.request, member: member, medium: app.records.resolve())
        var note = DeviceAccount(account: account, home: address, homeLabel: homeLabel)
        note.apps = [settings.appName]
        note.memberID = member
        if !deviceOwns { note.ownerPasskey = try descriptor.stored }
        try app.keychain.setAccountForOpening(note)
        let opening = try await ColophonDevice.open(app, owner: deviceOwns ? app.keychain.ownerKeys : owner)
        guard case .opened(let candidate) = opening else { throw SessionError.notReady }
        guard candidate.libraryID == account, candidate.memberID == member, candidate.hasUsableContent else {
            candidate.stopSync()
            throw SessionError.notReady
        }
        deviceOwnerID = deviceOwner
        await acceptHistory(candidate)
        session = candidate
        await loadNudge(from: candidate)
        home = libraryHome(address, account: account, label: homeLabel)
        state = .open(.welcomedBack(itemsOnTheirWay: nil))
        return true
    }

    /// When the waiting screen last heard from the home that this device is still waiting.
    public private(set) var waitingCheckedAt: Date?

    // MARK: This device becomes a key of the library

    /// The line a device that can't change the library's keys shows, for a device that can to make it one
    /// (`colophon keys add <line>` on the computer that made the library): this device's own key, asking for the
    /// roles to change keys, let devices in and recover. Nil without an open library, or when this device already can.
    public func keyRequest(named name: String) async -> String? {
        guard allowsDeviceLibraryActions, let session, let account = session.libraryID, !canChangeKeys else { return nil }
        return await keyRequestLine(account: account, named: name, in: session)
    }

    /// `library`: the library the request is for, as this device has it open (the kept library's reader during a
    /// bring-in), so the key names this device's member there as its holder. Nil: no holder named.
    private func keyRequestLine(account: String, named name: String, in library: ColophonSession?) async -> String? {
        let session = library?.libraryID == account ? library : nil
        do {
            let descriptor = try await app.keychain.ownerKeys.keyDescriptor()
            let id = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
            requestedDeviceKey = id
            // The device's one owner key, whichever library is open: a key it becomes in any library is this one.
            deviceKeyID = id
            // The key names this device's own name in the library and, as its holder, this device: so Devices can show
            // which device holds which key, and removing the device removes its key too.
            let label = session.flatMap { s in s.members.first { $0.id == s.memberID }?.label } ?? name
            let spec = ControllerSpec(key: descriptor, label: label, roles: [.approve, .control, .recover], verification: false,
                                      holder: session?.memberID, audiences: [])
            let controller = try accountControllerJson(controller: spec)
            guard let object = try JSONSerialization.jsonObject(with: Data(controller.utf8)) as? [String: Any] else { return nil }
            // The proof that this device holds the key it asks to add. The change of law that lets the key in carries
            // it, so `colophon keys add` refuses a request without it, and any proof by another key.
            let proof = try await app.keychain.ownerKeys.sign(body: try accountNewKeyStatement(account: account, controllerJson: controller))
            let request = try JSONSerialization.data(withJSONObject: ["keyRequest": 1, "account": account, "controller": object,
                                                                      "proof": proof.base64EncodedString()],
                                                     options: [.sortedKeys])
            return SessionWorker.base64url(request)
        } catch {
            notice = LibraryNotice(kind: .couldNotFinish)
            return nil
        }
    }

    @discardableResult public func openKeptLibrary() async -> LibraryState {
        guard !isWorking, let successor = combinedInto, let source = session, let from = source.libraryID,
              let target = Self.recordedPlace(of: successor.into, at: successor.address, allowingLoopbackHTTP: allowsLoopbackHome) else {
            if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
            return state
        }
        isWorking = true
        defer { isWorking = false }
        do {
            let kept = try keptApp(target.account)
            guard try app.keychain.selected()?.account == from else { throw SessionError.destinationChanged }
            // Save the target and the library we came from together. A failed network request
            // or a restart can now resume the ordinary join without moving the old records.
            var note = try app.keychain.savedLibrary(target.account) ??
                DeviceAccount(account: target.account, home: target.home, homeLabel: target.home.host() ?? "Home")
            note.memberID = try await KeyCustody.keyID(of: kept.keychain.keys(of: target.account))
            note.home = target.home
            note.joiningKeptLabel = successor.label
            note.joiningKeptFrom = from
            // A saved note from an earlier address join that failed without a put-back would otherwise promise one here.
            note.joiningInsteadOf = nil
            // The library's own signed entry names this address: there is nothing to compare.
            note.joiningRequest = nil
            note.comparesCheck = nil
            note.comparedCheck = nil
            try app.keychain.selectSuccessor(note, replacing: from)
            await dropApproval(in: source)
            await source.lock()
            await addingSession?.lock()
            app = kept
            session = nil
            pendingApproval = nil
            home = nil
            asideLibraries = LibraryPair(source: from, kept: target.account)
            state = .starting
            try await launch(tryQuietPasskey: false, expires: nil, selectedLibrary: target.account)
        } catch {
            if session == nil { state = .unreachable }
            notice = failed(error)
        }
        return state
    }

    public internal(set) var letInProblem: LetInProblem?

    /// Devices asking to open this library right now (an iPad after the records moved here): the key's device shows
    /// the prompt without being asked. Once the person answers it, its `code` goes to `read(code:from:)` with `.relayed`:
    /// never by itself, as each one read counts toward five an hour.
    public var devicesAsking: [LibraryDeviceRequest] {
        guard allowsDeviceLibraryActions, let session, canChangeKeys else { return [] }
        return session.requests.filter { $0.kind == .device }.map {
            LibraryDeviceRequest(id: $0.id, name: accountShownName(name: $0.label), code: SessionWorker.base64url($0.record))
        }
    }

    public var libraryAddress: String? {
        guard let id = session?.libraryID, let home else { return nil }
        return Self.address(account: id, home: home.address)
    }

    /// This device's copy of the history names a passkey for the library: a removed device can come back with it.
    private func libraryHasPasskey() async -> Bool {
        !(await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now())).isEmpty
    }

    /// A removed device comes back in with a fresh key of its own: its old key stays removed. The selection that showed
    /// the removal is cleared (its records stay where they are, for the passkey to open), and the passkey then lets the
    /// new key in as `signInWithPasskey` does.
    private func prepareComeBack() async -> Bool {
        guard let removed = removedSelection else { return false }
        await removalLock?.value
        removalLock = nil
        do {
            guard try app.keychain.selectionRevision(for: removed.account, member: removed.member) == removed.revision else {
                throw SessionError.destinationChanged
            }
            try app.keychain.deselect(removed.account, revision: removed.revision, removed: removed.member)
            removedSelection = nil
            try await app.keychain.finishReplacingKey()
            return true
        } catch {
            Self.trace(error)
            // The device has left already, and only its new key is missing: the launch makes it.
            if removedSelection == nil { await performLaunch(quietPasskey: false) }
            notice = LibraryNotice(kind: .couldNotFinish)
            return false
        }
    }

    private func showRemoval(_ removed: RemovedDevice, account: String, member: String) throws {
        let revision = try app.keychain.selectionRevision(for: account, member: member)
        removedSelection = (account, member, revision)
        state = .removed(removed)
    }

    private func memberWasRemoved() {
        guard allowsDeviceLibraryActions, case .open = state, let current = session,
              let account = current.libraryID, let member = current.memberID else { return }
        // Hide the library immediately. Drain the old session before reopening or moving records.
        session = nil
        let revokedAt = current.members.first { $0.id == member }?.revokedAt
        let review = pendingApproval
        pendingApproval = nil
        removalLock = Task { [weak self] in
            if let review { try? await current.abandonApproval(review.pairing) }
            var since: Date?
            if let seq = revokedAt { since = await Self.entryDates(of: current)[seq] }
            await current.lock()
            await self?.addingSession?.lock()
            guard let self, case .removed = self.state, self.removedSelection?.member == member else { return }
            // The drained session may have written the note itself (its history copy, after the revocation it saved):
            // that is this device's own step, not another selection. Leave compares against the note as it is now.
            if let revision = try? self.app.keychain.selectionRevision(for: account, member: member) {
                self.removedSelection = (account, member, revision)
            }
            var removed = RemovedDevice(since: since, canStillRead: false, canUsePasskey: await self.libraryHasPasskey())
            removed.canAskAgain = (try? self.app.keychain.selected())?.home != nil
            self.state = .removed(removed)
        }
        do {
            var removed = RemovedDevice(since: nil, canStillRead: false)
            removed.canAskAgain = try app.keychain.selected()?.home != nil
            try showRemoval(removed, account: account, member: member)
        } catch {
            removedSelection = nil
            state = .unreachable
        }
    }

    public func leave() async {
        guard allowsDeviceLibraryActions, !isWorking else { return }
        if session == nil, removedSelection == nil, case .cannotOpen(.copyDamaged(homeHasIt: false)) = state {
            // Files that came without this device's note: there is no library to leave, and the copy goes aside all the same.
            do { if try app.keychain.selected() == nil { return await setDamagedCopyAside() } } catch { notice = failed(error); return }
        }
        let leaving = session
        var removed = leaving == nil ? removedSelection : nil
        let stuck = leaving == nil && removed == nil ? stuckLibrary : nil
        if leaving == nil, stuck == nil {
            guard case .removed = state, removed != nil else { return }
        }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            let keychain = app.keychain
            guard let account = leaving?.libraryID ?? removed?.account ?? stuck else { throw SessionError.destinationChanged }
            if let shown = removed {
                await removalLock?.value
                // The drain may have taken the note's revision after this device's own write (`memberWasRemoved`).
                if let drained = removedSelection, drained.account == shown.account, drained.member == shown.member {
                    removed = drained
                }
                guard let removed else { throw SessionError.destinationChanged }
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                guard records.account == account else {
                    Self.trace("leave: the records here are \(records.account?.prefix(8) ?? "none"), not \(account.prefix(8))")
                    throw SessionError.destinationChanged
                }
                let revision: UUID
                do { revision = try keychain.selectionRevision(for: account, member: removed.member) } catch {
                    Self.trace("leave: the note no longer selects \(account.prefix(8)) for this device")
                    throw error
                }
                guard revision == removed.revision else {
                    Self.trace("leave: the note changed since the removal showed")
                    throw SessionError.destinationChanged
                }
            } else {
                guard try keychain.selected()?.account == account else {
                    Self.trace("leave: another library is selected")
                    throw SessionError.destinationChanged
                }
            }
            if let leaving { await dropApproval(in: leaving) }
            // A key that was removed is never let in again, so this device goes on with a new one.
            let removedMember = removed?.member ?? (leaving?.removedAtHome == true ? leaving?.memberID : nil)
            let push = await leaving?.forgetPush()
            await leaving?.lock()
            forgetEndingAccess()
            // Nor may a record being added write on where the next library's records go. One opened from here on closes
            // itself: the library is locked.
            await addingSession?.lock()
            // A library this device selected but never received holds nothing to keep aside.
            var nothingHere = false
            if stuck != nil {
                do { nothingHere = try await !LibraryRecords.inspect(app.records, now: settings.now()).hasRecords }
                catch StorageError.downloading(let files) { throw StorageError.downloading(files) } // held by iCloud, not absent
                catch is StorageError {} // records that can't be read are records: they are kept aside
                catch { nothingHere = true }
            }
            let removedRevision = removed?.revision
            do {
                if nothingHere { try keychain.deselect(account, removed: removedMember) }
                else {
                    try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                        try keychain.deselect(account, revision: removedRevision, removed: removedMember)
                    }
                }
            } catch {
                await leaving?.unlock()
                if let leaving, let push { Task { _ = await leaving.setPush(push) } }
                throw error
            }
            session = nil
            removedSelection = nil
            pendingApproval = nil
            home = nil
            state = .starting
            // Leaving opens a fresh local library without asking for a passkey.
            await performLaunch(quietPasskey: false)
        } catch { notice = failed(error) }
    }

    /// This device was removed from its library, and asks it for a new way in: from `.removed`, or from the open library
    /// once its home says so (`ColophonSession.removedAtHome`). It goes on with a new key, because a library never lets a
    /// removed key in again. Its records here are set aside, and this device waits, as any that asks. With the passkey
    /// the person is then asked for it, and it lets this device in at once; closing the prompt leaves the device waiting.
    public func askToBeLetInAgain(withPasskey: Bool) async {
        guard allowsDeviceLibraryActions, !isWorking else { return }
        notice = nil
        let closed = await closeRemoved()
        guard case .removed = state, let removed = removedSelection else {
            if notice == nil { unavailableAction() }
            return
        }
        guard let passkeys = await goOnAsking(removed, withPasskey: withPasskey, closed: closed) else { return }
        // The records that name the library's passkeys are set aside now: they were read before.
        if withPasskey, !passkeys.isEmpty, case .waiting = state { await signInWithPasskey(typedHome: nil, comingBackWith: passkeys) }
    }

    /// An open library that `closeRemoved` closed.
    private struct ClosedLibrary { let push: PushRoute? }

    /// Sets the records aside and notes, in the same step, that the device asks and owes itself a new key; the launch does
    /// the rest, now or after the app was stopped. The library's passkeys; nil when nothing was done.
    private func goOnAsking(_ shown: (account: String, member: String, revision: UUID), withPasskey: Bool,
                            closed: ClosedLibrary?) async -> [Data]? {
        isWorking = true
        notice = nil
        defer { isWorking = false }
        await removalLock?.value
        removalLock = nil
        let removed = removedSelection ?? shown
        do {
            guard removed.account == shown.account, removed.member == shown.member,
                  let note = try app.keychain.selected(), note.account == removed.account, note.home != nil else {
                throw SessionError.destinationChanged
            }
            let records = try await LibraryRecords.inspect(app.records, now: settings.now())
            guard records.account == removed.account,
                  try app.keychain.selectionRevision(for: removed.account, member: removed.member) == removed.revision else {
                throw SessionError.destinationChanged
            }
            let passkeys = withPasskey
                ? await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now()) : []
            let keychain = app.keychain
            let head = try await LibraryRecords.knownHead(app.records, account: removed.account, keychain: app.keychain,
                                                          now: settings.now())
            // Stopped between the move and the note, the device finds no records and asks: it must know its key is gone.
            try keychain.updateAccount(removed.account) {
                $0.leftWith = removed.member
                $0.knownHead = KnownHead.further($0.knownHead, head)
            }
            let revision = try keychain.selectionRevision(for: removed.account, member: removed.member)
            try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                try keychain.goOnAsking(removed.account, removed: removed.member, revision: revision, knownHead: head)
            }
            removedSelection = nil
            home = nil
            state = .starting
            await performLaunch(quietPasskey: false)
            return passkeys
        } catch {
            if let closed {
                // Only the home's word closed the library: it opens again, as it was.
                removedSelection = nil
                await performLaunch(quietPasskey: false)
                if let push = closed.push, let session { Task { _ = await session.setPush(push) } }
            }
            notice = failed(error)
            return nil
        }
    }

    /// Closes the open library when its home, asked again now, still says that this device was removed, and shows that.
    /// Nil when no library was closed. `.removed` needs no such question: this device shows it only for a removal it read
    /// in the library's own signed history (`SessionPhase.denied`), or for what this just asked.
    private func closeRemoved() async -> ClosedLibrary? {
        guard case .open = state, let session, session.removedAtHome, let account = session.libraryID,
              let member = session.memberID else { return nil }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        _ = await session.syncNow()
        guard session === self.session, case .open = state else { return nil }
        // After an exchange that got no answer or broke off, the session still holds the refusal of the one before.
        switch Self.syncStatus(of: session) {
        case .removed where session.settledSyncState == .unauthorized: break
        case .offline:
            notice = LibraryNotice(kind: .couldNotFinish, cause: .homeUnreachable)
            return nil
        default:
            notice = LibraryNotice(kind: .couldNotFinish)
            return nil
        }
        await dropApproval(in: session)
        let push = await session.forgetPush()
        await session.lock()
        await addingSession?.lock()
        do {
            guard let note = try app.keychain.selected(), note.account == account else { throw SessionError.destinationChanged }
            var removed = RemovedDevice(since: nil, canStillRead: true, canUsePasskey: await libraryHasPasskey())
            removed.canAskAgain = note.home != nil
            try showRemoval(removed, account: account, member: member)
            pendingApproval = nil
            self.session = nil
            return ClosedLibrary(push: push)
        } catch {
            await session.unlock()
            if let push { Task { _ = await session.setPush(push) } }
            notice = failed(error)
            return nil
        }
    }

    /// The library this device selected but can't open, when the problem lets the person leave it.
    private var stuckLibrary: String? {
        guard case .cannotOpen(let problem) = state, problem.canLeave else { return nil }
        return try? app.keychain.selected()?.account
    }

    /// Runs a change a person started. One that would leave devices behind is kept until they answer (`leavingBehind`).
    func manage(_ action: @escaping @MainActor (ColophonSession) async throws -> Void) async {
        do { try await alone { session in try await action(session) } }
        catch {
            guard !asks(error, toRun: { [weak self] in await self?.manage(action) }) else { return }
            notice = failed(error)
        }
    }

    /// Runs `action` as the one thing the person does now, or not at all while something else runs.
    func alone(_ action: (ColophonSession) async throws -> Void) async throws {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return }
        isWorking = true
        notice = nil
        // A question left open was about an earlier change.
        let undone = dropQuestion()
        defer { isWorking = false }
        try await action(session)
        // `action` may have seen to it. Nothing covers what it says itself.
        if notice == nil, leavingBehind == nil, let left = undone?() { notice = left }
    }

    /// The kind of each failure, in every build. Its detail goes to the developer's console in debug builds only.
    nonisolated static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    /// The kind of a failure, for the unified log: a type and case, and a home's status and result code. Never a
    /// detail string, which may name a library or key.
    nonisolated static func kind(of error: any Error) -> String {
        switch error {
        case let error as KeyProviderError: return "KeyProviderError.\(error.rawValue)"
        case let error as PasskeyNotMade: return "PasskeyNotMade KeyProviderError.\(error.cause.rawValue)"
        case JoinError.refused(let status, let code): return "JoinError.refused \(status) \(code ?? "-")"
        case JoinError.rejected(let code, _): return "JoinError.rejected \(code)"
        case JoinError.otherRequest: return "JoinError.otherRequest"
        case JoinError.waits: return "JoinError.waits"
        case let error as SessionError:
            if case .invalidCommand = error { return "SessionError.invalidCommand" }
            if case .leavesBehind = error { return "SessionError.leavesBehind" }
            if case .homeNeedsUpdate = error { return "SessionError.homeNeedsUpdate" }
            return "SessionError.\(error)"
        case let error as HomeTransportError: return "HomeTransportError.\(Mirror(reflecting: error).children.first?.label ?? "\(error)")"
        case let error as ColophonError:
            let mirror = Mirror(reflecting: error).children.first
            let code = mirror.flatMap { Mirror(reflecting: $0.value).children.first { $0.label == "code" }?.value as? String }
            return "ColophonError.\(mirror?.label ?? "?") \(code ?? "-")"
        default:
            // An enum's case name only (StorageError.unavailable, not its reason, which may name a path).
            let mirror = Mirror(reflecting: error)
            let name = String(reflecting: type(of: error))
            guard mirror.displayStyle == .enum else { return name }
            return "\(name).\(mirror.children.first?.label ?? "\(error)")"
        }
    }

    /// The type and case of the last error behind a notice (`SessionError.notReady`), for a support report. No ids,
    /// keys or detail strings.
    public private(set) var lastFailure: String?

    /// The notice for a failure, with its cause in plain words. The failure's kind goes to the unified log and
    /// `lastFailure`, in release builds too.
    func failed(_ error: any Error) -> LibraryNotice {
        recordFailure(error)
        return LibraryNotice(kind: Self.notice(for: error), cause: Self.cause(of: error))
    }

    /// The journey's failure for an error, recorded the same way as a notice's.
    func journeyFailed(_ error: any Error) -> LibraryJourneyFailure {
        recordFailure(error)
        return Self.failure(for: error)
    }

    private func recordFailure(_ error: any Error) {
        Self.log.error("failed: \(Self.kind(of: error), privacy: .public)")
        Self.trace(error)
        lastFailure = Self.kind(of: error)
    }

    static func cause(of error: any Error) -> LibraryNotice.Cause? {
        switch error {
        case SessionError.notReady, is NoAccessToEarlier, is SessionKeyFailure, is KeyCustodyError: .libraryDidNotOpen
        case SessionError.destinationChanged, SessionError.staleRevision, SessionError.changeRefused: .changedMeanwhile
        case StorageError.downloading: .iCloudStopped
        case is EarlierHomeUnreachable: .earlierHomeUnreachable
        case is HistoryUnclear: .historyUnclear
        case JoinError.waits: nil
        case CombineFailure.homeRequired, is HomeTransportError, is JoinError: .homeUnreachable
        default: nil
        }
    }

    nonisolated static func trace(_ error: any Error) {
        let kind = kind(of: error)
        log.error("failed: \(kind, privacy: .public)")
        #if DEBUG
        NSLog("LibraryFlow: %@", String(reflecting: error))
        #endif
    }
    nonisolated static func trace(_ text: @autoclosure () -> String) {
        #if DEBUG
        NSLog("LibraryFlow: %@", text())
        #else
        // Release builds keep the step for TestFlight and sysdiagnose, with every id (a run of hex) cut out.
        let line = text().replacing(#/[0-9a-fA-F]{6,}/#, with: "#")
        log.info("\(line, privacy: .public)")
        #endif
    }

    func unavailableAction() {
        if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
    }
}

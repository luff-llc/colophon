import ColophonKit
import ColophonKeys
import Foundation
import Observation
import os

public struct LibraryFlowSettings: Sendable {
    public let appName: String
    public let defaultHomeBase: URL
    public let defaultHomeLabel: String
    public let relyingParty: String
    /// The relying party for external keys, distinct from the discoverable passkey relying party.
    /// If omitted, uses the default home's host when distinct.
    public let securityKeyRelyingParty: String?
    public let otherApps: [String]
    public let nudgeItemCount: Int
    public let nudgeAge: TimeInterval
    public let now: @Sendable () -> Date
    /// Returns the app’s currently visible item count for the passkey nudge, if available.
    public let itemCount: (@MainActor @Sendable (ColophonSession) -> Int)?
    /// Returns the default home's signed request for this library before registering a passkey.
    public let homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)?
    /// Where a library the app's service hosts lives, by its ID (what a passkey gives): its place on a home, or nil to
    /// try the default home. Passkey sign-in asks it first, so a library on another home opens with the passkey alone.
    public let locate: (@Sendable (_ account: String) async -> URL?)?
    /// The library the person's purchase pays for (no setup code), or a rented home's setup code sets up, and its place.
    public let findHosted: (@Sendable (_ setupCode: String?) async -> (account: String, home: URL)?)?

    #if DEBUG
    /// Lifetime for libraries created by UI tests on a staging or loopback home.
    public var testLibraryExpiry: Duration? = nil
    #endif

    public init(appName: String, defaultHomeBase: URL, defaultHomeLabel: String, relyingParty: String,
                otherApps: [String] = [], nudgeItemCount: Int = 20, nudgeAge: TimeInterval = 7 * 86_400,
                now: @escaping @Sendable () -> Date = { Date() },
                itemCount: (@MainActor @Sendable (ColophonSession) -> Int)? = nil,
                securityKeyRelyingParty: String? = nil,
                homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)? = nil,
                locate: (@Sendable (_ account: String) async -> URL?)? = nil,
                findHosted: (@Sendable (_ setupCode: String?) async -> (account: String, home: URL)?)? = nil) {
        self.appName = appName
        self.defaultHomeBase = defaultHomeBase
        self.defaultHomeLabel = defaultHomeLabel
        self.relyingParty = relyingParty
        self.securityKeyRelyingParty = securityKeyRelyingParty
        self.otherApps = otherApps
        self.nudgeItemCount = nudgeItemCount
        self.nudgeAge = nudgeAge
        self.now = now
        self.itemCount = itemCount
        self.homeRequest = homeRequest
        self.locate = locate
        self.findHosted = findHosted
    }
}

/// The library already held by this app. Its old session uses the existing owner to admit the
/// signed device request and add `deviceOwner` with control, approve and recover roles. Use
/// `ColophonSession.addController(_:label:roles:immediate:)` with a label such as "iPhone (shared)" and
/// `immediate: false`. Repeat after a hosted transition becomes final to provision the controller's slot.
/// For a local library the old session and DeviceApp use the same record store. Sync both changes
/// to the existing home if hosted, then lock the old session before returning.
/// A retry can present the same request and owner again, so skip any admission steps already recorded.
public struct ExistingLibrary: Sendable {
    let account: String
    let home: URL?
    let homeLabel: String
    /// Supplies the old app’s keys when it has a different identity from this device.
    let sourceSession: ColophonSession?
    let oldMemberID: String
    let admit: @MainActor @Sendable (_ request: Data, _ deviceOwner: any AsyncKeyProvider) async throws -> Void

    public init(account: String, home: URL?, homeLabel: String, oldMemberID: String, sourceSession: ColophonSession? = nil,
                admit: @escaping @MainActor @Sendable (_ request: Data, _ deviceOwner: any AsyncKeyProvider) async throws -> Void) {
        self.account = account
        self.home = home
        self.homeLabel = homeLabel
        self.sourceSession = sourceSession
        self.oldMemberID = oldMemberID
        self.admit = admit
    }
}

@MainActor @Observable public final class DeviceLibraryFlow: LibraryFlow {
    public private(set) var state: LibraryState = .starting {
        // Another library's records always come with the journey's Found screen (`arrive(at:records:)`).
        didSet { if case .otherLibrary = state { assert(journey != nil, "otherLibrary without a journey") } }
    }
    public private(set) var session: ColophonSession? {
        didSet {
            oldValue?.onVerifiedRemoval = nil
            session?.onVerifiedRemoval = { [weak self] in self?.memberWasRemoved() }
            // Once the app works on the kept library, its session is what a preview reads: the kept reader goes. (The
            // earlier library's reader stays: it opens every collection, which the app's own session doesn't.)
            if let id = session?.libraryID, id == asideLibraries?.kept, let held = asideReaders.removeValue(forKey: id),
               held !== session {
                held.stopSync()
                Task { await held.lock() }
            }
        }
    }
    public private(set) var isWorking = false
    public private(set) var notice: LibraryNotice?
    public private(set) var combineState: LibraryCombineState = .idle
    /// The journey for another library's records on this device: where the person is and which library the app opens.
    public private(set) var journey: LibraryJourney?
    public var combinedInto: LibrarySuccessor? { session?.combinedInto }
    public var canAskAnotherDevice: Bool { false }
    public var unsentItemsIfLeft: Int? {
        guard allowsDeviceLibraryActions, let session, session.hasUsableContent,
              let entries = try? app.records.resolve().listing() else { return nil }
        let count = LibraryRecords.itemCount(entries)
        return session.homes.isEmpty || count == 0 ? count : nil
    }
    public var protection: LibraryProtection { protection(for: session?.libraryKeys ?? []) }
    public var isOffline: Bool {
        guard let session else { return false }
        if case .offline = session.settledSyncState { return true }
        return session.homeIssues.contains { $0.problem.isUnavailable }
    }

    /// A key held on this device changes the library's keys: the device's own key, or a passkey stored for it here.
    public var canChangeKeys: Bool {
        guard allowsDeviceLibraryActions, session != nil else { return false }
        if keys.contains(where: { $0.kind == .thisDevice && $0.changesKeys }) { return true }
        // Passkey sign-in stores the passkey only after checking it can change the library's keys.
        return (try? app.keychain.account())?.ownerPasskey != nil
    }

    public var passkeyNudgeDue: Bool {
        // The nudge says the library lives on this device only and nothing was sent anywhere: true only without a home,
        // and only where this device can add the passkey.
        guard let session, session.hasUsableContent, protection == .thisDeviceOnly, home == nil, homes.isEmpty, canChangeKeys,
              nudge.count < 3 else { return false }
        let now = settings.now()
        if let last = nudge.last {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = .gmt
            return calendar.date(byAdding: .month, value: 1, to: last).map { now >= $0 } ?? false
        }
        return settings.itemCount.map { $0(session) >= settings.nudgeItemCount } == true
            || created.map { now.timeIntervalSince($0) >= settings.nudgeAge } == true
    }

    public var keys: [LibraryKey] {
        let controllers = (session?.libraryKeys ?? []).filter { !$0.provisional }
        let ownerSlots = session?.libraryOwnerSlots ?? []
        return controllers.map { controller in
            let kind: LibraryKey.Kind = switch controller.form {
            case .webauthn: controller.key.rp == settings.relyingParty ? .passkey : .securityKey
            default: controller.id == deviceOwnerID ? .thisDevice : .otherDevice
            }
            return LibraryKey(id: controller.id, kind: kind, name: controller.label, made: nil, lastUsed: nil,
                              changesKeys: controller.roles.contains(.control) && !controller.suspended,
                              isLastOwner: !ownerSlots.contains { !$0.contains(controller.id) })
        }
    }

    public var devices: [LibraryDevice] {
        currentMembers.filter { $0.kind == .device }.map {
            LibraryDevice(id: $0.id, name: $0.label, isThisDevice: $0.id == session?.memberID, added: nil, lastSeen: nil)
        }
    }

    public var access: [LibraryAccess] {
        currentMembers.filter { $0.kind == .app || $0.kind == .agent }.map {
            LibraryAccess(id: $0.id, name: $0.label, reads: $0.grant?.readable ?? [],
                          changes: $0.grant?.writable ?? [], suggests: $0.grant?.proposalOnly ?? [],
                          ends: $0.expiresMs.map { Date(timeIntervalSince1970: Double($0) / 1000) })
        }
    }
    private var currentMembers: [AccountMember] {
        let now = settings.now().timeIntervalSince1970 * 1000
        return (session?.members ?? []).filter { member in
            member.revokedAt == nil && !member.provisional && (member.expiresMs.map { Double($0) >= now } ?? true)
        }
    }
    public private(set) var home: LibraryHome?

    /// Every home the verified history names, the main one first.
    public var homes: [LibraryHome] {
        guard let session else { return [] }
        let unreachable = Set(session.homeIssues.map(\.home))
        let defaultBase = SessionWorker.base(settings.defaultHomeBase.absoluteString)
        return session.homes.filter { $0.status != .unknown }.compactMap { listed -> LibraryHome? in
            guard let first = listed.endpoints.first, let address = URL(string: first) else { return nil }
            let isDefault = SessionWorker.base(first).hasPrefix(defaultBase)
            let name = isDefault ? settings.defaultHomeLabel : (listed.label.isEmpty ? (address.host() ?? first) : listed.label)
            return LibraryHome(id: listed.id, name: name, address: address, isDefault: isDefault,
                               isMain: listed.primary, unreachable: unreachable.contains(listed.id))
        }
        .sorted { $0.isMain && !$1.isMain }
    }

    private let originalApp: DeviceApp
    private var app: DeviceApp
    public private(set) var asideLibraries: LibraryPair? {
        didSet {
            if oldValue != asideLibraries {
                if journey?.pair != asideLibraries { journey = nil }
                pendingClose = nil
                reviewedAside = nil
                confirmedRemoval = nil
                importedReview = nil
                dropAsideReaders()
            }
        }
    }
    /// The libraries read for a bring-in (the earlier one with every collection, the kept one when it is not open), kept
    /// open while their pair stands so a preview, the watch every 30 seconds and the copy each load them once, not every
    /// time. Locked by `lockAsideReaders()` when the app leaves the foreground; unlocked again on next use.
    @ObservationIgnored private var asideReaders: [String: ColophonSession] = [:]
    /// The journey's read after a launch or an adoption: runs after the library is open, never before.
    @ObservationIgnored private var journeyRefresh: Task<Void, Never>?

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
    /// background read: call it when the app enters the background (`LibraryFlowGate` does), whether or not the open
    /// library locks too.
    public func lockAsideReaders() async {
        journeyRefresh?.cancel()
        journeyRefresh = nil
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
        case finish(ReturnChoice)
    }
    @ObservationIgnored private var confirmedRemoval: RemovalReview?
    @ObservationIgnored private var reviewedAside: CombinePlan?
    private let settings: LibraryFlowSettings
    private let ceremonies: any WebAuthnCeremonies
    private var deviceOwnerID: String?
    private var created: Date?
    private struct Nudge: Codable {
        var count = 0
        var last: Date?
    }
    private var nudge = Nudge()
    private var pendingApproval: (asking: DeviceAsking, scanned: ScannedRequest, context: UUID)?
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
    private var allowsDeviceLibraryActions: Bool {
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
        self.originalApp = app
        self.app = app
        self.settings = settings
        self.ceremonies = ceremonies
    }

    /// Opens this device's library.
    public func start() async {
        guard allowsDeviceLibraryActions, !isWorking, session == nil, pendingAdoption == nil else { return }
        await OpenTiming.measure("launch") { await performLaunch(expires: testLibraryExpiry) }
        scheduleRestoredJourneyRefresh()
    }

    /// A journey restored at launch past Found reads both libraries once, whether or not a journey screen is open: an
    /// interrupted copy resumes, and approval or the safety period shows its real step instead of the restored one. It
    /// runs after the library is open, in the background, so launch never waits for it (build 71 read both libraries
    /// before the app showed anything). The journey's step shows when the read finishes.
    private func scheduleRestoredJourneyRefresh() {
        guard let pair = journey?.pair, let record = journeyRecord(pair), record.choice == .bringIn, record.broughtIn != true
        else { return }
        // A wait the last read found that has not ended: the launch shows it from the record and reads nothing more.
        // Nothing but the kept library's own history can end it early; the journey's poll (`watchJourney`) checks that.
        if !record.bringing, let due = record.waitingUntil, due > settings.now() {
            OpenTiming.note("journey.launchRead", since: .now, detail: "skipped: waiting")
            return
        }
        journeyRefresh?.cancel()
        journeyRefresh = Task { [weak self] in
            // One background activity for the whole read, so its many short locks don't each ask for one.
            let activity = LockActivity.hold("Colophon library journey")
            defer { activity.release() }
            guard !Task.isCancelled else { return }
            await OpenTiming.measure("journey.launchRead") { await self?.refreshJourney() }
        }
    }

    /// Waits for the journey's background read after a launch or an adoption, for tests and hosts that must see its step.
    public func journeyRefreshFinished() async { await journeyRefresh?.value }

    private var testLibraryExpiry: Duration? {
        #if DEBUG
        settings.testLibraryExpiry
        #else
        nil
        #endif
    }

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
    private func keptApp(_ account: String) throws -> DeviceApp {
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
              try originalApp.keychain.account()?.account == pair.kept,
              session == nil || session?.libraryID == pair.kept || session?.libraryID == pair.source
        else { throw SessionError.destinationChanged }
        return records
    }

    // The destination folder records a choice, never permission to import or remove.
    private struct ReturnChoice: Codable, Equatable {
        let member: String
        let review: String
    }

    private struct Selection: Codable {
        var returning: ReturnChoice? = nil
        let source: String
        let closedHead: String?
    }

    private func selectKept(_ pair: LibraryPair, closedHead: String? = nil) throws {
        let selected = Selection(source: pair.source, closedHead: closedHead)
        try AtomicFile.write(JSONEncoder().encode(selected), to: selectionFile(pair))
    }

    private func selectionFile(_ pair: LibraryPair) throws -> URL {
        try keptApp(pair.kept).privateContainer.appendingPathComponent("selected-for-source")
    }

    private func selection(_ pair: LibraryPair) throws -> Selection {
        let bytes = try AtomicFile.read(selectionFile(pair), maximumBytes: 512)
        let selected = try JSONDecoder().decode(Selection.self, from: bytes)
        guard selected.source == pair.source else { throw SessionError.destinationChanged }
        return selected
    }

    private func reopenKept(_ pair: LibraryPair) async throws -> Bool {
        guard let selected = try? selection(pair) else { return false }
        try await showKept(pair.kept)
        let head = try await checkAside(pair).verifiedHead
        combineState = .idle
        importedReview = nil
        if let published = selected.closedHead {
            if published != head { notice = LibraryNotice(kind: .couldNotFinish) }
            asideLibraries = nil
            return true
        }
        // Read the local copy only. A freeze can reach disk before publication.
        let returning = selected.returning != nil && selected.returning?.member == session?.memberID
        guard let source = try? await openAsideSource(pair.source, localOnly: true) else {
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
            if frozen {
                asideLibraries = nil
                pendingClose = (pair, head)
                return true
            }
        }
        try await checkAside(pair)
        importedReview = try? await session?.worker.importedReview(from: pair.source)
        combineState = importedReview == nil ? .idle : .done(successor: nil)
        let finished = journeyRecord(pair)?.broughtIn == true
        setJourney(pair, working: .kept, step: importedReview == nil && !returning && !finished ? .separate : .broughtIn)
        journey?.returnPending = returning
        return true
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

    private func openAsideSourceAnew(_ id: String, localOnly: Bool) async throws -> ColophonSession {
        let note = try originalApp.keychain.savedLibrary(id)
        let credentials = adoptedEarlier?.account == id ? adoptedEarlier?.session.worker.configuration : nil
        if credentials == nil, try !originalApp.keychain.hasMemberKey() { throw SessionError.notReady }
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
                location: originalApp.records, privateContainer: folder, keys: credentials?.keys ?? originalApp.keychain.keys,
                ownerController: NoOwnerHere(), homes: configured.map { [$0] } ?? [],
                deviceSecrets: credentials?.deviceSecrets ?? originalApp.keychain.secrets, now: settings.now)
            config.combineSourceOnly = true
            let source = ColophonSession(configuration: config, expectedAccount: id)
            source.stopSync()
            await source.restore()
            guard source.libraryID == id, source.hasUsableContent || source.combinedInto != nil else { throw SessionError.notReady }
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

    /// The earlier library's home didn't answer while it was read for a bring-in (not the kept library's home).
    struct EarlierHomeUnreachable: Error {}

    private static func syncForCombine(_ library: ColophonSession) async throws {
        if library.hasConfiguredHomes {
            let synced = await OpenTiming.measure("preview.sync") { await library.syncNow() }
            guard synced, library.homeFaults.isEmpty, library.homeIssues.isEmpty
            else { throw CombineFailure.homeRequired }
        }
        guard library.hasUsableContent || library.combinedInto != nil else { throw SessionError.notReady }
    }

    private func openAsideKept(_ id: String) async throws -> ColophonSession {
        if let session, session.libraryID == id {
            try await Self.syncForCombine(session)
            return session
        }
        if let held = await heldReader(id) {
            try await Self.syncForCombine(held)
            return held
        }
        let library = try await openAsideKeptAnew(id)
        if asideLibraries?.kept == id { asideReaders[id] = library }
        return library
    }

    private func openAsideKeptAnew(_ id: String) async throws -> ColophonSession {
        let kept = try keptApp(id)
        var owner: any AsyncKeyProvider
        if let descriptor = try kept.keychain.account()?.ownerPasskey {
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
        try await Self.syncForCombine(library)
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
                  let end = member.expiresMs, end > now, let granted = member.grant?.writable,
                  Set(requested).isSubset(of: granted) else { continue }
            let scope = importerScope(pair, namespaces: granted.sorted())
            guard try originalApp.keychain.hasCombineKey(for: scope) else { continue }
            let key = originalApp.keychain.combineKey(for: scope)
            if try await KeyCustody.keyID(of: key) == member.id { return (key, member.id) }
        }
        return nil
    }

    private func withImportReader<T>(
        _ pair: LibraryPair, source: ColophonSession, kept: ColophonSession,
        _ body: (CombinePlan, SessionWorker?, [String]) async throws -> T
    ) async throws -> T {
        let spaces = originalApp.namespaces
        let device = try await OpenTiming.measure("plan.bringIn") { try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces) }
        let requested = device.importAccessNamespaces
        guard let grant = try await OpenTiming.measure("plan.importKey", { try await importKey(pair, kept: kept, for: requested) }),
              try await kept.worker.importAccessReady(member: grant.id, spaces: requested) else {
            var review = device
            let scope = importerScope(pair, namespaces: requested.sorted())
            if !requested.isEmpty, try originalApp.keychain.hasCombineKey(for: scope) {
                let key = originalApp.keychain.combineKey(for: scope)
                review.importRequest = try await OpenTiming.measure("plan.importRequest") { try await kept.worker.importRequest(key: key, spaces: requested) }
            }
            return try await body(review, nil, spaces)
        }
        let importer = try await kept.worker.makeCombineImporter(key: grant.key, spaces: requested, account: pair.kept)
        do {
            guard try await importer.restore().phase == .ready else { throw SessionError.notReady }
            let plan = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: requested, importer: importer)
            let result = try await body(plan, importer, requested)
            await importer.closeCombineImporter()
            return result
        } catch {
            await importer.closeCombineImporter()
            throw error
        }
    }

    public func requestImportAccess(_ pair: LibraryPair) async throws {
        guard !isWorking, let plan = reviewedAside, !plan.importAccessNamespaces.isEmpty
        else { throw SessionError.notReady }
        isWorking = true
        defer { isWorking = false }
        reviewedAside = nil
        var record = journeyRecord(pair) ?? JourneyRecord(source: pair.source, kept: pair.kept, working: .earlier, choice: .bringIn)
        record.choice = .bringIn
        try saveJourney(record)
        let (source, kept) = try await openedPair(pair)
        let current = try await withImportReader(pair, source: source, kept: kept) { plan, _, _ in plan }
        // The app keeps writing to its earlier library while it waits, so counts move. Access covers collections.
        guard current.importAccessNamespaces == plan.importAccessNamespaces, current.importRequest == plan.importRequest,
              current.importRequest?.state != .ended else { throw SessionError.destinationChanged }
        // A device waiting for a separate owner can refresh, never re-sign for that owner.
        if current.importRequest?.code != nil { return }
        let spaces = plan.importAccessNamespaces
        let key = try await importKey(pair, kept: kept, for: spaces)?.key
            ?? originalApp.keychain.combineKey(for: importerScope(pair, namespaces: spaces.sorted()))
        try await checkAside(pair)
        do {
            try await kept.worker.requestImportAccess(key: key, spaces: spaces)
        } catch CombineFailure.pendingAccess {
            // The request reached the home. Only a fresh preview can confirm activation.
        }
        await kept.refresh()
    }

    public func previewCombineAside(_ pair: LibraryPair) async throws -> CombinePlan {
        do { return try await preview(pair) }
        catch {
            if journey?.pair == pair, !(error is CancellationError) { journey?.failure = journeyFailed(error) }
            throw error
        }
    }

    /// What the last full read of a pair saw of the kept library: the session it read and that session's revision.
    @ObservationIgnored private var lastJourneyRead: (pair: LibraryPair, kept: ObjectIdentifier, mark: String)?
    /// How long a wait restored at launch shows before the poll's first full read of both libraries, in seconds.
    nonisolated static let firstReadDelay: Double = 300

    /// What can move a waiting step, as one comparable mark: the kept library's records revisions, its accepted
    /// authority head (an approval, a key added, a stop recorded) and its pending changes (a permission signed and
    /// waiting). The records revision alone misses an approval made on another device.
    private static func journeyMark(_ kept: ColophonSession) async -> String? {
        guard let head = try? await kept.acceptedAuthorityHead() else { return nil }
        let pending = kept.notices.pending.map(\.digest).sorted().joined(separator: ",")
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

    private func preview(_ pair: LibraryPair) async throws -> CombinePlan {
        guard !isWorking else { throw SessionError.notReady }
        isWorking = true
        defer { isWorking = false }
        reviewedAside = nil
        let (source, kept) = try await openedPair(pair)
        let facts = await OpenTiming.measure("preview.keptFacts") { await keptFacts(kept) }
        let keptCounts = await OpenTiming.measure("preview.keptCounts") { (try? await kept.worker.operationCounts()) ?? [:] }
        let plan = try await OpenTiming.measure("preview.plan") {
            try await withImportReader(pair, source: source, kept: kept) { plan, _, _ in plan }
        }
        try await checkAside(pair)
        reviewedAside = plan
        lastKeptFacts = facts
        lastJourneyRead = await Self.journeyMark(kept).map { (pair, ObjectIdentifier(kept), $0) }
        updateJourney(pair, plan: plan)
        journey?.keptCounts = keptCounts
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
        var catalogMissing = false
        /// This device in the kept library.
        var member: String?
    }
    @ObservationIgnored private var lastKeptFacts: KeptFacts?

    private func keptFacts(_ kept: ColophonSession) async -> KeptFacts {
        var facts = KeptFacts(member: kept.memberID)
        let owner = (try? originalApp.keychain.hasOwnerKey()) == true
            ? try? await KeyCustody.keyID(of: originalApp.keychain.ownerKeys) : nil
        let keys = kept.libraryKeys.filter { $0.roles.contains(.control) && !$0.suspended && !$0.provisional }
        facts.thisDeviceIsKey = owner.map { id in keys.contains { $0.id == id && $0.hasSlot } } ?? false
        let labels = keys.filter { $0.form != .webauthn && $0.id != owner }.map(\.label)
        // A tool can give a key a generic label ("Owner"): the library's other devices then name where it is.
        let devices = kept.members.filter {
            $0.kind == .device && $0.id != kept.memberID && $0.revokedAt == nil && !$0.provisional && $0.grant?.import != true
        }.map(\.label)
        facts.keyDevices = labels.map(Self.deviceName).contains("the computer that made your library") && !devices.isEmpty
            ? devices : labels.map(Self.deviceName)
        facts.hasPasskey = keys.contains { $0.form == .webauthn }
        facts.passkeyIsKey = keys.contains { $0.form == .webauthn && $0.key.rp == settings.relyingParty }
        // A lookup that failed says nothing about the catalog: only a read that succeeded can call it missing.
        if let declared = try? await kept.worker.declaredNamespaces() {
            facts.catalogMissing = !LibraryCatalog.defaultNamespaces.allSatisfy { declared.contains($0.namespace) }
        }
        return facts
    }

    /// A key's label names its device for a person, unless it is a generic label a tool gave it ("Owner").
    nonisolated static func deviceName(_ label: String) -> String {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let generic = ["", "owner", "device", "key", "library key", "colophon"]
        return generic.contains(trimmed.lowercased()) ? "the computer that made your library" : trimmed
    }

    /// The step a fresh preview and this app's recorded choice put the person on. The kept library's history decides
    /// what was allowed; the record only says what the person chose here.
    private func updateJourney(_ pair: LibraryPair, plan: CombinePlan) {
        let record = journeyRecord(pair)
        let working: LibrarySide = session?.libraryID == pair.kept ? .kept : .earlier
        let step = Self.step(plan: plan, choice: record?.choice, bringing: record?.bringing == true,
                             facts: lastKeptFacts ?? KeptFacts(), now: settings.now(), current: journey?.step)
        setJourney(pair, working: working, step: step)
        journey?.plan = plan
        journey?.earlierCounts = plan.countsByCollection
        journey?.failure = nil
        if var saved = record {
            let wait: LibraryWait? = if case .waiting(let wait) = step { wait } else { nil }
            if saved.waitingUntil != wait?.due || saved.waitingOn != wait?.finishOn {
                saved.waitingUntil = wait?.due
                saved.waitingOn = wait?.finishOn
                try? saveJourney(saved)
            }
        }
    }

    nonisolated static func step(plan: CombinePlan, choice: JourneyRecord.Choice?, bringing: Bool, facts: KeptFacts,
                                 now: Date, current: LibraryJourney.Step?) -> LibraryJourney.Step {
        if case .broughtIn = current { return .broughtIn }
        if bringing { return .bringing }
        // Everything the earlier library holds is already in the kept one: the bring-in is done, whatever became of
        // the permission it used (it ends after the copy). A record from a build before `broughtIn` lands here too.
        if choice == .bringIn, plan.alreadyImported > 0, plan.everythingIn { return .broughtIn }
        func approval(_ request: CombinePlan.ImportRequest?, expired: Bool = false) -> LibraryJourney.Step {
            let route: LibraryApproval.Route = facts.thisDeviceIsKey ? .thisDevice
                : facts.passkeyIsKey ? .passkey : .anotherDevice(names: facts.keyDevices)
            return .approval(LibraryApproval(route: route, request: request?.code.flatMap { approvalCode($0, member: facts.member) },
                                             catalogMissing: facts.catalogMissing, expired: expired,
                                             finishing: request?.state == .finishing))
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
        case SessionError.destinationChanged, SessionError.staleRevision: .changed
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
            // This device is a key of the kept library: once the safety period ends it finishes the permission itself.
            // Also when it became a key mid-approval: its earlier request, made for a key elsewhere, then reads as one
            // this device has yet to allow (no `importRequest`), and it allows it now. A passkey asks for Face ID, so
            // only a request it already started continues by itself; otherwise the screen's button asks.
            if case .approval(let approval) = journey?.step, approval.route == .thisDevice || approval.route == .passkey,
               approval.request == nil, journeyRecord(pair)?.choice == .bringIn, !plan.importAccessNamespaces.isEmpty,
               plan.importRequest.map({ $0.state != .ended }) ?? (approval.route == .thisDevice) {
                try await requestImportAccess(pair)
                plan = try await previewCombineAside(pair)
            }
            if case .bringing = journey?.step {
                if plan.canBringIn || journeyRecord(pair)?.canFinish(plan) == true {
                    await combineAside(pair)
                } else {
                    journey?.failure = .couldNotFinish
                }
            }
        } catch is CancellationError {
        } catch {
            journey?.failure = journeyFailed(error)
        }
    }

    /// Checks again every `interval` while the journey waits for approval elsewhere, for the safety period, or for a
    /// bring-in to finish, until it moves on or the caller's task ends (a screen calls it from `.task`).
    public func watchJourney(every interval: Duration = .seconds(30)) async {
        // A wait restored at launch from the record (nothing read yet in this process): the first full read waits a
        // while, or until the wait ends, so it never lands on the app's first moments. The polls after it are cheap.
        if case .waiting(let wait) = journey?.step, lastJourneyRead == nil {
            let left = max(0, wait.due.timeIntervalSince(settings.now()))
            do { try await Task.sleep(for: .seconds(min(left, Self.firstReadDelay))) } catch { return }
        }
        var pause = interval
        while !Task.isCancelled {
            let before = journey?.step
            switch before {
            case .approval, .waiting, .bringing: break
            default: return
            }
            await refreshJourney()
            // Approval waits on another device, and each check reads both libraries in full (the cheap check can't see
            // an approval made elsewhere). While it stays the same, check half as often each time, down to a quarter of
            // the caller's pace (every 2 minutes for the gate's 30 s); any change, and every other step, keeps its pace.
            if case .approval = before, journey?.step == before, journey?.failure == nil {
                pause = min(pause * 2, interval * 4)
            } else {
                pause = interval
            }
            do { try await Task.sleep(for: pause) } catch { return }
        }
    }

    /// Bring Them In, from the review: brings the records in when the kept library allows it, or asks it for access
    /// first. A failure lands on `journey.failure`, never on a screen that waits forever.
    public func bringIn(_ pair: LibraryPair) async {
        guard !isWorking, var plan = reviewedAside, asideLibraries == pair else {
            journey?.failure = .changed
            return
        }
        if lastKeptFacts?.thisDeviceIsKey == true, lastKeptFacts?.catalogMissing == true {
            // Part of what the person just confirmed: a key of the kept library adds the catalog collections every
            // app expects, as one change, then reads the plan again. The same records must still be the ones coming.
            do {
                try await openAsideKept(pair.kept).ensureCatalog()
                let fresh = try await previewCombineAside(pair)
                guard fresh.countsByCollection == plan.countsByCollection else {
                    journey?.failure = .changed
                    return
                }
                plan = fresh
            } catch {
                journey?.failure = journeyFailed(error)
                return
            }
        }
        if plan.canBringIn {
            await combineAside(pair)
            if case .failed = combineState { journey?.failure = .couldNotFinish }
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
            journey?.failure = journeyFailed(error)
            notice = failed(error)
        }
    }

    /// Stop on this device, during the wait: the records will not come in by themselves, and the app stays on its own
    /// library. Only this app's record changes. The kept library's access for this device is a separate thing: it is
    /// signed into that library's history, ends at its expiry, and only a key of that library removes it sooner.
    public func stopBringingInHere() async {
        guard !isWorking, let pair = journey?.pair, var record = journeyRecord(pair), record.choice == .bringIn,
              !record.bringing else { return }
        record.choice = .notNow
        do {
            try saveJourney(record)
            setJourney(pair, working: record.working, step: .notNow)
        } catch { notice = LibraryNotice(kind: .couldNotFinish) }
    }

    /// The one-line request for this device to become a key of the kept library, inside the approval step
    /// (`colophon keys add <line>` on the device that holds the key). Nil once it is one.
    public func keptKeyRequest(named name: String) async -> String? {
        guard allowsDeviceLibraryActions, let pair = journey?.pair, lastKeptFacts?.thisDeviceIsKey != true else { return nil }
        return await keyRequestLine(account: pair.kept, named: name)
    }

    public func combineAside(_ pair: LibraryPair) async {
        guard !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        combineState = .running(progress: nil)
        do {
            guard let plan = reviewedAside, asideLibraries == pair else { throw SessionError.destinationChanged }
            reviewedAside = nil
            let (source, kept) = try await openedPair(pair)
            var record = journeyRecord(pair)
                ?? JourneyRecord(source: pair.source, kept: pair.kept, working: .earlier, choice: .bringIn)
            try await withImportReader(pair, source: source, kept: kept) { current, importer, spaces in
                guard current == plan, plan.canBringIn || record.canFinish(plan) else {
                    throw SessionError.destinationChanged
                }
                try await checkAside(pair)
                // Record the confirmed bring-in before the first write: an interrupted copy resumes on launch,
                // on the library the app was using.
                record.choice = .bringIn
                record.bringing = true
                try saveJourney(record)
                setJourney(pair, working: record.working, step: .bringing)
                confirmedRemoval = nil
                if plan.canBringIn {
                    try await LibraryCombine.bringIn(from: source, into: kept, spaces: spaces,
                                                     reviewed: plan, importer: importer)
                }
                // Catch-up right before the switch: the app stops writing to its earlier library, and whatever it
                // wrote during the copy comes in too. Copying is by operation, so only new ones are added.
                let earlier = session?.libraryID == pair.source ? session : nil
                await earlier?.lock()
                do {
                    await source.refresh()
                    let rest = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces, importer: importer)
                    if rest.canBringIn {
                        try await LibraryCombine.bringIn(from: source, into: kept, spaces: spaces, reviewed: rest, importer: importer)
                    }
                    // Explicit completion: everything the earlier library holds in these collections is in the kept
                    // one. Anything still blocked keeps the app on its earlier library, writable.
                    let final = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: spaces, importer: importer)
                    guard record.canFinish(final) else { throw JourneyIncomplete() }
                } catch {
                    await earlier?.unlock()
                    throw error
                }
            }
            try await switchToKept(pair, kept: kept)
            combineState = .done(successor: nil)
        } catch {
            combineState = .failed(message: CombineFailure.message(for: error))
            journey?.failure = journeyFailed(error)
        }
    }

    public func closeAside(_ pair: LibraryPair) async throws {
        guard journey?.returnPending != true else { throw SessionError.destinationChanged }
        guard !isWorking else { throw SessionError.notReady }
        isWorking = true
        defer { isWorking = false }
        guard let reviewed = reviewedAside, reviewed.canCloseSource else { throw CloseAsideFailure.notAllowed }
        reviewedAside = nil
        let (source, kept) = try await openedPair(pair)
        let current = try await LibraryCombine.bringInPlan(from: source, into: kept, spaces: originalApp.namespaces)
        guard current.canCloseSource, current.review == reviewed.review else { throw SessionError.destinationChanged }
        var keys: [any AsyncKeyProvider] = [originalApp.keychain.keys]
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
            // A close writes the earlier library even when it fails (a signed freeze can stay on disk): a reader held
            // from before doesn't see that, so the next read opens anew. If the freeze survived, offer only its retry.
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
        try selectKept(pair, closedHead: head)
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
            guard let choice = try selection(pair).returning, choice.member == kept.memberID
            else { throw SessionError.destinationChanged }
            confirmedRemoval = .finish(choice)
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
        let file = try selectionFile(pair)
        let choice: ReturnChoice
        switch action {
        case .remove(let review):
            guard importedLibraries == pair, let member = kept.memberID else { throw SessionError.destinationChanged }
            choice = ReturnChoice(member: member, review: review)
            let original = try AtomicFile.read(file, maximumBytes: 512)
            var selected = try JSONDecoder().decode(Selection.self, from: original)
            guard selected.source == pair.source, selected.closedHead == nil else { throw SessionError.destinationChanged }
            selected.returning = choice
            let bytes = try JSONEncoder().encode(selected)
            defer { journey?.returnPending = (try? selection(pair).returning) == choice }
            try await kept.worker.takeBack(pair.source, reviewed: review) {
                guard try AtomicFile.read(file, maximumBytes: 512) == original else { throw SessionError.destinationChanged }
                try AtomicFile.write(bytes, to: file)
            }
            await kept.refresh()
        case .finish(let saved):
            // A saved choice can only finish a return. Never retract anything on this path.
            choice = saved
        }
        guard kept === session, kept.hasUsableContent, !kept.phase.isStopped,
              kept.memberID == choice.member, try selection(pair).returning == choice,
              try await kept.worker.importedReview(from: pair.source) == nil else { throw SessionError.destinationChanged }
        try await checkAside(pair)
        importedReview = nil
        combineState = .idle
        do {
            try await openEarlier(pair, returning: choice)
            setJourney(pair, working: .earlier, step: .notNow)
            journey?.returnPending = false
            journey?.failure = nil
        } catch {
            journey?.failure = .earlierUnreadable
            throw error
        }
    }

    // MARK: The journey's working library

    /// What this app chose on this device for a pair of libraries, in the app's own container: another app on the
    /// device makes its own choice. Which library is open follows it on every launch; what the kept library allowed
    /// comes from that library's history, never from here.
    struct JourneyRecord: Codable, Equatable {
        enum Choice: String, Codable { case notNow, separate, bringIn }
        let source: String
        let kept: String
        var working: LibrarySide
        var choice: Choice
        /// The person confirmed Bring In and copying started: a launch resumes it.
        var bringing = false
        /// The copy finished and the app switched to the kept library. Nothing after it asks for approval again, even
        /// when a later launch can't reach a home. Optional so a record an earlier build wrote still reads.
        var broughtIn: Bool?
        /// The safety period the last full read found, and who finishes after it: a launch shows the wait at once and
        /// reads both libraries only once it may have ended (or the poll finds the kept library moved). Optional so a
        /// record an earlier build wrote still reads.
        var waitingUntil: Date?
        var waitingOn: [String]?

        /// A stop after the last write can leave no work for the first pass. Only resume a confirmed
        /// copy with evidence of imported records. Recheck under the earlier library's lock before switching.
        func canFinish(_ plan: CombinePlan) -> Bool {
            choice == .bringIn && bringing && plan.alreadyImported > 0 && plan.everythingIn
        }

        var pair: LibraryPair { LibraryPair(source: source, kept: kept) }
    }

    /// The catch-up found records it could not bring in: the switch waits.
    struct JourneyIncomplete: Error {}

    private var journeyFile: URL { originalApp.privateContainer.appendingPathComponent("library-journey.json") }

    func journeyRecord(_ pair: LibraryPair) -> JourneyRecord? {
        guard let bytes = try? AtomicFile.read(journeyFile, maximumBytes: 4096),
              let record = try? JSONDecoder().decode(JourneyRecord.self, from: bytes), record.pair == pair else { return nil }
        return record
    }

    private func saveJourney(_ record: JourneyRecord) throws {
        try AtomicFile.write(JSONEncoder().encode(record), to: journeyFile)
    }

    private func names(_ pair: LibraryPair) -> (earlier: String, kept: String) {
        (LibraryJourneyWords.fallbackName(app: settings.appName, made: LibraryRecords.creationDate(in: originalApp.records)),
         "Your library")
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
        let keychain = originalApp.keychain
        started.earlierHome = (try? keychain.savedLibrary(pair.source))?.home?.host()
        started.keptHome = (try? keychain.savedLibrary(pair.kept))?.home?.host()
        journey = started
    }

    /// Opens the app's earlier library, read-write, as the library the app works on. The device keeps the kept library
    /// selected for its other apps; this app opens the kept library only to preview, ask for access and copy. It opens
    /// with the key that holds it: the app's own session from `adopt` when there is one (never a second session on
    /// the same records), otherwise the device's key.
    private func openEarlier(_ pair: LibraryPair, returning: ReturnChoice? = nil) async throws {
        if session?.libraryID == pair.source { return }
        let keychain = originalApp.keychain
        guard try keychain.account()?.account == pair.kept else { throw SessionError.destinationChanged }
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
            let member = try await KeyCustody.keyID(of: keychain.keys)
            func open(_ address: URL?) async throws -> ColophonSession {
                let configured = address.map {
                    HomeConfiguration(endpoint: $0, label: note?.homeLabel ?? ($0.host() ?? ""), transport: originalApp.homeTransport)
                }
                let opened = ColophonSession(configuration: originalApp.configuration(home: configured, owner: owner),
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
        if let returning {
            // Selection takes precedence on launch. Clear it last, after the earlier library is usable.
            do {
                try await checkAside(pair)
                guard candidate.hasUsableContent, !candidate.phase.isStopped, candidate.combinedInto == nil,
                      session?.libraryID == pair.kept, session?.memberID == returning.member,
                      try selection(pair).returning == returning
                else { throw SessionError.destinationChanged }
                try saveJourney(JourneyRecord(source: pair.source, kept: pair.kept, working: .earlier, choice: .notNow))
                try FileManager.default.removeItem(at: selectionFile(pair))
            } catch {
                if candidate !== adoptedEarlier?.session { candidate.stopSync() }
                throw error
            }
        }
        if let previous = session, previous !== candidate {
            previous.stopSync()
            await previous.lock()
        }
        app = originalApp
        deviceOwnerID = ownerID
        home = address.map { LibraryHome(name: note?.homeLabel ?? pendingAdoption?.homeLabel ?? ($0.host() ?? ""), address: $0, isDefault: false) }
        loadNudge(for: pair.source)
        session = candidate
        // The earlier library is now the one the app works on: it syncs like any open library. A session handed over by
        // the app, or one an earlier step paused, would otherwise stay paused and show Not Syncing.
        candidate.startSync()
        state = .open(.returning)
    }

    private static func checkEarlier(_ candidate: ColophonSession, _ pair: LibraryPair, member: String) throws {
        guard candidate.libraryID == pair.source, candidate.memberID == member, candidate.hasUsableContent else {
            trace("earlier library did not open: right library \(candidate.libraryID == pair.source), key matches \(candidate.memberID == member), usable \(candidate.hasUsableContent)")
            throw SessionError.notReady
        }
    }

    /// The switch at the end of a bring-in: from now on the app opens the kept library on this device, and its earlier
    /// library is not opened here again. If the kept library can't open yet, the app stays on its earlier library and
    /// the next refresh tries the switch again.
    private func switchToKept(_ pair: LibraryPair, kept: ColophonSession) async throws {
        // The records reach the home before this device stops using the earlier library and before the import's
        // access narrows: a switch never leaves them only in this device's copy.
        var selected = false
        do {
            if kept.homesConfigured, await !kept.syncNow() { throw SessionError.syncRequired }
            try await checkAside(pair)
            try selectKept(pair)
            selected = true
            guard try await reopenKept(pair) else { throw SessionError.destinationChanged }
        } catch {
            if selected { try? FileManager.default.removeItem(at: selectionFile(pair)) }
            if let earlier = session, earlier.libraryID == pair.source { await earlier.unlock() }
            throw error
        }
        if var record = journeyRecord(pair) {
            record.working = .kept
            record.bringing = false
            record.broughtIn = true
            try saveJourney(record)
        }
        setJourney(pair, working: .kept, step: .broughtIn)
    }

    /// Opens the library a journey record names as the one this app works on, and restores the journey's step.
    private func resume(_ record: JourneyRecord) async throws {
        let pair = record.pair
        switch record.working {
        case .earlier: try await openEarlier(pair)
        case .kept: try await showKept(pair.kept)
        }
        asideLibraries = pair
        setJourney(pair, working: record.working, step: Self.restoredStep(record))
    }

    /// The device's records belong to `pair.source` while its key note names `pair.kept`, from a launch or from `adopt`.
    /// The one place that decides what opens: the kept library the person chose, the journey they began, or the
    /// journey's Found screen. `.otherLibrary` always carries that Found journey.
    private func arrive(at pair: LibraryPair, records: LibraryRecords) async throws {
        asideLibraries = pair
        if try await reopenKept(pair) { return }
        if try await resumeJourney(pair) { return }
        setJourney(pair, working: .earlier, step: .found)
        state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
    }

    /// The device's records belong to `pair.source` while its key note names `pair.kept`. A journey the person already
    /// began for this pair decides which library opens: never the gate again (Taupe 70 showed the journey over the app on
    /// every launch). Returns false when there is no journey, so the gate asks.
    private func resumeJourney(_ pair: LibraryPair) async throws -> Bool {
        guard let record = journeyRecord(pair) else { return false }
        do { try await resume(record) }
        catch where record.working == .earlier {
            // The earlier library can't open here any more: the kept one still can, and the journey says why.
            recordFailure(error)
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
    nonisolated static func restoredStep(_ record: JourneyRecord) -> LibraryJourney.Step {
        switch record.choice {
        case .notNow: .notNow
        case .separate: .separate
        case .bringIn:
            if record.broughtIn == true { .broughtIn }
            else if record.bringing { .bringing }
            else if let due = record.waitingUntil { .waiting(LibraryWait(due: due, finishOn: record.waitingOn ?? [])) }
            else { .found }
        }
    }

    /// Not Now (state 3) or Keep Them Separate (state 4): the app opens `side` on this device and the question is not
    /// asked again on launch. Nothing is written to either library.
    private func choose(_ choice: JourneyRecord.Choice, working side: LibrarySide) async {
        guard !isWorking, let pair = asideLibraries else { return }
        if case .otherLibrary = state {} else if journey?.pair != pair { return }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            try await checkAside(pair)
            var record = journeyRecord(pair) ?? JourneyRecord(source: pair.source, kept: pair.kept, working: side, choice: choice)
            guard !record.bringing else { throw SessionError.destinationChanged }
            record.working = side
            record.choice = choice
            // The choice is kept only once its library is open: a failed open leaves the device as it was.
            try await resume(record)
            try saveJourney(record)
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
            guard try app.keychain.account()?.account == id else { throw SessionError.destinationChanged }
            try await launch(tryQuietPasskey: false, expires: nil, selectedLibrary: id)
            guard session?.libraryID == id else { throw SessionError.destinationChanged }
        } catch { app = previous; throw error }
        // The library the app worked on until now stops here: one working library per app per device.
        if let earlier, earlier !== session {
            earlier.stopSync()
            await earlier.lock()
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
        guard let target = Self.parseAddress(address) ?? member.namedPlace(address) else {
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
        self.home = LibraryHome(name: home.label, address: home.endpoint, isDefault: false)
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
        defer { isWorking = false }
        do {
            let note = try app.keychain.account()
            if let note, note.account != existing.account {
                // The device belongs to another library, which its other apps use. An app adopts on every launch until
                // the journey settles, so this runs mid-journey too.
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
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
            guard let note = try app.keychain.account(), note.account == existing.account, note.home == existing.home,
                  candidate.libraryID == note.account, candidate.memberID == note.memberID, candidate.hasUsableContent,
                  ColophonDevice.hasControl(ownerID, in: candidate),
                  let oldMember = candidate.members.first(where: { $0.id == existing.oldMemberID && $0.kind == .app })
            else { throw SessionError.notReady }
            if oldMember.revokedAt == nil {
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
                          let current = try app.keychain.account(),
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
                let expected = settings.defaultHomeBase.appendingPathComponent(existing.account)
                home = LibraryHome(name: existing.homeLabel, address: address,
                                   isDefault: normalizedAddress(address) == normalizedAddress(expected))
            }
            loadNudge(for: existing.account)
            session = candidate
            state = .open(.returning)
            if isOffline || candidate.settledSyncState == .unauthorized { notice = LibraryNotice(kind: .notSyncing) }
            keepSession = true
        } catch {
            if pendingAdoption == nil || state == .starting { state = .unreachable }
            notice = failed(error)
        }
    }

    public func acknowledgeArrival() {
        if case .open = state { state = .open(.returning) }
    }

    public func dismissNotice() { notice = nil }

    /// Found records this device can't open (`.foundRecords`): moves them aside and opens the device's library.
    /// Another library's records (`.otherLibrary`) are never set aside from here: the journey decides for them, and
    /// Keep Them Separate only chooses the library this app uses.
    public func setAsideAndContinue() async {
        guard allowsDeviceLibraryActions, !isWorking, case .foundRecords = state else { return }
        await performLaunch(settingAside: true)
    }

    private func performLaunch(settingAside: Bool = false, quietPasskey: Bool = true, expires: Duration? = nil) async {
        let previous = state
        isWorking = true
        notice = nil
        defer { isWorking = false }
        await removalLock?.value
        removalLock = nil
        do {
            if settingAside {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now())
            }
            state = .starting
            try await launch(tryQuietPasskey: quietPasskey && !settingAside && expires == nil, expires: expires)
        } catch {
            if Self.notice(for: error) == .passkeyCancelled { state = previous }
            else { state = settingAside && state != .starting ? previous : .unreachable }
            notice = failed(error)
        }
    }

    private func launch(tryQuietPasskey: Bool, expires: Duration?, selectedLibrary: String? = nil) async throws {
        let records = try await LibraryRecords.inspect(app.records, now: settings.now())
        let hasKey = try app.keychain.hasMemberKey()
        let note = try hasKey ? app.keychain.account() : nil
        let memberID: String? = if note != nil { try await KeyCustody.keyID(of: app.keychain.keys) } else { nil }
        let hasCurrentKey = note != nil && memberID != nil && (note?.memberID == nil || note?.memberID == memberID)

        if let selectedLibrary {
            guard hasCurrentKey, note?.account == selectedLibrary, records.account == nil || records.account == selectedLibrary
            else { throw SessionError.destinationChanged }
        }

        if records.hasRecords {
            if hasCurrentKey, let note, let account = records.account, account != note.account {
                let pair = LibraryPair(source: account, kept: note.account)
                if note.joiningKeptFrom == account {
                    asideLibraries = pair
                    app = try keptApp(note.account)
                    try await launch(tryQuietPasskey: false, expires: nil, selectedLibrary: note.account)
                    return
                }
                try await arrive(at: pair, records: records)
                return
            }
            guard hasCurrentKey, let note, records.account == note.account else {
                logFoundRecords(records, hasKey: hasKey, note: note, memberID: memberID)
                await foundRecords(records)
                return
            }
        }

        guard hasCurrentKey, let note else {
            // A stale note with no identity is neither admission nor a reason to lose local records.
            if !hasKey || note != nil { try app.keychain.discardStaleAccount(note) }
            // The quiet check only saves a step. A passkey that can't open a library still lets the app make its own,
            // and says why the passkey didn't work.
            var refused: LibraryNotice.Kind?
            if tryQuietPasskey {
                do { if try await openWithPasskey(immediatelyAvailable: true) { return } }
                catch let refusal as PasskeySignInRefusal {
                    Self.log.notice("quiet passkey refused: \(String(describing: refusal), privacy: .public)")
                    refused = Self.notice(for: refusal)
                }
            }
            let home = expires == nil ? nil : provisionedHome()
            let created = try await ColophonDevice.create(app, home: home, owner: app.keychain.ownerKeys, expires: expires)
            try await openCreated(created)
            if let refused { notice = LibraryNotice(kind: refused) }
            return
        }

        let hasOwner = try app.keychain.hasOwnerKey()
        deviceOwnerID = hasOwner ? try await KeyCustody.keyID(of: app.keychain.ownerKeys) : nil
        let owner: any AsyncKeyProvider
        if let descriptor = note.ownerPasskey {
            owner = PasskeyProvider(descriptor: try KeyDescriptor(stored: descriptor), ceremonies: ceremonies)
        } else {
            owner = hasOwner ? app.keychain.ownerKeys : NoOwnerHere()
        }
        switch try await ColophonDevice.open(app, owner: owner) {
        case .noAccount:
            throw SessionError.destinationChanged
        case .waiting(let request):
            if records.hasRecords { await foundRecords(records) }
            else { state = .waiting(Self.waiting(for: request, keptLabel: note.joiningKeptLabel)) }
        case .opened(let candidate):
            var keepSession = false
            defer { if !keepSession { candidate.stopSync() } }
            // Opening never waits on the home: a home that takes the connection and never answers held launch on
            // the skeleton for 40 s and more. A short pass still lands what the home has before the first screen;
            // past it the app opens from this device's copy, and the pass goes on behind it.
            var syncing: Task<Bool, Never>?
            if note.home != nil { syncing = await Self.syncBriefly(candidate, within: Self.launchSyncAllowance) }
            if candidate.combinedInto != nil, candidate.libraryID == note.account, !candidate.hasUsableContent {
                session = candidate
                state = .open(.returning)
                keepSession = true
                return
            }
            if let memberID, candidate.members.contains(where: { $0.id == memberID && $0.revokedAt != nil }) {
                let removed = RemovedDevice(since: nil, canStillRead: candidate.hasUsableContent)
                await candidate.lock()
                try showRemoval(removed, account: note.account, member: memberID)
                return
            }
            guard candidate.memberID == memberID, candidate.libraryID == note.account, candidate.hasUsableContent else {
                if candidate.phase == .waitingForApproval, records.hasRecords {
                    await foundRecords(records)
                    return
                }
                throw SessionError.notReady
            }
            if let address = note.home {
                let expected = settings.defaultHomeBase.appendingPathComponent(note.account)
                let isDefault = normalizedAddress(address) == normalizedAddress(expected)
                home = LibraryHome(name: note.homeLabel, address: address, isDefault: isDefault)
            }
            if selectedLibrary != nil {
                // The kept library's own copy on this device must answer reads before the app is handed it, or the
                // app's first read fails ("Couldn't open your library").
                let declared = try await candidate.worker.declaredNamespaces()
                for space in app.namespaces where declared.contains(space) { _ = try await candidate.view(namespace: space) }
            }
            let previousApps = try registerApp(in: note.account)
            let firstOpenHere = !records.hasRecords && !previousApps.contains(settings.appName)
            // Name only the apps that registered with this library on this device: a sibling that is not installed (or
            // never opened it here) is not "already using" it.
            let knownApps = previousApps.filter { $0 != settings.appName }
            let arrival: LibraryArrival = firstOpenHere && !knownApps.isEmpty
                ? .sharedWithOtherApps(otherApps: knownApps, protection: protection(for: candidate.libraryKeys))
                : .returning
            if firstOpenHere { await acceptHistory(candidate) }
            loadNudge(for: note.account)
            session = candidate
            state = .open(arrival)
            // A completed exchange can still include a rejected upload from the previous launch.
            let refused = candidate.homeFaults.contains { $0.fault.kind == .status || $0.fault.kind == .refused }
            if refused || isOffline || candidate.settledSyncState == .unauthorized {
                notice = LibraryNotice(kind: .notSyncing)
            }
            keepSession = true
            if note.ownerPasskey == nil, hasOwner { declareCatalog(in: candidate) }
            if let syncing { finishLaunchSync(syncing, for: candidate, member: memberID) }
        }
    }

    /// How long launch waits for the home before it opens from this device's copy.
    nonisolated static let launchSyncAllowance: Duration = .seconds(2)

    /// Runs one sync pass and waits for it at most `limit`. Nil when the pass finished in time; otherwise the pass,
    /// still running, for the caller to finish behind the open library.
    private static func syncBriefly(_ session: ColophonSession, within limit: Duration) async -> Task<Bool, Never>? {
        let pass = Task { await session.syncNow() }
        let (finished, signal) = AsyncStream.makeStream(of: Bool.self)
        Task { _ = await pass.value; signal.yield(true); signal.finish() }
        let timer = Task { try? await Task.sleep(for: limit); signal.yield(false); signal.finish() }
        var first = finished.makeAsyncIterator()
        let inTime = await first.next() ?? false
        timer.cancel()
        if inTime { return nil }
        return pass
    }

    /// The launch pass that outlasted its allowance: when it ends, what launch would have checked after it is checked
    /// now. A device removed from the library shows its removal; Not syncing stays only when the pass failed.
    private func finishLaunchSync(_ pass: Task<Bool, Never>, for candidate: ColophonSession, member: String?) {
        // Until the home answers, the library is not syncing, and says so quietly over the content.
        if notice == nil { notice = LibraryNotice(kind: .notSyncing) }
        Task { [weak self] in
            let synced = await pass.value
            guard let self, self.session === candidate else { return }
            if let member, candidate.members.contains(where: { $0.id == member && $0.revokedAt != nil }) {
                self.memberWasRemoved()
                return
            }
            let refused = candidate.homeFaults.contains { $0.fault.kind == .status || $0.fault.kind == .refused }
            if !synced || refused || self.isOffline || candidate.settledSyncState == .unauthorized {
                if self.notice == nil { self.notice = LibraryNotice(kind: .notSyncing) }
            } else if self.notice?.kind == .notSyncing {
                self.notice = nil
            }
        }
    }

    /// An app that opens a library for the first time takes its history as it stands: the key changes made before
    /// this moment are not news to it. Changes after it still raise their notice.
    private func acceptHistory(_ session: ColophonSession) async {
        for activation in session.notices.unseenActivations { await session.acknowledgeActivation(seq: activation.seq) }
    }

    private func normalizedAddress(_ url: URL) -> String {
        var address = url.absoluteString
        while address.hasSuffix("/") { address.removeLast() }
        return address
    }

    private func openCreated(_ candidate: ColophonSession) async throws {
        do {
            guard let account = candidate.libraryID else { throw SessionError.notReady }
            deviceOwnerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
            _ = try registerApp(in: account)
            loadNudge(for: account)
            session = candidate
            state = .open(.created)
            declareCatalog(in: candidate)
        } catch {
            candidate.stopSync()
            throw error
        }
    }

    /// Declares the shared catalog (`LibraryCatalog`) once this device holds the library's own key as a device key: the
    /// first LUFF app to open a library that lacks it adds it, so one app's data can point at another's. In the
    /// background; a failure is logged and tried again on the next open.
    private func declareCatalog(in session: ColophonSession) {
        Task { [weak session] in
            guard let session else { return }
            do { try await session.ensureCatalog() }
            catch { Self.log.notice("catalog not declared: \(Self.kind(of: error), privacy: .public)") }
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
        var hasPasskey = false
        if records.account != nil, !records.localOnly {
            let credentials = await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now())
            hasPasskey = !credentials.isEmpty
        }
        state = .foundRecords(FoundLibrary(canUsePasskey: hasPasskey, unsentItems: records.unsentItems,
                                           unsentItemsKnown: records.unsentItemsKnown))
    }

    private static func notice(for error: any Error) -> LibraryNotice.Kind {
        switch error {
        case LibraryExpiryFailure.home:
            return .expiryHomeRequired
        case LibraryExpiryFailure.duration:
            return .expiryDurationInvalid
        case KeyProviderError.cancelled, is CancellationError:
            return .passkeyCancelled
        case KeyProviderError.credentialMissing, KeyProviderError.unsupportedHere:
            return .passkeyNotHere
        case PasskeySignInRefusal.notALibraryPasskey:
            return .passkeyNotForLibrary
        case PasskeySignInRefusal.anotherLibrary:
            return .passkeyForAnotherLibrary
        case SessionError.syncRequired, SessionError.publicationUncertain, HomeTransportError.offline, JoinError.rejected(code: "unavailable", detail: _):
            return .notSyncing
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _):
            return .homeBusy(retryAt: nil)
        default:
            return .couldNotFinish
        }
    }

    private func protection(for controllers: [Controller]) -> LibraryProtection {
        let recovery = controllers.filter { $0.form == .webauthn && $0.hasSlot && $0.roles.contains(.recover)
            && !$0.provisional && !$0.suspended }
        if recovery.contains(where: { $0.key.rp == settings.relyingParty }) { return .passkey }
        return recovery.isEmpty || controllers.contains {
            $0.form != .webauthn && $0.roles.contains(.control) && !$0.suspended && !$0.provisional
        } ? .thisDeviceOnly : .securityKeysOnly
    }

    private func nudgeFile(for account: String) -> URL {
        app.privateContainer.appendingPathComponent("Passkey nudges").appendingPathComponent(account + ".json")
    }

    private func loadNudge(for account: String) {
        created = LibraryRecords.creationDate(in: app.records)
        let data = try? AtomicFile.read(nudgeFile(for: account), maximumBytes: 1024)
        nudge = data.flatMap { try? JSONDecoder().decode(Nudge.self, from: $0) } ?? Nudge()
    }

    public func passkeyNudgeShown() {
        guard passkeyNudgeDue, let account = session?.libraryID else { return }
        let shown = Nudge(count: nudge.count + 1, last: settings.now())
        do {
            try AtomicFile.write(JSONEncoder().encode(shown), to: nudgeFile(for: account))
            nudge = shown
        } catch { notice = LibraryNotice(kind: .couldNotFinish) }
    }
    public func addPasskey() async {
        await manage { session in
            guard let account = session.libraryID else { throw SessionError.notReady }
            guard canChangeKeys else {
                notice = LibraryNotice(kind: .ownerChangesKeys)
                return
            }
            // A library kept at a home other than the app's default (made with the colophon CLI, say): the passkey is
            // added as a key there, and no home is asked for.
            if home?.isDefault == false {
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(), to: session)
                return
            }
            let address = settings.defaultHomeBase.appendingPathComponent(account)
            guard let request = settings.homeRequest else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            let context = session.context
            let endpoint = HomeConfiguration(endpoint: address)
            guard endpoint.isAllowed else { throw SessionError.insecureHome }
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

            let label = passkeyName()
            if home != nil {
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: label, to: session, homes: [configuration])
                return
            }
            let descriptor = try await registerKey(.passkey, relyingParty: settings.relyingParty, account: account, name: label)
            let key = PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
            Self.trace("registered: same context \(session.context == context) usable \(session.hasUsableContent) phase \(session.phase)")
            guard session.context == context, session.hasUsableContent,
                  let note = try app.keychain.account(), note.account == account, note.home == nil
            else { throw SessionError.destinationChanged }
            let outcome = try await session.appointHomes([configuration], adding: (key, label, Self.ownerRoles))
            Self.trace("appointed: \(outcome) phase \(session.phase) usable \(session.hasUsableContent) keys \(session.libraryKeys.count)")
            guard outcome == .done else { throw SessionError.notReady }

            let synced = await session.syncNow()
            Self.trace("synced \(synced): phase \(session.phase) usable \(session.hasUsableContent) keys \(session.libraryKeys.count) state \(session.settledSyncState)")
            try app.keychain.updateAccount(account) { note in
                guard note.home == nil || note.home == address else { throw SessionError.destinationChanged }
                note.home = address
                note.homeLabel = settings.defaultHomeLabel
            }
            home = LibraryHome(name: settings.defaultHomeLabel, address: address, isDefault: true)
            if !synced { notice = LibraryNotice(kind: .notSyncing) }
        }
    }

    private static let ownerRoles: [ControllerRole] = [.approve, .control, .recover]

    private func passkeyName() -> String {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.calendar = Calendar(identifier: .gregorian)
        format.timeZone = .gmt
        format.dateFormat = "MMMM yyyy"
        return "LUFF library, made in \(settings.appName), " + format.string(from: settings.now())
    }

    /// The passkey the person chose was not one that opens this library.
    private enum PasskeySignInRefusal: Error {
        /// Its user handle is not a library ID.
        case notALibraryPasskey
        /// It belongs to a different library than the records on this device.
        case anotherLibrary
    }

    private func registerKey(_ kind: CredentialKind, relyingParty: String, account: String,
                             name: String) async throws -> KeyDescriptor {
        guard ceremonies.supportsPRF(kind: kind) else { throw KeyProviderError.unsupportedHere }
        let challenge = try withEntropy(32) { $0.withUnsafeBytes { Data($0) } }
        let registration: Registration
        do {
            try Task.checkCancellation()
            registration = try await ceremonies.register(kind: kind, rpID: relyingParty,
                                                        userID: PasskeyProvider.userID(account: account),
                                                        userName: name, challenge: challenge)
            try Task.checkCancellation()
        } catch { Self.trace(error); throw KeyProviderError.map(error) }
        return try KeyDescriptor(registration: registration, relyingParty: relyingParty)
    }
    public var canSignInWithPasskey: Bool {
        guard allowsDeviceLibraryActions else { return false }
        guard let session else { return true }
        // Only a local library can be set aside for the one the passkey opens.
        return home == nil && session.homes.isEmpty && session.hasUsableContent
    }

    public func signInWithPasskey() async { await signInWithPasskey(typedHome: nil) }

    public func signInWithPasskey(home: String) async {
        let text = home.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.parseHome(text, account: String(repeating: "0", count: 64)) != nil else {
            notice = LibraryNotice(kind: .homeAddressInvalid)
            return
        }
        await signInWithPasskey(typedHome: text)
    }

    private func signInWithPasskey(typedHome: String?) async {
        guard canSignInWithPasskey, !isWorking else { return }
        let replacing = session
        let previous = state
        isWorking = true
        notice = nil
        if replacing == nil { state = .signingIn }
        defer { isWorking = false }
        do {
            _ = try await openWithPasskey(immediatelyAvailable: false, replacing: replacing, typedHome: typedHome)
        } catch {
            Self.trace(error)
            Self.log.notice("passkey sign-in failed: \(Self.kind(of: error), privacy: .public)")
            let kind = Self.notice(for: error)
            if replacing != nil, session == nil {
                // The old library was already set aside when the last step failed.
                await performLaunch(quietPasskey: false)
            } else {
                state = previous
            }
            notice = LibraryNotice(kind: kind)
        }
    }

    @discardableResult
    private func openWithPasskey(immediatelyAvailable: Bool, replacing: ColophonSession? = nil, typedHome: String? = nil) async throws -> Bool {
        // A device that holds a library's records but not its keys knows which library it is and which passkeys open
        // it: offer only those, so another app's or another library's passkey is not offered at all.
        let found = replacing == nil ? try await LibraryRecords.inspect(app.records, now: settings.now()).account : nil
        let allowed = found == nil ? []
            : await LibraryRecords.passkeyCredentials(app.records, rp: settings.relyingParty, now: settings.now())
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
        } else if let found, pickedFromList {
            account = found
        } else {
            throw PasskeySignInRefusal.notALibraryPasskey
        }
        if let found, found != account { throw PasskeySignInRefusal.anotherLibrary }

        if let replacing {
            guard let old = replacing.libraryID, old != account, try app.keychain.account()?.account == old else {
                throw SessionError.destinationChanged
            }
        } else {
            let records = try await LibraryRecords.inspect(app.records, now: settings.now())
            guard try app.keychain.account() == nil, !records.hasRecords || records.account == account else {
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
            guard let place = Self.parseHome(typedHome, account: account) else { throw SessionError.insecureHome }
            guard place.account == account else { throw PasskeySignInRefusal.anotherLibrary }
            typed = place.home
        } else {
            typed = nil
        }
        let located: URL? = typed == nil ? await settings.locate?(account) : nil
        let address = typed ?? located ?? defaultAddress
        let isDefaultHome = SessionWorker.base(address.absoluteString) == SessionWorker.base(defaultAddress.absoluteString)
        let homeLabel = isDefaultHome ? settings.defaultHomeLabel : (address.host() ?? settings.defaultHomeLabel)
        let configuration = HomeConfiguration(endpoint: address, label: homeLabel, transport: app.homeTransport)
        guard configuration.isAllowed else { throw SessionError.insecureHome }

        // A cancelled or refused ceremony must leave the app’s previous records and note alone.
        var staging = app
        staging.records = .memory(MemoryMedium())
        staging.privateContainer = app.privateContainer.appendingPathComponent("Passkey sign-in " + UUID().uuidString)
        let join = ColophonJoin.recovery(configuration: staging.configuration(home: configuration), account: account, home: address)
        let history = try await join.readHistoryWithPasskey(passkeys, first: discovery)
        guard history.signerController.roles.contains(.control), history.signerController.ownSlot else {
            throw SessionError.ownerRequired
        }

        let descriptor = try KeyDescriptor(passkey: history.signer)
        let owner = PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
        let member = try await join.memberID()
        let admissionSession = ColophonSession(configuration: staging.configuration(home: configuration, owner: owner),
                                               expectedAccount: account)
        defer { try? FileManager.default.removeItem(at: staging.privateContainer) }
        let accepted: AdmittedHistory
        do {
            switch try await join.fetchDeviceHistory() {
            case .notAdmitted:
                accepted = try await join.approveOwnJoinWithPasskey(history: history) { _ in admissionSession }.history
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
        } catch {
            await admissionSession.lock()
            throw error
        }
        // A device that was in this library before may still hold a key the library lets change its keys. That key
        // stays in charge here, as it was; the passkey is not asked for again on this device.
        let deviceOwner = try app.keychain.hasOwnerKey() ? try await KeyCustody.keyID(of: app.keychain.ownerKeys) : nil
        let deviceOwns = admissionSession.libraryKeys.contains {
            $0.id == deviceOwner && $0.roles.contains(.control) && $0.hasSlot && !$0.suspended && !$0.provisional
        }
        await admissionSession.lock()
        try Task.checkCancellation()

        if let replacing, let old = replacing.libraryID {
            // Everything that could be refused has been checked: only now does the device's own library step aside.
            guard replacing === session, replacing.homes.isEmpty else { throw SessionError.destinationChanged }
            await replacing.lock()
            let keychain = app.keychain
            do {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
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
        guard try app.keychain.account() == nil, !latest.hasRecords || latest.account == account else {
            throw SessionError.destinationChanged
        }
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
        loadNudge(for: account)
        session = candidate
        home = LibraryHome(name: homeLabel, address: address, isDefault: isDefaultHome)
        state = .open(.welcomedBack(itemsOnTheirWay: nil))
        return true
    }
    public func addSecurityKey(named name: String) async {
        await manage { session in
            guard home != nil else {
                notice = LibraryNotice(kind: .needsHomeFirst)
                return
            }
            guard let rp = securityKeyRP, ceremonies.supportsSecurityKeys, ceremonies.supportsPRF(kind: .securityKey) else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            try await addHostedKey(.securityKey, relyingParty: rp, named: name, to: session)
        }
    }

    private var securityKeyRP: String? {
        guard let rp = settings.securityKeyRelyingParty ?? settings.defaultHomeBase.host(),
              !rp.isEmpty, rp.caseInsensitiveCompare(settings.relyingParty) != .orderedSame else { return nil }
        return rp
    }

    private func addHostedKey(_ kind: CredentialKind, relyingParty: String, named name: String,
                              to session: ColophonSession, homes: [HomeConfiguration] = [], replacing: String? = nil) async throws {
        guard let account = session.libraryID, let note = try app.keychain.account(),
              note.account == account, note.home != nil else { throw SessionError.destinationChanged }
        let context = session.context
        if let replacing {
            try await session.worker.checkKeyReplacement(replacing)
            guard session.context == context else { throw SessionError.destinationChanged }
        }
        let pending: PendingLibraryKey
        let descriptor: KeyDescriptor
        var existing = note.pendingLibraryKey
        if let completed = existing, let removed = completed.replacing,
           !session.libraryKeys.contains(where: { $0.id == removed }) {
            try clearPendingKey(completed, account: account)
            existing = nil
        }
        if let existing {
            descriptor = try KeyDescriptor(stored: existing.descriptor)
            guard descriptor.relyingParty == relyingParty, existing.replacing == replacing else {
                notice = LibraryNotice(kind: .keyPending)
                return
            }
            pending = existing
        } else {
            guard (1...200).contains(name.utf8.count) else { throw SessionError.invalidCommand }
            do {
                descriptor = try await registerKey(kind, relyingParty: relyingParty, account: account, name: name)
            } catch KeyProviderError.unsupportedHere where kind == .securityKey {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            let id = try accountKeyId(signing: descriptor.signing)
            guard !session.libraryKeys.contains(where: { $0.id == id }), replacing != id,
                  session.context == context, session.hasUsableContent else { throw SessionError.invalidCommand }
            pending = PendingLibraryKey(descriptor: try descriptor.stored, label: name, replacing: replacing)
            try app.keychain.updateAccount(account) { note in
                guard note.pendingLibraryKey == nil else { throw SessionError.destinationChanged }
                note.pendingLibraryKey = pending
            }
        }
        let key = webAuthnProvider(descriptor)
        let outcome: HomesAppointment
        do {
            outcome = try await session.appointHomes(homes, adding: (key, pending.label, Self.ownerRoles))
        } catch {
            // A cancelled proof on a fresh registration precedes any signed change.
            let unsupportedSecurityKey = kind == .securityKey && (error as? KeyProviderError) == .unsupportedHere
            if existing == nil, Self.notice(for: error) == .passkeyCancelled || unsupportedSecurityKey {
                try clearPendingKey(pending, account: account)
            }
            if unsupportedSecurityKey {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            throw error
        }
        guard outcome == .done else {
            notice = LibraryNotice(kind: .keyPending)
            return
        }
        if let replacing {
            try await finishReplacement(replacing, with: key, descriptor: descriptor, in: session, account: account)
        }
        if !(await session.syncNow()) { notice = LibraryNotice(kind: .notSyncing) }
        if let replacing, session.libraryKeys.contains(where: { $0.id == replacing }) {
            if notice == nil { notice = LibraryNotice(kind: .keyPending) }
        } else {
            try clearPendingKey(pending, account: account)
        }
    }

    // MARK: Homes

    public func addHome(address: URL, setupCode: String?) async {
        await manage { session in
            guard let account = session.libraryID else { throw SessionError.notReady }
            guard address.scheme?.lowercased() == "https", let host = address.host(), !host.isEmpty else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            // With one key a lost home could never be removed (spec §20, "A lost home in a one-unit account").
            guard keys.filter(\.changesKeys).count >= 2 else {
                notice = LibraryNotice(kind: .homeNeedsSecondKey)
                return
            }
            var parts = URLComponents()
            parts.scheme = "https"; parts.host = host; parts.port = address.port
            guard let origin = parts.url else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            let provisioning = HomeProvisioning(origin: origin, bearerToken: setupCode)
            let homeAddress = provisioning.libraries.appendingPathComponent(account)
            guard !homes.contains(where: { SessionWorker.base($0.address.absoluteString) == SessionWorker.base(homeAddress.absoluteString) }) else { return }
            let configuration = HomeConfiguration(endpoint: homeAddress, label: host, request: { requested in
                guard requested == account else { throw SessionError.destinationChanged }
                return try await provisioning.request(account: requested, home: homeAddress)
            }, transport: app.homeTransport)
            guard configuration.isAllowed else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            let outcome: HomesAppointment
            do {
                outcome = try await session.appointHomes([configuration], cosigners: try otherOwnerKeys(in: session))
            } catch is HomeProvisioning.Refused {
                notice = LibraryNotice(kind: .homeRefused)
                return
            } catch is URLError {
                notice = LibraryNotice(kind: .homeRefused)
                return
            }
            let synced = await session.syncNow()
            // Waiting only when the library does not yet name the home as current (a change that waits out the delay).
            guard outcome == .done || homes.contains(where: { SessionWorker.base($0.address.absoluteString) == SessionWorker.base(homeAddress.absoluteString) }) else {
                notice = LibraryNotice(kind: .keyPending)
                return
            }
            if !synced { notice = LibraryNotice(kind: .notSyncing) }
        }
    }

    public func makeMainHome(_ id: String) async {
        await manage { session in
            guard homes.contains(where: { $0.id == id && !$0.isMain }) else { return }
            guard let change = SessionWorker.canonicalJSON(["policy": ["primaryHome": id]]) else { throw SessionError.invalidCommand }
            try await session.proposeTransition(change, cosigners: try otherOwnerKeys(in: session))
            _ = await session.syncNow()
        }
    }

    public func removeHome(_ id: String) async {
        await manage { session in
            let current = homes
            guard current.count > 1, let target = current.first(where: { $0.id == id }), !target.isMain else {
                notice = LibraryNotice(kind: .homeCannotRemove)
                return
            }
            // Signed with every key this device can ask for, so a home that is gone is not needed as a witness (§8.7).
            guard let change = SessionWorker.canonicalJSON(["homes": ["revoke": [id]]]) else { throw SessionError.invalidCommand }
            try await session.proposeTransition(change, cosigners: try otherOwnerKeys(in: session))
            _ = await session.syncNow()
        }
    }

    /// The library's other keys that can change it and that this device can ask for: its passkeys and security keys.
    /// Another device's key cannot sign here, so with one in the library a change waits out the library's delay.
    private func otherOwnerKeys(in session: ColophonSession) throws -> [any AsyncKeyProvider] {
        try session.libraryKeys.compactMap { controller -> (any AsyncKeyProvider)? in
            guard controller.id != deviceOwnerID, controller.form == .webauthn, controller.roles.contains(.control),
                  !controller.suspended, !controller.provisional else { return nil }
            return webAuthnProvider(try KeyDescriptor(view: controller.key))
        }
    }

    private func webAuthnProvider(_ descriptor: KeyDescriptor) -> any AsyncKeyProvider {
        if descriptor.relyingParty == settings.relyingParty {
            return PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
        }
        return SecurityKeyProvider(descriptor: descriptor, ceremonies: ceremonies)
    }

    private func clearPendingKey(_ pending: PendingLibraryKey, account: String) throws {
        try app.keychain.updateAccount(account) { note in
            if note.pendingLibraryKey == pending { note.pendingLibraryKey = nil }
        }
    }

    public func replaceKey(_ id: String) async {
        await manage { session in
            guard let old = keys.first(where: { $0.id == id }) else { throw SessionError.invalidCommand }
            guard old.kind == .passkey || old.kind == .securityKey else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            guard home != nil else {
                notice = LibraryNotice(kind: .needsHomeFirst)
                return
            }
            switch old.kind {
            case .passkey:
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(), to: session, replacing: id)
            case .securityKey:
                guard ceremonies.supportsSecurityKeys, let rp = session.libraryKeys.first(where: { $0.id == id })?.key.rp else {
                    notice = LibraryNotice(kind: .notAvailableYet)
                    return
                }
                try await addHostedKey(.securityKey, relyingParty: rp, named: old.name, to: session, replacing: id)
            default: break
            }
        }
    }

    /// Rotating the vault needs the credentials for every retained WebAuthn slot.
    private func retainedPasskeys(in session: ColophonSession, excluding ids: Set<String>) throws -> [any AsyncKeyProvider] {
        try session.libraryKeys.compactMap { controller in
            guard !ids.contains(controller.id), controller.form == .webauthn, controller.hasSlot else { return nil }
            return webAuthnProvider(try KeyDescriptor(view: controller.key))
        }
    }

    private func finishReplacement(_ id: String, with key: any AsyncKeyProvider, descriptor: KeyDescriptor,
                                   in session: ColophonSession, account: String) async throws {
        let replacementID = try accountKeyId(signing: descriptor.signing)
        guard session.libraryOwnerSlots.contains(Set([replacementID])) else { throw SessionError.notReady }
        guard session.libraryKeys.contains(where: { $0.id == id }) else { return }

        let keys = try retainedPasskeys(in: session, excluding: [id, replacementID])
        if let stored = try app.keychain.account()?.ownerPasskey,
           try accountKeyId(signing: KeyDescriptor(stored: stored).signing) == id {
            // Registration and home approval can span a law change.
            let context = session.context
            try await session.worker.checkKeyReplacement(id)
            guard session.context == context, session.libraryID == account else { throw SessionError.destinationChanged }
            let replacement = try descriptor.stored
            try app.keychain.updateAccount(account) { note in
                guard note.ownerPasskey == stored else { throw SessionError.destinationChanged }
                note.ownerPasskey = replacement
            }
            await session.worker.useLibraryOwner(key)
        }
        try await session.removeLibraryKey(id, replacement: replacementID, keeping: [key] + keys)
    }
    public func removeKey(_ id: String) async {
        await manage { session in
            guard keys.contains(where: { $0.id == id && !$0.isLastOwner }) else { throw SessionError.invalidCommand }
            let retained = try retainedPasskeys(in: session, excluding: [id])
            try await session.removeLibraryKey(id, keeping: retained)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }
    public func askAnotherDevice() async { unavailableAction() }

    /// After `useLibrary(address:)`: opens the library once the request was approved, or stays in `.waiting`.
    public func checkAgain() async {
        guard case .waiting = state, !isWorking else { return unavailableAction() }
        await performLaunch(quietPasskey: false)
    }

    /// Gives up on the library this device asked to join; the app opens a new library of its own on this device.
    public func stopWaiting() async {
        guard case .waiting = state, !isWorking else { return unavailableAction() }
        do {
            if let note = try app.keychain.account() { try app.keychain.deselect(note.account) }
        } catch {
            notice = failed(error)
            return
        }
        await performLaunch(quietPasskey: false)
    }

    public var canUseAnotherLibrary: Bool {
        guard allowsDeviceLibraryActions, case .open = state, let session, !isWorking else { return false }
        // Another device or app still using this library holds it here. The library's home is a
        // member too, and so are requests that were never approved and grants that ended: none of
        // them is someone using it (Sepia's gate 9: a new library with a home hid this choice).
        let nowMs = Int64(settings.now().timeIntervalSince1970 * 1000)
        let others = session.members.filter {
            $0.id != session.memberID && $0.revokedAt == nil && !$0.home && !$0.provisional
                && ($0.expiresMs.map { $0 > nowMs } ?? true)
        }
        return others.isEmpty && (settings.itemCount?(session) ?? 0) == 0
    }

    // MARK: This device becomes a key of the library

    /// The line a device that can't change the library's keys shows, for a device that can to make it one
    /// (`colophon keys add <line>` on the computer that made the library): this device's own key, asking for the
    /// roles to change keys, let devices in and recover. Nil without an open library, or when this device already can.
    public func keyRequest(named name: String) async -> String? {
        guard allowsDeviceLibraryActions, let session, let account = session.libraryID, !canChangeKeys else { return nil }
        return await keyRequestLine(account: account, named: name)
    }

    private func keyRequestLine(account: String, named name: String) async -> String? {
        do {
            let descriptor = try await app.keychain.ownerKeys.keyDescriptor()
            let spec = ControllerSpec(key: descriptor, label: name, roles: [.approve, .control, .recover], verification: false,
                                      holder: nil, audiences: [])
            let controller = try accountControllerJson(controller: spec)
            guard let object = try JSONSerialization.jsonObject(with: Data(controller.utf8)) as? [String: Any] else { return nil }
            // The proof that this device holds the key it asks to add: `colophon keys add` refuses a request without
            // it when the library's law is in force, and any proof by another key.
            let proof = try await app.keychain.ownerKeys.sign(body: Self.keyRequestProofBody(account: account, controller: object))
            let request = try JSONSerialization.data(withJSONObject: ["keyRequest": 1, "account": account, "controller": object,
                                                                      "proof": proof.base64EncodedString()],
                                                     options: [.sortedKeys])
            return SessionWorker.base64url(request)
        } catch {
            notice = LibraryNotice(kind: .couldNotFinish)
            return nil
        }
    }

    /// The bytes a key request's proof signs, exactly as the CLI's `key_request_proof_body` builds them: the purpose,
    /// the library, the key's two points as the request spells them, its roles (sorted) and its label, one per line.
    nonisolated static func keyRequestProofBody(account: String, controller: [String: Any]) -> Data {
        let key = controller["key"] as? [String: Any] ?? [:]
        let roles = (controller["roles"] as? [String] ?? []).sorted()
        let lines = ["colophon/key-request/1", account, key["signing"] as? String ?? "", key["agreement"] as? String ?? "",
                     roles.joined(separator: ","), controller["label"] as? String ?? ""]
        return Data(lines.joined(separator: "\n").utf8)
    }

    /// Signs the change the computer shows after `keyRequest`, once it is checked to do exactly one thing: add this
    /// device's own key to this library. Anything else (another library, another key, a second change) is refused and
    /// nothing is signed. Returns the answer line to paste back on the computer.
    public func signKeyChange(_ line: String) async -> String? {
        let accounts = [session?.libraryID, journey?.pair.kept].compactMap { $0 }
        guard allowsDeviceLibraryActions, session != nil,
              let envelope = Self.requestEnvelope(line),
              let change = try? JSONSerialization.jsonObject(with: envelope) as? [String: Any],
              change["keyChange"] as? Int == 1, let account = change["account"] as? String, accounts.contains(account),
              let signer = change["signer"] as? String,
              let encoded = change["body"] as? String, let body = Data(base64Encoded: encoded) else {
            notice = LibraryNotice(kind: .keyChangeNotForThisDevice)
            return nil
        }
        do {
            let mine = try await app.keychain.ownerKeys.keyDescriptor()
            let grant = try await journeyGrant(account)
            let allowed = Self.addsOnly(signing: mine.signing, to: account, body: body)
                || grant.map { Self.grantsImportOnly(to: $0.member, spaces: $0.spaces, account: account, body: body) } == true
            guard allowed else {
                notice = LibraryNotice(kind: .keyChangeNotForThisDevice)
                return nil
            }
            let signature = try await app.keychain.ownerKeys.sign(body: body)
            let answer = try JSONSerialization.data(withJSONObject: ["keySignature": 1, "signer": signer,
                                                                     "signature": signature.base64EncodedString()],
                                                    options: [.sortedKeys])
            return SessionWorker.base64url(answer)
        } catch {
            notice = LibraryNotice(kind: .couldNotFinish)
            return nil
        }
    }

    /// The import permission this device asked the kept library for: its bring-in key and the reviewed collections.
    private func journeyGrant(_ account: String) async throws -> (member: String, spaces: [String])? {
        guard let pair = journey?.pair, pair.kept == account, let spaces = journey?.plan?.importAccessNamespaces,
              !spaces.isEmpty else { return nil }
        let scope = importerScope(pair, namespaces: spaces.sorted())
        guard try originalApp.keychain.hasCombineKey(for: scope) else { return nil }
        return (try await KeyCustody.keyID(of: originalApp.keychain.combineKey(for: scope)), spaces)
    }

    /// Whether `body` is a transition of `account` whose whole change is one import permission for `member` (this
    /// device's bring-in key) to write exactly `spaces`, and nothing else: what the key's device asks this device to
    /// co-sign so the permission takes effect at once.
    nonisolated static func grantsImportOnly(to member: String, spaces: [String], account: String, body: Data) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              object["protocol"] as? String == "colophon/transition/5", object["account"] as? String == account,
              let change = object["change"] as? [String: Any], change.count == 1,
              let grant = change["grant"] as? [String: Any], Set(grant.keys) == ["request", "terms"],
              let encoded = grant["request"] as? String, let raw = Data(base64Encoded: encoded),
              let info = try? accountRequestInfo(raw: raw), info.member == member, OwnRequest.account(raw) == account,
              let terms = grant["terms"] as? [String: Any], terms["import"] as? Bool == true,
              Set(terms.keys).isSubset(of: ["records", "import", "expires"]),
              let records = terms["records"] as? [[String: Any]], records.count == spaces.count,
              records.allSatisfy({ $0.count == 2 && $0["access"] as? String == "write" }),
              Set(records.compactMap { $0["namespace"] as? String }) == Set(spaces) else { return false }
        return true
    }

    /// Whether `body` is a transition of `account` whose whole change adds one key, the one with `signing`.
    nonisolated static func addsOnly(signing: Data, to account: String, body: Data) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              object["protocol"] as? String == "colophon/transition/5", object["account"] as? String == account,
              let change = object["change"] as? [String: Any], change.count == 1,
              let keyring = change["keyring"] as? [String: Any], keyring.count == 1,
              let added = keyring["add"] as? [[String: Any]], added.count == 1,
              let key = added[0]["key"] as? [String: Any], let point = key["signing"] as? String,
              Data(base64Encoded: point) == signing else { return false }
        return true
    }

    public var canFindHostedLibrary: Bool { settings.findHosted != nil && canUseAnotherLibrary }

    /// Finds the library the person's purchase pays for, or that a rented home's setup code sets up, and asks to join
    /// it, as `useLibrary(address:)` does. Nothing is set aside when nothing is found.
    public func findHostedLibrary(setupCode: String?) async {
        guard let find = settings.findHosted, canUseAnotherLibrary, !isWorking else { return }
        isWorking = true
        let found = await find(setupCode)
        isWorking = false
        guard let found else {
            notice = LibraryNotice(kind: .noHostedLibraryFound)
            return
        }
        await useLibrary(address: Self.address(account: found.account, home: found.home))
    }

    @discardableResult public func openKeptLibrary() async -> LibraryState {
        guard !isWorking, let successor = combinedInto, let source = session, let from = source.libraryID,
              let target = Self.parseAddress("\(successor.into) \(successor.address)") else {
            if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
            return state
        }
        isWorking = true
        defer { isWorking = false }
        do {
            let kept = try keptApp(target.account)
            guard try app.keychain.account()?.account == from else { throw SessionError.destinationChanged }
            // Save the target and the library we came from together. A failed network request
            // or a restart can now resume the ordinary join without moving the old records.
            var note = try app.keychain.savedLibrary(target.account) ??
                DeviceAccount(account: target.account, home: target.home, homeLabel: target.home.host() ?? "Home")
            note.memberID = try await KeyCustody.keyID(of: kept.keychain.keys)
            note.home = target.home
            note.joiningKeptLabel = successor.label
            note.joiningKeptFrom = from
            try app.keychain.selectSuccessor(note, replacing: from)
            await source.lock()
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

    public func useLibrary(address: String) async {
        guard canUseAnotherLibrary, let target = Self.parseAddress(address) else {
            if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
            return
        }
        await switchLibrary(to: target)
    }

    private func switchLibrary(to target: (account: String, home: URL)) async {
        var setAside = false
        await manage { session in
            guard target.account != session.libraryID, let account = session.libraryID,
                  try app.keychain.account()?.account == account else { throw SessionError.destinationChanged }
            await session.lock()
            let keychain = app.keychain
            do {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                    try keychain.deselect(account)
                }
            } catch {
                await session.unlock()
                throw error
            }
            self.session = nil
            pendingApproval = nil
            home = nil
            state = .starting
            setAside = true
        }
        guard setAside else { return }
        isWorking = true
        defer { isWorking = false }
        do {
            switch try await ColophonDevice.join(app, account: target.account, home: target.home, homeLabel: target.home.host() ?? "") {
            case .waiting(let request): state = .waiting(Self.waiting(for: request))
            case .noAccount: throw SessionError.destinationChanged
            case .opened(let candidate):
                candidate.stopSync()
                await performLaunch(quietPasskey: false)
            }
        } catch {
            Self.log.error("join failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            let kind = Self.notice(for: error)
            // Nothing was joined: forget the request, and the app goes on with a library of its own on this device.
            if let note = try? app.keychain.account(), note.account == target.account { try? app.keychain.deselect(note.account) }
            await performLaunch(quietPasskey: false)
            notice = LibraryNotice(kind: kind)
        }
    }

    /// `<library ID> <https home>`: a 64-hex library ID and its home. The home is usually its origin
    /// (`https://host`), and the library's place there is named by its ID, so an address carries no name; a full URL of
    /// a place someone named is taken as given.
    /// A home the person typed for passkey sign-in: a home's address (`https://host`, the library's place there named by
    /// `account`) or a whole library address (`<library ID> <home address>`), which then names its own library.
    nonisolated static func parseHome(_ text: String, account: String) -> (account: String, home: URL)? {
        if let whole = parseAddress(text) { return whole }
        return parseAddress("\(account) \(text)")
    }

    nonisolated static func parseAddress(_ text: String) -> (account: String, home: URL)? {
        let parts = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard parts.count == 2, parts[0].count == 64, parts[0].allSatisfy(\.isHexDigit),
              let url = URL(string: parts[1]), url.scheme == "https", url.host() != nil,
              url.query == nil, url.fragment == nil else { return nil }
        let account = parts[0].lowercased()
        let path = url.path(percentEncoded: false)
        guard path.isEmpty || path == "/" else { return (account, url) }
        var origin = url.absoluteString
        while origin.hasSuffix("/") { origin.removeLast() }
        guard let place = URL(string: origin + "/v1/libraries/" + account) else { return nil }
        return (account, place)
    }

    /// The address another device or app takes: `<library ID> <home>`, with the home's origin when the library's place
    /// there is named by its ID.
    nonisolated static func address(account: String, home: URL) -> String {
        var place = home.absoluteString
        while place.hasSuffix("/") { place.removeLast() }
        let suffix = "/v1/libraries/" + account
        if place.hasSuffix(suffix), home.path(percentEncoded: false).trimmingCharacters(in: ["/"]) == "v1/libraries/" + account {
            return "\(account) \(place.dropLast(suffix.count))"
        }
        // Any other place is given exactly as the home names it, so the joining device asks the same place.
        return "\(account) \(home.absoluteString)"
    }

    /// The waiting screen for a request: its envelope as one base64url line, which `colophon approve` and another
    /// device's Let a Device In read.
    static func waiting(for request: DeviceRequest, keptLabel: String? = nil) -> WaitingForDevice {
        var waiting = WaitingForDevice(code: SessionWorker.base64url(request.request), link: nil, approvers: [], canUsePasskey: false)
        waiting.keptLibraryLabel = keptLabel
        return waiting
    }

    public func read(code: String) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return nil }
        isWorking = true
        defer { isWorking = false }
        if let pendingApproval { try? await session.abandonApproval(pendingApproval.scanned.pairing) }
        pendingApproval = nil
        let context = session.context
        guard let envelope = Self.requestEnvelope(code),
              let scanned = try? await session.scanRequest(envelope), session.context == context else { return nil }
        let request = scanned.request
        let kind: DeviceAsking.Kind? = switch request.kind {
        case .device: .device
        case .app: .app
        case .agent: .agent
        default: nil
        }
        guard let kind, request.id != session.memberID else {
            try? await session.abandonApproval(scanned.pairing)
            return nil
        }
        let asking = DeviceAsking(id: request.id, name: request.label, kind: kind, reads: request.namespaces,
                                  changes: request.writeNamespaces, suggests: request.proposeNamespaces,
                                  ends: request.requestedEnd)
        pendingApproval = (asking, scanned, context)
        return asking
    }

    /// The signed request a code carries: the envelope's JSON as another device's QR code shows it, or the same bytes as
    /// one base64url line, as the `colophon` CLI, Galley and the web join print it. Nil for anything else.
    nonisolated static func requestEnvelope(_ code: String) -> Data? {
        let text = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.utf8.count <= 1 << 17 else { return nil }
        if text.hasPrefix("{") { return text.utf8.count <= 1 << 16 ? Data(text.utf8) : nil }
        guard text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard let bytes = Data(base64Encoded: base64), bytes.count <= 1 << 16, bytes.first == UInt8(ascii: "{") else { return nil }
        return bytes
    }

    /// Allows the request read by `read(code:)`. `asking.ends` may be earlier than the end the request asked for, never
    /// later and never removed when it asked for one; the access then ends at that time (`terms.expires`).
    public func allow(_ asking: DeviceAsking) async {
        await manage { session in
            guard let approval = pendingApproval, approval.asking.id == asking.id, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            if let asked = approval.asking.askedEnd, asking.ends.map({ $0 > asked }) ?? true { throw SessionError.invalidCommand }
            pendingApproval = nil
            let grant = asking.ends.map {
                RecordGrantOptions(namespaces: nil, access: nil, expires: Self.termsDate($0), writeBudget: nil)
            }
            try await session.approve(approval.scanned.request, pairing: approval.scanned.pairing, grant: grant)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    /// A date as terms write it (spec 0.5 §2: UTC `YYYY-MM-DDTHH:mm:ssZ`).
    nonisolated static func termsDate(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle())
    }

    public func refuse(_ asking: DeviceAsking) async {
        await manage { session in
            guard let approval = pendingApproval, approval.asking.id == asking.id, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            pendingApproval = nil
            try await session.abandonApproval(approval.scanned.pairing)
        }
    }

    public func removeDevice(_ id: String) async {
        await manage { session in
            guard devices.contains(where: { $0.id == id && !$0.isThisDevice }) else { throw SessionError.invalidCommand }
            try await session.revoke(memberID: id, publish: true)
        }
    }

    public func removeAccess(_ id: String) async {
        await manage { session in
            guard access.contains(where: { $0.id == id }) else { throw SessionError.invalidCommand }
            try await session.revoke(memberID: id, publish: true)
        }
    }

    /// Devices asking to open this library right now (an iPad after the records moved here): the key's device shows
    /// the prompt without being asked. Each `code` goes to `read(code:)`, then `allow` or `refuse`.
    public var devicesAsking: [LibraryDeviceRequest] {
        guard allowsDeviceLibraryActions, let session, canChangeKeys else { return [] }
        return session.requests.filter { $0.kind == .device }.map {
            LibraryDeviceRequest(id: $0.id, name: $0.label, code: SessionWorker.base64url($0.record))
        }
    }

    public var libraryAddress: String? {
        guard let id = session?.libraryID, let home else { return nil }
        return Self.address(account: id, home: home.address)
    }

    public func suggestions() async -> [LibrarySuggestion] {
        guard let session else { return [] }
        var found: [LibrarySuggestion] = []
        // `library` holds which app is the default for each kind: an app from another maker suggests itself there.
        for namespace in app.namespaces + (app.namespaces.contains("library") ? [] : ["library"]) {
            guard let waiting = try? await session.suggestions(in: namespace) else { continue }
            found += await Self.review(waiting, session: session)
        }
        return found
    }
    public func accept(_ suggestion: LibrarySuggestion) async { await resolve(suggestion, accept: true) }
    public func decline(_ suggestion: LibrarySuggestion) async { await resolve(suggestion, accept: false) }

    private func resolve(_ suggestion: LibrarySuggestion, accept: Bool) async {
        await manage { session in
            let observed = session.observedRevision
            let waiting = try await session.suggestions(in: suggestion.namespace)
            let current = await Self.review(waiting, session: session)
            guard current.contains(suggestion), self.session === session else { throw SessionError.destinationChanged }
            if accept, suggestion.namespace == "library", ["app", "default"].contains(suggestion.kind),
               suggestion.destination == nil {
                throw SessionError.notReady
            }
            let selected = waiting.filter { $0.id == suggestion.id || $0.id == suggestion.registrationID }
            try await session.resolve(selected, accept: accept, observed: observed)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    /// A player can suggest its description and its selection separately. Show one
    /// choice only when the two signed operations unambiguously name the same app.
    private static func review(_ waiting: [Suggestion], session: ColophonSession) async -> [LibrarySuggestion] {
        guard !waiting.isEmpty else { return [] }
        let names = Dictionary(session.members.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let groups = Dictionary(grouping: waiting.filter { $0.namespace == "library" }, by: \.proposer)
        var rows: [LibrarySuggestion] = []
        var paired = Set<String>()
        for item in waiting {
            var row = LibrarySuggestion(id: item.id, namespace: item.namespace, from: names[item.proposer] ?? item.proposer,
                                        kind: item.kind, line: line(of: item.payload))
            if item.namespace == "library", item.kind == "app" {
                row.line = "The suggested app is unavailable."
                if let app = try? JSONDecoder().decode(LibraryApp.self, from: item.payload),
                   !app.name.isEmpty, !app.link.isEmpty, app.id == item.proposer {
                    do {
                        let existing = try await session.libraryApp(id: app.id)
                        row.destination = existing ?? app
                        if let existing, existing != app {
                            row.line = "Change how \(existing.name) by \(existing.publisher) opens records to \(app.name) by \(app.publisher) at \(app.link)"
                        } else {
                            row.line = "Register \(app.name) by \(app.publisher) to open records"
                        }
                    } catch {
                        // A failed lookup cannot be treated as a new registration.
                    }
                }
            }
            if item.namespace == "library", item.kind == "default",
               let target = try? JSONDecoder().decode([String: String].self, from: item.payload),
               let part = target["id"], let id = target["app"] {
                // A changed registration is a separate decision. A failed lookup
                // cannot stand in for a missing app.
                do {
                    let existing = try await session.libraryApp(id: id)
                    if id == item.proposer, let group = groups[id], group.count == 2,
                       let registration = group.first(where: { $0.kind == "app" }),
                       let offered = try? JSONDecoder().decode(LibraryApp.self, from: registration.payload),
                       offered.id == id, !offered.name.isEmpty, !offered.link.isEmpty,
                       existing == nil || existing == offered {
                        row.registrationID = registration.id
                        row.destination = offered
                        paired.insert(registration.id)
                    } else if let existing, !existing.name.isEmpty, !existing.link.isEmpty {
                        row.destination = existing
                    }
                } catch {
                    row.destination = nil
                }
                let subject = LibraryFlowWords.part(part)
                if let app = row.destination {
                    let action = row.registrationID == nil ? "Open" : "Add this app and open"
                    row.line = "\(action) \(subject) with \(app.name) by \(app.publisher)"
                } else {
                    row.line = "The suggested app for \(subject) is unavailable."
                }
            }
            rows.append(row)
        }
        return rows.filter { !paired.contains($0.id) }
    }

    /// The first text a payload carries under a common name, cut to one short line.
    nonisolated static func line(of payload: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else { return nil }
        for key in ["title", "text", "note", "body", "name", "quote"] {
            if let text = (object[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty {
                return text.count > 140 ? String(text.prefix(139)) + "…" : text
            }
        }
        return nil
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
        removalLock = Task { await current.lock() }
        do {
            try showRemoval(RemovedDevice(since: nil, canStillRead: false), account: account, member: member)
        } catch {
            removedSelection = nil
            state = .unreachable
        }
    }

    public func leave() async {
        guard allowsDeviceLibraryActions, !isWorking else { return }
        let leaving = session
        let removed = leaving == nil ? removedSelection : nil
        if leaving == nil {
            guard case .removed = state, removed != nil else { return }
        }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            let keychain = app.keychain
            guard let account = leaving?.libraryID ?? removed?.account else { throw SessionError.destinationChanged }
            if let removed {
                await removalLock?.value
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                guard records.account == account,
                      try keychain.selectionRevision(for: account, member: removed.member) == removed.revision
                else { throw SessionError.destinationChanged }
            } else {
                guard try keychain.account()?.account == account else { throw SessionError.destinationChanged }
            }
            await leaving?.lock()
            do {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                    try keychain.deselect(account, revision: removed?.revision)
                }
            } catch {
                await leaving?.unlock()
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

    private func manage(_ action: (ColophonSession) async throws -> Void) async {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do { try await action(session) }
        catch { notice = failed(error) }
    }

    /// The kind of each failure, in every build. Its detail goes to the developer's console in debug builds only.
    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    /// The kind of a failure, for the unified log: a type and case, and a home's status and result code. Never a
    /// detail string, which may name a library or key.
    static func kind(of error: any Error) -> String {
        switch error {
        case let error as KeyProviderError: return "KeyProviderError.\(error.rawValue)"
        case JoinError.refused(let status, let code): return "JoinError.refused \(status) \(code ?? "-")"
        case JoinError.rejected(let code, _): return "JoinError.rejected \(code)"
        case JoinError.otherRequest: return "JoinError.otherRequest"
        case let error as SessionError:
            if case .invalidCommand = error { return "SessionError.invalidCommand" }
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
    private func failed(_ error: any Error) -> LibraryNotice {
        recordFailure(error)
        return LibraryNotice(kind: Self.notice(for: error), cause: Self.cause(of: error))
    }

    /// The journey's failure for an error, recorded the same way as a notice's.
    private func journeyFailed(_ error: any Error) -> LibraryJourneyFailure {
        recordFailure(error)
        return Self.failure(for: error)
    }

    private func recordFailure(_ error: any Error) {
        Self.trace(error)
        lastFailure = Self.kind(of: error)
    }

    static func cause(of error: any Error) -> LibraryNotice.Cause? {
        switch error {
        case SessionError.notReady: .libraryDidNotOpen
        case SessionError.destinationChanged, SessionError.staleRevision: .changedMeanwhile
        case is EarlierHomeUnreachable: .earlierHomeUnreachable
        case CombineFailure.homeRequired, is HomeTransportError, is JoinError: .homeUnreachable
        default: nil
        }
    }

    static func trace(_ error: any Error) {
        let kind = kind(of: error)
        log.error("failed: \(kind, privacy: .public)")
        #if DEBUG
        NSLog("LibraryFlow: %@", String(reflecting: error))
        #endif
    }
    static func trace(_ text: @autoclosure () -> String) {
        #if DEBUG
        NSLog("LibraryFlow: %@", text())
        #endif
    }

    private func unavailableAction() {
        if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
    }
}

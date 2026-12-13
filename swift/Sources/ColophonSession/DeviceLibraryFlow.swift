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
    /// Throws `HomeLookupFailure` to say why none was found; nil is "the service holds no library for it". Set only by an
    /// app that sells access: an app that sells nothing offers no Find My Library at all (nothing sells a rented home yet).
    public let findHosted: (@Sendable (_ setupCode: String?) async throws -> (account: String, home: URL)?)?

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
                findHosted: (@Sendable (_ setupCode: String?) async throws -> (account: String, home: URL)?)? = nil) {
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
    public private(set) var state: LibraryState = .starting
    public private(set) var session: ColophonSession? {
        didSet {
            oldValue?.onVerifiedRemoval = nil
            session?.onVerifiedRemoval = { [weak self] in self?.memberWasRemoved() }
            if oldValue !== session { watchKeys() }
        }
    }
    public private(set) var isWorking = false
    public private(set) var notice: LibraryNotice?
    public private(set) var combineState: LibraryCombineState = .idle
    /// The journey for another library's records on this device: where the person is and which library the app opens.
    public private(set) var journey: LibraryJourney?
    public var combinedInto: LibrarySuccessor? { session?.combinedInto }
    /// From Another Device needs a library to set aside on this device and a meeting place at the app's default home.
    public var canAskAnotherDevice: Bool { canUseAnotherLibrary && HomeInbox.meetingPlace(settings.defaultHomeBase) != nil }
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
            || session.homeFaults.contains { Self.isUnavailable(status: $0.fault) }
    }

    public var syncStatus: LibrarySyncStatus {
        guard let session, session.hasConfiguredHomes else { return .deviceOnly }
        let last = session.lastSynced
        if isOffline { return .offline(lastSynced: last) }
        if let refusal = Self.refusal(in: session) { return .refused(refusal, lastSynced: last) }
        switch session.settledSyncState {
        case .unauthorized, .error: return .notAccepted(lastSynced: last)
        default: return .synced(at: last)
        }
    }

    /// A refusal the home gave in the latest exchange that waiting won't fix (one with `Retry-After` is offline), or a
    /// status or refused fault of the engine's own.
    private static func refusal(in session: ColophonSession) -> LibraryRefusal? {
        for issue in session.homeIssues {
            if case .remoteCallRefused(let code, nil) = issue.problem { return LibraryRefusal(code: code) }
        }
        return session.homeFaults.contains { $0.fault.kind == .refused || isRefusal(status: $0.fault) } ? .other : nil
    }

    /// A home answering 4xx said no; a 5xx, a timeout or "busy" is a home that will answer later: not syncing, not refused.
    private static func isRefusal(status fault: ExchangeFault) -> Bool {
        guard fault.kind == .status, let status = fault.status else { return false }
        return (400..<500).contains(status) && !isUnavailable(status: fault)
    }

    private static func isUnavailable(status fault: ExchangeFault) -> Bool {
        guard fault.kind == .status, let status = fault.status else { return false }
        return status >= 500 || status == 408 || status == 429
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
        guard let session else { return [] }
        let ownerSlots = session.libraryOwnerSlots
        let pending = session.notices.pending
        let dates = entryDates
        var rows = session.libraryKeys.filter { !$0.provisional }.map { controller in
            let kind: LibraryKey.Kind = switch controller.form {
            case .webauthn: controller.key.rp == settings.relyingParty ? .passkey : .securityKey
            default: controller.id == deviceOwnerID ? .thisDevice : .otherDevice
            }
            var key = LibraryKey(id: controller.id, kind: kind, name: controller.label, made: dates[controller.addedSeq], lastUsed: nil,
                                 changesKeys: controller.roles.contains(.control) && !controller.suspended,
                                 isLastOwner: !ownerSlots.contains { !$0.contains(controller.id) })
            if let removal = pending.first(where: { $0.removes.contains(controller.id) }) {
                key.isBeingRemoved = true
                key.removingAt = removal.dueMs.map(Self.date)
            }
            return key
        }
        // The key this device is still adding is not one yet: shown as waiting, with its date.
        if let held = pendingKeyHeld, let waiting = pendingKey, !rows.contains(where: { $0.id == held.id }) {
            var key = LibraryKey(id: held.id, kind: held.kind == .passkey ? .passkey : .securityKey, name: waiting.name,
                                 made: nil, lastUsed: nil, changesKeys: false, isLastOwner: false)
            key.isWaiting = true
            key.waitingUntil = waiting.until
            rows.append(key)
        }
        return rows
    }

    public var devices: [LibraryDevice] {
        let members = currentMembers.filter { $0.kind == .device }
        let deviceKeys = (session?.libraryKeys ?? []).filter { $0.form != .webauthn && !$0.provisional }
        let dates = entryDates
        return members.map { member in
            var device = LibraryDevice(id: member.id, name: member.label, isThisDevice: member.id == session?.memberID,
                                       added: dates[member.since], lastSeen: nil)
            device.keyID = deviceKey(of: member, among: deviceKeys, devices: members)
            device.reads = member.grant?.readable ?? []
            device.changes = member.grant?.writable ?? []
            device.suggests = member.grant?.proposalOnly ?? []
            device.ends = Self.end(member.expiresMs)
            return device
        }
    }

    /// The key of the library a device holds: the one that names it as its holder (`keyRequest` does), or, for a key
    /// made before keys named their device, the one device key with its name while only one device has that name.
    private func deviceKey(of member: AccountMember, among keys: [Controller], devices: [AccountMember]) -> String? {
        if member.id == session?.memberID {
            return keys.first { $0.id == deviceOwnerID }?.id
        }
        if let held = keys.first(where: { $0.holder == member.id }) { return held.id }
        let named = keys.filter { $0.label == member.label && $0.holder == nil && $0.id != deviceOwnerID }
        guard named.count == 1, devices.filter({ $0.label == member.label }).count == 1 else { return nil }
        return named[0].id
    }

    public var access: [LibraryAccess] {
        let now = settings.now()
        return (session?.members ?? []).filter {
            ($0.kind == .app || $0.kind == .agent) && $0.revokedAt == nil && !$0.provisional
        }.map {
            var access = LibraryAccess(id: $0.id, name: $0.label, reads: $0.grant?.readable ?? [],
                                       changes: $0.grant?.writable ?? [], suggests: $0.grant?.proposalOnly ?? [],
                                       ends: Self.end($0.expiresMs))
            // Access that ran out stays listed, so the person sees when it ended and can give it again.
            access.hasEnded = access.ends.map { $0 < now } ?? false
            return access
        }
    }

    /// The parts this app can give access to.
    public var accessParts: [String] { app.namespaces }

    private var currentMembers: [AccountMember] {
        let now = settings.now().timeIntervalSince1970 * 1000
        return (session?.members ?? []).filter { member in
            member.revokedAt == nil && !member.provisional && (member.expiresMs.map { Double($0) >= now } ?? true)
        }
    }

    /// The protocol's last date (9999-12-31T23:59:59Z): an end there is no end.
    private static let noEndMs: Int64 = 253_402_300_799_000
    nonisolated static func date(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }
    private static func end(_ ms: Int64?) -> Date? {
        guard let ms, ms < noEndMs else { return nil }
        return date(ms)
    }

    // MARK: Dates and this device's key, kept current as the library changes

    /// When each authority entry was signed, by its seq: what dates keys ("made 3 Dec") and devices ("added 3 Dec").
    /// Read from the verified history once per change to the library's keys and members, never from a view.
    private var entryDates: [UInt64: Date] = [:]
    @ObservationIgnored private var entryDatesHead: UInt64?
    @ObservationIgnored private var keyWatch: Task<Void, Never>?

    /// While a library is open: dates its entries, and notices this device becoming a key (Make This Device a Key), so it
    /// can change keys at once rather than after a relaunch.
    private func watchKeys() {
        keyWatch?.cancel()
        entryDates = [:]
        entryDatesHead = nil
        guard let watched = session else { keyWatch = nil; return }
        keyWatch = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, let session = self.session, session === watched else { return }
                await self.refreshDates(session)
                await self.adoptDeviceKey(session)
                self.reloadPendingKey()
                await withCheckedContinuation { (resume: CheckedContinuation<Void, Never>) in
                    withObservationTracking {
                        _ = session.libraryKeys
                        _ = session.members
                        _ = session.notices
                    } onChange: { resume.resume() }
                }
            }
        }
    }

    private func refreshDates(_ session: ColophonSession) async {
        guard let head = try? await session.acceptedAuthorityHead().sequence, head != entryDatesHead else { return }
        let dates = await Self.entryDates(of: session)
        guard self.session === session else { return }
        entryDatesHead = head
        entryDates = dates
    }

    /// The key this device asked to be (Make This Device a Key) is now one of the library's keys: from now on the
    /// session signs changes with it, and the Keys page offers what a key can do.
    private func adoptDeviceKey(_ session: ColophonSession) async {
        guard let id = requestedDeviceKey, !deviceKeyAdopted,
              session.libraryKeys.contains(where: { $0.id == id && $0.roles.contains(.control) && !$0.provisional && !$0.suspended })
        else { return }
        deviceOwnerID = id
        deviceKeyAdopted = true
        await session.worker.useLibraryOwner(app.keychain.ownerKeys)
        notice = LibraryNotice(kind: .becameKey)
    }
    @ObservationIgnored private var requestedDeviceKey: String?
    @ObservationIgnored private var deviceKeyAdopted = false

    // MARK: The key this device is still adding

    private struct HeldKey: Equatable {
        let note: PendingLibraryKey
        let id: String
        let kind: LibraryPendingKey.Kind
    }
    /// `DeviceAccount.pendingLibraryKey`, read from the keychain when it can change, not from a view.
    private var pendingKeyHeld: HeldKey?

    public var pendingKey: LibraryPendingKey? {
        guard let held = pendingKeyHeld, let session else { return nil }
        if session.libraryKeys.contains(where: { $0.id == held.id && $0.hasSlot && !$0.provisional }), held.note.replacing == nil {
            return nil
        }
        let waiting = session.notices.pending.first { $0.adds.contains(held.id) }
        let until = waiting?.dueMs.map(Self.date)
        return LibraryPendingKey(name: held.note.label, kind: held.kind, until: until,
                                 canFinish: waiting == nil || (until.map { $0 <= settings.now() } ?? false))
    }

    public var ownKeyIDs: Set<String> {
        var ids = Set([deviceOwnerID, pendingKeyHeld?.id, session?.memberID].compactMap { $0 })
        if let stored = ownerPasskeyID { ids.insert(stored) }
        return ids
    }
    /// The library's passkey this device signs with, when it opened the library with one (`DeviceAccount.ownerPasskey`).
    @ObservationIgnored private var ownerPasskeyID: String?

    private func reloadPendingKey() {
        let stored: Data? = try? app.keychain.account()?.ownerPasskey
        ownerPasskeyID = stored.flatMap { try? KeyDescriptor(stored: $0) }.flatMap { try? accountKeyId(signing: $0.signing) }
        guard let note = try? app.keychain.account()?.pendingLibraryKey,
              let descriptor = try? KeyDescriptor(stored: note.descriptor),
              let id = try? accountKeyId(signing: descriptor.signing) else {
            if pendingKeyHeld != nil { pendingKeyHeld = nil }
            return
        }
        let held = HeldKey(note: note, id: id, kind: descriptor.relyingParty == settings.relyingParty ? .passkey : .securityKey)
        // Finished elsewhere (another app on this device, or a sync that built its slot): nothing is left to do.
        if note.replacing == nil, let session, let account = session.libraryID,
           session.libraryKeys.contains(where: { $0.id == id && $0.hasSlot && !$0.provisional }) {
            try? clearPendingKey(note, account: account)
            pendingKeyHeld = nil
            return
        }
        if pendingKeyHeld != held { pendingKeyHeld = held }
    }

    public func finishPendingKey() async {
        await manage { session in
            guard let held = pendingKeyHeld else { return }
            switch held.kind {
            case .passkey:
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: held.note.label, to: session,
                                       replacing: held.note.replacing)
            case .securityKey:
                let rp = try KeyDescriptor(stored: held.note.descriptor).relyingParty
                try await addHostedKey(.securityKey, relyingParty: rp, named: held.note.label, to: session,
                                       replacing: held.note.replacing)
            }
        }
        reloadPendingKey()
    }
    public private(set) var home: LibraryHome?
    /// The end of the open test library, while it lasts; nil for a library that lasts.
    public private(set) var testLibraryEnds: Date?

    /// Every home the verified history names, the main one first.
    public var homes: [LibraryHome] {
        guard let session else { return [] }
        let outdated = Set(session.homeIssues.filter {
            if case .authorityDeferred = $0.problem { true } else { false }
        }.map(\.home))
        let unreachable = Set(session.homeIssues.map(\.home)).subtracting(outdated)
        let defaultBase = SessionWorker.base(settings.defaultHomeBase.absoluteString)
        return session.homes.filter { $0.status != .unknown }.compactMap { listed -> LibraryHome? in
            guard let first = listed.endpoints.first, let address = URL(string: first) else { return nil }
            let isDefault = SessionWorker.base(first).hasPrefix(defaultBase)
            let name = isDefault ? settings.defaultHomeLabel : (listed.label.isEmpty ? (address.host() ?? first) : listed.label)
            var home = LibraryHome(id: listed.id, name: name, address: address, isDefault: isDefault,
                                   isMain: listed.primary, unreachable: unreachable.contains(listed.id))
            home.needsUpdate = outdated.contains(listed.id)
            return home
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
            }
        }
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
    public private(set) var waitingRequests: [LibraryJoinRequest] = []
    public private(set) var anotherDevice: AnotherDeviceCode?
    public private(set) var awaitingCodeFrom: String?
    /// This device's request at its library's home, while it waits: whether the home keeps it, and its Don't Allow.
    @ObservationIgnored private var atHome: (member: String, kept: Bool, declined: Date?)?
    /// The meeting this device opened for From Another Device, while its code shows.
    @ObservationIgnored private var meeting: (id: String, place: String)?
    /// The meeting a device of the library answered: this device's request goes there once it is made.
    @ObservationIgnored private var answeredMeeting: (id: String, place: String, from: String, delivered: Bool)?
    /// The inbox and the meeting place go over the app's transport, as sync does.
    private var inboxTransport: any HomeTransport { app.homeTransport ?? URLSessionHomeTransport() }
    @ObservationIgnored private var removalLock: Task<Void, Never>?
    @ObservationIgnored private var removedSelection: (account: String, member: String, revision: UUID)?
    @ObservationIgnored private var pendingAdoption: (library: ExistingLibrary, currentAccount: String)?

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
        // A device asks for what this app writes in the shared catalog too (app settings, purchases), not only the
        // content parts: a device let in without them could never keep a purchase or read the library's defaults.
        let catalog = Set(LibraryCatalog.defaultNamespaces.map(\.namespace))
        app.deviceNamespaces += app.namespaces.filter { catalog.contains($0) && !app.deviceNamespaces.contains($0) }
        self.originalApp = app
        self.app = app
        self.settings = settings
        self.ceremonies = ceremonies
    }

    /// Opens this device's library.
    public func start() async {
        guard allowsDeviceLibraryActions, !isWorking, session == nil, pendingAdoption == nil else { return }
        // The system passkey sheet comes up by itself once per process. Try Again, and coming back to the app, never
        // raise it again: signing in stays one tap away in Use a Library You Already Have.
        let quiet = !quietPasskeyTried
        quietPasskeyTried = true
        retryTask?.cancel()
        retryTask = nil
        await performLaunch(quietPasskey: quiet, expires: testLibraryExpiry)
        await refreshRestoredJourney()
        if state != .unreachable { retryDelay = 30 }
    }

    /// A journey restored at launch past Found reads both libraries once, whether or not a journey screen is open: an
    /// interrupted copy resumes, and approval or the safety period shows its real step instead of the restored one.
    private func refreshRestoredJourney() async {
        guard let pair = journey?.pair, journeyRecord(pair)?.choice == .bringIn else { return }
        await refreshJourney()
    }
    @ObservationIgnored private var quietPasskeyTried = false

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
        setJourney(pair, working: .kept, step: importedReview == nil && !returning ? .separate : .broughtIn)
        journey?.returnPending = returning
        return true
    }

    private func openAsideSource(_ id: String, localOnly: Bool = false) async throws -> ColophonSession {
        let old = pendingAdoption?.library
        let note = try originalApp.keychain.savedLibrary(id)
        let credentials = old?.sourceSession?.worker.configuration
        if credentials == nil, try !originalApp.keychain.hasMemberKey() { throw SessionError.notReady }
        let home = old?.home ?? note?.home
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
                  let endpoint = URL(string: address) else { throw CombineFailure.homeRequired }
            source = try await read(home: endpoint)
        }
        if !localOnly { try await Self.syncForCombine(source) }
        return source
    }

    private static func syncForCombine(_ library: ColophonSession) async throws {
        if library.hasConfiguredHomes {
            guard await library.syncNow(), library.homeFaults.isEmpty, library.homeIssues.isEmpty
            else { throw CombineFailure.homeRequired }
        }
        guard library.hasUsableContent || library.combinedInto != nil else { throw SessionError.notReady }
    }

    private func openAsideKept(_ id: String) async throws -> ColophonSession {
        if let session, session.libraryID == id {
            try await Self.syncForCombine(session)
            return session
        }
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
        let source = try await openAsideSource(pair.source)
        let kept = try await openAsideKept(pair.kept)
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
            if journey?.pair == pair, !(error is CancellationError) { journey?.failure = Self.failure(for: error) }
            throw error
        }
    }

    private func preview(_ pair: LibraryPair) async throws -> CombinePlan {
        guard !isWorking else { throw SessionError.notReady }
        isWorking = true
        defer { isWorking = false }
        reviewedAside = nil
        let (source, kept) = try await openedPair(pair)
        let facts = await keptFacts(kept)
        let keptCounts = (try? await kept.worker.operationCounts()) ?? [:]
        let plan = try await withImportReader(pair, source: source, kept: kept) { plan, _, _ in plan }
        try await checkAside(pair)
        reviewedAside = plan
        lastKeptFacts = facts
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
    }

    nonisolated static func step(plan: CombinePlan, choice: JourneyRecord.Choice?, bringing: Bool, facts: KeptFacts,
                                 now: Date, current: LibraryJourney.Step?) -> LibraryJourney.Step {
        if case .broughtIn = current { return .broughtIn }
        if bringing { return .bringing }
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
                if let due = request.due, due > now { return .waiting(LibraryWait(due: due)) }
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
        case CombineFailure.homeRequired, HomeTransportError.offline, SessionError.syncRequired: .keptUnreachable
        case SessionError.destinationChanged, SessionError.staleRevision: .changed
        default: .couldNotFinish
        }
    }

    /// Reads both libraries again and moves the journey to the step their history gives: after a relaunch, while a
    /// screen waits for approval elsewhere, and when the safety period ends. Resumes a confirmed bring-in by itself.
    public func refreshJourney() async {
        guard !isWorking, let pair = journey?.pair, asideLibraries == pair, journey?.step != .broughtIn else { return }
        do {
            var plan = try await previewCombineAside(pair)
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
            Self.trace(error)
            journey?.failure = Self.failure(for: error)
        }
    }

    /// Checks again every `interval` while the journey waits for approval elsewhere, for the safety period, or for a
    /// bring-in to finish, until it moves on or the caller's task ends (a screen calls it from `.task`).
    public func watchJourney(every interval: Duration = .seconds(30)) async {
        while !Task.isCancelled {
            switch journey?.step {
            case .approval, .waiting, .bringing: break
            default: return
            }
            await refreshJourney()
            do { try await Task.sleep(for: interval) } catch { return }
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
                Self.trace(error)
                journey?.failure = Self.failure(for: error)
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
            Self.trace(error)
            journey?.failure = Self.failure(for: error)
            notice = LibraryNotice(kind: Self.notice(for: error))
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
            Self.trace(error)
            combineState = .failed(message: CombineFailure.message(for: error))
            journey?.failure = Self.failure(for: error)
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
        if let old = pendingAdoption?.library.sourceSession {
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
            // If a signed freeze survived a failed publication, offer only its retry.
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

    private nonisolated static func step(for choice: JourneyRecord.Choice) -> LibraryJourney.Step {
        switch choice {
        case .notNow: .notNow
        case .separate: .separate
        case .bringIn: .bringing
        }
    }

    /// Opens the app's earlier library, read-write, as the library the app works on. The device keeps the kept library
    /// selected for its other apps; this app opens the kept library only to preview, ask for access and copy.
    private func openEarlier(_ pair: LibraryPair, returning: ReturnChoice? = nil) async throws {
        if session?.libraryID == pair.source { return }
        let keychain = originalApp.keychain
        guard try keychain.account()?.account == pair.kept else { throw SessionError.destinationChanged }
        let note = try keychain.savedLibrary(pair.source)
        let hasOwner = try keychain.hasOwnerKey()
        let owner: any AsyncKeyProvider = hasOwner ? keychain.ownerKeys : NoOwnerHere()
        let member = try await KeyCustody.keyID(of: keychain.keys)
        func open(_ address: URL?) async throws -> ColophonSession {
            let configured = address.map {
                HomeConfiguration(endpoint: $0, label: note?.homeLabel ?? ($0.host() ?? ""), transport: originalApp.homeTransport)
            }
            let candidate = ColophonSession(configuration: originalApp.configuration(home: configured, owner: owner),
                                            expectedAccount: pair.source)
            await candidate.restore()
            guard candidate.libraryID == pair.source, candidate.memberID == member, candidate.hasUsableContent else {
                candidate.stopSync()
                throw SessionError.notReady
            }
            return candidate
        }
        var candidate = try await open(note?.home)
        var address = note?.home
        // A note can predate a home another device added: the verified history names it.
        if address == nil, let listed = (candidate.homes.first(where: { $0.primary }) ?? candidate.homes.first)?.endpoints.first,
           let endpoint = URL(string: listed) {
            candidate.stopSync()
            await candidate.lock()
            candidate = try await open(endpoint)
            address = endpoint
        }
        let ownerID: String?
        do {
            ownerID = hasOwner ? try await KeyCustody.keyID(of: keychain.ownerKeys) : nil
        } catch {
            candidate.stopSync()
            throw error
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
                candidate.stopSync()
                throw error
            }
        }
        if let previous = session, previous !== candidate {
            previous.stopSync()
            await previous.lock()
        }
        app = originalApp
        deviceOwnerID = ownerID
        home = address.map { LibraryHome(name: note?.homeLabel ?? ($0.host() ?? ""), address: $0, isDefault: false) }
        loadNudge(for: pair.source)
        session = candidate
        state = .open(.returning)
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

    /// The device's records belong to `pair.source` while its key note names `pair.kept`. A journey the person already
    /// began for this pair decides which library opens: never the gate again (Taupe 70 showed the journey over the app on
    /// every launch). Returns false when there is no journey, so the gate asks.
    private func resumeJourney(_ pair: LibraryPair) async throws -> Bool {
        guard let record = journeyRecord(pair) else { return false }
        do { try await resume(record) }
        catch where record.working == .earlier {
            // The earlier library can't open here any more: the kept one still can, and the journey says why.
            Self.trace(error)
            try await showKept(pair.kept)
            asideLibraries = pair
            setJourney(pair, working: .kept, step: Self.restoredStep(record))
            journey?.failure = .earlierUnreadable
        }
        return true
    }

    /// The step a launch restores before both libraries are read. Bringing only when a copy really started (a screen
    /// resumes it then); after Bring Them In, until the first read, the journey stands at Found, which shows nothing
    /// over the app. `refreshRestoredJourney` replaces it with approval, the safety period or the copy.
    nonisolated static func restoredStep(_ record: JourneyRecord) -> LibraryJourney.Step {
        switch record.choice {
        case .bringIn: record.bringing ? .bringing : .found
        default: step(for: record.choice)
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
            try saveJourney(record)
            try await resume(record)
        } catch {
            Self.trace(error)
            notice = LibraryNotice(kind: Self.notice(for: error))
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
        await performAdoption(existing)
    }

    private func performAdoption(_ existing: ExistingLibrary, settingAside current: String? = nil) async {
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            if let current {
                guard try app.keychain.account()?.account == current else { throw SessionError.destinationChanged }
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                let keychain = app.keychain
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now(),
                                                  keepingSource: records.account == existing.account) {
                    try keychain.deselect(current)
                }
                pendingAdoption = nil
                state = .starting
            }
            let note = try app.keychain.account()
            if let note, note.account != existing.account {
                let records = try await LibraryRecords.inspect(app.records, now: settings.now())
                pendingAdoption = (existing, note.account)
                asideLibraries = records.account == existing.account
                    ? LibraryPair(source: existing.account, kept: note.account) : nil
                if let pair = asideLibraries, try await reopenKept(pair) { return }
                // An app that adopts on every launch until it settles comes through here mid-journey too: the journey
                // opens the earlier library, as a plain launch does.
                if let pair = asideLibraries, try await resumeJourney(pair) {
                    isWorking = false
                    await refreshRestoredJourney()
                    return
                }
                state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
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
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
    }

    public func acknowledgeArrival() {
        if case .open = state { state = .open(.returning) }
    }

    public func dismissNotice() { notice = nil }

    public func setAsideAndContinue() async {
        guard allowsDeviceLibraryActions, !isWorking else { return }
        switch state {
        case .otherLibrary:
            if let pendingAdoption {
                await performAdoption(pendingAdoption.library, settingAside: pendingAdoption.currentAccount)
            } else {
                await performLaunch(settingAside: true)
            }
        case .foundRecords: await performLaunch(settingAside: true)
        default: break
        }
    }

    /// `checking`: the waiting screen asks whether this device was let in. The screen stays as it is until the answer
    /// arrives, and a check that can't reach the home leaves it waiting.
    private func performLaunch(settingAside: Bool = false, quietPasskey: Bool = true, expires: Duration? = nil,
                               checking: Bool = false) async {
        let previous = state
        isWorking = true
        notice = nil
        defer { isWorking = false }
        await removalLock?.value
        removalLock = nil
        do {
            if settingAside {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now())
                if let aside = asideLibraries, try app.keychain.account()?.account == aside.kept {
                    let kept = try keptApp(aside.kept)
                    if try await LibraryRecords.inspect(kept.records, now: settings.now()).account == aside.kept { app = kept }
                }
                asideLibraries = nil
            }
            if !checking { state = .starting }
            try await launch(tryQuietPasskey: quietPasskey && !settingAside && expires == nil, expires: expires)
            if checking, case .waiting = state { waitingCheckedAt = settings.now() }
        } catch {
            Self.log.error("launch failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            let kind = Self.notice(for: error)
            if checking, case .waiting(var waiting) = previous, Self.problem(for: error) == nil || kind == .passkeyCancelled {
                // Offline, busy or interrupted: still waiting. The code stays on screen, its line says the home can't
                // be reached, and the check runs again.
                waiting.cannotReachHome = kind != .passkeyCancelled
                state = .waiting(waiting)
                return
            }
            if kind != .passkeyCancelled, Self.isRemoval(error), let note = try? app.keychain.account(), let member = note.memberID,
               (try? showRemoval(RemovedDevice(since: nil, canStillRead: false), account: note.account, member: member)) != nil {
                // The history names this device as removed or its access as ended: say so, not "check you're online".
                return
            }
            // `.starting` and `.signingIn` are never states the flow rests in: a cancel there is a failure like another.
            let resting = previous != .starting && previous != .signingIn
            if kind == .passkeyCancelled, resting { state = previous }
            else if settingAside, state != .starting, resting { state = previous }
            else { state = Self.problem(for: error).map(LibraryState.cannotOpen) ?? .unreachable }
            // A screen with no open library has no changes to keep: it says itself why, with no sync notice over it.
            notice = kind == .notSyncing && session == nil ? nil : LibraryNotice(kind: kind)
            if state == .unreachable {
                let at = scheduleRetry()
                if case .homeBusy = kind { notice = LibraryNotice(kind: .homeBusy(retryAt: at)) }
            }
        }
    }

    /// While the home doesn't answer, the flow tries again by itself: after 30 seconds, then twice as long each time,
    /// at most every 5 minutes. Returns when the next try is.
    private func scheduleRetry() -> Date {
        retryTask?.cancel()
        let seconds = retryDelay
        retryDelay = min(retryDelay * 2, 300)
        retryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled, let self, self.state == .unreachable else { return }
            await self.start()
        }
        return settings.now().addingTimeInterval(TimeInterval(seconds))
    }
    @ObservationIgnored private var retryTask: Task<Void, Never>?
    @ObservationIgnored private var retryDelay = 30

    /// A launch that found the library but can't open it, for a reason it names.
    private struct LaunchProblem: Error { let problem: LibraryProblem }

    /// What keeps a library from opening, or nil when the home didn't answer (`.unreachable`: waiting and the network
    /// fix it). The error's own text is never shown.
    static func problem(for error: any Error) -> LibraryProblem? {
        switch error {
        case let launch as LaunchProblem: return launch.problem
        case HomeTransportError.offline, is URLError, SessionError.syncRequired,
             JoinError.rejected(code: "unavailable", detail: _),
             JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _):
            return nil
        case JoinError.rejected(code: "newerFormat", detail: _), JoinError.refused(status: _, code: "newerFormat"):
            return .updateRequired
        case let colophon as ColophonError where colophon.isNewerFormat:
            return .updateRequired
        case JoinError.refused(status: 404, code: _), JoinError.refused(status: 410, code: _):
            return .homeGone
        case is SessionKeyFailure, is KeyCustodyError, KeyProviderError.hardwareUnavailable, KeyProviderError.presenceFailed:
            return .keysUnavailable
        case StorageError.unavailable(let reason):
            if isDiskFull(reason) { return .deviceFull }
            if reason.hasPrefix("Keychain") { return .keysUnavailable }
            return .other
        default:
            return .other
        }
    }

    /// The storage layer reports a full disk with the system's own text for `ENOSPC`.
    static func isDiskFull(_ reason: String) -> Bool {
        reason.hasSuffix(String(cString: strerror(ENOSPC)))
    }

    /// The problem a session that restored but can't be used names, by its phase.
    private static func problem(phase: SessionPhase) -> LibraryProblem {
        switch phase {
        case .updateRequired, .stopped: .updateRequired
        case .failed(.keysUnavailable): .keysUnavailable
        default: .other
        }
    }

    private func launch(tryQuietPasskey: Bool, expires: Duration?, selectedLibrary: String? = nil) async throws {
        testLibraryEnds = nil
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
                asideLibraries = pair
                if note.joiningKeptFrom == account {
                    app = try keptApp(note.account)
                    try await launch(tryQuietPasskey: false, expires: nil, selectedLibrary: note.account)
                    return
                }
                if try await reopenKept(pair) { return }
                if try await resumeJourney(pair) { return }
                setJourney(pair, working: .earlier, step: .found)
                state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
                return
            }
            guard hasCurrentKey, let note, records.account == note.account else {
                if note == nil, try await finishUnfinishedLibrary(records) { return }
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
                } catch {
                    // Any later step of the quiet attempt (a second passkey sheet cancelled, Face ID failed, the
                    // passkey's library gone or its home offline) still lets the app open a library of its own, as a
                    // cancelled first sheet does, unless the attempt already chose this device's library.
                    guard try app.keychain.account() == nil else { throw error }
                    Self.log.notice("quiet passkey did not finish: \(Self.kind(of: error), privacy: .public)")
                    let kind = Self.notice(for: error)
                    refused = kind == .passkeyCancelled ? .passkeyCancelledMadeLibrary : .passkeyLibraryNotReached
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
            else {
                state = .waiting(waitingScreen(for: request, note: note))
                await askAtHome(request)
            }
        case .opened(let candidate):
            var keepSession = false
            defer { if !keepSession { candidate.stopSync() } }
            if note.home != nil { await candidate.syncNow() }
            if candidate.combinedInto != nil, candidate.libraryID == note.account, !candidate.hasUsableContent {
                session = candidate
                state = .open(.returning)
                keepSession = true
                return
            }
            if let memberID, let revoked = candidate.members.first(where: { $0.id == memberID && $0.revokedAt != nil }) {
                var since: Date?
                if let seq = revoked.revokedAt { since = await Self.entryDates(of: candidate)[seq] }
                let removed = RemovedDevice(since: since, canStillRead: candidate.hasUsableContent,
                                            canUsePasskey: await libraryHasPasskey())
                await candidate.lock()
                try showRemoval(removed, account: note.account, member: memberID)
                return
            }
            guard candidate.memberID == memberID, candidate.libraryID == note.account, candidate.hasUsableContent else {
                if candidate.phase == .waitingForApproval, records.hasRecords {
                    await foundRecords(records)
                    return
                }
                throw LaunchProblem(problem: Self.problem(phase: candidate.phase))
            }
            if let address = note.home {
                let expected = settings.defaultHomeBase.appendingPathComponent(note.account)
                let isDefault = normalizedAddress(address) == normalizedAddress(expected)
                home = LibraryHome(name: note.homeLabel, address: address, isDefault: isDefault)
            }
            // A test library past its end no longer syncs: say so, rather than "Not syncing" for ever.
            let ends = await candidate.testLibraryEnd()
            if let ends, ends <= settings.now() {
                await candidate.lock()
                throw LaunchProblem(problem: .testLibraryEnded(ends))
            }
            testLibraryEnds = ends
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
            // The home answering with a refusal is not "until your home answers": it gets its own words.
            if let refusal = Self.refusal(in: candidate) { notice = LibraryNotice(kind: .homeRefusedChanges(refusal)) }
            else if candidate.settledSyncState == .unauthorized { notice = LibraryNotice(kind: .homeRefusedChanges(.other)) }
            else if isOffline { notice = LibraryNotice(kind: .notSyncing) }
            keepSession = true
            if note.ownerPasskey == nil, hasOwner { declareCatalog(in: candidate) }
        }
    }

    /// A first open that stopped between writing the new library's records and storing the device's note (the app was
    /// closed or killed): the records are this device's own library, made by its keys, which are still here. Finish the
    /// note and open it as the first open would have, instead of calling it "your library from another device".
    private func finishUnfinishedLibrary(_ records: LibraryRecords) async throws -> Bool {
        guard let account = records.account, records.localOnly, try app.keychain.account() == nil,
              try app.keychain.hasMemberKey(), try app.keychain.hasOwnerKey() else { return false }
        let member = try await KeyCustody.keyID(of: app.keychain.keys)
        let ownerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        let candidate = ColophonSession(configuration: app.configuration(home: nil, owner: app.keychain.ownerKeys),
                                        expectedAccount: account, deviceKeychain: app.keychain)
        await candidate.restore()
        guard candidate.libraryID == account, candidate.memberID == member, candidate.hasUsableContent,
              candidate.homes.isEmpty, ColophonDevice.hasControl(ownerID, in: candidate) else {
            candidate.stopSync()
            return false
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
        try await openCreated(candidate)
        return true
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
            testLibraryEnds = await candidate.testLibraryEnd()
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
        let recovery = controllers.filter { $0.form == .webauthn && $0.hasSlot && $0.roles.contains(.recover)
            && !$0.provisional && !$0.suspended }
        if recovery.contains(where: { $0.key.rp == settings.relyingParty }) { return .passkey }
        let raw = controllers.filter { $0.form != .webauthn && $0.roles.contains(.control) && !$0.suspended && !$0.provisional }
        guard !raw.isEmpty || recovery.isEmpty else { return .securityKeysOnly }
        // A key that changes the library's keys and is neither a passkey nor this device's own: a computer's (the
        // `colophon` command) or another device's. "On this device only" would be wrong there.
        if !raw.isEmpty, !raw.contains(where: { $0.id == deviceOwnerID }) { return .keyHeldElsewhere }
        return .thisDeviceOnly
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
        if case .waiting(let waiting) = state { return waiting.canUsePasskey }
        // A removed device comes back with a fresh key that the library's passkey lets in (`prepareComeBack`).
        if case .removed(let removed) = state { return removed.canUsePasskey }
        // With no library open, a passkey opens a library only on a device that holds no library of its own yet:
        // one that knows its library (offline, or can't open it) opens that one, or leaves it first.
        guard let session else { return (try? app.keychain.account()) == nil }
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
        var waitingFor: String?
        if case .waiting = previous, let note = try? app.keychain.account() {
            do { try app.keychain.deselect(note.account) } catch {
                isWorking = false
                notice = LibraryNotice(kind: Self.notice(for: error))
                return
            }
            waitingFor = note.account
        }
        if replacing == nil { state = .signingIn }
        defer { isWorking = false }
        passkeySetAside = nil
        do {
            _ = try await openWithPasskey(immediatelyAvailable: false, replacing: replacing, typedHome: typedHome)
        } catch {
            Self.trace(error)
            Self.log.notice("passkey sign-in failed: \(Self.kind(of: error), privacy: .public)")
            let kind = Self.notice(for: error)
            if let waitingFor, (try? app.keychain.account()) == nil {
                try? app.keychain.reselect(waitingFor, abandoning: nil)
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
                    restored = await putBack(aside, library: old, abandoning: (try? app.keychain.account())?.account,
                                             discarding: ["authority/", "receipts/", "heads/"])
                }
                await performLaunch(quietPasskey: false)
                notice = LibraryNotice(kind: .joinFailed(Self.joinProblem(for: error), restored: restored))
            } else {
                state = previous
                notice = LibraryNotice(kind: kind)
            }
        }
        passkeySetAside = nil
    }
    /// The library passkey sign-in set aside on its way to another, until that one opened.
    @ObservationIgnored private var passkeySetAside: SetAsideRecords?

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
        let newID = try accountKeyId(signing: descriptor.signing)
        reloadPendingKey()
        // The library's other passkeys and security keys co-sign when this device can ask for them: with every key that
        // can change keys signing, the new key takes effect at once instead of after the recovery delay. A key being
        // replaced is left out (it may be the lost one). If a co-signer's prompt is turned down, the change is sent
        // without it and waits.
        let cosigners = try otherOwnerKeys(in: session, excluding: [newID] + (replacing.map { [$0] } ?? []))
        let outcome: HomesAppointment
        do {
            do {
                outcome = try await session.appointHomes(homes, adding: (key, pending.label, Self.ownerRoles), cosigners: cosigners)
            } catch where !cosigners.isEmpty && Self.notice(for: error) == .passkeyCancelled {
                outcome = try await session.appointHomes(homes, adding: (key, pending.label, Self.ownerRoles))
            }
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
            // Waiting the library's recovery delay: say until when. The step is kept on this device, so Keys shows the
            // key as waiting, with its date, and offers to finish it after that, after a relaunch too.
            let due = session.notices.pending.first { $0.adds.contains(newID) }?.dueMs.map(Self.date)
            notice = LibraryNotice(kind: .keyWaiting(name: pending.label, until: due))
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
            } catch let refused as HomeProvisioning.Refused {
                notice = LibraryNotice(kind: Self.notice(for: refused))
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
    private func otherOwnerKeys(in session: ColophonSession, excluding excluded: [String] = []) throws -> [any AsyncKeyProvider] {
        try session.libraryKeys.compactMap { controller -> (any AsyncKeyProvider)? in
            guard controller.id != deviceOwnerID, !excluded.contains(controller.id), controller.form == .webauthn, controller.roles.contains(.control),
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
        if pendingKeyHeld?.note == pending { pendingKeyHeld = nil }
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
            guard let key = keys.first(where: { $0.id == id && !$0.isLastOwner && !$0.isWaiting }) else { throw SessionError.invalidCommand }
            try await removeLibraryKey(key, in: session)
        }
    }

    /// Removes one key and says when, if its removal waits: the library's recovery delay (another device's key can stop
    /// it until then), or, under rules of the library's own that make changes wait, the computer proposes it.
    private func removeLibraryKey(_ key: LibraryKey, in session: ColophonSession) async throws {
        let retained = try retainedPasskeys(in: session, excluding: [key.id])
        do {
            try await session.removeLibraryKey(key.id, keeping: retained)
        } catch SessionError.invalidCommand {
            let delay = await session.changeDelay()
            guard delay > 0 else { throw SessionError.invalidCommand }
            notice = LibraryNotice(kind: .changeNeedsProposal(until: settings.now().addingTimeInterval(delay)))
            return
        }
        if session.hasConfiguredHomes { await session.syncNow() }
        if session.libraryKeys.contains(where: { $0.id == key.id }) {
            let due = session.notices.pending.first { $0.removes.contains(key.id) }?.dueMs.map(Self.date)
            notice = LibraryNotice(kind: .keyRemovalWaiting(name: key.name, until: due))
        }
    }

    /// After `useLibrary(address:)`: opens the library once the request was approved, or stays in `.waiting`. A check
    /// that can't reach the home keeps the code up and says so; a request past its end stops being checked.
    public func checkAgain() async {
        guard case .waiting(var waiting) = state else { return unavailableAction() }
        // A check already running answers this one too.
        guard !isWorking else { return }
        if waiting.hasEnded { return }
        if let ends = waiting.ends, ends <= settings.now() {
            // Past its end no device allows the request: the screen offers Ask Again and Stop Asking instead.
            waiting.hasEnded = true
            state = .waiting(waiting)
            return
        }
        await performLaunch(quietPasskey: false, checking: true)
    }
    /// When the waiting screen last heard from the home that this device is still waiting.
    public private(set) var waitingCheckedAt: Date?

    /// Gives up on the library this device asked to join. The library it had before is put back when there was one;
    /// otherwise the app opens a new library of its own on this device.
    public func stopWaiting() async {
        guard case .waiting = state, !isWorking else { return unavailableAction() }
        isWorking = true
        atHome = nil
        if let meeting = answeredMeeting {
            answeredMeeting = nil
            await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
        }
        var restored = false
        do {
            if let note = try app.keychain.account() {
                if let aside = note.joiningSetAside, let library = note.joiningInsteadOf {
                    restored = await putBack(aside, library: library, abandoning: note.account)
                }
                if !restored {
                    Self.forgetPutBack(app.keychain, note.account)
                    try app.keychain.deselect(note.account)
                }
            }
        } catch {
            isWorking = false
            Self.trace(error)
            notice = LibraryNotice(kind: Self.notice(for: error))
            return
        }
        isWorking = false
        await performLaunch(quietPasskey: false)
        if case .open = state { notice = LibraryNotice(kind: .joinStopped(restored: restored)) }
    }

    /// Makes a new request after the last one ended unanswered, and waits again.
    public func askAgain() async {
        guard case .waiting(let waiting) = state, waiting.hasEnded || waiting.declined != nil, !isWorking else {
            return unavailableAction()
        }
        isWorking = true
        defer { isWorking = false }
        // The new request takes the declined or ended one's place at the home, with no answer yet.
        atHome = nil
        do {
            guard let note = try app.keychain.account(), let member = note.memberID,
                  let medium = try app.records.resolve() as? FolderMedium else { throw SessionError.destinationChanged }
            // The ended request is this device's own, unanswered: a new one (a new `created`) takes its place.
            let stored = medium.folder.appendingPathComponent(OwnRequest.path(member))
            if FileManager.default.fileExists(atPath: stored.path) { try FileManager.default.removeItem(at: stored) }
            try await launch(tryQuietPasskey: false, expires: nil)
        } catch {
            Self.trace(error)
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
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
        // What is in the library does not hide this choice: every way to another library confirms first, naming what
        // the library on this device holds in every app (`contentsIfSetAside()`), and puts it back if the join fails.
        return others.isEmpty
    }

    public func contentsIfSetAside() async -> LibraryContents? {
        guard canUseAnotherLibrary || canSignInWithPasskey, let account = session?.libraryID,
              let parts = try? await LibraryRecords.contents(app.records), !parts.isEmpty else { return nil }
        let note = try? app.keychain.account()
        let apps = note?.account == account ? note?.apps ?? [] : []
        return LibraryContents(parts: parts, otherApps: apps.filter { $0 != settings.appName })
    }

    public var signInNeedsLeaveFirst: Bool {
        guard allowsDeviceLibraryActions, let session, case .open = state else { return false }
        return !canSignInWithPasskey && session.hasUsableContent && (home != nil || !session.homes.isEmpty)
    }

    /// Only a key that changes the library's keys admits a device (`approve` signs with the owner).
    public var canLetDevicesIn: Bool { canChangeKeys }

    /// Puts back the library a join set aside, and selects it again. False when it could not be put back: its records
    /// stay in the set-aside folder, untouched.
    private func putBack(_ aside: SetAsideRecords, library: String, abandoning target: String?,
                         discarding: [String] = []) async -> Bool {
        do {
            try await LibraryRecords.putBack(aside, to: app.records, privateContainer: app.privateContainer, discarding: discarding)
            try app.keychain.reselect(library, abandoning: target)
            return true
        } catch {
            Self.log.error("put back failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            return false
        }
    }

    /// Why a join failed, in the words a person reads.
    private static func joinProblem(for error: any Error) -> JoinProblem {
        switch error {
        case HomeTransportError.offline: .offline
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _): .homeBusy
        case JoinError.refused, HomeTransportError.invalidRequest, HomeTransportError.insecureEndpoint, SessionError.insecureHome,
             JoinError.rejected(code: "unavailable", detail: _): .homeUnreachable
        default: .other
        }
    }

    /// The verified history names this device as removed, or its access as ended (not "not yet let in").
    private static func isRemoval(_ error: any Error) -> Bool {
        if case JoinError.rejected(let code, _) = error { return code == "refused:revoked" || code == "refused:expired" }
        return false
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
        // The request names this device's member in the open library as the key's holder.
        guard let session else { return nil }
        do {
            let descriptor = try await app.keychain.ownerKeys.keyDescriptor()
            requestedDeviceKey = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
            // The key names this device's own name in the library and, as its holder, this device: so Devices can show
            // which device holds which key, and removing the device removes its key too.
            let label = session.members.first { $0.id == session.memberID }?.label ?? name
            let spec = ControllerSpec(key: descriptor, label: label, roles: [.approve, .control, .recover], verification: false,
                                      holder: session.memberID, audiences: [])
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
    /// it, as `useLibrary(address:)` does. Nothing is set aside when nothing is found, and the notice says why. Cancelling
    /// the calling task stops the lookup.
    public func findHostedLibrary(setupCode: String?) async {
        guard let find = settings.findHosted, canUseAnotherLibrary, !isWorking else { return }
        let code = setupCode.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.flatMap { $0.isEmpty ? nil : $0 }
        isWorking = true
        notice = nil
        let found: (account: String, home: URL)?
        do {
            found = try await find(code)
            try Task.checkCancellation()
        } catch {
            isWorking = false
            if error is CancellationError { return }
            notice = LibraryNotice(kind: .hostedLookup(error as? HomeLookupFailure ?? .unreachable))
            return
        }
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
            // A saved note from an earlier address join that failed without a put-back would otherwise promise one here.
            note.joiningInsteadOf = nil
            note.joiningSetAside = nil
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
            Self.trace(error)
            if session == nil { state = .unreachable }
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
        return state
    }

    /// The note left behind once a join is given up must not promise a put-back the next time it is used.
    private static func forgetPutBack(_ keychain: DeviceKeychain, _ account: String) {
        try? keychain.updateAccount(account) { note in
            note.joiningInsteadOf = nil
            note.joiningSetAside = nil
        }
    }

    public func useLibrary(address: String) async {
        guard !isWorking else { return }
        guard let target = Self.parseAddress(address) else {
            notice = LibraryNotice(kind: .notALibraryAddress)
            return
        }
        guard canUseAnotherLibrary else { return unavailableAction() }
        await switchLibrary(to: target)
    }

    /// Whether `text` has the shape of a library address (`<library ID> <https home>`), for a screen to check as it is typed.
    public nonisolated static func isLibraryAddress(_ text: String) -> Bool { parseAddress(text) != nil }

    private func switchLibrary(to target: (account: String, home: URL)) async {
        var aside: (records: SetAsideRecords, library: String)?
        await manage { session in
            // The selected library is the open one, or, while a journey works on the earlier library, the kept one: a
            // failed join selects it again, and the earlier library's records come back where the journey reads them.
            guard target.account != session.libraryID, let account = session.libraryID,
                  let selected = try app.keychain.account()?.account, target.account != selected,
                  selected == account || asideLibraries == LibraryPair(source: account, kept: selected)
            else { throw SessionError.destinationChanged }
            await session.lock()
            let keychain = app.keychain
            let records: SetAsideRecords
            do {
                records = try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                    try keychain.deselect(selected)
                }
            } catch {
                await session.unlock()
                throw error
            }
            self.session = nil
            pendingApproval = nil
            waitingRequests = []
            home = nil
            state = .starting
            aside = (records, selected)
        }
        guard let aside else { return }
        isWorking = true
        defer { isWorking = false }
        do {
            let opening = try await ColophonDevice.join(app, account: target.account, home: target.home,
                                                        homeLabel: target.home.host() ?? "")
            // Remember what to put back, with the request, so Stop Asking can do it after a relaunch too.
            try? app.keychain.updateAccount(target.account) { note in
                note.joiningInsteadOf = aside.library
                note.joiningSetAside = aside.records
                // An address join is not the kept-library journey: no earlier journey's words carry over.
                note.joiningKeptLabel = nil
                note.joiningKeptFrom = nil
            }
            switch opening {
            case .waiting(let request):
                state = .waiting(waitingScreen(for: request, note: try? app.keychain.account()))
                await askAtHome(request)
            case .noAccount: throw SessionError.destinationChanged
            case .opened(let candidate):
                candidate.stopSync()
                await performLaunch(quietPasskey: false)
            }
        } catch {
            Self.log.error("join failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            let problem = Self.joinProblem(for: error)
            // Nothing was joined: put back the library this device had, as it was.
            let restored = await putBack(aside.records, library: aside.library, abandoning: target.account)
            if !restored, let note = try? app.keychain.account(), note.account == target.account {
                Self.forgetPutBack(app.keychain, note.account)
                try? app.keychain.deselect(note.account)
            }
            await performLaunch(quietPasskey: false)
            notice = LibraryNotice(kind: .joinFailed(problem, restored: restored))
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

    /// How long a device's request to join can be allowed after it was made. The `colophon` CLI keeps the same rule
    /// (`colophon_core::v05::members::JOIN_REQUEST_LIFETIME_MS`): a device allows no request older than this, and the
    /// waiting device shows when its request ends and offers to ask again.
    public nonisolated static let requestLifetime: TimeInterval = 7 * 86_400

    /// When a device's request to join (an envelope) stops being one a device allows: its `created` plus
    /// `requestLifetime`. Nil for an app's or agent's request, which keeps no such end.
    nonisolated static func requestEnd(_ raw: Data) -> Date? {
        guard let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let text = envelope["body"] as? String,
              let body = Data(base64Encoded: text), let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              value["kind"] as? String == "device",
              let created = value["created"] as? String, let made = try? Date(created, strategy: .iso8601) else { return nil }
        return made.addingTimeInterval(requestLifetime)
    }

    /// The waiting screen for a request: its envelope as one base64url line, which `colophon approve` and another
    /// device's Let a Device In read.
    static func waiting(for request: DeviceRequest, keptLabel: String? = nil) -> WaitingForDevice {
        var waiting = WaitingForDevice(code: SessionWorker.base64url(request.request), link: nil, approvers: [], canUsePasskey: false)
        waiting.keptLibraryLabel = keptLabel
        waiting.ends = requestEnd(request.request)
        return waiting
    }

    /// The waiting screen with what this device knows: whether a passkey can be asked for here, whether stopping puts a
    /// library back, and whether the request has ended.
    private func waitingScreen(for request: DeviceRequest, note: DeviceAccount?) -> WaitingForDevice {
        var waiting = Self.waiting(for: request, keptLabel: note?.joiningKeptLabel)
        waiting.canUsePasskey = ceremonies.supportsPRF(kind: .passkey)
        waiting.putsBackLibrary = note?.joiningSetAside != nil && note?.joiningInsteadOf != nil
        waiting.hasEnded = waiting.ends.map { $0 <= settings.now() } ?? false
        if let atHome, atHome.member == request.memberID {
            waiting.atHome = atHome.kept
            waiting.declined = atHome.declined
        }
        waiting.answeredBy = answeredMeeting?.from
        return waiting
    }

    /// Puts this device's request in its library's home's inbox, so the library's devices see it without scanning, and
    /// reads the answer there on each check: a Don't Allow shows on the waiting screen. A home that keeps no inbox, or
    /// can't be reached, leaves the code as the way in. A meeting a device of the library answered gets the request too.
    private func askAtHome(_ request: DeviceRequest) async {
        guard let base = URL(string: request.home) else { return }
        let transport = inboxTransport
        var answer: HomeInbox.Status?
        if atHome?.member == request.memberID, atHome?.kept == true {
            answer = try? await HomeInbox.status(memberID: request.memberID, base: base, transport: transport)
        }
        if answer == nil { answer = try? await HomeInbox.post(request: request.request, base: base, transport: transport) }
        atHome = (request.memberID, answer != nil, answer?.declined)
        if let meeting = answeredMeeting, !meeting.delivered, OwnRequest.account(request.request) == request.account {
            if (try? await HomeInbox.deliverMeeting(id: meeting.id, request: request.request, place: meeting.place,
                                                     transport: transport)) != nil {
                answeredMeeting?.delivered = true
            }
        }
        guard case .waiting(var waiting) = state, waiting.code == SessionWorker.base64url(request.request) else { return }
        waiting.atHome = answer != nil
        waiting.declined = answer?.declined
        waiting.answeredBy = answeredMeeting?.from
        state = .waiting(waiting)
    }

    // MARK: Devices waiting at the home

    public func refreshRequests() async {
        guard allowsDeviceLibraryActions, let session, case .open = state, session.hasConfiguredHomes else {
            waitingRequests = []
            return
        }
        let context = session.context
        do {
            let call = try await session.inboxCall(method: "GET", path: "/requests")
            let entries = try await HomeInbox.list(base: call.home, authorization: call.authorization, transport: inboxTransport)
            guard session.context == context, self.session === session else { return }
            let now = settings.now()
            waitingRequests = entries.compactMap { Self.joinRequest($0, library: session.libraryID, now: now) }
                .filter { $0.id != session.memberID }
                .sorted { $0.asked < $1.asked }
        } catch HomeInbox.Failure.notFound {
            // The home keeps no inbox: requests come by code only.
            waitingRequests = []
        } catch {
            // Offline or refused: the last list stays until a read succeeds.
            Self.trace(error)
        }
    }

    public func watchRequests(every interval: Duration) async {
        while !Task.isCancelled {
            await refreshRequests()
            do { try await Task.sleep(for: interval) } catch { return }
        }
    }

    /// A request as the inbox keeps it, checked again here: signed by the key it names, a device's, for this library, and
    /// not ended. Anything else is left out, whatever the home says.
    nonisolated static func joinRequest(_ entry: HomeInbox.Entry, library: String?, now: Date) -> LibraryJoinRequest? {
        guard let library, let info = try? accountRequestInfo(raw: entry.request), info.member == entry.id, info.kind == .device,
              OwnRequest.account(entry.request) == library, let ends = requestEnd(entry.request), ends > now else { return nil }
        let asked = AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: entry.request)
        return LibraryJoinRequest(id: info.member, name: info.label, reads: asked.namespaces, changes: asked.writeNamespaces,
                                  suggests: asked.proposeNamespaces, asked: entry.asked, ends: ends,
                                  code: SessionWorker.base64url(entry.request))
    }

    public func dontAllow(_ request: LibraryJoinRequest) async {
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return
        }
        await manage { session in
            if let approval = pendingApproval, approval.asking.id == request.id {
                pendingApproval = nil
                try? await session.abandonApproval(approval.scanned.pairing)
            }
            try await declineAtHome(request.id, in: session)
        }
    }

    private func declineAtHome(_ id: String, in session: ColophonSession) async throws {
        let call = try await session.inboxCall(method: "POST", path: "/requests/\(id)/decline")
        _ = try await HomeInbox.decline(id: id, base: call.home, authorization: call.authorization, transport: inboxTransport)
        waitingRequests.removeAll { $0.id == id }
    }

    // MARK: From Another Device, by a short code

    public func askAnotherDevice() async {
        guard canAskAnotherDevice, !isWorking, let place = HomeInbox.meetingPlace(settings.defaultHomeBase) else {
            return unavailableAction()
        }
        isWorking = true
        defer { isWorking = false }
        let transport = inboxTransport
        if let meeting { await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: transport) }
        meeting = nil
        anotherDevice = nil
        // A code already showing elsewhere is taken (409): another one is drawn.
        for _ in 0..<3 {
            let code = HomeInbox.newCode()
            guard let id = HomeInbox.meetingID(code: code) else { continue }
            do {
                let opened = try await HomeInbox.openMeeting(id: id, label: app.deviceLabel, place: place, transport: transport)
                meeting = (id, place)
                anotherDevice = AnotherDeviceCode(code: code, ends: opened.ends)
                return
            } catch HomeInbox.Failure.refused(status: 409, code: _) {
                continue
            } catch {
                Self.trace(error)
                notice = LibraryNotice(kind: Self.notice(for: error))
                return
            }
        }
        notice = LibraryNotice(kind: .couldNotFinish)
    }

    public func watchAnotherDevice(every interval: Duration) async {
        while !Task.isCancelled, let meeting, var code = anotherDevice {
            if code.ends <= settings.now() { return endAnotherDevice() }
            do {
                let read = try await HomeInbox.readMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
                guard self.meeting?.id == meeting.id else { return }
                if let answer = read.answer {
                    guard let target = Self.parseAddress("\(answer.account) \(answer.home.absoluteString)") else {
                        return endAnotherDevice()
                    }
                    self.meeting = nil
                    anotherDevice = nil
                    answeredMeeting = (meeting.id, meeting.place, answer.from, false)
                    // The same join as a typed address: what this device holds is set aside, and put back if it fails.
                    await switchLibrary(to: target)
                    if case .waiting = state { return }
                    answeredMeeting = nil
                    await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
                    return
                }
                code.cannotReachHome = false
            } catch HomeInbox.Failure.notFound {
                return endAnotherDevice()
            } catch {
                code.cannotReachHome = true
            }
            if self.meeting?.id == meeting.id { anotherDevice = code }
            do { try await Task.sleep(for: interval) } catch { return }
        }
    }

    private func endAnotherDevice() {
        meeting = nil
        anotherDevice?.hasEnded = true
    }

    public func stopAskingAnotherDevice() async {
        if let meeting { await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport) }
        meeting = nil
        anotherDevice = nil
    }

    public func letIn(shortCode: String) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session, let account = session.libraryID, let home else { return nil }
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return nil
        }
        letInProblem = .codeNotFound
        guard let id = HomeInbox.meetingID(code: shortCode), let place = HomeInbox.meetingPlace(settings.defaultHomeBase) else {
            return nil
        }
        let context = session.context
        let transport = inboxTransport
        do {
            var meeting = try await HomeInbox.answerMeeting(id: id, account: account, home: home.address, from: app.deviceLabel,
                                                            place: place, transport: transport)
            awaitingCodeFrom = meeting.label
            defer { awaitingCodeFrom = nil }
            while meeting.request == nil {
                guard meeting.ends > settings.now() else { return nil }
                try await Task.sleep(for: .seconds(2))
                meeting = try await HomeInbox.readMeeting(id: id, place: place, transport: transport)
            }
            await HomeInbox.closeMeeting(id: id, place: place, transport: transport)
            guard let request = meeting.request, self.session === session, session.context == context else { return nil }
            return await read(code: SessionWorker.base64url(request))
        } catch is CancellationError {
            letInProblem = nil
            await HomeInbox.closeMeeting(id: id, place: place, transport: transport)
            return nil
        } catch HomeInbox.Failure.notFound {
            return nil
        } catch HomeInbox.Failure.refused(status: 409, code: _) {
            // Answered by another device already.
            return nil
        } catch {
            Self.trace(error)
            letInProblem = .cannotReachHome
            return nil
        }
    }

    public private(set) var letInProblem: LetInProblem?

    public func read(code: String) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return nil }
        isWorking = true
        letInProblem = .notARequest
        defer { isWorking = false }
        if let pendingApproval { try? await session.abandonApproval(pendingApproval.scanned.pairing) }
        pendingApproval = nil
        let context = session.context
        guard let envelope = Self.requestEnvelope(code) else { return nil }
        // Tell apart the codes people mix up, before the request is checked.
        if let object = try? JSONSerialization.jsonObject(with: envelope) as? [String: Any], object["keyRequest"] != nil {
            letInProblem = .keyRequest
            return nil
        }
        if let named = OwnRequest.account(envelope), named != session.libraryID {
            letInProblem = .otherLibrary
            return nil
        }
        if let ends = Self.requestEnd(envelope), ends <= settings.now() {
            letInProblem = .ended(ends)
            return nil
        }
        guard let scanned = try? await session.scanRequest(envelope), session.context == context else { return nil }
        let request = scanned.request
        let kind: DeviceAsking.Kind? = switch request.kind {
        case .device: .device
        case .app: .app
        case .agent: .agent
        default: nil
        }
        guard let kind, request.id != session.memberID else {
            if request.id == session.memberID { letInProblem = .thisDevice }
            try? await session.abandonApproval(scanned.pairing)
            return nil
        }
        letInProblem = nil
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
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return
        }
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
            waitingRequests.removeAll { $0.id == asking.id }
            if session.hasConfiguredHomes {
                await session.syncNow()
                // The other device reads its admission from the home: until the change is there, it keeps waiting.
                if isOffline || !session.homeFaults.isEmpty { notice = LibraryNotice(kind: .letInNotSent(name: asking.name)) }
            }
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
            // A request that also waits at the home is declined there, so the asking device hears the answer.
            if waitingRequests.contains(where: { $0.id == asking.id }) { try? await declineAtHome(asking.id, in: session) }
        }
    }

    public func removeDevice(_ id: String) async {
        await manage { session in
            guard let device = devices.first(where: { $0.id == id && !$0.isThisDevice }) else { throw SessionError.invalidCommand }
            // Its key of the library goes with it, or a lost phone could still change the library's keys and homes.
            let key = device.keyID.flatMap { keyID in keys.first { $0.id == keyID && !$0.isLastOwner } }
            do {
                try await session.revoke(memberID: id, publish: true)
            } catch SessionError.invalidCommand {
                let delay = await session.changeDelay()
                guard delay > 0 else { throw SessionError.invalidCommand }
                notice = LibraryNotice(kind: .changeNeedsProposal(until: settings.now().addingTimeInterval(delay)))
                return
            }
            if let key { try await removeLibraryKey(key, in: session) }
        }
    }

    public func changeAccess(_ id: String, reads: [String], suggests: [String], changes: [String], ends: Date?) async {
        await manage { session in
            guard id != session.memberID,
                  let member = session.members.first(where: { $0.id == id && $0.revokedAt == nil && !$0.provisional && !$0.home })
            else { throw SessionError.invalidCommand }
            let writes = Set(member.grant?.writable ?? []), proposes = Set(member.grant?.proposalOnly ?? [])
            let readsNow = Set(member.grant?.readable ?? [])
            // Each part at the highest level asked for it, and only what it doesn't have yet: access only widens here.
            var records: [[String: String]] = []
            for part in Set(changes) where !writes.contains(part) { records.append(["namespace": part, "access": "write"]) }
            for part in Set(suggests) where !changes.contains(part) && !writes.contains(part) && !proposes.contains(part) {
                records.append(["namespace": part, "access": "propose"])
            }
            for part in Set(reads) where !changes.contains(part) && !suggests.contains(part)
                && !writes.contains(part) && !proposes.contains(part) && !readsNow.contains(part) {
                records.append(["namespace": part, "access": "read"])
            }
            records.sort { ($0["namespace"] ?? "") < ($1["namespace"] ?? "") }
            // A new end first: access that ended starts again before it is given more.
            let had = Self.end(member.expiresMs)
            let now = settings.now()
            let renew: Date? = switch (ends, had) {
            case (nil, nil): nil
            // No end: the protocol's last date.
            case (nil, .some): Self.date(Self.noEndMs)
            case (.some(let end), nil): end
            case (.some(let end), .some(let old)): end != old || old < now ? end : nil
            }
            if let renew { try await session.renewAccess(memberID: id, until: renew) }
            if !records.isEmpty {
                let arguments = try JSONSerialization.data(withJSONObject: ["member": id, "records": records], options: [.sortedKeys])
                let delay = await session.changeDelay()
                try await session.performAct("member.access", arguments: arguments)
                if delay > 0 {
                    notice = LibraryNotice(kind: .accessWaiting(name: member.label, until: settings.now().addingTimeInterval(delay)))
                }
            }
            if session.hasConfiguredHomes { await session.syncNow() }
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
            var row = LibrarySuggestion(id: item.id, namespace: item.namespace, from: names[item.proposer].flatMap { $0.isEmpty ? nil : $0 } ?? LibraryFlowWords.Suggestions.unknownSuggester,
                                        kind: item.kind, line: line(of: item.payload))
            if item.namespace == "library", item.kind == "app" {
                row.line = "The suggested app is unavailable."
                if let app = try? JSONDecoder().decode(LibraryApp.self, from: item.payload),
                   !app.name.isEmpty, !app.link.isEmpty, app.id == item.proposer {
                    do {
                        let existing = try await session.libraryApp(id: app.id)
                        row.destination = existing ?? app
                        if let existing, existing != app, existing.name == app.name, existing.publisher == app.publisher {
                            // The same app with a new way in: say it changed, never show the link itself.
                            row.line = "\(app.name) by \(app.publisher) changed how it opens items"
                        } else if let existing, existing != app {
                            row.line = "Open items with \(app.name) by \(app.publisher) instead of \(existing.name) by \(existing.publisher)"
                        } else {
                            row.line = "Use \(app.name) by \(app.publisher) to open items"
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
            try app.keychain.deselect(removed.account, revision: removed.revision)
            try app.keychain.replaceMemberKey()
            removedSelection = nil
            return true
        } catch {
            Self.trace(error)
            notice = LibraryNotice(kind: .couldNotFinish)
            return false
        }
    }

    /// When each authority entry was signed, by seq, from the verified history; empty when it can't be told for certain.
    static func entryDates(of session: ColophonSession) async -> [UInt64: Date] {
        guard let head = try? await session.acceptedAuthorityHead().sequence, let ledger = try? await session.ledger() else { return [:] }
        struct Line: Decodable { let at: String; let event: String }
        guard let lines = try? JSONDecoder().decode([Line].self, from: ledger) else { return [:] }
        // The history's own entries come in seq order; the other lines are about records.
        let entries = lines.filter { !["wrote", "held", "refused"].contains($0.event) }
        guard entries.count == Int(head) else { return [:] }
        var dates: [UInt64: Date] = [:]
        let precise = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        for (index, line) in entries.enumerated() {
            if let at = (try? Date(line.at, strategy: .iso8601)) ?? (try? precise.parse(line.at)) { dates[UInt64(index + 1)] = at }
        }
        return dates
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
        removalLock = Task { [weak self] in
            var since: Date?
            if let seq = revokedAt { since = await Self.entryDates(of: current)[seq] }
            await current.lock()
            guard let self, case .removed = self.state, self.removedSelection?.member == member else { return }
            self.state = .removed(RemovedDevice(since: since, canStillRead: false, canUsePasskey: await self.libraryHasPasskey()))
        }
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
            // A library this device selected but never received holds nothing to keep aside.
            var nothingHere = false
            if stuck != nil {
                nothingHere = (try? await LibraryRecords.inspect(app.records, now: settings.now()).hasRecords) != true
            }
            do {
                if nothingHere { try keychain.deselect(account) }
                else {
                    try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                        try keychain.deselect(account, revision: removed?.revision)
                    }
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
        } catch { Self.trace(error); notice = LibraryNotice(kind: Self.notice(for: error)) }
    }

    /// The library this device selected but can't open, when the problem lets the person leave it.
    private var stuckLibrary: String? {
        guard case .cannotOpen(let problem) = state, problem.canLeave else { return nil }
        return try? app.keychain.account()?.account
    }

    private func manage(_ action: (ColophonSession) async throws -> Void) async {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do { try await action(session) }
        catch { Self.trace(error); notice = LibraryNotice(kind: Self.notice(for: error)) }
    }

    /// Debug builds only: the error behind a notice, for the developer's console. Never in a release build.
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

    static func trace(_ error: any Error) {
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

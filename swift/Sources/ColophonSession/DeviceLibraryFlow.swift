import ColophonKit
import ColophonKeys
import Foundation
import Observation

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
    /// The Apple suite's shared carrier. Pass it as `sharedRecords` in each entitled app.
    public static let appleLibraryRecords: StorageLocation = .iCloud(container: "iCloud.org.luff.library", libraryName: "Colophon Library")
    public let sharedRecords: StorageLocation?
    /// Returns the default home's signed request when the person chooses to give the library a home.
    public let homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)?

    public init(appName: String, defaultHomeBase: URL, defaultHomeLabel: String, relyingParty: String,
                otherApps: [String] = [], nudgeItemCount: Int = 20, nudgeAge: TimeInterval = 7 * 86_400,
                now: @escaping @Sendable () -> Date = { Date() },
                itemCount: (@MainActor @Sendable (ColophonSession) -> Int)? = nil,
                securityKeyRelyingParty: String? = nil,
                sharedRecords: StorageLocation? = nil,
                homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)? = nil) {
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
        self.sharedRecords = sharedRecords
        self.homeRequest = homeRequest
    }
}

@MainActor @Observable public final class DeviceLibraryFlow: LibraryFlow {
    public private(set) var state: LibraryState = .starting
    public private(set) var session: ColophonSession?
    public private(set) var isWorking = false
    public private(set) var notice: LibraryNotice?
    public var usesSharedRecords: Bool { sharedRecords != nil }
    public var canAskAnotherDevice: Bool { false }
    public var unsentItemsIfLeft: Int? {
        guard let session, session.hasUsableContent,
              let entries = try? app.records.resolve().listing() else { return nil }
        if usesSharedRecords { return nil }
        let count = LibraryRecords.itemCount(entries)
        return session.homes.isEmpty || count == 0 ? count : nil
    }
    public var protection: LibraryProtection { protection(for: session?.libraryKeys ?? []) }
    public var isOffline: Bool {
        guard let session else { return false }
        if case .offline = session.settledSyncState { return true }
        return session.homeIssues.contains { issue in
            if case .homeUnavailable = issue.problem { return true }
            return false
        }
    }

    public var passkeyNudgeDue: Bool {
        guard let session, session.hasUsableContent, protection == .thisDeviceOnly, nudge.count < 3 else { return false }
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
            let namespaces = $0.grant?.namespaces ?? []
            return LibraryAccess(id: $0.id, name: $0.label, reads: namespaces,
                                 changes: $0.grant?.access.contains(.write) == true ? namespaces : [],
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

    private let privateApp: DeviceApp
    private var sharedRecords: StorageLocation?
    private var app: DeviceApp {
        var app = privateApp
        if let sharedRecords {
            app.records = sharedRecords
            app.usesSharedRecords = true
        }
        return app
    }
    private struct SharedJoin {
        let account: String
        let owner: KeyDescriptor
        let files: [String: Data]
        let location: StorageLocation
        let previous: LibraryState
    }
    private var sharedJoin: SharedJoin?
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

    public init(app: DeviceApp, settings: LibraryFlowSettings,
                ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies()) {
        var app = app
        app.now = settings.now
        self.privateApp = app
        self.settings = settings
        self.ceremonies = ceremonies
    }

    public func start() async {
        guard !isWorking, session == nil else { return }
        guard sharedJoin == nil else { return }
        await performLaunch()
    }

    public func acknowledgeArrival() {
        if case .open = state { state = .open(.returning) }
    }

    public func dismissNotice() { notice = nil }

    public func setAsideAndContinue() async {
        guard !isWorking else { return }
        switch state {
        case .foundRecords, .foundSharedLibrary, .otherLibrary: await performLaunch(settingAside: true)
        default: break
        }
    }

    private func performLaunch(settingAside: Bool = false, quietPasskey: Bool = true) async {
        let previous = state
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            if settingAside, sharedRecords == nil {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now())
            }
            state = .starting
            try await launch(tryQuietPasskey: quietPasskey && !settingAside, allowSharedCreation: !settingAside && quietPasskey)
        } catch {
            if Self.notice(for: error) == .passkeyCancelled { state = previous }
            else { state = settingAside && state != .starting ? previous : .unreachable }
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
    }

    private func launch(tryQuietPasskey: Bool, allowSharedCreation: Bool) async throws {
        let hasKey = try privateApp.keychain.hasMemberKey()
        let note = try hasKey ? privateApp.keychain.account() : nil
        sharedRecords = nil
        var records = try await LibraryRecords.inspect(privateApp.records, now: settings.now())
        if note?.usesSharedRecords == true || (note == nil && !records.hasRecords && allowSharedCreation) {
            sharedRecords = try await availableSharedRecords(required: note?.usesSharedRecords == true)
            if let sharedRecords { records = try await LibraryRecords.inspect(sharedRecords, now: settings.now()) }
        }
        let memberID: String? = if note != nil { try await KeyCustody.keyID(of: app.keychain.keys) } else { nil }
        let hasCurrentKey = note != nil && memberID != nil && (note?.memberID == nil || note?.memberID == memberID)

        if records.hasRecords {
            if hasCurrentKey, let note, let account = records.account, account != note.account {
                guard sharedRecords == nil else { throw SessionError.destinationChanged }
                state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
                return
            }
            guard hasCurrentKey, let note, records.account == note.account else {
                if sharedRecords != nil, note == nil, tryQuietPasskey,
                   try await openWithPasskey(immediatelyAvailable: true, previous: .foundSharedLibrary) { return }
                foundRecords(records)
                return
            }
        }

        guard hasCurrentKey, let note else {
            // A stale note with no identity is neither admission nor a reason to lose local records.
            if !hasKey || note != nil { try app.keychain.discardStaleAccount(note) }
            if tryQuietPasskey, try await openWithPasskey(immediatelyAvailable: true, previous: .unreachable) { return }
            let created = try await ColophonDevice.create(app, home: nil, owner: app.keychain.ownerKeys)
            try await openCreated(created)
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
        case .waiting:
            if records.hasRecords { foundRecords(records) }
            else { state = .unreachable; notice = LibraryNotice(kind: .couldNotFinish) }
        case .opened(let candidate):
            var keepSession = false
            defer { if !keepSession { candidate.stopSync() } }
            if note.home != nil { await candidate.syncNow() }
            if candidate.members.contains(where: { $0.id == memberID && $0.revokedAt != nil }) {
                state = .removed(RemovedDevice(since: nil, canStillRead: candidate.hasUsableContent))
                return
            }
            guard candidate.memberID == memberID, candidate.libraryID == note.account, candidate.hasUsableContent else {
                if candidate.phase == .waitingForApproval, records.hasRecords {
                    foundRecords(records)
                    return
                }
                throw SessionError.notReady
            }
            if let address = note.home {
                let expected = settings.defaultHomeBase.appendingPathComponent(note.account)
                let isDefault = normalizedAddress(address) == normalizedAddress(expected)
                home = LibraryHome(name: note.homeLabel, address: address, isDefault: isDefault)
            }
            let previousApps = try registerApp(in: note.account)
            let arrival: LibraryArrival
            if !records.hasRecords, !previousApps.contains(settings.appName) {
                let knownApps = previousApps.filter { $0 != settings.appName }
                arrival = .sharedWithOtherApps(otherApps: knownApps.isEmpty ? settings.otherApps : knownApps, protection: protection(for: candidate.libraryKeys))
            } else {
                arrival = .returning
            }
            if arrival != .returning { await acceptHistory(candidate) }
            loadNudge(for: note.account)
            session = candidate
            state = .open(arrival)
            if isOffline || candidate.settledSyncState == .unauthorized { notice = LibraryNotice(kind: .notSyncing) }
            keepSession = true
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
        } catch {
            candidate.stopSync()
            throw error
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

    private func foundRecords(_ records: LibraryRecords) {
        if sharedRecords != nil {
            state = .foundSharedLibrary
        } else {
            state = .foundRecords(FoundLibrary(canUsePasskey: records.account != nil && !records.localOnly,
                                               unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
        }
    }

    private func availableSharedRecords(required: Bool) async throws -> StorageLocation? {
        if let sharedRecords { return sharedRecords }
        guard let location = settings.sharedRecords else {
            if required { throw SessionError.destinationChanged }
            return nil
        }
        return try await Self.resolveSharedRecords(location, required: required)
    }

    @concurrent private static func resolveSharedRecords(_ location: StorageLocation, required: Bool) async throws -> StorageLocation? {
        do { return .medium(try location.resolve()) }
        catch StorageError.unavailable(_) where !required { return nil }
    }

    private static func notice(for error: any Error) -> LibraryNotice.Kind {
        switch error {
        case KeyProviderError.cancelled, is CancellationError:
            return .passkeyCancelled
        case KeyProviderError.credentialMissing, KeyProviderError.unsupportedHere:
            return .passkeyNotHere
        case PasskeySignInRefusal.notALibraryPasskey:
            return .passkeyNotForLibrary
        case PasskeySignInRefusal.anotherLibrary:
            return .passkeyForAnotherLibrary
        case StorageError.downloading: return .downloading
        case LibraryRecords.SharedHistoryError.fork: return .historyConflict
        case HomeTransportError.offline, JoinError.rejected(code: "unavailable", detail: _):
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
            try await addKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(), to: session)
        }
    }

    /// Appoints the default home for a library in the app's private folder.
    /// Transferring a library out of the shared Apple folder is a separate operation.
    public func moveToHome() async {
        await manage { session in
            guard sharedRecords == nil, home == nil, let request = settings.homeRequest else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            guard let account = session.libraryID else { throw SessionError.notReady }
            let address = settings.defaultHomeBase.appendingPathComponent(account)
            let context = session.context
            let configuration = HomeConfiguration(endpoint: address, label: settings.defaultHomeLabel, request: { requested in
                guard requested == account else { throw SessionError.destinationChanged }
                return try await request(account, address)
            }, transport: app.homeTransport)
            guard configuration.isAllowed else { throw SessionError.insecureHome }
            guard try await session.appointHomes([configuration]) == .done,
                  session.context == context, session.hasUsableContent else { throw SessionError.notReady }
            let synced = await session.syncNow()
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
    public func signInWithPasskey() async {
        guard !isWorking, sharedJoin == nil else { return }
        // An open library can be exchanged for the passkey's only while it lives on this device alone: what it holds
        // is set aside, never merged and never deleted.
        let replacing = session
        if let replacing { guard sharedRecords == nil, home == nil, replacing.homes.isEmpty, replacing.hasUsableContent else { return } }
        let previous = state
        isWorking = true
        notice = nil
        if replacing == nil { state = .signingIn }
        defer { isWorking = false }
        do {
            _ = try await openWithPasskey(immediatelyAvailable: false, replacing: replacing, previous: previous)
        } catch {
            Self.trace(error)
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
    private func openWithPasskey(immediatelyAvailable: Bool, replacing: ColophonSession? = nil, previous: LibraryState) async throws -> Bool {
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
        catch KeyProviderError.credentialMissing where immediatelyAvailable { return false }
        catch KeyProviderError.unsupportedHere where immediatelyAvailable { return false }
        // The system answers a quiet request with "cancelled" both when no passkey is on the device and when the
        // person closes the sheet. Either way the app opens; signing in stays one tap away.
        catch KeyProviderError.cancelled where immediatelyAvailable { return false }
        // A library's passkey carries the library ID as its user handle. Any other passkey of this relying party (one
        // made before libraries had IDs, or by another app) cannot open a library.
        guard let handle = discovery.get.userHandle, handle.count == 64,
              handle.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let account = String(data: handle, encoding: .utf8) else {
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
        if let location = try await availableSharedRecords(required: false),
           let files = try await LibraryRecords.sharedHistory(location, for: account, now: settings.now()) {
            let owner = try await ColophonJoin.sharedPasskey(discovery, rp: passkeys.rp, files: files, now: settings.now())
            sharedJoin = SharedJoin(account: account, owner: owner, files: files, location: location, previous: previous)
            state = .confirmNoHome
            return true
        }
        // An apparent shared library must finish downloading or verify before we try any home.
        guard sharedRecords == nil || found == nil else { throw SessionError.destinationChanged }
        sharedRecords = nil
        state = .signingIn
        let address = settings.defaultHomeBase.appendingPathComponent(account)
        let configuration = HomeConfiguration(endpoint: address, label: settings.defaultHomeLabel, transport: app.homeTransport)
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

        if let replacing { try await setAside(replacing) }
        let latest = try await LibraryRecords.inspect(app.records, now: settings.now())
        guard try app.keychain.account() == nil, !latest.hasRecords || latest.account == account else {
            throw SessionError.destinationChanged
        }
        try await ColophonJoin.store(accepted.files, request: accepted.request, member: member, medium: app.records.resolve())
        var note = DeviceAccount(account: account, home: address, homeLabel: settings.defaultHomeLabel)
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
        home = LibraryHome(name: settings.defaultHomeLabel, address: address, isDefault: true)
        state = .open(.welcomedBack(itemsOnTheirWay: nil))
        return true
    }
    public func cancelNoHomeJoin() {
        guard !isWorking, let pending = sharedJoin else { return }
        sharedJoin = nil
        state = pending.previous
    }

    public func confirmNoHomeJoin() async {
        guard !isWorking, let pending = sharedJoin else { return }
        sharedJoin = nil
        isWorking = true
        state = .signingIn
        defer { isWorking = false }
        do { try await openSharedLibrary(pending) }
        catch {
            Self.trace(error)
            state = pending.previous
            if case .open = state, session == nil { state = .unreachable }
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
    }

    private func openSharedLibrary(_ pending: SharedJoin) async throws {
        let account = pending.account
        let old = session
        guard try app.keychain.account()?.account == old?.libraryID,
              try await LibraryRecords.sharedHistory(pending.location, for: account, now: settings.now(),
                                                     matching: pending.files) != nil
        else { throw SessionError.destinationChanged }

        // The passkey opens its own slot and approves exactly this device's request. Keep these writes private
        // until the verified history can be extended in the shared folder.
        let owner = PasskeyProvider(descriptor: pending.owner, ceremonies: ceremonies)
        let ownerID = try accountKeyId(signing: pending.owner.signing)
        let member = try await KeyCustody.keyID(of: app.keychain.keys)
        let medium = try pending.location.resolve()
        var staging = privateApp
        let scratch = MemoryMedium()
        staging.records = .memory(scratch)
        staging.privateContainer = app.privateContainer.appendingPathComponent("Passkey sign-in " + UUID().uuidString)
        let requestPath = OwnRequest.path(member)
        var records = pending.files.map { MediumWrite(path: $0.key, bytes: $0.value) }
        if try medium.listing(prefix: "requests/").contains(where: { $0.path == requestPath }) {
            records.append(MediumWrite(path: requestPath, bytes: try medium.read(requestPath)))
        }
        try scratch.write(records)
        let admission = ColophonSession(configuration: staging.configuration(home: nil, owner: owner), expectedAccount: account)
        defer {
            admission.stopSync()
            try? FileManager.default.removeItem(at: staging.privateContainer)
        }
        await admission.restore()
        guard admission.libraryID == account, admission.homes.isEmpty,
              try await admission.worker.canApproveSharedJoin(using: ownerID)
        else { throw SessionError.ownerRequired }
        let request = try await admission.exportRequest()
        let info = try accountRequestInfo(raw: request)
        guard OwnRequest.account(request) == account, info.member == member, info.kind == .device else {
            throw SessionError.destinationChanged
        }
        if !admission.members.contains(where: { $0.id == member }) {
            try await admission.approveOwnRequest(expected: request)
        }
        guard admission.members.contains(where: { $0.id == member && $0.revokedAt == nil }),
              admission.hasUsableContent else { throw SessionError.ownerRequired }
        let accepted = try DeviceAuthorityCopy.files(in: scratch, entries: scratch.listing())
        await admission.lock()
        try Task.checkCancellation()
        guard session === old, try app.keychain.account()?.account == old?.libraryID,
              try await LibraryRecords.sharedHistory(pending.location, for: account, now: settings.now(),
                                                     matching: pending.files) != nil
        else { throw SessionError.destinationChanged }
        var joined = privateApp
        joined.records = pending.location
        var note = DeviceAccount(account: account, home: nil, homeLabel: "")
        note.apps = [settings.appName]
        note.memberID = member
        note.ownerPasskey = try pending.owner.stored
        note.usesSharedRecords = true
        note.history = try DeviceAuthorityCopy.save(accepted, to: joined.keychain)
        try await ColophonJoin.store(accepted, request: request, member: member, medium: medium,
                                    requireMatchingRequest: true)
        if let old { try await setAside(old) }
        try joined.keychain.setAccountForOpening(note)
        guard case .opened(let candidate) = try await ColophonDevice.open(joined, owner: owner) else {
            throw SessionError.notReady
        }
        guard candidate.libraryID == account, candidate.memberID == member, candidate.hasUsableContent else {
            candidate.stopSync()
            throw SessionError.notReady
        }
        sharedRecords = pending.location
        deviceOwnerID = nil
        await acceptHistory(candidate)
        loadNudge(for: account)
        session = candidate
        home = nil
        state = .open(.welcomedBack(itemsOnTheirWay: nil))
    }

    public func addSecurityKey(named name: String) async {
        await manage { session in
            guard let rp = securityKeyRP, ceremonies.supportsSecurityKeys, ceremonies.supportsPRF(kind: .securityKey) else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            try await addKey(.securityKey, relyingParty: rp, named: name, to: session)
        }
    }

    private var securityKeyRP: String? {
        guard let rp = settings.securityKeyRelyingParty ?? settings.defaultHomeBase.host(),
              !rp.isEmpty, rp.caseInsensitiveCompare(settings.relyingParty) != .orderedSame else { return nil }
        return rp
    }

    private func addKey(_ kind: CredentialKind, relyingParty: String, named name: String,
                              to session: ColophonSession, replacing: String? = nil) async throws {
        guard let account = session.libraryID, let note = try app.keychain.account(),
              note.account == account else { throw SessionError.destinationChanged }
        let context = session.context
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
            outcome = try await session.appointHomes([], adding: (key, pending.label, Self.ownerRoles))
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
        if session.hasConfiguredHomes, !(await session.syncNow()) { notice = LibraryNotice(kind: .notSyncing) }
        if let replacing, session.libraryKeys.contains(where: { $0.id == replacing }) {
            if notice == nil { notice = LibraryNotice(kind: .keyPending) }
        } else {
            try clearPendingKey(pending, account: account)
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
            switch old.kind {
            case .passkey:
                try await addKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(), to: session, replacing: id)
            case .securityKey:
                guard ceremonies.supportsSecurityKeys, let rp = session.libraryKeys.first(where: { $0.id == id })?.key.rp else {
                    notice = LibraryNotice(kind: .notAvailableYet)
                    return
                }
                try await addKey(.securityKey, relyingParty: rp, named: old.name, to: session, replacing: id)
            default: break
            }
        }
    }

    private func finishReplacement(_ id: String, with key: any AsyncKeyProvider, descriptor: KeyDescriptor,
                                   in session: ColophonSession, account: String) async throws {
        let replacementID = try accountKeyId(signing: descriptor.signing)
        guard session.libraryOwnerSlots.contains(Set([replacementID])) else { throw SessionError.notReady }
        guard session.libraryKeys.contains(where: { $0.id == id }) else { return }

        // Rotating the vault needs the credentials for every retained WebAuthn slot.
        let keys = try session.libraryKeys.compactMap { controller -> (any AsyncKeyProvider)? in
            guard controller.id != id, controller.id != replacementID,
                  controller.form == .webauthn, controller.hasSlot else { return nil }
            return webAuthnProvider(try KeyDescriptor(view: controller.key))
        }
        if let stored = try app.keychain.account()?.ownerPasskey,
           try accountKeyId(signing: KeyDescriptor(stored: stored).signing) == id {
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
            try await session.removeLibraryKey(id)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }
    public func askAnotherDevice() async { unavailableAction() }
    public func checkAgain() async { unavailableAction() }
    public func stopWaiting() async { unavailableAction() }

    public func read(code: String) async -> DeviceAsking? {
        guard !isWorking, let session else { return nil }
        isWorking = true
        defer { isWorking = false }
        if let pendingApproval { try? await session.abandonApproval(pendingApproval.scanned.pairing) }
        pendingApproval = nil
        let context = session.context
        guard code.utf8.count <= 1 << 16,
              let scanned = try? await session.scanRequest(Data(code.utf8)), session.context == context else { return nil }
        let request = scanned.request
        guard request.kind == .device, request.id != session.memberID else {
            try? await session.abandonApproval(scanned.pairing)
            return nil
        }
        let asking = DeviceAsking(id: request.id, name: request.label, reads: request.namespaces,
                                  changes: request.writeNamespaces)
        pendingApproval = (asking, scanned, context)
        return asking
    }

    public func allow(_ asking: DeviceAsking) async {
        await manage { session in
            guard let approval = pendingApproval, approval.asking == asking, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            pendingApproval = nil
            try await session.approve(approval.scanned.request, pairing: approval.scanned.pairing)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    public func refuse(_ asking: DeviceAsking) async {
        await manage { session in
            guard let approval = pendingApproval, approval.asking == asking, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            pendingApproval = nil
            try await session.abandonApproval(approval.scanned.pairing)
        }
    }

    public func removeDevice(_ id: String) async {
        await manage { session in
            guard devices.contains(where: { $0.id == id && !$0.isThisDevice }) else { throw SessionError.invalidCommand }
            try await session.revoke(memberID: id)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    public func removeAccess(_ id: String) async {
        await manage { session in
            guard access.contains(where: { $0.id == id }) else { throw SessionError.invalidCommand }
            try await session.revoke(memberID: id)
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    public func leave() async {
        var left = false
        await manage { session in
            try await setAside(session)
            home = nil
            state = .starting
            left = true
        }
        if left { await performLaunch(quietPasskey: false) }
    }

    private func setAside(_ candidate: ColophonSession) async throws {
        guard candidate === session, let account = candidate.libraryID,
              try app.keychain.account()?.account == account else { throw SessionError.destinationChanged }
        await candidate.lock()
        let keychain = app.keychain
        do {
            if sharedRecords != nil {
                try await LibraryRecords.setAsideJournal(privateContainer: app.privateContainer) {
                    try keychain.deselect(account)
                }
            } else {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now()) {
                    try keychain.deselect(account)
                }
            }
        } catch {
            await candidate.unlock()
            throw error
        }
        candidate.stopSync()
        session = nil
        sharedRecords = nil
        pendingApproval = nil
    }

    private func manage(_ action: (ColophonSession) async throws -> Void) async {
        guard !isWorking, sharedJoin == nil, let session else { return }
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do { try await action(session) }
        catch { Self.trace(error); notice = LibraryNotice(kind: Self.notice(for: error)) }
    }

    /// Debug builds only: the error behind a notice, for the developer's console. Never in a release build.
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

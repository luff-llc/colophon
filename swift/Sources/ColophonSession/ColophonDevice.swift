import Foundation
import os

public struct DeviceApp: Sendable {
    public var deviceLabel: String
    public var namespaces: [String]
    public var deviceNamespaces: [String]
    public var libraryNamespaces: [String]
    public var records: StorageLocation
    public var privateContainer: URL
    public var keychain: DeviceKeychain
    public var now: @Sendable () -> Date
    public var homeTransport: (any HomeTransport)?
    /// Every session opened for this app runs its background work here (`LibraryScheduler`).
    public var scheduler = LibraryScheduler()
    /// `SessionConfiguration.appName` of every session opened for this app.
    public var appName: String?

    public init(deviceLabel: String, namespaces: [String], deviceNamespaces: [String], libraryNamespaces: [String],
                records: StorageLocation, privateContainer: URL, keychain: DeviceKeychain,
                now: @escaping @Sendable () -> Date = { Date() }, homeTransport: (any HomeTransport)? = nil) {
        self.deviceLabel = deviceLabel; self.namespaces = namespaces; self.deviceNamespaces = deviceNamespaces
        self.libraryNamespaces = libraryNamespaces; self.records = records; self.privateContainer = privateContainer
        self.keychain = keychain; self.now = now; self.homeTransport = homeTransport
    }

    /// `keys`: the device key, when the library was opened with an earlier one (`DeviceKeychain.keys(of:)`).
    func configuration(home: HomeConfiguration?, owner: any AsyncKeyProvider = NoOwnerHere(), keys: KeychainKeys? = nil,
                                   recoveryKeys: (any AsyncKeyProvider)? = nil, additionalControllers: [AdditionalController] = []) -> SessionConfiguration {
        var configuration = SessionConfiguration(memberLabel: deviceLabel, memberKind: .device, namespaces: namespaces, requestNamespaces: deviceNamespaces,
            libraryNamespaces: libraryNamespaces, location: records, privateContainer: privateContainer, keys: keys ?? keychain.keys,
            ownerController: owner, recoveryKeys: recoveryKeys, homes: home.map { [$0] } ?? [], createWithoutHome: home == nil, additionalControllers: additionalControllers,
            deviceSecrets: keychain.secrets, now: now)
        configuration.scheduler = scheduler
        configuration.appName = appName
        configuration.earlierMembers = try? earlierMembers()
        configuration.knowsEarlierMembers = (try? knowsEarlierMembers()) ?? false
        return configuration
    }

    /// The keys this device had before the one it has now, by its Keychain and by this app's own note.
    func earlierMembers() throws -> [String] {
        let replaced = try keychain.earlierMembers()
        return try replaced + OwnKeys(in: privateContainer).earlier().filter { !replaced.contains($0) }
    }

    /// Whether those are all of them, as far as this app knows. Not where it holds records and has noted no key.
    func knowsEarlierMembers() throws -> Bool { try OwnKeys(in: privateContainer).namesAll() && !hasUnnotedRecords() }

    private func hasUnnotedRecords() throws -> Bool {
        guard try OwnKeys(in: privateContainer).isEmpty() else { return false }
        return try !records.resolve().listing(prefix: "authority/").isEmpty
    }
    /// Whether the records here, which nobody noted the key of, may be of another key than `member`: an app of this device found
    /// records that it had no key for, or the history here doesn't name `member`, as it does once that key was let in.
    /// Every app that was there before the note asks this once. Where another app or device writes the same records, the new key
    /// can be in them before this app looks: then the older one isn't missed.
    private func mayBeOfAnotherKey(than member: String) throws -> Bool {
        try keychain.hasFoundWithoutKey() || !LibraryRecords.names(member, in: records.resolve())
    }

    /// Found records are of a key nobody noted, unless this app's own note names one. Every app of this device hears it, as
    /// the first one to go on makes a new key for all of them.
    func noteUnknownKey() throws {
        guard try !keychain.hasMemberKey() else { return }
        try OwnKeys(in: privateContainer).noteUnknown()
        try keychain.noteFoundWithoutKey()
    }

    /// Notes the key this device has now. It throws where doing it later would be too late: the records here may be of another
    /// key, or that can't be told, and once this app syncs they name the new one. Only the key's own line can wait for the next
    /// start.
    func noteOwnKey() async throws {
        guard try keychain.hasMemberKey() else { return }
        let own = OwnKeys(in: privateContainer), member = try await KeyCustody.keyID(of: keychain.keys)
        if try hasUnnotedRecords(), (try? mayBeOfAnotherKey(than: member)) ?? true { try own.noteUnknown() }
        do { try own.note(member) } catch { Self.logNotNoted() }
    }
    static func logNotNoted() {
        Logger(subsystem: "works.luff.colophon", category: "device").error("this device's key could not be noted")
    }
}

/// The IDs of the keys this device has had, a line for each, the one it has now last. The file is in the app's private
/// container, which a backup of the app includes, while the keys themselves never leave the device: after a restore it
/// names the key that is gone. It holds nothing secret.
///
/// It is a note, not proof. All that follows from a key it names is that what this device holds of that key, and the
/// library removed without having it, is shown to the person, who picks what to write again (`unsentChanges`).
struct OwnKeys {
    private let file: URL
    init(in privateContainer: URL) { file = privateContainer.appendingPathComponent("own-keys") }

    /// The line that says this device had a key which nobody noted.
    private static let unknown = "unknown"

    private func lines() throws -> [String] {
        guard FileManager.default.fileExists(atPath: file.path) else { return [] }
        return String(decoding: try AtomicFile.read(file, maximumBytes: 1 << 20), as: UTF8.self).split(separator: "\n").map(String.init)
    }
    private func read() throws -> [String] {
        try lines().filter { $0.count == 32 && $0.allSatisfy { "0123456789abcdef".contains($0) } }
    }

    /// Whether every key this device had is named here, as far as it knows.
    func namesAll() throws -> Bool { try !lines().contains(Self.unknown) }

    /// Whether nothing is noted, neither a key nor that one is unknown.
    func isEmpty() throws -> Bool { try read().isEmpty && namesAll() }

    /// There are records here that this device has no key for, as when a backup came back that has no such note. What their
    /// key left unsent then stays here, whoever's it is. Nothing to say where a key is noted: that is the one.
    func noteUnknown() throws {
        guard try read().isEmpty else { return }
        try AtomicFile.write(Data(Self.unknown.utf8), to: file)
    }

    func earlier() throws -> [String] { try read().dropLast() }

    func note(_ id: String) throws {
        let noted = try read()
        guard noted.last != id else { return }
        let mark = try namesAll() ? [] : [Self.unknown]
        try AtomicFile.write(Data((mark + noted.filter { $0 != id } + [id]).joined(separator: "\n").utf8), to: file)
    }
}

public enum DeviceOpening: Sendable {
    case opened(ColophonSession), waiting(DeviceRequest), noAccount
}

public struct DeviceRequest: Sendable {
    public let account: String
    public let home: String
    public let memberID: String
    public let request: Data
    /// This device was let in, but the person hasn't compared the check yet, so the library stays closed here.
    public internal(set) var wasLetIn = false
    /// The library's home could not be asked just now.
    var cannotReachHome = false
}

@MainActor public enum ColophonDevice {
    public static func open(_ app: DeviceApp) async throws -> DeviceOpening {
        try await open(app, owner: NoOwnerHere())
    }

    /// Opens with a controller the app supplies independently of the shared device identity.
    public static func open(_ app: DeviceApp, owner: any AsyncKeyProvider) async throws -> DeviceOpening {
        try await open(app, owner: owner, listing: nil)
    }

    /// `listing`: the app's records as the launch just listed them, when nothing has touched them since.
    static func open(_ app: DeviceApp, owner: any AsyncKeyProvider, listing: [MediumEntry]?) async throws -> DeviceOpening {
        try await app.keychain.finishReplacingKey()
        guard let note = try app.keychain.selected() else { return .noAccount }
        try await app.noteOwnKey()
        let keys = try app.keychain.keys(for: note)
        func configured(at home: URL?) -> SessionConfiguration {
            app.configuration(home: home.map { HomeConfiguration(endpoint: $0, label: note.homeLabel, transport: app.homeTransport) }, owner: owner, keys: keys)
        }
        let configuration = configured(at: note.home)
        let medium = try app.records.resolve()
        if note.comparesCheck == true {
            // The address may name a library that isn't the person's: its home is only asked whether this device was let
            // in. Nothing of it is stored or opened.
            guard let home = note.home else { throw SessionError.destinationChanged }
            let join = try joining(app, note: note, at: home, configuration: configuration)
            var wasLetIn = false
            if case .admitted = try await deviceHistory(app, note: note, join: join, configured: configured).history { wasLetIn = true }
            else if try await goesOnWithNewKey(app, note: note) { return try await open(app, owner: owner, listing: listing) }
            var request = try await sharedRequest(app, note: note, home: home, join: join, medium: medium)
            request.wasLetIn = wasLetIn
            return .waiting(request)
        }
        if try medium.listing(prefix: "authority/").isEmpty {
            if note.history != nil, note.home == nil {
                guard try app.keychain.hasMemberKey() else { return .noAccount }
                return try await restore(app, note: note, configuration: configuration)
            }
            guard let home = note.home else { throw SessionError.destinationChanged }
            let join = try joining(app, note: note, at: home, configuration: configuration)
            let (served, from) = try await deviceHistory(app, note: note, join: join, configured: configured)
            switch served {
            case .notAdmitted:
                if try await goesOnWithNewKey(app, note: note) { return try await open(app, owner: owner, listing: listing) }
                return .waiting(try await sharedRequest(app, note: note, home: home, join: join, medium: medium))
            case .admitted(let history):
                let member = try accountRequestInfo(raw: history.request).member
                // Another app here may have opened it first, which ends its request.
                guard let current = try app.keychain.selected(), current.account == note.account, current.home == note.home,
                      current.comparesCheck != true else { throw SessionError.destinationChanged }
                try app.keychain.keepShownHistory(of: note.account, history.files, at: from)
                try await ColophonJoin.store(history.files, request: history.request, member: member, medium: medium)
            }
            return try await restore(app, note: note, configuration: configuration)
        }
        return try await restore(app, note: note, configuration: configuration, listing: listing)
    }

    /// How this device reads the library of `note` at `home`: never less of the history than it knows the library had.
    private static func joining(_ app: DeviceApp, note: DeviceAccount, at home: URL, configuration: SessionConfiguration) throws -> ColophonJoin {
        let known = KnownHead.further(note.knownHead, try app.keychain.historyMark(of: note.account))
        var join = ColophonJoin(configuration: configuration, account: note.account, home: home,
                                seq: known?.seq ?? 1, head: known?.digest ?? note.account)
        join.homeHadIt = known != nil
        return join
    }

    /// The history the home serves this device. Where it serves everyone, the history itself says that the key this
    /// device left with was removed: that key isn't let in, as at a home that doesn't answer it.
    ///
    /// With it, the address that served it. Where the home shows less than this device knows (the library moved there, or another
    /// of its homes was first), one that had it all is asked too; only a history that lets this device in counts there.
    private static func deviceHistory(_ app: DeviceApp, note: DeviceAccount, join: ColophonJoin,
                                      configured: (URL?) -> SessionConfiguration) async throws -> (history: JoinHistory, from: URL) {
        do { return (try await join.fetchDeviceHistory(), join.home) }
        catch JoinError.rejected(code: "refused:revoked", detail: _) where note.leftWith != nil { return (.notAdmitted, join.home) }
        catch JoinError.rejected(code: "refused:rollback", detail: let detail) {
            for address in try app.keychain.historyHomes(of: note.account)
            where SessionWorker.base(address) != SessionWorker.base(join.home.absoluteString) {
                guard let other = URL(string: address),
                      let there = try? joining(app, note: note, at: other, configuration: configured(other)) else { continue }
                if let history = try? await there.fetchDeviceHistory(), case .admitted = history { return (history, other) }
                try Task.checkCancellation()
            }
            throw JoinError.rejected(code: "refused:rollback", detail: detail)
        }
    }

    /// This device left the library of `note` with a key that the library had let in, and its home knows that key no more:
    /// it was removed after that. The device then asks with a new one.
    private static func goesOnWithNewKey(_ app: DeviceApp, note: DeviceAccount) async throws -> Bool {
        guard let left = note.leftWith, try await KeyCustody.keyID(of: app.keychain.keys) == left else { return false }
        try app.keychain.goOnAsking(note.account, removed: left, knownHead: note.knownHead)
        return true
    }

    /// This device's request to the library of `note`: the one in the note its apps share, or a new one put there. Each
    /// app keeps the same bytes with its own records.
    private static func sharedRequest(_ app: DeviceApp, note: DeviceAccount, home: URL, join: ColophonJoin,
                                      medium: any RecordMedium) async throws -> DeviceRequest {
        let member = try await join.memberID()
        func usable(_ raw: Data?) -> Data? {
            guard let raw, OwnRequest.account(raw) == note.account, (try? accountRequestInfo(raw: raw))?.member == member else { return nil }
            return raw
        }
        if usable(note.joiningRequest) == nil {
            let made = try await join.request()
            // Another app may have asked in the meantime: its request stands.
            try app.keychain.updateAccount(note.account) { if usable($0.joiningRequest) == nil { $0.joiningRequest = made } }
        }
        guard let current = try app.keychain.selected(), current.account == note.account, current.home == note.home,
              let raw = usable(current.joiningRequest) else { throw SessionError.destinationChanged }
        try OwnRequest.keep(raw, medium: medium, memberID: member)
        return DeviceRequest(account: note.account, home: home.absoluteString, memberID: member, request: raw)
    }

    private static func restore(_ app: DeviceApp, note: DeviceAccount, configuration: SessionConfiguration,
                                listing: [MediumEntry]? = nil) async throws -> DeviceOpening {
        let session = ColophonSession(configuration: configuration, expectedAccount: note.account, deviceKeychain: app.keychain)
        session.openingListing = listing
        await session.restore()
        // A sibling history import can leave its folder notification queued
        // or refreshing. Flush that batch before handing the library to the app.
        if note.home == nil, session.hasUsableContent, session.batchTask != nil {
            await session.flushExternalChanges()
        }
        guard let current = try app.keychain.selected(), current.account == note.account, current.comparesCheck != true else {
            session.stopSync()
            throw SessionError.destinationChanged
        }
        if case .failed = session.phase {
            session.stopSync()
            throw session.deviceFault ?? SessionError.notReady
        }
        // Let in and open: no waiting screen of another app here may still stop this join or ask again.
        let letIn = note.home != nil && session.hasUsableContent ? session.memberID : nil
        if current.joiningRequest != nil || current.comparedCheck != nil || current.leftWith != nil || current.knownHead != nil
            || (letIn != nil && current.letInWith != letIn) {
            do {
                try app.keychain.updateAccount(note.account) {
                    $0.joiningRequest = nil; $0.comparedCheck = nil; $0.leftWith = nil; $0.knownHead = nil
                    if let letIn { $0.letInWith = letIn }
                }
            }
            catch { session.stopSync(); throw error }
        }
        return .opened(session)
    }

    public static func create(_ app: DeviceApp, home: HomeConfiguration?, owner: any AsyncKeyProvider,
                              recoveryKeys: (any AsyncKeyProvider)? = nil,
                              additionalControllers: [AdditionalController] = []) async throws -> ColophonSession {
        try await create(app, home: home, owner: owner, recoveryKeys: recoveryKeys,
                         additionalControllers: additionalControllers, expires: nil)
    }

    static func create(_ app: DeviceApp, home: HomeConfiguration?, owner: any AsyncKeyProvider,
                       recoveryKeys: (any AsyncKeyProvider)? = nil, additionalControllers: [AdditionalController] = [],
                       expires: Duration?) async throws -> ColophonSession {
        try await app.keychain.finishReplacingKey()
        guard try app.keychain.selected() == nil else { throw SessionError.destinationChanged }
        guard home?.isAllowed != false else { throw SessionError.insecureHome }
        let expiry = try LibraryExpirySpec.checked(expires, home: home, now: app.now())
        let session = ColophonSession(configuration: app.configuration(home: home, owner: owner, recoveryKeys: recoveryKeys,
                                                                       additionalControllers: additionalControllers), expectedAccount: nil, deviceKeychain: app.keychain)
        await session.create(expires: expiry)
        do {
            // The first sync may already be refreshing it.
            guard session.phase == .ready || session.phase == .refreshing, let account = session.libraryID else {
                #if DEBUG
                NSLog("create: not ready, phase %@, %@", String(describing: session.phase), session.lastError ?? "no error")
                #endif
                throw session.refusedCreate ?? SessionError.notReady
            }
            var address = home?.endpoint
            if expiry != nil {
                guard let endpoint = session.homes.first?.endpoints.first, let appointed = URL(string: endpoint) else {
                    throw LibraryExpiryFailure.home
                }
                address = appointed
            }
            var note = DeviceAccount(account: account, home: address, homeLabel: home?.label ?? "")
            note.memberID = session.memberID
            if home == nil {
                note.history = try await session.worker.saveDeviceAuthority(to: app.keychain)
            }
            try app.keychain.setAccountForOpening(note)
            // The library is made and selected: the next start notes the key.
            do { try await app.noteOwnKey() } catch { DeviceApp.logNotNoted() }
            return session
        } catch {
            session.stopSync()
            throw error
        }
    }

    public static func join(_ app: DeviceApp, account: String, home: URL, homeLabel: String) async throws -> DeviceOpening {
        try await join(app, account: account, home: home, homeLabel: homeLabel) { _ in }
    }

    /// `remembering`: what the device's note says about this join from its first write on, so that no launch and no other
    /// app finds the join without it.
    static func join(_ app: DeviceApp, account: String, home: URL, homeLabel: String,
                     remembering: (inout DeviceAccount) -> Void) async throws -> DeviceOpening {
        try await app.keychain.finishReplacingKey()
        if let note = try app.keychain.selected() {
            guard note.account == account else { throw SessionError.destinationChanged }
            return try await open(app)
        }
        guard try app.records.resolve().listing(prefix: "authority/").isEmpty else { throw SessionError.destinationChanged }
        let configuration = app.configuration(home: HomeConfiguration(endpoint: home, label: homeLabel, transport: app.homeTransport))
        guard configuration.homes.allSatisfy(\.isAllowed) else { throw SessionError.insecureHome }
        let join = ColophonJoin.recovery(configuration: configuration, account: account, home: home)
        var note = DeviceAccount(account: account, home: home, homeLabel: homeLabel)
        note.joiningRequest = try await join.request()
        note.memberID = try await join.memberID()
        // The library let this same key in before, at this home, and this device left.
        if let left = try app.keychain.savedLibrary(account), let key = left.letInWith, let place = left.home,
           SessionWorker.base(place.absoluteString) == SessionWorker.base(home.absoluteString) {
            note.letInWith = key
            if key == note.memberID { note.leftWith = key }
        }
        remembering(&note)
        try app.keychain.setAccountForOpening(note)
        return try await open(app)
    }

    /// Admits the shared member and owner to an existing library. See `ExistingLibrary` for the admission contract.
    public static func adopt(_ app: DeviceApp, account: String, home: URL?, homeLabel: String,
                             admit: @MainActor (_ request: Data, _ deviceOwner: any AsyncKeyProvider) async throws -> Void) async throws -> ColophonSession {
        try await app.keychain.finishReplacingKey()
        guard try app.keychain.selected() == nil else { throw SessionError.destinationChanged }
        let destination = home.map { HomeConfiguration(endpoint: $0, label: homeLabel, transport: app.homeTransport) }
        guard destination?.isAllowed != false else { throw SessionError.insecureHome }
        let medium = try app.records.resolve()
        let hasAuthority = try !medium.listing(prefix: "authority/").isEmpty
        if home == nil || hasAuthority {
            let records = try await LibraryRecords.inspect(app.records, now: app.now())
            guard records.account == account, home != nil || records.localOnly else { throw SessionError.destinationChanged }
        }

        // A new key over records that are here already: whose they were isn't known.
        if hasAuthority { try app.noteUnknownKey() }
        let owner = app.keychain.ownerKeys
        let ownerID = try await KeyCustody.keyID(of: owner)
        let member = try await KeyCustody.keyID(of: app.keychain.keys)
        // Before the session is made, which goes by the note.
        try await app.noteOwnKey()
        let configuration = app.configuration(home: destination, owner: owner)
        if let home {
            let join = ColophonJoin.recovery(configuration: configuration, account: account, home: home)
            let request = try await join.request()
            try Task.checkCancellation()
            try await admit(request, owner)
            var admission: JoinHistory = .notAdmitted
            for attempt in 0..<ColophonJoin.attempts {
                if attempt > 0 { try await Task.sleep(for: .milliseconds(200)) }
                admission = try await join.fetchHistory()
                if case .admitted = admission { break }
            }
            guard case .admitted(let history) = admission else { throw SessionError.notReady }
            try await ColophonJoin.store(history.files, request: history.request, member: member, medium: medium)
        } else {
            let request = try await OwnRequest.ensure(configuration, medium: medium, keys: configuration.keys, account: account,
                                                      memberID: member, nowMs: Int64((app.now().timeIntervalSince1970 * 1000).rounded()))
            guard OwnRequest.account(request) == account else { throw SessionError.destinationChanged }
            try Task.checkCancellation()
            try await admit(request, owner)
        }

        let session = ColophonSession(configuration: configuration, expectedAccount: account, deviceKeychain: app.keychain)
        var keepSession = false
        defer { if !keepSession { session.stopSync() } }
        await session.restore()
        if home != nil { await session.syncNow() }
        guard session.libraryID == account, session.memberID == member, session.hasUsableContent, hasControl(ownerID, in: session),
              session.members.contains(where: { $0.id == member && $0.kind == .device && $0.revokedAt == nil && !$0.provisional }),
              home != nil || session.homes.isEmpty else { throw SessionError.notReady }
        var note = DeviceAccount(account: account, home: home, homeLabel: homeLabel)
        note.memberID = member
        if home == nil { note.history = try await session.worker.saveDeviceAuthority(to: app.keychain) }
        try Task.checkCancellation()
        try app.keychain.setAccountForAdoption(note)
        keepSession = true
        return session
    }

    static func hasControl(_ ownerID: String, in session: ColophonSession) -> Bool {
        session.libraryKeys.contains {
            $0.id == ownerID && $0.roles.contains(.control) && $0.hasSlot && !$0.provisional && !$0.suspended
        }
    }

    public static func leave(_ app: DeviceApp) async throws {
        if let note = try app.keychain.selected(),
           try !app.records.resolve().listing(prefix: "authority/").isEmpty {
            let home = note.home.map { HomeConfiguration(endpoint: $0, label: note.homeLabel, transport: app.homeTransport) }
            let session = ColophonSession(configuration: app.configuration(home: home, keys: try app.keychain.keys(for: note)),
                                          expectedAccount: note.account)
            try await session.leave()
        }
        // The counts of pairings are sealed with the keys that go here: without those they would close the first hour after the
        // app came back. Whoever sits between two pairing devices can't make one of them leave.
        try PairingLedgerFiles.forget(in: app.privateContainer) { try app.keychain.forget() }
    }
}

struct NoOwnerHere: AsyncKeyProvider {
    func assert(challenge: String, prfSalt: Data?) async throws -> KeyAssertion? { throw SessionError.ownerRequired }
    func prf(salt: Data) async throws -> SecretBytes? { throw SessionError.ownerRequired }
    func publicKeys() async throws -> KeyPublicPoints { throw SessionError.ownerRequired }
    func sign(body: Data) async throws -> Data { throw SessionError.ownerRequired }
    func sharedSecret(peer: Data) async throws -> SecretBytes { throw SessionError.ownerRequired }
}

import Foundation
import Observation

public struct LibraryFlowSettings: Sendable {
    public let appName: String
    public let defaultHomeBase: URL
    public let defaultHomeLabel: String
    public let relyingParty: String
    public let otherApps: [String]
    public let nudgeItemCount: Int
    public let nudgeAge: TimeInterval
    public let now: @Sendable () -> Date

    public init(appName: String, defaultHomeBase: URL, defaultHomeLabel: String, relyingParty: String,
                otherApps: [String] = [], nudgeItemCount: Int = 20, nudgeAge: TimeInterval = 7 * 86_400,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.appName = appName
        self.defaultHomeBase = defaultHomeBase
        self.defaultHomeLabel = defaultHomeLabel
        self.relyingParty = relyingParty
        self.otherApps = otherApps
        self.nudgeItemCount = nudgeItemCount
        self.nudgeAge = nudgeAge
        self.now = now
    }
}

@MainActor @Observable public final class DeviceLibraryFlow: LibraryFlow {
    public private(set) var state: LibraryState = .starting
    public private(set) var session: ColophonSession?
    public private(set) var isWorking = false
    public private(set) var notice: LibraryNotice?
    public private(set) var protection: LibraryProtection = .thisDeviceOnly
    public var isOffline: Bool {
        guard let session else { return false }
        if case .offline = session.settledSyncState { return true }
        return session.homeIssues.contains { issue in
            if case .homeUnavailable = issue.problem { return true }
            return false
        }
    }

    public var passkeyNudgeDue: Bool { false }
    public var keys: [LibraryKey] { [] }
    public var devices: [LibraryDevice] { [] }
    public var access: [LibraryAccess] { [] }
    public private(set) var home: LibraryHome?

    private let app: DeviceApp
    private let settings: LibraryFlowSettings

    public init(app: DeviceApp, settings: LibraryFlowSettings) {
        var app = app
        app.now = settings.now
        self.app = app
        self.settings = settings
    }

    public func start() async {
        guard !isWorking, session == nil else { return }
        await performLaunch()
    }

    public func acknowledgeArrival() {
        if case .open = state { state = .open(.returning) }
    }

    public func dismissNotice() { notice = nil }

    public func setAsideAndContinue() async {
        guard !isWorking else { return }
        switch state {
        case .foundRecords, .otherLibrary: await performLaunch(settingAside: true)
        default: break
        }
    }

    private func performLaunch(settingAside: Bool = false) async {
        let previous = state
        isWorking = true
        notice = nil
        defer { isWorking = false }
        do {
            if settingAside {
                try await LibraryRecords.setAside(app.records, privateContainer: app.privateContainer, now: settings.now())
            }
            state = .starting
            try await launch()
        } catch {
            state = settingAside && state != .starting ? previous : .unreachable
            notice = LibraryNotice(kind: Self.notice(for: error))
        }
    }

    private func launch() async throws {
        let records = try await LibraryRecords.inspect(app.records, now: settings.now())
        let hasKey = try app.keychain.hasMemberKey()
        let note = try hasKey ? app.keychain.account() : nil
        let memberID: String? = if note != nil { try await KeyCustody.keyID(of: app.keychain.keys) } else { nil }
        let hasCurrentKey = note != nil && memberID != nil && (note?.memberID == nil || note?.memberID == memberID)

        if records.hasRecords {
            if hasCurrentKey, let note, let account = records.account, account != note.account {
                state = .otherLibrary(OtherLibrary(unsentItems: records.unsentItems, unsentItemsKnown: records.unsentItemsKnown))
                return
            }
            guard hasCurrentKey, let note, records.account == note.account else {
                foundRecords(records)
                return
            }
        }

        guard hasCurrentKey, let note else {
            // A stale note with no identity is neither admission nor a reason to lose local records.
            if !hasKey || note != nil { try app.keychain.discardStaleAccount(note) }
            let created = try await ColophonDevice.create(app, home: nil, owner: app.keychain.ownerKeys)
            try openCreated(created)
            return
        }

        let hasOwner = try app.keychain.hasOwnerKey()
        let owner: any AsyncKeyProvider = hasOwner ? app.keychain.ownerKeys : NoOwnerHere()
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
            let controllers = try await candidate.worker.libraryControllers()
            if controllers.contains(where: {
                $0.form == .webauthn && $0.key.rp == settings.relyingParty && $0.hasSlot
                    && $0.roles.contains(.recover) && !$0.suspended && !$0.provisional
            }) { protection = .passkey }
            if let address = note.home {
                let expected = settings.defaultHomeBase.appendingPathComponent(note.account)
                let isDefault = normalizedAddress(address) == normalizedAddress(expected)
                home = LibraryHome(name: note.homeLabel, address: address, isDefault: isDefault)
            }
            let previousApps = try registerApp(in: note.account)
            let arrival: LibraryArrival
            if !records.hasRecords, !previousApps.contains(settings.appName) {
                let knownApps = previousApps.filter { $0 != settings.appName }
                arrival = .sharedWithOtherApps(otherApps: knownApps.isEmpty ? settings.otherApps : knownApps, protection: protection)
            } else {
                arrival = .returning
            }
            session = candidate
            state = .open(arrival)
            if isOffline || candidate.settledSyncState == .unauthorized { notice = LibraryNotice(kind: .notSyncing) }
            keepSession = true
        }
    }

    private func normalizedAddress(_ url: URL) -> String {
        var address = url.absoluteString
        while address.hasSuffix("/") { address.removeLast() }
        return address
    }

    private func openCreated(_ candidate: ColophonSession) throws {
        do {
            guard let account = candidate.libraryID else { throw SessionError.notReady }
            _ = try registerApp(in: account)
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
        state = .foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: records.unsentItems,
                                           unsentItemsKnown: records.unsentItemsKnown))
    }

    private static func notice(for error: any Error) -> LibraryNotice.Kind {
        switch error {
        case HomeTransportError.offline, JoinError.rejected(code: "unavailable", detail: _):
            return .notSyncing
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _):
            return .homeBusy(retryAt: nil)
        default:
            return .couldNotFinish
        }
    }

    public func passkeyNudgeShown() {}
    public func addPasskey() async { unavailableAction() }
    public func signInWithPasskey() async { unavailableAction() }
    public func addSecurityKey(named name: String) async { unavailableAction() }
    public func removeKey(_ id: String) async { unavailableAction() }
    public func askAnotherDevice() async { unavailableAction() }
    public func checkAgain() async { unavailableAction() }
    public func stopWaiting() async { unavailableAction() }
    public func read(code: String) async -> DeviceAsking? { unavailableAction(); return nil }
    public func allow(_ asking: DeviceAsking) async { unavailableAction() }
    public func refuse(_ asking: DeviceAsking) async { unavailableAction() }
    public func removeDevice(_ id: String) async { unavailableAction() }
    public func removeAccess(_ id: String) async { unavailableAction() }
    public func leave() async { unavailableAction() }

    private func unavailableAction() {
        if !isWorking { notice = LibraryNotice(kind: .couldNotFinish) }
    }
}

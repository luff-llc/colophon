import ColophonSession
import Foundation
import Observation
import Security
import UIKit

/// One line of the event log. Phases, sync outcomes, errors, key IDs and URLs only: never a secret.
struct LogEntry: Identifiable, Sendable {
    let id = UUID()
    let at: Date
    let text: String
}

/// The outcome of one sync the app asked for, as the status screen shows it. `complete` only when the pass succeeded
/// and no home fault or issue is left; a pass that ran but left faults is `incomplete`, never success.
struct SyncOutcome: Sendable {
    enum Kind: String, Sendable { case complete, incomplete, failed }
    let at: Date
    let kind: Kind
    let detail: String
}

@Observable @MainActor final class AppModel {
    static let service = "works.luff.colophon.testapp"
    private static let logQueue = DispatchQueue(label: "works.luff.colophon.testapp.log")

    private(set) var settings = Paths.loadSettings()
    private(set) var session: ColophonSession?
    private(set) var waiting: DeviceRequest?
    private(set) var opening = true
    let observer = HomeObserver()
    private(set) var log: [LogEntry] = []
    private(set) var notes: [Note] = []
    private(set) var notesProblem: String?
    private(set) var heldAndRefused = (held: 0, refused: 0)
    private(set) var lastSync: SyncOutcome?
    private(set) var busy: String?
    /// A note is to be written while the phone is locked (`writeWhileLocked`).
    private(set) var writingWhileLocked = false
    /// The last action's error, in full.
    var actionError: String?
    /// The last pairing payload this device showed (an invite or its request).
    private(set) var shownPayload: String?

    var isOwner: Bool {
        #if DEBUG || targetEnvironment(simulator)
        settings.owner == .software
        #else
        false
        #endif
    }
    var hasAccount: Bool { settings.slot != nil && session != nil }

    init() {
        #if DEBUG
        // UI tests start from a fresh install's state, and may hand the app a link at launch (a link opened from outside
        // asks "Open in…?" first, which a scripted run cannot answer).
        let link = ProcessInfo.processInfo.environment["COLOPHON_OPEN_URL"].flatMap(URL.init(string:))
        if CommandLine.arguments.contains("-uiTestReset") {
            settings = Settings()
            let token = ProcessInfo.processInfo.environment["COLOPHON_PROVISIONER_TOKEN"]
            Task {
                await resetDevice()
                opening = false
                if let token { settings.provisionerToken = token; try? Paths.save(settings) }
                if let link { await open(link) }
            }
            return
        }
        #else
        let link: URL? = nil
        #endif
        Task {
            await perform("Open account") { try await reopen() }
            opening = false
            if let link { await open(link) }
        }
        record("app started; home prefix \(settings.homePrefix), reach \(settings.reachPrefix.isEmpty ? "-" : settings.reachPrefix)")
    }

    // MARK: Log

    func record(_ text: String) {
        log.append(LogEntry(at: .now, text: text))
        if log.count > 200 { log.removeFirst(log.count - 200) }
        #if DEBUG
        // Debug builds mirror the log to Documents/log.txt for scripted runs (the same non-secret lines).
        let line = Data("\(Date.now.formatted(.iso8601)) \(text)\n".utf8)
        let url = Paths.outbox.deletingLastPathComponent().appendingPathComponent("log.txt")
        Self.logQueue.async {
            if let handle = try? FileHandle(forWritingTo: url) { _ = try? handle.seekToEnd(); try? handle.write(contentsOf: line); try? handle.close() }
            else { try? line.write(to: url) }
        }
        #endif
    }

    private var seen: (phase: String, error: String?, sync: String, faults: Int, issues: Int, pending: Int, members: Int, requests: Int)?
    /// Logs what changed in the session each time an observed property changes.
    private func track() {
        guard let session else { return }
        withObservationTracking {
            _ = (session.phase, session.lastError, session.syncState, session.homeFaults, session.homeIssues,
                 session.notices, session.members, session.requests)
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in self?.logChanges(); self?.track() }
        }
    }
    private func logChanges() {
        guard let session else { return }
        let now = ("\(session.phase)", session.lastError, "\(session.syncState)", session.homeFaults.count, session.homeIssues.count,
                   session.notices.waiting.count, session.members.count, session.requests.count)
        let before = seen
        seen = now
        if before?.phase != now.0 { record("phase \(now.0)") }
        if before?.error != now.1, let error = now.1 { record("session error: \(error)") }
        if before?.sync != now.2 { record("sync state \(now.2)") }
        if before?.faults != now.3 { record("home faults: \(session.homeFaults.map(Self.describe).joined(separator: "; ").ifEmpty("none"))") }
        if before?.issues != now.4 { record("home issues: \(session.homeIssues.map { Self.describe($0.problem) }.joined(separator: "; ").ifEmpty("none"))") }
        if before?.pending != now.5 { record("pending changes: \(now.5)") }
        if before?.members != now.6 { record("members: \(now.6)") }
        if before?.requests != now.7 { record("requests waiting: \(now.7)") }
    }
    /// A home problem in words. A home's refusal is shown as what it is: the home's claim with the name it gave (validated
    /// by the session, raw otherwise), never a verified state of the account.
    static func describe(_ problem: HomeProblem) -> String {
        switch problem {
        case .remoteCallRefused(let code, let retry):
            "the home refused a request (\(ResultCode.isValid(code) ? code : "no result")): the home's claim, not a verified state of the account; local notes and keys are unchanged"
                + (retry.map { "; it asked to wait \($0) s" } ?? "")
        case .homeUnavailable: HomeWords.unavailable
        case .waitingForApproval: Words.waitingForApproval
        case .stillWaiting: "a pass could not finish: the engine was still waiting"
        default: "\(problem)"
        }
    }
    /// The words the status screen shows for states that are not faults.
    enum Words {
        static let stopped = "This account was moved to a newer format; update the app. What this device holds is still readable here."
        static let waitingForApproval = "Waiting for approval: this device asked to join and is not approved yet (the home answers refused:revoked until then)."
    }
    /// What a waiting change would do, by the parts it has.
    static func describe(_ change: WaitingChange) -> String {
        var parts: [String] = []
        if change.recovery { parts.append("recovery") }
        if !change.admits.isEmpty { parts.append("lets in \(change.admits.map(\.label).joined(separator: ", "))") }
        if !change.removes.isEmpty { parts.append("removes \(change.removes.count) member(s)") }
        if !change.widens.isEmpty { parts.append("gives \(change.widens.count) member(s) more") }
        if !change.addsKeys.isEmpty { parts.append("adds key \(change.addsKeys.map(\.label).joined(separator: ", "))") }
        if !change.dropsKeys.isEmpty { parts.append("removes \(change.dropsKeys.count) key(s)") }
        if change.homes { parts.append("changes the homes") }
        return parts.isEmpty ? "changes the rules" : parts.joined(separator: ", ")
    }
    static func describe(_ fault: HomeFault) -> String {
        let f = fault.fault
        return "\(f.kind)" + (f.status.map { " \($0)" } ?? "") + (f.code.map { " \($0)" } ?? "") + (f.why.map { " (\($0))" } ?? "")
    }

    // MARK: Session

    private func deviceApp(_ settings: Settings) throws -> DeviceApp {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "ColophonDeviceAccessGroup") as? String,
              !group.isEmpty, !group.contains("$(") else {
            throw Provisioner.Failure(text: "The device Keychain access group is missing from the build settings.")
        }
        #if targetEnvironment(simulator)
        let keychain = DeviceKeychain(accessGroup: group, softwareKeys: true)
        #else
        let keychain = DeviceKeychain(accessGroup: group)
        #endif
        return DeviceApp(deviceLabel: UIDevice.current.name, namespaces: [NotesFold.namespace],
            deviceNamespaces: [NotesFold.namespace], libraryNamespaces: [NotesFold.namespace],
            records: .folder(Paths.records), privateContainer: Paths.session, keychain: keychain,
            homeTransport: MappedTransport(homePrefix: settings.homePrefix, reachPrefix: settings.reachPrefix, observer: observer))
    }

    private func ownerKeys() throws -> any AsyncKeyProvider {
        #if DEBUG || targetEnvironment(simulator)
        return KeychainKeys(service: Self.service, account: "owner", backend: .software)
        #else
        throw SessionError.ownerRequired
        #endif
    }

    private func reopen() async throws {
        let app = try deviceApp(settings)
        if isOwner { accept(try await ColophonDevice.open(app, owner: ownerKeys())) }
        else { accept(try await ColophonDevice.open(app)) }
    }

    private func accept(_ result: DeviceOpening) {
        switch result {
        case .opened(let session):
            self.session = session; waiting = nil; track(); logChanges()
        case .waiting(let request):
            session = nil; waiting = request
        case .noAccount:
            session = nil; waiting = nil
        }
    }

    private func perform(_ label: String, _ body: () async throws -> Void) async {
        busy = label; actionError = nil
        defer { busy = nil }
        do { try await body() } catch {
            actionError = "\(label) failed: \(Self.message(error))"
            record(actionError ?? "")
        }
    }
    static func message(_ error: Error) -> String {
        if let colophon = error as? ColophonError { return "\(colophon)" }
        let localized = (error as? LocalizedError)?.errorDescription
        return localized.map { "\($0) [\(error)]" } ?? "\(error)"
    }

    func updateHome(prefix: String, reach: String, provisioner: String, token: String) {
        guard session == nil, waiting == nil else { return }
        settings.provisionerToken = token.trimmingCharacters(in: .whitespaces)
        settings.homePrefix = prefix.trimmingCharacters(in: .whitespaces)
        settings.reachPrefix = reach.trimmingCharacters(in: .whitespaces)
        settings.provisioner = provisioner.trimmingCharacters(in: .whitespaces)
        try? Paths.save(settings)
    }

    // MARK: Create and join

    func create(owner: OwnerChoice) async {
        await perform("Create account") {
            guard !settings.provisioner.isEmpty else { throw Provisioner.Failure(text: "Set the home service URL first: it provisions the home for the new account.") }
            var next = settings
            next.slot = Settings.newSlot()
            next.owner = owner
            guard let base = next.homeBase, let endpoint = URL(string: base + "/") else { throw SessionError.invalidCommand }
            let service = next.provisioner, token = next.provisionerToken, slot = next.slot ?? ""
            let app = try deviceApp(next)
            let home = HomeConfiguration(endpoint: endpoint, label: "Test home", request: { account in
                try await Provisioner.memberRequest(service: service, token: token, slot: slot, base: base, account: account)
            }, transport: app.homeTransport)
            record("creating an account at \(base) (owner: \(owner.rawValue))")
            let session = try await ColophonDevice.create(app, home: home, owner: ownerKeys())
            settings = next
            try Paths.save(settings)
            accept(.opened(session))
            record("account \(session.libraryID ?? "-") created; this device's member \(session.memberID ?? "-")")
        }
    }

    /// An invite that a link, a scan or a paste brought, waiting for the person to confirm it. Nothing is stored and no
    /// request is sent until they do.
    struct PendingInvite: Equatable {
        let text: String
        let invite: PairingPayload.Invite
        /// The home's host, and the account ID in short form, as the confirmation screen shows them.
        var host: String { URL(string: invite.homePrefix)?.host ?? invite.homePrefix }
        var accountShort: String { String(invite.account.prefix(8)) + "…" + String(invite.account.suffix(4)) }
    }
    private(set) var pendingInvite: PendingInvite?
    /// A request scanned from the joining device's screen, with the confirmed pairing the scan made (spec §7.3, §9.1),
    /// shown in Devices until the person approves or rejects it. Nothing is stored for it.
    private(set) var scanned: ScannedRequest?

    /// Decodes an invite (bounded) and shows it for confirmation. Stores nothing.
    func prepareJoin(_ text: String) async {
        await perform("Read invite") {
            try checkAttempts()
            do {
                let invite = try PairingPayload.decodeInvite(text)
                pendingInvite = PendingInvite(text: text, invite: invite)
                record("invite read: home \(pendingInvite?.host ?? "-"), account \(pendingInvite?.accountShort ?? "-"); waiting for confirmation")
            } catch { countFailure(); throw error }
        }
    }
    func cancelJoin() { pendingInvite = nil; record("invite dismissed") }

    /// Verify the test invite in memory, then join using its account and home.
    func confirmJoin() async {
        guard let pending = pendingInvite else { return }
        await perform("Join account") {
            try checkAttempts()
            let invite = pending.invite
            let files = invite.history
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            let verified = try await Task.detached { () throws -> String? in
                let entries = files.sorted { $0.key < $1.key }.map { ByteString(bytes: $0.value) }
                let report = try accountVerifyHistory(objects: AuthorityObjects(entries: entries, pending: [], heads: []), nowMs: now)
                return report.account
            }.value
            guard verified == invite.account else {
                countFailure()
                throw Provisioner.Failure(text: "the invite's history does not verify as account \(pending.accountShort); nothing was stored")
            }
            var next = settings
            next.join(homePrefix: invite.homePrefix, slot: invite.slot)
            guard let base = next.homeBase, let home = URL(string: base + "/") else { throw SessionError.invalidCommand }
            let app = try deviceApp(next)
            do {
                accept(try await ColophonDevice.join(app, account: invite.account, home: home, homeLabel: "Test home"))
            } catch {
                if try app.keychain.account()?.account == invite.account {
                    settings = next
                    try Paths.save(settings)
                }
                throw error
            }
            settings = next
            try Paths.save(settings)
            pendingInvite = nil
            record("joining account \(invite.account) at \(base)")
            if waiting != nil { _ = try await requestPayload() }
        }
    }

    // MARK: Attempts (spec §7.3 allows an existing side no more than 5 failed sessions an hour; the apps hold both sides to it)

    static let attemptLimit = 5
    private func recentFailures() -> [Date] { settings.failures.filter { Date.now.timeIntervalSince($0) < 3600 } }
    private func checkAttempts() throws {
        guard recentFailures().count < Self.attemptLimit else {
            throw Provisioner.Failure(text: "\(Self.attemptLimit) pairing attempts failed or were rejected in the last hour: wait before trying again")
        }
    }
    private func countFailure() {
        settings.failures = recentFailures() + [Date.now]
        try? Paths.save(settings)
    }

    /// This account's invite: the home and the `authority/` history, read off the main actor.
    func invitePayload() async throws -> String {
        guard let session, let account = session.libraryID, let slot = settings.slot else { throw SessionError.notReady }
        let history = try await Task.detached { () throws -> [String: Data] in
            let medium = FolderMedium(folder: Paths.records)
            var out: [String: Data] = [:]
            for entry in try medium.listing() where PairingPayload.isHistoryPath(entry.path) { out[entry.path] = try medium.read(entry.path) }
            return out
        }.value
        let text = try PairingPayload.encode(.init(homePrefix: settings.homePrefix, slot: slot, account: account, history: history))
        show(text, what: "invite (\(history.count) history entries, \(text.utf8.count) characters)")
        return text
    }

    func requestPayload() async throws -> String {
        let raw: Data
        if let waiting { raw = waiting.request }
        else if let session { raw = try await session.exportRequest() }
        else { throw SessionError.notReady }
        let text = try PairingPayload.encodeRequest(raw)
        show(text, what: "request (\(text.utf8.count) characters)")
        return text
    }

    private func show(_ text: String, what: String) {
        shownPayload = text
        record("showing \(what)")
        #if DEBUG
        let url = Paths.outbox
        Task.detached { try? Data(text.utf8).write(to: url, options: .atomic) }
        #endif
    }

    /// The camera read the joining device's request (its canonical envelope, the scan path's one payload, spec §9.1): the
    /// session confirms a pairing for exactly that request's key and stores nothing. Invalid or foreign requests count as
    /// failed sessions in the session's limiter (five an hour).
    func scanRequest(_ text: String) async {
        await perform("Scan request") {
            guard let session else { throw SessionError.notReady }
            let request = try PairingPayload.decodeRequest(text)
            scanned = try await session.scanRequest(request)
            record("scanned a request from \(scanned?.request.label ?? "-") \(scanned?.request.id ?? "-")")
        }
    }

    /// The person does not want this device: the scanned request and its pairing are dropped. Nothing was stored.
    func rejectScanned() {
        if let s = scanned { record("rejected the request \(s.request.label) \(s.request.id)") }
        scanned = nil
    }

    /// Approves the scanned request, spending its pairing (the core refuses any other).
    func approveScanned() async {
        guard let s = scanned else { return }
        await perform("Approve \(s.request.label)") {
            guard let session else { throw SessionError.notReady }
            scanned = nil
            try await session.approve(s.request, pairing: s.pairing)
            record("approved \(s.request.label) \(s.request.id)")
            await sync()
        }
    }

    func revoke(_ member: AccountMember) async {
        await perform("Revoke \(member.label)") {
            guard let session else { throw SessionError.notReady }
            try await session.revoke(memberID: member.id)
            record("revoked \(member.label) \(member.id)")
            await sync()
        }
    }

    func cancelChanges() async {
        await perform("Cancel changes") {
            guard let session else { throw SessionError.notReady }
            try await session.cancelChanges()
            record("cancelled the waiting changes")
        }
    }

    // MARK: Sync

    func sync() async {
        if session == nil {
            await perform("Check for approval") { try await reopen() }
        }
        guard let session else { return }
        let ok = await session.syncNow()
        let faults = session.homeFaults.map(Self.describe)
        let issues = session.homeIssues.map { Self.describe($0.problem) }
        let sighting = observer.snapshot()
        var parts: [String] = ["phase \(session.phase)", "sync state \(session.syncState)"]
        if !faults.isEmpty { parts.append("faults: " + faults.joined(separator: "; ")) }
        if !issues.isEmpty { parts.append("issues: " + issues.joined(separator: "; ")) }
        if let refusal = sighting.lastRefusal, Date.now.timeIntervalSince(refusal.at) < 30 {
            parts.append("last refusal: \(refusal.status) \(refusal.method) \(refusal.path) \(refusal.detail)")
        }
        if let error = sighting.transportError { parts.append("transport: \(error)") }
        parts.append(sighting.head.map { "home head seq \($0.seq) issued \($0.issued)" } ?? "no head read yet (last: \(sighting.last.map { "\($0.status) \($0.method) \($0.path)" } ?? "-"))")
        let kind: SyncOutcome.Kind = !ok ? .failed : (faults.isEmpty && issues.isEmpty ? .complete : .incomplete)
        lastSync = SyncOutcome(at: .now, kind: kind, detail: parts.joined(separator: "\n"))
        record("sync \(kind.rawValue): \(parts.joined(separator: " | "))")
    }

    // MARK: Notes

    func reloadNotes() async {
        guard let session, session.hasUsableContent else { notes = []; notesProblem = nil; return }
        do {
            let labels = Dictionary(session.members.map { ($0.id, $0.label) }, uniquingKeysWith: { a, _ in a })
            let folded = try NotesFold.fold(viewJSON: try await session.view(namespace: NotesFold.namespace), labels: labels)
            notes = folded.notes; heldAndRefused = (folded.held, folded.refused); notesProblem = nil
        } catch {
            notesProblem = Self.message(error)
        }
    }

    func saveNote(id: String?, text: String, photo: Data?, keepPhoto: Note.Photo?, observed: ObservedRevision) async -> Bool {
        var saved = false
        await perform(id == nil ? "Add note" : "Save note") {
            guard let session else { throw SessionError.notReady }
            let noteID = id ?? UUID().uuidString.lowercased()
            var attached = keepPhoto
            if let photo {
                let blob = try await session.putBlob(photo, namespace: NotesFold.namespace, mediaType: "image/jpeg", reference: noteID, required: true)
                attached = .init(digest: blob.digest, mediaType: blob.mediaType, size: blob.size)
            }
            let command = try DomainCommand(namespace: NotesFold.namespace, kind: NotesFold.kind,
                                            payloadJSON: try NotesFold.payload(id: noteID, text: text, photo: attached))
            let receipt = try await session.perform(command, observed: observed)
            record("note \(noteID.prefix(8)) written: \(receipt)")
            saved = true
            await reloadNotes()
            session.requestSync()
        }
        return saved
    }

    /// Writes one note 25 seconds from now, which is after a phone locked at once has put its protected files and keys away
    /// (about 10 seconds). The note says whether the phone was locked when the key signed it.
    func writeWhileLocked() async {
        guard !writingWhileLocked, let asked = session else { return }
        writingWhileLocked = true
        defer {
            writingWhileLocked = false
            if UIApplication.shared.applicationState == .background { Task { await lock() } }
        }
        record("lock the phone now: a note will be written in 25 seconds")
        let task = UIApplication.shared.beginBackgroundTask(withName: "write-while-locked")
        defer { if task != .invalid { UIApplication.shared.endBackgroundTask(task) } }
        do { try await Task.sleep(for: .seconds(25)) } catch { return }
        guard let session, session === asked else { record("the library was closed; no note was written"); return }
        let locked = !UIApplication.shared.isProtectedDataAvailable
        let time = Date.now.formatted(date: .omitted, time: .standard)
        let saved = await saveNote(id: nil, text: locked ? "Written while locked, \(time)" : "Written while unlocked, \(time): try again and lock at once",
                                   photo: nil, keepPhoto: nil, observed: session.observedRevision)
        record("write while \(locked ? "locked" : "unlocked"): \(saved ? "saved" : "failed")")
    }

    func deleteNote(_ note: Note) async {
        await perform("Delete note") {
            guard let session else { throw SessionError.notReady }
            let command = try DomainCommand(namespace: NotesFold.namespace, kind: NotesFold.kind,
                                            payloadJSON: try NotesFold.payload(id: note.id, text: "", photo: nil, deleted: true))
            let receipt = try await session.perform(command, observed: session.observedRevision)
            record("note \(note.id.prefix(8)) deleted: \(receipt)")
            await reloadNotes()
            session.requestSync()
        }
    }

    func photo(_ note: Note) async throws -> Data {
        guard let session, let photo = note.photo else { throw SessionError.notReady }
        return try await session.blobData(namespace: NotesFold.namespace, digest: photo.digest)
    }

    // MARK: Lock, sign out, reset

    func lock() async { await session?.lock(); record("locked") }
    func unlock() async { await session?.unlock(); record("unlock: phase \(session.map { "\($0.phase)" } ?? "-")") }

    /// Wipes this device's account: the records, the session's private state, the member, owner and device keys. The
    /// home settings stay. The account itself is unchanged (an owner device can revoke this member).
    func signOut() async {
        await perform("Sign out") {
            if let session { session.stopSync(); await session.lock() }
            try await ColophonDevice.leave(deviceApp(settings))
            session = nil; waiting = nil; notes = []; lastSync = nil; shownPayload = nil; seen = nil
            observer.reset()
            try await Self.wipeAccount()
            var next = settings
            next.slot = nil; next.owner = nil
            settings = next
            try Paths.save(settings)
            record("signed out: local account state wiped")
        }
    }

    /// Sign out, and forget the settings and the log too: the app is as freshly installed.
    func resetDevice() async {
        await perform("Reset this device") {
            if let session { session.stopSync(); await session.lock() }
            try deviceApp(settings).keychain.forget()
            session = nil; waiting = nil; notes = []; lastSync = nil; shownPayload = nil; seen = nil
            observer.reset()
            try await Self.wipeAccount()
            try await Task.detached {
                for url in [Paths.root, Paths.outbox] where FileManager.default.fileExists(atPath: url.path) {
                    try FileManager.default.removeItem(at: url)
                }
            }.value
            settings = Settings()
            log.removeAll()
            record("device reset to the build's defaults")
        }
    }

    private static func wipeAccount() async throws {
        let service = Self.service
        try await Task.detached {
            let status = SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                        kSecAttrAccount as String: "owner"] as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Provisioner.Failure(text: "Keychain delete: \(status)") }
            if FileManager.default.fileExists(atPath: Paths.account.path) { try FileManager.default.removeItem(at: Paths.account) }
        }.value
    }

    // MARK: Links

    /// `colophontest://join?p=CTJ1.…` and `colophontest://request?p=CTR1.…` (QR codes and scripted runs).
    func open(_ url: URL) async {
        guard url.scheme == "colophontest", let p = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "p" })?.value else { return }
        record("opened link \(url.host ?? "-")")
        switch url.host {
        // A link only fills a screen the person must confirm: it never joins or approves by itself.
        case "join" where session == nil && waiting == nil: await prepareJoin(p)
        #if DEBUG
        // Scripted runs only: the test harness stands in for the camera that reads the joining device's screen. A release
        // build takes no request by link: a request is approved only from a scan (spec §9.1).
        case "request" where isOwner: await scanRequest(p)
        #endif
        default: actionError = "This link does not fit this device's state (\(url.host ?? "-"))."
        }
    }
}

extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}

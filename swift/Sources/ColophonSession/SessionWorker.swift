import CryptoKit
import Foundation
import os

/// The record source the engine reads through: the medium, nothing else. It never calls the engine.
///
/// The core asks for every list of paths it knows at once (`readMany`: an open's authority, each record chunk of an
/// open, refresh or load, the rolling audit), and the medium reads that list under one lock and one check of the folder.
final class MediumSource: HostSource, @unchecked Sendable {
    let medium: any RecordMedium
    init(_ medium: any RecordMedium) { self.medium = medium }

    // Drain Foundation's autoreleased file reads between callbacks in a long engine job.
    func read(path: String) throws -> Data { try Self.sayingSuspended { try autoreleasepool { try medium.read(path) } } }
    /// The app is being suspended and no lock was taken: the engine hears that nothing was read, not that something is
    /// wrong with what it asked for.
    private static func sayingSuspended<T>(_ read: () throws -> T) throws -> T {
        do { return try read() } catch StorageError.suspended {
            throw AccountError.Unavailable(code: ColophonError.storageSuspendedCode, detail: "storage suspended the read")
        }
    }

    /// One answer per path, in order. A path the batch left out is read alone, so its own error is the one given.
    func readMany(paths: [String]) throws -> [HostRead] {
        try Self.sayingSuspended { try autoreleasepool {
            let found = try medium.read(paths)
            return try paths.map { path in
                if let bytes = found[path] { return HostRead(bytes: bytes, error: nil) }
                do { return HostRead(bytes: try medium.read(path), error: nil) }
                catch StorageError.suspended { throw StorageError.suspended }
                catch { return HostRead(bytes: Data(), error: String(describing: error)) }
            }
        } }
    }

    func readBlob(path: String) throws -> Data { try Self.sayingSuspended { try autoreleasepool { try medium.readBlob(path) } } }
}

struct SessionSnapshot: Sendable {
    var phase: SessionPhase
    var revision: UInt64
    var namespaceRevisions: [String: UInt64]
    var libraryID: String?
    var memberID: String?
    var members: [AccountMember] = []
    var controllers: [Controller] = []
    var ownerSlots: [Set<String>] = []
    var requests: [AccessRequest] = []
    var notices: SessionNotices = .empty
    var homes: [Home] = []
    var duties: HostDuties = .none
    var combinedInto: LibrarySuccessor? = nil
    var everyday: [String] = []
    /// Who follows the library, as its homes noted. Empty until one has said.
    var followers: [LibraryFollower] = []
    /// Since when this app has got no further though a home has more of the library.
    var cannotFollowSinceMs: Int64? = nil
    /// Set while this app can't use its own collections though the device is in the library.
    var ownAccess: OwnAccess? = nil
    var memberServices: [String: [ServiceTerms]] = [:]
    /// The folder holds saved changes (`ops/`, `state/`), by the worker's last listing and what it wrote since.
    var hasItems = false
    var usable: Bool { [.ready, .refreshing, .waitingForDownload, .retry].contains(phase) || phase.isStopped }
}

/// A member's readiness, judged as the core judges a member current (spec §10.1): a member that is missing, revoked,
/// provisional or past its expiry (inclusive: denied only once `nowMs > lastMs`) is `denied` before any namespace is
/// asked about, so a service or identity-only grant, or one with no namespace in `namespaces`, cannot come out `ready`.
/// Then each library namespace: a `notGranted` one its verified grant does not let it read now is skipped (a wider library, an
/// approval that narrowed the request, or one section taken away: the others stay open), unless that leaves none of those
/// the grant names; a missing epoch key is `unavailable`; any other reason, including one this SDK does not know, is `denied`.
func memberReadiness(_ member: AccountMember?, nowMs: Int64, namespaces: [String],
                     isolation: isolated (any Actor)? = #isolation,
                     access: (String) async throws -> AccountDenial?) async rethrows -> (phase: SessionPhase, readable: [String]) {
    guard let member, member.revokedAt == nil, !member.provisional,
          member.lastMs.map({ nowMs <= $0 }) ?? true else { return (.denied, []) }
    let granted = member.grant?.namespaces ?? [], inForce = member.grant?.readable ?? []
    var readable: [String] = []
    var lost = false
    for namespace in namespaces {
        guard let denial = try await access(namespace) else { readable.append(namespace); continue }
        if denial.reason == .notGranted, !inForce.contains(namespace) {
            lost = lost || granted.contains(namespace)
            continue
        }
        return ([.notReadable, .unavailable].contains(denial.reason) ? .unavailable(reason: denial.detail) : .denied, [])
    }
    return (lost && readable.isEmpty ? .denied : .ready, readable)
}

/// A refusal that carries the fresh snapshot so the facade shows what the person must now see.
struct SessionRefusal: Error { let snapshot: SessionSnapshot; let error: SessionError }

/// A batch write stopped at `index`: `receipts` are the durable commands before it, `snapshot` the one built after them
/// or the error that kept it from being built (nil when nothing was written and the engine is unchanged).
struct BatchStop: Error { let receipts: [WriteReceipt]; let index: Int; let error: any Error; let snapshot: Result<SessionSnapshot, any Error>? }

/// A durable batch: its receipts, and the snapshot built after it or the error that kept it from being built.
struct BatchWritten: Sendable { let receipts: [WriteReceipt]; let snapshot: Result<SessionSnapshot, any Error> }

/// Small durable state in the private container: which account, whether the person left, what was shown.
///
/// An earlier version of the app may open this file again (a build put back, a phone restored from a backup). Versions
/// up to 0.8 refuse a file that lacks a field they know, and then don't open the library at all: never drop a field,
/// only stop using it. This version reads a file that lacks any.
struct SessionJournalFile: Codable, Sendable {
    var account: String?
    var left = false
    var shownSeq: UInt64 = 0
    var shownTransitions: [String] = []
    /// Activations above `shownSeq` the person marked seen one by one (an activation is marked alone, never with others).
    var seenActivations: Set<UInt64> = []
    /// Homes that hold this host's delivery routes (home ID to true), or said they offer no registration (false).
    var routes: [String: Bool] = [:]
    /// Not used any more: the changes earlier versions signed and could sign again. Kept as found, for them.
    var signedChanges: [String: String] = [:]
    /// Removal follow-ups the person answered (removed or kept), by activation seq.
    var answeredRemovals: Set<UInt64> = []
    /// Changes signed here that no home took, the newest: a note for telling the person when one stands after all.
    var refused: [Refused]?
    struct Refused: Codable, Sendable { let seq: UInt64; let digest: String }
    /// What this device does by itself and the homes refused.
    var heldOff: [HeldOff]?
    /// `what` (`upkeep`, a due change's ID, or an app's sections) is not done again on `head` before `until`.
    struct HeldOff: Codable, Sendable { let what: String; let head: String; let until: Date; let code: String }
    /// Queued changes (ingress envelopes and the outbox's), by ID, with the operation last signed for each. It is noted
    /// before the operation is stored: whether it was is the folder's to say (`stored`).
    var queued: [UUID: QueuedNote]? = [:]
    /// The envelopes a version until December 2026 wrote, with their operations: one it had not acknowledged is not
    /// written again after the update. Kept as found: those versions need the field.
    var ingress: [UUID: String]? = [:]
    /// The keys this app made to bring items in with (`noteOwnImport`).
    var bringIn: Set<String>?
}
/// The path and SHA-256 of the operation signed for a queued change, and when it was signed.
struct QueuedNote: Codable, Sendable { let path: String; let digest: String; let at: Date }

extension SessionJournalFile {
    init(from decoder: any Decoder) throws {
        let file = try decoder.container(keyedBy: CodingKeys.self)
        func held<Value: Decodable>(_ key: CodingKeys, _ none: Value) throws -> Value {
            try file.decodeIfPresent(Value.self, forKey: key) ?? none
        }
        self.init(account: try file.decodeIfPresent(String.self, forKey: .account), left: try held(.left, false),
                  shownSeq: try held(.shownSeq, 0), shownTransitions: try held(.shownTransitions, []),
                  seenActivations: try held(.seenActivations, []), routes: try held(.routes, [:]),
                  signedChanges: try held(.signedChanges, [:]), answeredRemovals: try held(.answeredRemovals, []),
                  refused: try file.decodeIfPresent([Refused].self, forKey: .refused),
                  heldOff: try file.decodeIfPresent([HeldOff].self, forKey: .heldOff),
                  queued: try file.decodeIfPresent([UUID: QueuedNote].self, forKey: .queued) ?? [:],
                  ingress: try held(.ingress, [:]), bringIn: try file.decodeIfPresent(Set<String>.self, forKey: .bringIn))
    }
}

/// All filesystem, FFI, signing and key ceremonies run off the main actor. The gate serialises complete
/// operations across suspensions, including a passkey prompt and the persistence of the stores a
/// finish returned: the engine is never ahead of the disk when another operation reads it.
actor SessionWorker {
    /// The worker's own serial queue is its executor (as `ColophonEngine` has one): the medium's synchronous record I/O
    /// and the checkpoint cache run here, never on the main actor and never on a cooperative-pool thread.
    private let queue = DispatchSerialQueue(label: "org.luff.colophon.session", qos: .userInitiated, autoreleaseFrequency: .workItem)
    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }
    let configuration: SessionConfiguration
    private var memberKeys: any AsyncKeyProvider
    private var medium: (any RecordMedium)?
    private var engine: ColophonEngine? { didSet { if engine == nil { memberOpened = false; loadDeferred = false } } }
    private var memberCustody: KeyCustody?
    /// The listing the engine last took (see `take(_:into:)`). Nil means the next reconcile refreshes in full.
    /// How many reconciles handed the engine the whole listing, and how many only what changed (tests read these).
    private(set) var fullRefreshes = 0
    private(set) var accountID: String?
    private(set) var memberID: String?
    private var journal = SessionJournalFile()
    private var journalLoaded = false
    private var locked = false
    /// The namespaces this device's key writes as an everyday act of an app the library granted them to, as the law
    /// in force says (`lawShowJson`'s `everyday`). Read at every reconcile.
    private var everyday: [String] = []
    /// What each device, app and agent may sign for, by member. One whose terms the renewal review doesn't describe
    /// (conditions, sessions of its own) is left out.
    private var memberServices: [String: [ServiceTerms]] = [:]
    /// The authority head and the members `memberServices` was read for: what they may sign for changes with these only.
    private var servicesReadFor: (head: String, members: [String])?
    /// A replacement of already accepted authority cannot be used for credential discovery in
    /// this worker, even when the regular session subsequently follows the new branch.
    private var reorganizedAuthority: Set<String> = []
    private var revision: UInt64 = 0
    private var lastRevisions: [String: UInt64] = [:]
    private var lastHead: UInt64 = 0
    private var lastPhase: SessionPhase = .opening
    /// True once this member opened its epoch shares (the engine then holds loaded records). Until then a
    /// refresh reopens the engine: a member that was not yet approved has nothing to refresh.
    private var memberOpened = false
    /// The engine opened from a saved state and unlocked before its load (`unlockEpochsBeforeLoad`): reads answer from
    /// the saved folds until `finishDeferredLoad` (or any call that needs the records) loads them.
    private var loadDeferred = false
    /// The open being made restores a saved state: its first unlock may defer the load.
    private var openingSaved = false
    private var phaseIsReady: Bool { lastPhase == .ready }
    private var occupied = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private let journalURL: URL
    private let cache: CheckpointCache
    private var faults: [HomeFault] = []
    private var issues: [HomeIssue] = []
    /// Up to where each home took the changes offered to it (`keep`): the engine that syncs learns it only with a sync.
    private var tookOffer: (account: String, homes: [String: UInt64]) = ("", [:])
    private typealias Wait = (until: Date, issue: HomeIssue, denied: Bool)
    /// Keep a home's Retry-After and the reason to show during the wait together.
    private var retry: [String: Wait] = [:]
    /// Tests only: the engine alone still knows which homes asked for time.
    func forgetWaits() { retry = [:] }
    private func pause(_ issue: HomeIssue, seconds: Int, denied: Bool = false) {
        pause(issue, until: now.addingTimeInterval(Double(seconds)), denied: denied)
    }
    private func pause(_ issue: HomeIssue, until: Date, denied: Bool = false) {
        retry[issue.home] = (until, issue, denied)
    }
    /// The homes that asked for time (`Retry-After`), as an exchange left them.
    struct HomeWait: Equatable, Sendable {
        /// The soonest of the times they may be asked again.
        var until: Date
        /// No other home can be asked before then.
        var everyHome: Bool
        /// A home that was asked something failed. False when the only thing amiss is one still waited for since an earlier
        /// exchange.
        var failed: Bool
    }
    private func homeWait(among homes: [String], failed: Bool) -> HomeWait? {
        let times = homes.filter { waiting(for: $0) }.compactMap { retry[$0]?.until }
        return times.min().map { HomeWait(until: $0, everyHome: times.count == homes.count, failed: failed) }
    }
    /// A time further ahead than any home is waited for is from before a clock correction, and counts no more.
    private func waiting(for home: String) -> Bool {
        guard let left = retry[home]?.until.timeIntervalSince(now) else { return false }
        // A second more, because the sums of a `Date` are not exact.
        return left > 0 && left <= HomeLimits.longestWait(asked: HomeLimits.retryAfterCapSeconds) + 1
    }

    private func deferred(_ home: String, in result: inout ExchangeResult) -> Bool {
        guard waiting(for: home), let entry = retry[home] else { return false }
        noteWaiting(entry, in: &result)
        return true
    }
    /// Notes in `result` that a home was only waited for.
    private func noteWaiting(_ entry: Wait, in result: inout ExchangeResult) {
        if !result.issues.contains(entry.issue) { result.waited.insert(result.issues.count) }
        result.record(entry.issue)
        result.deferred = true
        if entry.denied { result.unauthorized = true }
    }
    /// Homes `appointHomes` appointed while this session runs, beside the configuration's: the exchange reaches them at once.
    private var appointedHomes: [HomeConfiguration] = []
    /// Every home this session may reach: the configuration's, then those appointed since it started.
    private var homeConfigurations: [HomeConfiguration] { configuration.homes + appointedHomes }

    private let expectedAccount: String?
    private let deviceKeychain: DeviceKeychain?
    private var importedDeviceAuthority: DeviceAuthorityCopy?
    private var publishedDeviceAuthority: [MediumEntry]?
    private var replacementOwner: (any AsyncKeyProvider)?
    private var ownerController: any AsyncKeyProvider { replacementOwner ?? configuration.ownerController }

    func useLibraryOwner(_ key: any AsyncKeyProvider) async {
        await enter()
        defer { exit() }
        replacementOwner = key
    }
    /// Whether this session holds a key of the library to sign with.
    var holdsLibraryOwner: Bool { !(ownerController is NoOwnerHere) }

    init(configuration: SessionConfiguration, expectedAccount: String? = nil, deviceKeychain: DeviceKeychain? = nil) {
        self.expectedAccount = expectedAccount
        self.deviceKeychain = deviceKeychain
        self.configuration = configuration; memberKeys = SessionKeys(base: configuration.keys)
        journalURL = configuration.privateContainer.appendingPathComponent("session.json")
        cache = CheckpointCache(privateContainer: configuration.privateContainer)
    }

    // MARK: Gate

    nonisolated func termsJSONNonisolated(namespaces: [String], access: [AccessKind], expires: String?, budget: UInt64?) -> String {
        Self.terms(namespaces: namespaces, access: access, expires: expires, budget: budget)
    }
    /// A member's terms (§9.1, §10.1): `records` for `namespaces` (sorted; absent when there are none) and `services`
    /// when asked, keys sorted.
    nonisolated static func terms(namespaces: [String], access: [AccessKind], expires: String?, budget: UInt64?, services: [ServiceTerms] = [],
                                  propose: [String] = []) -> String {
        var terms: [String: Any] = [:]
        let level = access.contains(.write) ? "write" : "read"
        let records = namespaces.map { ($0, level) } + propose.filter { !namespaces.contains($0) }.map { ($0, "propose") }
        if !records.isEmpty { terms["records"] = records.sorted { $0.0 < $1.0 }.map { ["namespace": $0.0, "access": $0.1] } }
        if !services.isEmpty { terms["services"] = servicesValue(services) }
        if let expires { terms["expires"] = expires }
        if let budget { terms["writes"] = budget }
        return canonicalJSON(terms) ?? "{}"
    }
    nonisolated static func servicesValue(_ services: [ServiceTerms]) -> [[String: Any]] {
        services.sorted { $0.audience < $1.audience }.map { ["audience": $0.audience, "purposes": $0.purposes.sorted()] }
    }
    /// JSON with every object's keys sorted and slashes unescaped; the core re-reads what it signs.
    nonisolated static func canonicalJSON(_ value: Any) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
    nonisolated static func homeTerms(_ json: String) throws -> [String: [String]] {
        let expected = ["serves": ["home"]]
        guard let terms = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: [String]],
              terms == expected else {
            throw SessionError.invalidCommand("A home appointment may grant only home service.")
        }
        return expected
    }
    /// The `services` a member's terms ask for (spec §10.1); anything not of that shape is left out.
    nonisolated static func requestedServices(_ termsJSON: String) -> [ServiceTerms] {
        guard let object = try? JSONSerialization.jsonObject(with: Data(termsJSON.utf8)) as? [String: Any],
              let list = object["services"] as? [[String: Any]] else { return [] }
        return list.compactMap { entry in
            guard let audience = entry["audience"] as? String, let purposes = entry["purposes"] as? [String] else { return nil }
            return ServiceTerms(audience: audience, purposes: purposes)
        }
    }
    /// Whether `asked` purposes cover `granted` ones (§10.3: `["*"]` covers all; a granted `["*"]` needs an asked one).
    nonisolated static func purposesCover(_ asked: [String], _ granted: [String]) -> Bool {
        if granted.isEmpty { return false }
        if asked.contains("*") { return true }
        return !granted.contains("*") && granted.allSatisfy(asked.contains)
    }
    /// Whether `services` name `purpose` at exactly `audience`.
    /// A membership proof (`colophon.membership`) needs no service: being a member is the claim.
    nonisolated static func servicesCover(_ services: [ServiceTerms], audience: String, purpose: String) -> Bool {
        purpose == "colophon.membership" || services.contains { $0.audience == audience && purposesCover($0.purposes, [purpose]) }
    }
    /// Whether date `a` is after `b`. A date has two spellings (§2.2), with and without milliseconds, that don't sort as
    /// text; the core refuses any other.
    nonisolated private static func isLater(_ a: String, than b: String) -> Bool {
        func full(_ date: String) -> String { date.utf8.count == 20 ? String(date.dropLast()) + ".000Z" : date }
        return full(a) > full(b)
    }
    /// Refuses `options` that would widen the request's own bounds (`invalidCommand`): an expiry later than a requested
    /// one, a write budget larger than a requested one, or a namespace it doesn't ask for. `narrowed(requestTerms:options:)` replaces both as given, and
    /// the core does not compare them with the request (the approver sets them), so this is checked against the request
    /// as signed before anything is composed or signed.
    nonisolated static func checkBounds(requestTerms: String, options: RecordGrantOptions) throws {
        guard let terms = (try? JSONSerialization.jsonObject(with: Data(requestTerms.utf8))) as? [String: Any] else { throw SessionError.invalidCommand }
        if let expires = options.expires, let asked = terms["expires"] as? String, isLater(expires, than: asked) { throw SessionError.invalidCommand }
        if let budget = options.writeBudget, let asked = (terms["writes"] as? NSNumber)?.uint64Value, budget > asked { throw SessionError.invalidCommand }
        if let named = options.namespaces {
            let asked = Set((terms["records"] as? [[String: Any]] ?? []).compactMap { $0["namespace"] as? String })
            guard asked.isSuperset(of: named) else { throw SessionError.invalidCommand }
        }
    }
    /// The request's terms narrowed by `grant` (`ServiceGrant`): the services it names and no other, each an audience the
    /// request asks for with purposes it asks; `expires` is no later than a requested one; conditions are added to any the
    /// request carries. The records are kept (`approvalTerms` leaves them out). A grant wider than the request, or one that
    /// leaves no `records` or `services`, is `invalidCommand`.
    nonisolated static func narrowed(requestTerms: String, grant: ServiceGrant) throws -> String {
        guard var terms = (try? JSONSerialization.jsonObject(with: Data(requestTerms.utf8))) as? [String: Any] else { throw SessionError.invalidCommand }
        let granted = grant.services ?? []
        let asked = requestedServices(requestTerms)
        guard Set(granted.map(\.audience)).count == granted.count else { throw SessionError.invalidCommand }
        for g in granted {
            guard let a = asked.first(where: { $0.audience == g.audience }), purposesCover(a.purposes, g.purposes),
                  Set(g.purposes).count == g.purposes.count else { throw SessionError.invalidCommand }
        }
        terms["serves"] = nil; terms["import"] = nil
        if granted.isEmpty { terms["services"] = nil } else { terms["services"] = servicesValue(granted) }
        if terms["records"] == nil { terms["writes"] = nil } // the write budget is the records'
        // `depth` lets the member start sessions for its services: it goes with them.
        if granted.isEmpty || !grant.sessions { terms["depth"] = nil }
        if let expires = grant.expires {
            if let held = terms["expires"] as? String, isLater(expires, than: held) { throw SessionError.invalidCommand }
            terms["expires"] = expires
        }
        if let text = grant.conditionsJSON {
            guard let added = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [Any] else { throw SessionError.invalidCommand }
            var held = terms["conditions"] as? [Any] ?? []
            var seen = Set(held.compactMap { canonicalJSON($0) })
            for c in added { if let key = canonicalJSON(c), seen.insert(key).inserted { held.append(c) } }
            if !held.isEmpty { terms["conditions"] = held }
        }
        guard terms["records"] != nil || terms["services"] != nil, let out = canonicalJSON(terms) else { throw SessionError.invalidCommand }
        return out
    }
    /// What an approval gives of a request (`ColophonSession.approve(_:pairing:services:grant:)`). Once `services` names a
    /// service, the request's records are given only when `grant` names `namespaces`
    /// or an `access`.
    nonisolated static func approvalTerms(requestTerms: String, services: ServiceGrant, grant: RecordGrantOptions?) throws -> String {
        if let grant { try checkBounds(requestTerms: requestTerms, options: grant) }
        var given = grant.map { narrowed(requestTerms: requestTerms, options: $0) } ?? requestTerms
        if services.services?.isEmpty == false, grant?.namespaces == nil, grant?.access == nil {
            guard var terms = (try? JSONSerialization.jsonObject(with: Data(given.utf8))) as? [String: Any] else { throw SessionError.invalidCommand }
            terms["records"] = nil
            guard let text = canonicalJSON(terms) else { throw SessionError.invalidCommand }
            given = text
        }
        return try narrowed(requestTerms: given, grant: services)
    }
    /// What Let a Device In can give: what its screen says, and the limits a request puts on itself.
    nonisolated static let letInFields: Set<String> = ["records", "services", "expires", "writes", "conditions"]
    /// What Let a Device In grants: the request's records with their limits, and of its services exactly `services`, those
    /// the screen showed. Nothing else a request can ask for (`letInFields`). One the request doesn't hold, or a grant of
    /// nothing, is `invalidCommand`.
    nonisolated static func letInTerms(requestTerms: String, services: [ServiceTerms], grant: RecordGrantOptions?) throws -> String {
        if let grant { try checkBounds(requestTerms: requestTerms, options: grant) }
        let limited = grant.map { narrowed(requestTerms: requestTerms, options: $0) } ?? requestTerms
        guard let terms = (try? JSONSerialization.jsonObject(with: Data(limited.utf8))) as? [String: Any],
              let given = canonicalJSON(terms.filter { letInFields.contains($0.key) }) else { throw SessionError.invalidCommand }
        return try narrowed(requestTerms: given, grant: ServiceGrant(services: services))
    }
    /// The request's own terms, narrowed by `options` (spec §9.1: a grant is covered by its request). A nil field keeps
    /// the request's; `namespaces` keeps only those record entries; `access` without `.write` lowers each entry to read;
    /// `expires` and `writeBudget` are added. Everything else in the request (kinds, services, conditions) is kept.
    nonisolated static func narrowed(requestTerms: String, options: RecordGrantOptions) -> String {
        guard var terms = (try? JSONSerialization.jsonObject(with: Data(requestTerms.utf8))) as? [String: Any] else { return requestTerms }
        if var records = terms["records"] as? [[String: Any]] {
            if let keep = options.namespaces { records = records.filter { keep.contains(($0["namespace"] as? String) ?? "") } }
            if let access = options.access, !access.contains(.write) {
                records = records.map { var entry = $0; entry["access"] = "read"; return entry }
            }
            if records.isEmpty { terms.removeValue(forKey: "records") } else { terms["records"] = records }
        }
        if let expires = options.expires { terms["expires"] = expires }
        if let budget = options.writeBudget { terms["writes"] = budget }
        guard let data = try? JSONSerialization.data(withJSONObject: terms, options: [.sortedKeys]) else { return requestTerms }
        return String(decoding: data, as: UTF8.self)
    }
    func enter() async { if occupied { await withCheckedContinuation { waiters.append($0) } } else { occupied = true } }
    func exit() { if waiters.isEmpty { occupied = false } else { waiters.removeFirst().resume() } }
    /// Every worker operation runs whole under one background activity (`LockActivity`), so its record locks never
    /// each start one that the system may refuse.
    private func gated<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        await enter(); defer { exit() }
        try Task.checkCancellation()
        let activity = LockActivity.hold("Colophon library")
        defer { activity.release() }
        return try await body()
    }

    // MARK: Storage

    /// Packs settled records when the folder holds enough loose ones, and merges small packs, also those an earlier job
    /// left (`FolderMedium.pack`; cheap when there is nothing to do). Between
    /// the worker's other steps, never inside them; a failure leaves every record where it was and is tried on the next trigger.
    static let packBatch = 1_000
    /// Whether loose records are packed at all. Off until every app version that can open the same folder reads packs: some
    /// released ones don't, and `mayPack` can miss them, since an older app in the same folder with the same device key may be
    /// on no list. Packs are always read, and the small ones a folder already has are merged.
    static let makesPacks = false
    func packRecords() async {
        looseWrites = 0
        guard let open = engine else { return }
        // Once this app makes packs (`makesPacks`), only when every member of the library reads them too (`mayPack`): the
        // folder may be shared with an app that doesn't, and with the library's own history packed some released ones take it
        // for records no passkey opens. Packs already here are merged either way, which shuts out nobody else, and
        // the saved state is this app's own.
        let mayPack: Bool
        if Self.makesPacks { mayPack = (try? await open.run { try $0.mayPack() }) == true } else { mayPack = false }
        // In short batches, off the worker: packing never changes what the engine reads (a record keeps its bytes; only
        // its version token moves), so it needs the folder's own lock, not this worker's gate. Run through the gate, the
        // batches held every worker step behind them (a load waited 4.9 s at 40,000). Each batch holds the folder's lock
        // briefly; a busy folder (another process writing) is tried again a few times before the job gives up.
        guard let folder = try? storage() as? FolderMedium,
              let (all, merges) = try? await Task.detached(priority: .background, operation: {
                  try (mayPack ? folder.packablePaths() : [], folder.hasPacksToMerge())
              }).value, all.count >= 256 || merges else { return await compactIfWanted() }
        // One walk for the whole job: each run walked 40,000 loose files again, most of its time.
        var next = all.count >= 256 ? all.startIndex : all.endIndex
        var busy = 0
        while true {
            // A locked library packs on its next open: the job ends with the session's engine.
            guard !Task.isCancelled, engine != nil else { break }
            let batch = all[next..<min(all.endIndex, next + Self.packBatch)]
            let moved: Int
            do { moved = try await Task.detached(priority: .background) { try folder.pack(minimumLoose: 1, candidates: batch) }.value }
            catch StorageError.busy where busy < 5 { busy += 1; await Task.yield(); continue }
            catch { break }
            busy = 0
            // A run writes one pack: the same records again until none is left to move, and at the end only merges.
            if moved == 0 {
                if batch.isEmpty { break }
                next = batch.endIndex
            }
            await Task.yield()
        }
        await compactIfWanted()
    }

    /// Rewrites the saved state's chunks into one per kind when the engine asks for it (`wantsCompaction`: rare, near the
    /// chunk-tier bound or with a long fold tail), and stores it like a save. Between the worker's other steps.
    private func compactIfWanted() async {
        _ = try? await gated { () async throws -> Bool in
            guard let engine, let account = accountID,
                  try await engine.run({ try $0.wantsCompaction() }) else { return false }
            let state = try await engine.run { engine in try withEntropy(32) { try engine.compact(nonceSeed: $0) } }
            try await cache.save(SavedFile.stored(state), libraryID: account)
            lastSavedMark = nil
            return true
        }
    }

    func storage() throws -> any RecordMedium {
        if let medium { return medium }
        let resolved = try configuration.location.resolve(); medium = resolved; return resolved
    }
    func changes() throws -> AsyncStream<Void> { try storage().changes() }
    private func loadJournal() throws {
        guard !journalLoaded else { return }
        do { journal = try JSONDecoder().decode(SessionJournalFile.self, from: AtomicFile.read(journalURL, maximumBytes: 8 * 1024 * 1024)) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile { journal = SessionJournalFile() }
        journalLoaded = true
    }
    private func saveJournal() throws { try AtomicFile.write(JSONEncoder().encode(journal), to: journalURL) }
    private var now: Date { configuration.now() }
    private var nowMs: Int64 { Int64((now.timeIntervalSince1970 * 1000).rounded()) }

    /// Persists the stores of one finished step, all or none. If the disk refuses, the engine is ahead of
    /// the disk: discard it so the next operation reopens over what is really stored, then fail.
    /// While `declareCatalog` signs, what its owner engine writes is held here instead of saved (publish first).
    private struct Staging { let owner: ColophonEngine; var stores: [Store] }
    private var staging: Staging?

    private func persist(_ stores: [Store], on target: ColophonEngine? = nil) async throws {
        guard !stores.isEmpty else { return }
        if let target, let held = staging, held.owner === target { staging?.stores += stores; return }
        do { try storage().write(stores.map { MediumWrite(path: $0.path, bytes: $0.bytes) }); noteOwnWrites(stores) }
        catch {
            if let target, target !== engine { await target.discard() } else { await engine?.discard(); engine = nil }
            throw error
        }
    }
    private func persist(_ written: Written, on target: ColophonEngine? = nil) async throws {
        if let engine = target ?? engine { observeAuthorityChanges(written.changes, from: engine) }
        try await persist(written.stores, on: target)
    }

    /// Persists what the owner's key signed, once the homes were offered the changes of the library in it (spec §17.5
    /// "Homes first"): every later change goes on from the one before, so one that is kept and that no home takes would
    /// stop them all. Where they refuse it, nothing they refused is kept and the owner's engine, which holds it, ends.
    /// `automatic`: nobody asked for it, so nobody is told that it was made after all.
    private func keep(_ stores: [Store], on owner: ColophonEngine, automatic: Bool = false) async throws {
        if let held = staging, held.owner === owner { staging?.stores += stores; return }
        do {
            if tookOffer.account != owner.account { tookOffer = (owner.account, [:]) }
            // The further of the two for each home: either one can be behind.
            let synced = try await engine?.run { try $0.homesHold() } ?? []
            let furthest = tookOffer.homes.merging(synced.map { ($0.home, $0.seq) }) { max($0, $1) }
            let known = furthest.map { HomeHolds(home: $0.key, seq: $0.value) }
            let homes = try await owner.run { try $0.homes() }
            let offer = try await owner.run { try $0.offerChange(stores: stores, known: known) }
            if !automatic { try note(try offer.changes()) } else { noted = [] }
            let end = ContinuousClock.now + HomeLimits.offerTime
            taking = []
            while let request = try offer.next() {
                try offer.answered(answer: try await ask(request, of: homes, for: owner, before: end).answer)
            }
            try await settle(try offer.end(), on: owner)
        } catch {
            await owner.discard() // It holds what is not stored.
            throw error
        }
    }
    /// Sends the library's home the change `owner` just signed where it counts only once the home has recorded it, and stores
    /// it with the home's receipt. The owner's engine never syncs, so nothing else would send it.
    /// `stores` is what else it made: copies the change relies on, stored first, whatever the home says.
    private func recordAtHome(_ owner: ColophonEngine, after stores: [Store]) async throws {
        let waiting = try await owner.run { try $0.recordingChanges() }
        guard !waiting.isEmpty else { return }
        do {
            try await persist(stores + copiesForTests, on: owner)
            var kept = false
            if tookOffer.account != owner.account { tookOffer = (owner.account, [:]) }
            try note(waiting)
            let homes = try await owner.run { try $0.homes() }
            let end = ContinuousClock.now + HomeLimits.offerTime
            taking = []
            while let request = try await owner.run({ try $0.recordingRequest() }) {
                let (sent, answer) = try await ask(request, of: homes, for: owner, before: end)
                guard sent else {
                    try forget(noted) // No home can have it.
                    throw SessionError.changeRefused(kept ? "partly" : "notSent")
                }
                let said = try await owner.run { try $0.recorded(answer: answer) }
                let result = kept && said.refused != nil ? OfferResult(refused: "partly", stores: said.stores, dropped: said.dropped) : said
                try await settle(result, on: owner, waiting: try await owner.run { try $0.recordingChanges() })
                kept = true
            }
        } catch {
            await owner.discard()
            throw error
        }
    }
    /// Sends one request, unless its home can't be asked now (`sent`), and heeds a home that asks to wait, whatever becomes of the change.
    private func ask(_ request: HttpRequest, of homes: [Home], for owner: ColophonEngine, before end: ContinuousClock.Instant) async throws -> (sent: Bool, answer: HttpAnswer?) {
        var answer: HttpAnswer?
        var sent = false
        if let home = homes.first(where: { $0.id == request.home }), !waiting(for: home.id),
           let target = transport(for: home), target.isAllowed, ContinuousClock.now < end {
            let transport = target.transport
            sent = true
            // What is signed is settled now, whoever stops waiting for it.
            answer = await Task { await Self.answer(to: request, over: transport, before: end) }.value
        }
        guard let answer else { return (sent, nil) }
        // A home that can't read the change yet defers that one upload, and the sync says so: the rest goes on.
        if let refusal = HomeRefusal(status: answer.status, headers: answer.headers, body: answer.body), let seconds = refusal.retryAfterSeconds,
           refusal.code != "newerFormat" {
            let problem: HomeProblem
            if let code = refusal.code, code.hasPrefix("refused:") {
                problem = .remoteCallRefused(code: code, retryAfterSeconds: seconds)
            } else {
                problem = .homeUnavailable(retryAfterSeconds: seconds)
            }
            pause(HomeIssue(home: request.home, problem: problem), seconds: seconds)
        }
        if answer.status == 200, let taken = KnownHead(sent: request.body) {
            // It takes the next change after this one.
            tookOffer.homes[request.home] = taken.seq
            taking.append((taken, homes.first { $0.id == request.home }?.endpoints ?? [], request.home, answer))
        }
        return (sent, answer)
    }
    /// Stores what became of a change the homes were asked to take. One they refused stays noted, as they may have it, and so
    /// do those that wait.
    private func settle(_ result: OfferResult, on owner: ColophonEngine, waiting: [RefusedChange] = []) async throws {
        let taken = taking
        taking = []
        try await persist(result.stores, on: owner)
        let open = Set((result.dropped + waiting).map(\.digest))
        try forget(noted.filter { !open.contains($0.digest) })
        // The home has it from here on, whatever it says before the next sync. Only what it signed for is noted: the note
        // never goes back, and a home that only said so may not have it.
        for (head, endpoints, home, answer) in taken {
            guard let signed = try await owner.run({ try $0.signedUpTo(home: home, answer: answer) }), signed >= head.seq else { continue }
            do { try deviceKeychain?.raiseHistoryMark(of: owner.account, to: head, at: endpoints) } catch { await DeviceLibraryFlow.trace(error) }
        }
        if let refused = result.refused { throw SessionError.changeRefused(refused) }
    }
    /// What homes took in the offer that goes on, with their answers.
    private var taking: [(head: KnownHead, endpoints: [String], home: String, answer: HttpAnswer)] = []
    /// Tests only: more to store before a home is asked to record a change.
    private var copiesForTests: [Store] = []
    func storeFirstForTests(_ copies: [Store]) { copiesForTests = copies }
    /// The changes the offer that goes on noted.
    private var noted: [RefusedChange] = []
    /// Remembers these changes before a home is asked to take them: if this device stops before the answer is stored, or a
    /// home that refused one has it after all, only this tells the person that it was made (`refusedStands`).
    private func note(_ changes: [RefusedChange]) throws {
        noted = changes
        guard !changes.isEmpty else { return }
        try loadJournal()
        let more = changes.map { SessionJournalFile.Refused(seq: $0.seq, digest: $0.digest) }
        journal.refused = Array(((journal.refused ?? []) + more).suffix(64))
        try saveJournal()
    }
    /// These are stored, so the library itself tells of them.
    private func forget(_ changes: [RefusedChange]) throws {
        guard !changes.isEmpty else { return }
        let gone = Set(changes.map(\.digest))
        noted.removeAll { gone.contains($0.digest) }
        journal.refused?.removeAll { gone.contains($0.digest) }
        try saveJournal()
    }
    private func keep(_ written: Written, on owner: ColophonEngine, automatic: Bool = false) async throws {
        observeAuthorityChanges(written.changes, from: owner)
        try await keep(written.stores, on: owner, automatic: automatic)
    }
    /// What this device does by itself that the homes refused on this head. They would refuse it again with every sync.
    private func heldOff(_ engine: ColophonEngine) async throws -> [SessionJournalFile.HeldOff] {
        guard let all = journal.heldOff, !all.isEmpty else { return [] }
        let head = try await engine.run { try $0.headDigest() }
        let now = self.now
        return all.filter { $0.head == head && $0.until > now && $0.until <= now.addingTimeInterval(HomeLimits.holdOff) }
    }
    /// The code to tell the person. Another device's change that came first (`fork`) is settled by the next sync, unless it stays.
    private func toldHeldOff(_ engine: ColophonEngine) async throws -> String? { try await heldOffToTell(engine).first?.code }
    private func heldOffToTell(_ engine: ColophonEngine) async throws -> [SessionJournalFile.HeldOff] {
        let settling = now.addingTimeInterval(HomeLimits.holdOff - HomeLimits.forkSettles)
        return try await heldOff(engine).filter { $0.code != "fork" || $0.until <= settling }
    }
    private func holdOff(_ what: String, on engine: ColophonEngine, code: String) async throws {
        let head = try await engine.run { try $0.headDigest() }
        journal.heldOff = Array((journal.heldOff ?? []).filter { $0.head == head && $0.what != what }.suffix(31))
            + [SessionJournalFile.HeldOff(what: what, head: head, until: now.addingTimeInterval(HomeLimits.holdOff), code: code)]
        try saveJournal()
    }
    private nonisolated static func answer(to request: HttpRequest, over transport: any HomeTransport, before end: ContinuousClock.Instant) async -> HttpAnswer? {
        await withTaskGroup(of: HttpAnswer?.self) { group in
            group.addTask { try? await transport.send(request) }
            group.addTask { try? await Task.sleep(until: end, clock: .continuous); return nil }
            defer { group.cancelAll() }
            return await group.next() ?? nil
        }
    }

    /// Call under the session gate as soon as a selected engine mutation returns. The flag is
    /// relative to the previous engine state, so the next successful refresh may no longer report it.
    func observeAuthorityChanges(_ changes: Changes, from target: ColophonEngine) {
        if changes.reorganized, engine === target { reorganizedAuthority.insert(target.account) }
    }

    /// Compound core operations can commit an authority batch and then throw on a later batch.
    /// If the operation lost its summary and the head changed or became unreadable, the worker
    /// cannot prove continuity. An unchanged head leaves the original error and eligibility intact.
    private func trackInterruptedAuthorityChange<T: Sendable>(
        in engine: ColophonEngine, _ operation: () async throws -> T
    ) async throws -> T {
        let before = try? await engine.run { try $0.headDigest() }
        do { return try await operation() }
        catch {
            let after = try? await engine.run { try $0.headDigest() }
            if before != after, self.engine === engine { reorganizedAuthority.insert(engine.account) }
            throw error
        }
    }

    private func advance(_ engine: ColophonEngine, to time: Int64) async throws {
        let changes = try await engine.run { try $0.advance(nowMs: time) }
        observeAuthorityChanges(changes, from: engine)
    }

    private func refresh(_ engine: ColophonEngine, listing: [ListedPath]) async throws {
        let changes = try await trackInterruptedAuthorityChange(in: engine) {
            try await engine.run { try $0.refresh(listing: listing) }
        }
        observeAuthorityChanges(changes, from: engine)
    }

    private func applyPaths(_ engine: ColophonEngine, _ paths: [ListedPath]) async throws {
        let changes = try await trackInterruptedAuthorityChange(in: engine) {
            try await engine.run { try $0.applyPaths(paths: paths) }
        }
        observeAuthorityChanges(changes, from: engine)
    }

    private func load(_ engine: ColophonEngine) async throws {
        let changes = try await trackInterruptedAuthorityChange(in: engine) {
            try await engine.run { try $0.load() }
        }
        engine.endEarlyReads()
        if self.engine === engine { loadDeferred = false }
        observeAuthorityChanges(changes, from: engine)
    }

    /// Loads the records an early unlock left for later (`unlockEpochsBeforeLoad`), and takes what the load changed;
    /// if a call that needed the records already loaded them, the core answers those changes here once. True when it
    /// loaded (the session's state may have moved).
    func finishDeferredLoad() async -> Bool {
        let asked = ContinuousClock.now
        return (try? await gated { () async throws -> Bool in
            // How long the job waited for the worker's other steps (a catalog declaration, a sync) before it loaded.
            OpenTiming.note("engine.load.wait", since: asked)
            guard loadDeferred, let engine else { return false }
            let refused = (try? await engine.run { try $0.stats() })?.refusedParts ?? 0
            try await OpenTiming.measure("engine.load", detail: "deferred") { try await load(engine) }
            // The saved record notes are checked here, not at the open: one that is damaged is refused now, never silently.
            if let now = (try? await engine.run { try $0.stats() })?.refusedParts, now > refused {
                Self.storageLog.notice("saved state: \(now - refused, privacy: .public) parts refused at load")
                OpenTiming.note("engine.refusedParts", since: ContinuousClock.now, detail: "\(now - refused) at load")
            }
            return true
        }) ?? false
    }

    private func persistDueWrites(_ engine: ColophonEngine) async throws {
        let writes = try await engine.run { try $0.recordDue() }
        // The batch already ran in the engine. A failure persisting an earlier write must
        // preserve the observation even if a later write is never persisted.
        for written in writes { observeAuthorityChanges(written.changes, from: engine) }
        for written in writes { try await persist(written.stores, on: engine) }
    }

    private func persist(_ report: Report, on engine: ColophonEngine) async throws {
        observeAuthorityChanges(report.changes, from: engine)
        try await persist(report.store, on: engine)
    }

    // MARK: Opening

    /// `listing`: the records as the launch just listed them, so opening doesn't walk the whole folder again. The caller
    /// looks at the folder once more after the first rows (`ColophonSession.restore`), for what was written in between.
    func restore(listing: [MediumEntry]? = nil) async throws -> SessionSnapshot {
        try await gated {
            try loadJournal()
            // A sibling's history joins the records before they are listed: with news in it, the listing is out of date.
            if let listing, !journal.left, !locked, try !importDeviceAuthority(into: storage()) {
                // Marked as read, so the look afterwards rebuilds nothing when the folder is still the same.
                return try await reconcileMarked(listing)
            }
            return try await reconcile()
        }
    }
    func refresh() async throws -> SessionSnapshot { try await gated { try await reconcile() } }

    func lock() async throws -> SessionSnapshot {
        try await gated {
            locked = true
            if case .signing(let owner)? = finalExchange {
                finalExchange = .invalidated
                await owner.lock()
            }
            try? await storeForNextOpen()
            // A locked library shows nothing before it is opened again.
            if let account = accountID { try? await cache.removeScreen(libraryID: account) }
            await engine?.lock(); engine = nil; memberOpened = false
            await dropCombineReader()
            return snapshot(phase: .locked, members: [], requests: [], notices: .empty)
        }
    }
    func unlock() async throws -> SessionSnapshot { try await gated { locked = false; return try await reconcile() } }

    /// While true, every write, the owner's too, is refused as not ready and reads answer as usual (`ColophonSession.holdWrites`).
    private var writesHeld = false
    /// Inside the gate: a write under way finishes first, so nothing lands after this returns.
    func holdWrites() async throws { try await gated { writesHeld = true } }
    /// Outside the gate, which refuses a cancelled task: a hold always ends.
    func releaseWrites() { writesHeld = false }

    private func listed(_ entries: [MediumEntry]) -> [ListedPath] { entries.map { ListedPath(path: $0.path, version: $0.version) } }

    private func reconcile(listing given: [MediumEntry]? = nil) async throws -> SessionSnapshot {
        if let settled = try await reconcileEngine(listing: given) { return settled }
        return try await build()
    }

    /// Brings the engine up to the store (from `given` when the caller already listed it). Returns the snapshot when
    /// that alone decides it (no library, locked, an update required); nil when the engine is current and `build()`
    /// (or `readyForWrite()`) decides the rest.
    private func reconcileEngine(listing given: [MediumEntry]? = nil) async throws -> SessionSnapshot? {
        try loadJournal()
        if journal.left { return snapshot(phase: .noLibrary) }
        if locked { return snapshot(phase: .locked) }
        let medium = try storage()
        let entries: [MediumEntry]
        if let given { entries = given }
        else {
            try importDeviceAuthority(into: medium)
            entries = try medium.listing()
        }
        hasItems = LibraryRecords.itemCount(entries) > 0
        guard entries.contains(where: { $0.path.hasPrefix("authority/") }) else {
            if journal.account != nil { throw StorageError.unavailable("Selected library is unavailable") }
            return snapshot(phase: .noLibrary)
        }
        do {
            if engine == nil { try await openEngine(entries) }
            else { try await refreshEngine(entries) }
        } catch let error as ColophonError where error.isNewerFormat {
            await engine?.discard(); engine = nil
            return snapshot(phase: .updateRequired)
        } catch let error as ColophonError {
            if case .integrity = error { await engine?.discard(); engine = nil }
            throw error
        }
        return nil
    }

    private func discoverAccount(_ entries: [MediumEntry]) throws -> String {
        let medium = try storage()
        let files = try DeviceAuthorityCopy.files(in: medium, entries: entries)
        guard let report = try DeviceAuthorityCopy.verify(files, now: now) else { throw SessionError.destinationChanged }
        // A history that stops at a final layout raise still names its account: the engine opens it, stopped (spec §1).
        if report.kind == .newerFormat, report.account == nil { throw ColophonError.newerFormat(code: report.code, detail: report.detail ?? "") }
        guard let account = report.account else {
            throw ColophonError.malformed(code: report.code, detail: report.detail ?? "the library's history does not verify")
        }
        return account
    }

    func libraryControllers() async throws -> [Controller] {
        try await gated {
            guard let engine else { throw SessionError.notReady }
            return try await engine.run { try $0.controllers() }
        }
    }

    /// True when it wrote records into the folder.
    @discardableResult private func importDeviceAuthority(into medium: any RecordMedium) throws -> Bool {
        guard let expectedAccount, let deviceKeychain, let note = try deviceKeychain.account(),
              note.account == expectedAccount, note.home == nil, let copy = note.history,
              copy != importedDeviceAuthority else { return false }
        let shared = try copy.load(from: deviceKeychain)
        guard try DeviceAuthorityCopy.verify(shared, now: now)?.account == expectedAccount else {
            throw SessionError.destinationChanged
        }
        let held = Set(try medium.listing().map(\.path))
        var writes: [MediumWrite] = []
        for (path, bytes) in shared {
            if held.contains(path) {
                guard try medium.read(path) == bytes else { throw StorageError.conflict(path) }
            } else {
                writes.append(MediumWrite(path: path, bytes: bytes))
            }
        }
        if !writes.isEmpty { try medium.write(writes.sorted { $0.path < $1.path }) }
        importedDeviceAuthority = copy
        return !writes.isEmpty
    }

    func saveDeviceAuthority(to keychain: DeviceKeychain) async throws -> DeviceAuthorityCopy {
        try await gated {
            let medium = try storage()
            return try DeviceAuthorityCopy.save(DeviceAuthorityCopy.files(in: medium, entries: medium.listing()), to: keychain)
        }
    }

    func publishClosedSource(account: String, to keychain: DeviceKeychain) async throws {
        try await gated {
            guard accountID == account else { throw SessionError.destinationChanged }
            try publishDeviceAuthority(account: account, to: keychain, requiringSelection: false)
        }
    }

    private func publishDeviceAuthority(account: String, to keychain: DeviceKeychain, requiringSelection: Bool = true) throws {
        let note = try requiringSelection ? keychain.account() : keychain.savedLibrary(account)
        guard note?.account == account, note?.home == nil, let previous = note?.history else { return }
        let medium = try storage()
        let entries = try medium.listing().filter { DeviceAuthorityCopy.contains($0.path) }
        if entries.allSatisfy({ $0.version != nil }), entries == publishedDeviceAuthority { return }
        let files = try DeviceAuthorityCopy.files(in: medium, entries: entries)
        let old = try previous.load(from: keychain)
        // A sibling may have advanced the history. Never replace its history with a stale or competing copy.
        guard old.allSatisfy({ files[$0.key] == $0.value }) else {
            // The sibling is only ahead (its copy holds everything this store does): nothing here to publish, and the
            // next reconcile imports its copy. An app that opens while a sibling declares the catalog meets this.
            if files.allSatisfy({ old[$0.key] == $0.value }) { return }
            throw SessionError.destinationChanged
        }
        if files != old {
            let copy = try DeviceAuthorityCopy.save(files, to: keychain)
            var replaced = false
            try keychain.updateAccount(account, requiringSelection: requiringSelection) { note in
                replaced = false
                // A sibling published while this copy was saved: keep its copy; the next reconcile compares again.
                guard note.home == nil, note.history == previous else { return }
                note.history = copy
                replaced = true
            }
            if !replaced {
                if !requiringSelection { throw SessionError.staleRevision }
                return
            }
        }
        publishedDeviceAuthority = entries
    }

    /// Publish first for a library with no home: the device's shared copy gains the staged authority files, by
    /// compare-and-swap on the keychain note, before they are saved here. `staleRevision` when a sibling's copy is ahead
    /// of this store or replaced it meanwhile. Nothing to do when this device keeps no shared copy.
    private func publishStagedDeviceAuthority(_ staged: [Store]) throws {
        guard let account = accountID, let keychain = deviceKeychain, let note = try keychain.account(),
              note.account == account, note.home == nil, let previous = note.history else { return }
        let medium = try storage()
        var files = try DeviceAuthorityCopy.files(in: medium, entries: medium.listing().filter { DeviceAuthorityCopy.contains($0.path) })
        let old = try previous.load(from: keychain)
        guard old.allSatisfy({ files[$0.key] == $0.value }) else { throw SessionError.staleRevision }
        for store in staged where DeviceAuthorityCopy.contains(store.path) { files[store.path] = store.bytes }
        guard files != old else { return }
        let copy = try DeviceAuthorityCopy.save(files, to: keychain)
        var replaced = false
        try keychain.updateAccount(account) { note in
            replaced = false
            guard note.home == nil, note.history == previous else { return }
            note.history = copy
            replaced = true
        }
        guard replaced else { throw SessionError.staleRevision }
    }

    private func openEngine(_ entries: [MediumEntry]) async throws {
        let account = try journal.account ?? discoverAccount(entries)
        if let known = journal.account, known != account { throw SessionError.destinationChanged }
        if let expectedAccount, expectedAccount != account { throw SessionError.destinationChanged }
        let keyID = try await KeyCustody.keyID(of: memberKeys)
        memberID = keyID
        memberCustody = try await KeyCustody([memberKeys])
        let saved = try await loadSaved(account)
        openingSaved = saved != nil
        defer { openingSaved = false }
        let key = try configuration.deviceSecrets.key(for: account)
        let source = MediumSource(try storage())
        let opened = try await OpenTiming.measure("engine.open", detail: "\(saved == nil ? "cold" : "resumed") files \(entries.count) scope \(configuration.openedNamespaces.isEmpty ? "all" : String(configuration.openedNamespaces.count))") {
            try await ColophonEngine.open(source: source, listing: listed(entries),
                identity: AccountIdentity(kind: .member, id: keyID), account: account, namespaces: configuration.openedNamespaces,
                saved: saved, deviceKey: key, nowMs: nowMs)
        }
        try await named(opened)
        engine = opened; accountID = account
        if let initial = await drops(opened), initial.reads == 0, initial.stale == 0 { lastTaken = TakenListing(engine: opened, entries: entries, drops: initial) }
        // A member that is not approved yet holds no keys; the records can still be read and the exchange can
        // still bring the approval in. A member opens its epoch shares in `unlockIfPossible`.
        if try await opened.run({ try $0.me() }).kind != .member { try await load(opened) }
        if journal.account == nil { journal.account = account; try saveJournal() }
        let before = try? await opened.run({ try $0.stats() })
        // A saved part the open couldn't use (sealed for another scope or device) costs a cold open: never silent.
        if let refused = before?.refusedParts, refused > 0 {
            Self.storageLog.notice("saved state: \(refused, privacy: .public) parts refused at open")
            OpenTiming.note("engine.refusedParts", since: ContinuousClock.now, detail: "\(refused)")
        }
        let unlockStart = ContinuousClock.now
        try await unlockIfPossible()
        // What the unlock had to do: records the checkpoint didn't cover are verified, decrypted and folded here. An early
        // unlock did none of it, and asking would load the records it left for later.
        let after = loadDeferred ? nil : try? await opened.run({ try $0.stats() })
        let work = if let before, let after {
            "verified \(after.signaturesVerified &- before.signaturesVerified) decrypted \(after.payloadsDecrypted &- before.payloadsDecrypted) folded \(after.foldsAppliedLast)"
        } else { "" }
        OpenTiming.note("engine.unlock", since: unlockStart, detail: work)
    }

    private func refreshEngine(_ entries: [MediumEntry]) async throws {
        guard let engine else { return }
        // A stopped account reads nothing new (spec §1 "A stop"): what it held when the stop was verified stays readable.
        if try await Self.isStopped(engine) { return }
        try await advance(engine, to: nowMs)
        try await take(entries, into: engine)
        try await persistDueWrites(engine)
        try await unlockIfPossible()
    }

    /// Hands the engine a fresh, complete listing of the medium. The engine reads only what it has not read: an
    /// immutable path once (its bytes never change, so its version is not compared), a live slot or head mark when its
    /// version changed. So a full listing costs the paths that changed, and missing, replaced and unavailable files are
    /// still found on every reconcile.
    private func take(_ entries: [MediumEntry], into engine: ColophonEngine) async throws {
        let before = await drops(engine)
        try await refresh(engine, listing: listed(entries))
        fullRefreshes += 1
        if let before, let after = await drops(engine), after == before { lastTaken = TakenListing(engine: engine, entries: entries, drops: after) }
        else { lastTaken = nil }
    }
    /// The listing an engine last took in full and held every path of: what a coalesced refresh is marked against.
    /// Weak: a discarded engine is not kept alive by it.
    private struct TakenListing {
        weak var engine: ColophonEngine?
        let entries: [MediumEntry]
        let drops: ReadDrops
    }
    private var lastTaken: TakenListing?

    /// Counters of paths an engine was given but may not hold: reads the source could not confirm, live slots refused
    /// as stale. Either one moving since a listing was taken means a path of it may be listed but not held.
    struct ReadDrops: Equatable {
        let reads: UInt64
        let stale: Int
    }

    /// The counters of paths `engine` may have dropped, or nil when they cannot be read.
    private func drops(_ engine: ColophonEngine) async -> ReadDrops? {
        try? await engine.run {
            try ReadDrops(reads: $0.stats().skippedReads, stale: $0.staleLive().count)
        }
    }

    /// A member opens its epoch shares with its own agreement key (silent for a Secure Enclave key): at first, and
    /// again whenever new epochs were sealed to it (a revocation or a rekey makes new epochs; an unlocked engine
    /// still has to open its shares of them before it can write).
    private func unlockIfPossible() async throws {
        guard let engine, let custody = memberCustody else { return }
        guard case .member = try await engine.run({ try $0.me() }).kind else { return }
        let agreements = try await OpenTiming.measure("unlock.begin") { try await engine.run { try $0.beginUnlockEpochs() } }
        guard !agreements.isEmpty else {
            // A revoked member (or a member with no readable namespaces) has no shares. The
            // core still requires load before notices/exchange; no finish-unlock will do it.
            if !memberOpened { try await load(engine); memberOpened = true }
            return
        }
        let answers = try await OpenTiming.measure("unlock.answer", detail: "epochs \(agreements.count)") { try await custody.answer(epochs: agreements) }
        // The first unlock of a saved state opens the keys only: the first rows come from the saved folds, the records
        // load after (`finishDeferredLoad`).
        let early = !memberOpened && openingSaved
        let changes = try await OpenTiming.measure(early ? "unlock.early" : "unlock.finish") { try await trackInterruptedAuthorityChange(in: engine) {
            early ? try await engine.unlockEpochsBeforeLoad(answers: answers)
                  : try await engine.finishUnlockEpochs(answers: answers)
        } }
        if early { loadDeferred = true }
        observeAuthorityChanges(changes, from: engine)
        memberOpened = true
    }

    private func loadSaved(_ account: String, part: String? = nil) async throws -> SavedState? {
        guard let stored = try? await cache.load(libraryID: account, part: part) else { return nil }
        return SavedFile.state(stored)
    }
    /// An early unlock left the records to load (`finishDeferredLoad`).
    var hasDeferredLoad: Bool { loadDeferred }

    /// Reseals every fold the saved state left behind (an ordinary save reseals one only past a tail), so the next open
    /// answers its first rows from saved folds. When the app leaves the foreground, and before a lock.
    /// `screen`: the app's first rows, kept beside the state for the time the next open takes.
    func saveForNextOpen(screen: OpeningScreenSource? = nil) async {
        _ = try? await gated { try await storeForNextOpen(screen: screen) }
    }
    typealias OpeningScreenSource = @Sendable () async -> OpeningScreen?
    /// Stores the state and, right after it, the app's first rows when they were read at exactly its revisions. Otherwise
    /// the ones kept before name another state, and the next open doesn't show them.
    ///
    /// The app is asked for its rows before anything is stored: that takes up to half a second on a large library, and an
    /// app ended in between was left with a new state and no rows for it. Ended there now, the state and the rows of the
    /// save before still belong together. The state never waits long for a picture (`screenWait`): a busy main thread, or an
    /// app about to be suspended, stores it without the rows.
    private func store(_ state: SavedState, screen source: OpeningScreenSource?, of engine: ColophonEngine, account: String) async throws {
        let start = ContinuousClock.now
        let sealed = await sealedScreen(source, for: state, of: engine, account: account, since: start)
        try await cache.save(SavedFile.stored(state), libraryID: account)
        guard let sealed else { return }
        do { try await cache.saveScreen(sealed, libraryID: account); OpenTiming.note("screen.keep", since: start, detail: "kept") }
        catch { OpenTiming.note("screen.keep", since: start, detail: "failed") }
    }
    static let screenWait: Duration = .seconds(1)
    /// In a task of its own: a session calls off its waiting save when a newer one is due, and the state is stored all the
    /// same. A stream read in a task called off ends at once, and the state would be left without its rows.
    private static func screen(from source: @escaping OpeningScreenSource) async -> OpeningScreen? {
        await Task {
            let (answers, answer) = AsyncStream.makeStream(of: OpeningScreen?.self)
            Task { answer.yield(await source()); answer.finish() }
            let timer = Task { try? await Task.sleep(for: screenWait); answer.yield(nil); answer.finish() }
            defer { timer.cancel() }
            for await first in answers { return first }
            return nil
        }.value
    }
    private func sealedScreen(_ source: OpeningScreenSource?, for state: SavedState, of engine: ColophonEngine, account: String,
                              since start: ContinuousClock.Instant) async -> Data? {
        guard let source, let member = memberID, !locked else { return nil }
        // Logged either way: an opening without its rows is explained by the line of the save before it.
        guard let screen = await Self.screen(from: source), !screen.revisions.isEmpty else {
            OpenTiming.note("screen.keep", since: start, detail: ContinuousClock.now - start < Self.screenWait ? "none offered" : "late")
            return nil
        }
        guard let held = try? await engine.run({ try $0.revisions() }) else { return nil }
        let now = Dictionary(held.map { ($0.namespace, $0.revision) }, uniquingKeysWith: { _, last in last })
        guard screen.revisions.allSatisfy({ now[$0.key] == $0.value }) else {
            OpenTiming.note("screen.keep", since: start, detail: "behind: " + screen.revisions.map { "\($0.key) \($0.value) of \(now[$0.key] ?? 0)" }.sorted().joined(separator: ", "))
            return nil
        }
        guard let key = try? configuration.deviceSecrets.key(for: account) else { return nil }
        return try? OpeningScreenSeal.seal(screen.bytes, for: .init(library: account, member: member,
            scope: configuration.openedNamespaces, checkpoint: state.checkpoint), key: key)
    }
    /// Inside the gate.
    private func storeForNextOpen(screen: OpeningScreenSource? = nil) async throws {
        // Still deferred, nothing was loaded or written since the saved folds: they are what the next open needs.
        guard let engine, let account = accountID, phaseIsReady, !loadDeferred else { return }
        let state = try await engine.run { engine in try withEntropy(32) { try engine.saveForNextOpen(nonceSeed: $0) } }
        try await store(state, screen: screen, of: engine, account: account)
        lastSavedMark = nil
    }
    func saveCheckpoint(screen: OpeningScreenSource? = nil) async throws {
        try await gated {
            guard let engine, let account = accountID, phaseIsReady || lastPhase.isStopped else { return }
            try await persistSaved(engine, account: account, screen: screen)
        }
    }
    /// What the last stored saved state held: the engine, its head, its namespace revisions and the paths it holds. A
    /// session applies a snapshot after every sync pass, and each asks for a checkpoint; sealing an unchanged state again
    /// re-encodes and re-encrypts the whole library (about 1 s of CPU a minute at 4,000 episodes while the app sat idle).
    private var lastSavedMark: (engine: ObjectIdentifier, account: String, mark: String)?

    /// Seals and stores the engine's saved state (inside the gate). A stopped account's saved state carries the stop as a
    /// floor, so a relaunch whose store no longer holds the raise stays stopped (spec §1 "A stop"). An unchanged state is
    /// not sealed again unless `force`.
    private func persistSaved(_ engine: ColophonEngine, account: String, force: Bool = false,
                              screen: OpeningScreenSource? = nil) async throws {
        let state: SavedState
        let previous = lastSavedMark.flatMap { $0.engine == ObjectIdentifier(engine) && $0.account == account ? $0.mark : nil }
        let mark: String
        do {
            // The rolling integrity audit runs on every request, whether or not the state is sealed again, except while
            // this folder is being packed: then each of its reads waits on the pack's lock, so it waits for the next save.
            let auditing = !(medium?.isPacking ?? false)
            let (saved, current): (SavedState?, String) = try await engine.run { engine in
                if auditing { _ = try engine.verifyBatch(limit: 128) }
                let stats = try engine.stats()
                let revisions = try engine.revisions().map { "\($0.namespace)=\($0.revision)" }.sorted().joined(separator: ",")
                let current = "\(try engine.headSeq()) \(try engine.headDigest()) \(stats.heldPaths) \(stats.unreadPaths) \(revisions)"
                guard force || current != previous else { return (nil, current) }
                return (try withEntropy(32) { try engine.save(nonceSeed: $0) }, current)
            }
            guard let saved else { return }
            state = saved
            mark = current
        } catch let error as ColophonError {
            // An integrity failure needs a fresh engine, even for an unchanged folder.
            if case .integrity = error { await discard(engine) }
            throw error
        }
        try await store(state, screen: screen, of: engine, account: account)
        lastSavedMark = (ObjectIdentifier(engine), account, mark)
    }

    // MARK: Snapshot

    private struct LibraryCombineStatus: Decodable, Sendable {
        let combinedInto: LibrarySuccessor?
        let combinedFrozen: Bool?
        let everyday: [String]?
    }

    private func snapshot(phase: SessionPhase, members: [AccountMember] = [], requests: [AccessRequest] = [],
                          controllers: [Controller] = [], ownerSlots: [Set<String>] = [], notices: SessionNotices = .empty, revisions: [String: UInt64] = [:], homes: [Home] = [], duties: HostDuties = .none, combinedInto: LibrarySuccessor? = nil) -> SessionSnapshot {
        advanceRevision(phase: phase, revisions: revisions)
        return SessionSnapshot(phase: phase, revision: revision, namespaceRevisions: revisions, libraryID: accountID, memberID: memberID,
                               members: members, controllers: controllers, ownerSlots: ownerSlots, requests: requests, notices: notices, homes: homes, duties: duties, combinedInto: combinedInto, everyday: everyday, memberServices: memberServices, hasItems: hasItems)
    }

    /// The revision counter moves whenever the published phase or namespace revisions change.
    private func advanceRevision(phase: SessionPhase, revisions: [String: UInt64]) {
        if phase != lastPhase || revisions != lastRevisions { revision &+= 1 }
        lastPhase = phase; lastRevisions = revisions
    }

    /// Every write builds a snapshot, and each review reads the whole authority history: only when something changed.
    private func readServices(_ engine: ColophonEngine, members: [AccountMember]) async throws {
        let ids = members.filter { [.device, .app, .agent].contains($0.kind) && $0.revokedAt == nil && !$0.provisional }.map(\.id)
        let head = try await engine.run { try $0.headDigest() }
        if let read = servicesReadFor, read.head == head, read.members == ids { return }
        memberServices = try await engine.run { engine in
            var services: [String: [ServiceTerms]] = [:]
            for id in ids {
                guard let scope = try? Self.renewalReview(engine, member: id) else { continue }
                services[id] = scope.services.map { ServiceTerms(audience: $0.audience, purposes: $0.purposes ?? ["*"]) }
            }
            return services
        }
        servicesReadFor = (head, ids)
    }

    private func build() async throws -> SessionSnapshot {
        guard let engine else { return snapshot(phase: .noLibrary) }
        let standing = try await engine.run { try $0.me() }
        let status = try await engine.run { try $0.status() }
        if let stop = status.stopped { return try await stoppedSnapshot(engine, stop: stop, standing: standing) }
        if status.kind == .newerFormat { return snapshot(phase: .updateRequired) }
        let combine = try await engine.run {
            try JSONDecoder().decode(LibraryCombineStatus.self, from: Data($0.lawShowJson().utf8))
        }
        everyday = combine.everyday ?? []
        let members = try await engine.run { try $0.members() }
        try await readServices(engine, members: members)
        if combine.combinedFrozen == true {
            // A source reader can still need the verified endpoint to publish the signed freeze.
            let homes = configuration.combineSourceOnly ? try await engine.run { try $0.exchangeHomes() } : []
            return snapshot(phase: .denied, members: members, homes: homes, combinedInto: combine.combinedInto)
        }
        let pending = try await pendingRequests(members: members)
        let homes = try await engine.run { try $0.homes() }
        if standing.kind == .unknown {
            if !configuration.combineSourceOnly { try await ensureOwnRequest() }
            return snapshot(phase: .waitingForApproval, members: members, requests: pending, homes: homes)
        }
        let (phase, revisions) = try await readiness(engine, standing: standing)
        if homes.isEmpty, let accountID, let deviceKeychain { try publishDeviceAuthority(account: accountID, to: deviceKeychain) }
        let (controllers, ownerSlots) = try await engine.run { engine in
            let controllers = try engine.controllers()
            return (controllers, Self.usableOwnerSlots(controllers: controllers, slots: try engine.slots()))
        }
        let notices = try await currentNotices()
        let duties = try await hostDuties(notices: notices, homes: homes)
        var built = snapshot(phase: phase, members: members, requests: pending, controllers: controllers, ownerSlots: ownerSlots, notices: notices, revisions: phase == .ready ? revisions : [:],
                        homes: homes, duties: duties, combinedInto: combine.combinedInto)
        built.followers = try await currentFollowers(engine)
        built.cannotFollowSinceMs = try await engine.run { try $0.cannotFollowSince() }
        built.ownAccess = ownAccess(member: standing.member)
        return built
    }

    private var heldFollowers: (engine: ObjectIdentifier, head: String, rows: [LibraryFollower])?
    /// The followers as of the last exchange. Reading them goes over the whole history, so they are read again only when an
    /// exchange ended or the history grew.
    private func currentFollowers(_ engine: ColophonEngine) async throws -> [LibraryFollower] {
        let head = try await engine.run { try $0.headDigest() }
        if let held = heldFollowers, held.engine == ObjectIdentifier(engine), held.head == head { return held.rows }
        let rows = try LibraryFollower.list(try await engine.run { try $0.readersJson() })
        heldFollowers = (ObjectIdentifier(engine), head, rows)
        return rows
    }

    /// Whether this app lost its own collections while the device stays in the library: its terms still name them, but the
    /// library's rules no longer let it use them.
    private func ownAccess(member: AccountMember?) -> OwnAccess? {
        guard let member, let grant = member.grant, member.revokedAt == nil, !member.provisional,
              member.expiresMs.map({ nowMs <= $0 }) ?? true else { return nil }
        return OwnAccess(own: configuration.namespaces, grant: grant)
    }

    /// The phase and the published revisions of a controller or member standing: everything in a snapshot that decides
    /// whether a write may go ahead. The revisions are empty unless the phase is ready.
    private func readiness(_ engine: ColophonEngine, standing: Standing) async throws -> (SessionPhase, [String: UInt64]) {
        var phase: SessionPhase
        var readable: [String] = []
        switch standing.kind {
        case .unknown:
            return (.waitingForApproval, [:])
        case .controller:
            phase = .failed(error: .other(detail: "this identity is a controller, not a member"))
        case .member:
            let readiness = try await memberReadiness(standing.member, nowMs: nowMs, namespaces: configuration.openedNamespaces) { namespace in
                try await engine.run { try $0.access(namespace: namespace) }
            }
            phase = readiness.phase
            readable = readiness.readable
        }
        var revisions: [String: UInt64] = [:]
        if phase == .ready { for r in try await engine.run({ try $0.revisions() }) where readable.contains(r.namespace) { revisions[r.namespace] = r.revision } }
        let head = try await engine.run { try $0.headSeq() }
        lastHead = head
        guard phase == .ready else { return (phase, [:]) }
        revisions["colophon.authority"] = Self.standingFence(standing.member)
        return (phase, revisions)
    }

    /// The `colophon.authority` fence: this member's own standing (who it is, when it was let in, whether it was removed,
    /// when it ends, whether it is provisional), not the length of the authority history. Authority entries that change
    /// nothing about this member, such as a namespace declared, another app widened or another device let in, no longer
    /// make a write the person already saw go stale. What the member may write is still the engine's to admit or refuse
    /// when the write is signed. (Fawn, Dec 5: the catalog declared on open signed two entries and refused the
    /// person's first notebook as `staleRevision`.)
    nonisolated static func standingFence(_ member: AccountMember?) -> UInt64 {
        guard let member else { return 0 }
        let text = [member.id, String(member.since), member.revokedAt.map(String.init) ?? "-", member.expiresMs.map(String.init) ?? "-",
                    member.provisional ? "p" : "f"].joined(separator: "|")
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325 // FNV-1a, stable across launches (unlike Hasher)
        for byte in text.utf8 { hash = (hash ^ UInt64(byte)) &* 0x0000_0100_0000_01b3 }
        return hash
    }

    /// Before a write: true when the snapshot `build()` would make now is ready. It advances the revision counter exactly
    /// as that snapshot would, so `revision` can be compared with what the caller observed, but it skips the members,
    /// requests, notices and duties a published snapshot carries. When it returns false nothing has changed, and
    /// `build()` makes the snapshot a refusal carries.
    private func readyForWrite() async throws -> Bool {
        guard let engine else { return false }
        let standing = try await engine.run { try $0.me() }
        let status = try await engine.run { try $0.status() }
        guard status.stopped == nil, status.kind != .newerFormat, standing.kind != .unknown else { return false }
        let (phase, revisions) = try await readiness(engine, standing: standing)
        guard phase == .ready else { return false }
        advanceRevision(phase: phase, revisions: revisions)
        return true
    }

    static func isStopped(_ engine: ColophonEngine) async throws -> Bool { try await engine.run { try $0.status() }.stopped != nil }

    /// The stopped phase (spec §1 "A stop"): only from the verified status. What the device holds stays readable as of the
    /// stop (revisions are published for the namespaces this member may read), and no notices or duties are computed:
    /// a stopped reader answers no question of currency, and the host builds nothing.
    private func stoppedSnapshot(_ engine: ColophonEngine, stop: AccountStop, standing: Standing) async throws -> SessionSnapshot {
        // The moment the stop is verified it is persisted (the sealed saved state carries it as a floor).
        if !lastPhase.isStopped, let account = accountID { try await persistSaved(engine, account: account, force: true) }
        let members = try await engine.run { try $0.members() }
        try await readServices(engine, members: members)
        let homes = try await engine.run { try $0.homes() }
        var revisions: [String: UInt64] = [:]
        if standing.kind == .member, standing.member?.revokedAt == nil {
            for r in try await engine.run({ try $0.revisions() }) where configuration.libraryNamespaces.contains(r.namespace) {
                if try await engine.run({ try $0.access(namespace: r.namespace) }) == nil { revisions[r.namespace] = r.revision }
            }
            if !revisions.isEmpty { revisions["colophon.authority"] = Self.standingFence(standing.member) }
        }
        return snapshot(phase: .stopped(seq: stop.seq, layout: stop.layout), members: members, revisions: revisions, homes: homes)
    }

    private func localKeyIDs() async -> [String] {
        var ids: [String] = []
        if let memberID { ids.append(memberID) }
        if let owner = try? await KeyCustody.keyID(of: ownerController) { ids.append(owner) }
        if let kit = configuration.recoveryKeys, let id = try? await KeyCustody.keyID(of: kit) { ids.append(id) }
        return ids
    }
    /// Whether, since the notices were last told of, a home showed its head in some pass and this device then held all that
    /// head covers: it knows what waited there.
    private var aHomeWasRead = false
    /// A sync starts: what an earlier one read no longer counts.
    func startsReadingHomes() { aHomeWasRead = false }
    /// The notices to tell of after an exchange, or nil when no home was read since the last time. From the engine, not from the folder.
    func noticesReadFromHome() async -> SessionNotices? {
        guard aHomeWasRead, engine != nil, let notices = try? await currentNotices() else { return nil }
        aHomeWasRead = false
        return notices
    }
    private func currentNotices() async throws -> SessionNotices {
        guard let engine, let raw = try await rawNotices() else { return .empty }
        // The member engine that reads the account is not a controller, so the engine reports nothing as vetoable
        // to it. The one-tap veto is the owner controller's: this device may offer it when the owner key is a
        // controller with `control` or `recover` and the deadline the engine computed has not passed.
        let controllers = try await engine.run { try $0.controllers() }
        let ownerID = try? await KeyCustody.keyID(of: ownerController)
        let ownerMayVeto = controllers.first { $0.id == ownerID }.map { $0.roles.contains(.control) || $0.roles.contains(.recover) } ?? false
            // Without its slot the key can't sign here yet.
            && !raw.controllersWithoutSlot.contains(ownerID ?? "")
        let now = nowMs
        let pending = raw.pending.map { p in
            Pending(digest: p.digest, by: p.by, signers: p.signers, issuedMs: p.issuedMs, anchorSeq: p.anchorSeq, firstSeenSeq: p.firstSeenSeq,
                    dueMs: p.dueMs, vetoDeadlineMs: p.vetoDeadlineMs, fullSet: p.fullSet, components: p.components, removes: p.removes,
                    adds: p.adds, vetoes: p.vetoes, vetoable: ownerMayVeto && p.fullSet != true && !p.signers.contains { $0.id == ownerID } && (p.vetoDeadlineMs.map { now <= $0 } ?? false))
        }
        let (waiting, bringIn) = try await waitingNow(engine)
        let refused = journal.refused ?? []
        let made = try await engine.run { account in
            try refused.compactMap { try account.refusedStands(change: RefusedChange(seq: $0.seq, digest: $0.digest)) }
        }
        return SessionNotices(notices: Notices(pending: pending, activations: raw.activations.filter { !journal.seenActivations.contains($0.seq) }, owed: raw.owed,
                                               controllersWithoutSlot: raw.controllersWithoutSlot, vaultRetiring: raw.vaultRetiring, noHome: raw.noHome, cameSecond: raw.cameSecond,
                                               heldBack: raw.heldBack),
                              waiting: waiting, mayCancelWaiting: ownerMayVeto, madeAfterAll: made,
                              heldOff: try await toldHeldOff(engine), stopsBringIn: bringIn, madeHere: waiting.isEmpty ? [] : changesMadeHere())
    }
    /// The changes that wait, as a person is shown them. This app's own bring-in permission is the journey's news, told
    /// in its own words (waiting, then "brought in"), and raises no notice of its own: `bringIn` says that one waits.
    private func waitingNow(_ engine: ColophonEngine) async throws -> (shown: [WaitingChange], bringIn: Bool) {
        try loadJournal()
        // Only what this app noted when it made the key. The request files are in the library's folder, where others write.
        let own = journal.bringIn ?? []
        let all = try await engine.run { try Self.waitingChanges($0) }
        let shown = all.filter { change in
            change.admits.isEmpty || !change.admits.allSatisfy { own.contains($0.id) } || !change.addsKeys.isEmpty || !change.dropsKeys.isEmpty || change.homes
                || !change.widens.isEmpty || !change.removes.isEmpty
        }
        return (shown, shown.count < all.count)
    }
    /// Notes that this app holds the key `id`, made to bring items in.
    private func noteOwnImport(_ id: String) throws {
        try loadJournal()
        guard journal.bringIn?.contains(id) != true else { return }
        journal.bringIn = (journal.bringIn ?? []).union([id])
        try saveJournal()
    }
    /// Marks one activation seen, and nothing else: a pending transition is never dismissed by it (it stays until it is
    /// vetoed, activates or is dead). `shownSeq` moves up only over activations that are all seen, so an activation the
    /// person has not seen keeps being shown.
    func acknowledgeActivation(seq: UInt64) async throws -> SessionSnapshot {
        try await gated {
            guard engine != nil else { return snapshot(phase: lastPhase) }
            try loadJournal()
            journal.seenActivations.insert(seq)
            let raw = try await rawActivations()
            var floor = journal.shownSeq
            for activation in raw.sorted(by: { $0.seq < $1.seq }) {
                guard journal.seenActivations.contains(activation.seq) else { break }
                floor = max(floor, activation.seq)
            }
            journal.shownSeq = floor
            journal.seenActivations = journal.seenActivations.filter { $0 > floor }
            try saveJournal()
            return try await build()
        }
    }
    private func rawActivations() async throws -> [SeenActivation] { try await rawNotices()?.activations ?? [] }
    private func rawNotices() async throws -> Notices? {
        guard let engine else { return nil }
        let keys = await localKeyIDs()
        let seq = journal.shownSeq, shown = journal.shownTransitions
        return try await engine.run {
            try $0.answerCameSecond(changes: shown)
            return try $0.notices(shownSeq: seq, shownTransitions: shown, localKeys: keys)
        }
    }
    /// The person was told of these changes that came second, and lets who they would have ended stay.
    func answerCameSecond(_ changes: [String]) async throws -> SessionSnapshot {
        try await gated {
            guard engine != nil else { return snapshot(phase: lastPhase) }
            try loadJournal()
            journal.shownTransitions += changes.filter { !journal.shownTransitions.contains($0) }
            journal.refused?.removeAll { changes.contains($0.digest) }
            try saveJournal()
            return try await build()
        }
    }

    /// The person asks for what the homes refused (`notices.heldOff`) to be tried now: the next sync does it.
    /// What the person isn't told of stays, such as a `fork` that the next sync settles. `nil` where there is nothing to try.
    func retryHeldOff() async throws -> SessionSnapshot? {
        try await gated {
            guard let engine else { return nil }
            try loadJournal()
            let told = Set(try await heldOffToTell(engine).map(\.what))
            guard !told.isEmpty else { return nil }
            journal.heldOff = journal.heldOff?.filter { !told.contains($0.what) }
            try saveJournal()
            return try await build()
        }
    }

    /// Writes again what this device wrote after a change that came second, and the library can't take. Whether anything was.
    func writeAgain() async throws -> (made: Bool, snapshot: SessionSnapshot) {
        try await gated {
            try await unlockIfPossible()
            guard let engine, let custody = memberCustody, !locked, !combining, !writesHeld else { throw SessionError.notReady }
            var made = false
            // Each round leaves fewer waiting. One that doesn't is the last.
            var before = UInt64.max
            while let told = try await engine.run({ try $0.notices(shownSeq: 0, shownTransitions: [], localKeys: []) }).cameSecond,
                  told.again > 0, told.waiting < before {
                before = told.waiting
                guard let written = try await engine.executeIfAny(custody: custody, { account in
                    try withEntropy(32) { try account.beginWriteAgain(entropy: $0) }
                }) else { break }
                try await persist(written, on: engine)
                made = true
            }
            return (made, try await build())
        }
    }

    private func earlierMembers() throws -> [String] {
        guard let earlier = configuration.earlierMembers else { throw SessionError.notReady }
        return earlier
    }
    private func apartRecords() throws -> ApartRecords {
        let medium = try storage()
        return try ApartRecords(beside: medium, earlier: try earlierMembers(), held: Set(medium.listing().map(\.path)))
    }

    /// What an earlier key of this device wrote and the library never took.
    func unsentChanges() async throws -> UnsentChanges {
        try await gated { try await listUnsent() }
    }

    /// In the worker's turn. `noting`: what the person said of what they were shown, once the library can be read. It stays on
    /// this device, and nothing is sent.
    private func listUnsent(noting note: (@Sendable (KeptOut) throws -> Void)? = nil) async throws -> UnsentChanges {
        try await unlockIfPossible()
        guard let engine, let account = accountID, !locked, !combining else { throw SessionError.notReady }
        let earlier = try earlierMembers()
        guard !earlier.isEmpty else { return UnsentChanges() }
        let of = try apartRecords().unsent(earlier)
        let all = try UnsentChanges(json: try await engine.run { try $0.unsentJson(of: of) })
        let kept = KeptOut(in: configuration.privateContainer, library: account)
        try note?(kept)
        return kept.sort(all)
    }

    /// Notes what the person said of what they were shown, and lists what is left. A throw noted nothing.
    func noteUnsent(_ note: @escaping @Sendable (KeptOut) throws -> Void) async throws -> UnsentChanges {
        try await gated { try await listUnsent(noting: note) }
    }

    /// Writes the `picked` ones again, each as the person was shown it. Whether anything was, and why the rest was left,
    /// by ID.
    func writeUnsent(_ picked: [UnsentChange]) async throws
        -> (made: Bool, refused: [String: UnsentChange.Refusal], snapshot: SessionSnapshot) {
        try await gated {
            try await unlockIfPossible()
            guard engine != nil, !locked, !combining else { throw SessionError.notReady }
            let earlier = try earlierMembers(), apart = try apartRecords()
            // Two apps may get the same yes at once: the second finds what the first wrote.
            let turn = try apart.turn()
            defer { withExtendedLifetime(turn) {} }
            // The chunks of a file come to the library's own folder before anything names them there.
            let medium = try storage()
            let held = Set(try medium.listing().map(\.path))
            var chunks: [Store] = []
            for path in Set(picked.flatMap(\.chunks)).subtracting(held).sorted() {
                if let bytes = try apart.chunk(path) { chunks.append(Store(path: path, bytes: bytes)) }
            }
            if !chunks.isEmpty { try await persist(chunks) }
            // The engine made neither these nor what another app wrote, so it is told of them: the next exchange sends what
            // it knows of.
            try await refreshEngine(try medium.listing())
            guard let engine, let custody = memberCustody else { throw SessionError.notReady }
            let picks = picked.map { UnsentPick(id: $0.id, over: $0.newer?.mark) }
            var made = false
            // Each round writes one of them.
            for _ in picks {
                guard let written = try await engine.executeIfAny(custody: custody, { account in
                    let action = try withEntropy(32) { try account.beginUnsent(of: try apart.unsent(earlier), picked: picks, entropy: $0) }
                    if let action {
                        let info = try action.info()
                        guard let again = info?.again else { throw SessionError.notReady }
                        try apart.note(again)
                    }
                    return action
                }) else { break }
                try await persist(written, on: engine)
                made = true
            }
            let of = try apart.unsent(earlier)
            let refused = try UnsentChange.Refusal.each(json: try await engine.run { try $0.unsentRefusedJson(of: of, picked: picks) })
            return (made, refused, try await build())
        }
    }

    // MARK: Host duties (§17.5)

    private func hostDuties(notices: SessionNotices, homes: [Home]) async throws -> HostDuties {
        guard let engine else { return .none }
        var duties = HostDuties()
        let controllers = try await engine.run { try $0.controllers() }
        duties.soleDevice = controllers.filter { $0.roles.contains(.control) && !$0.suspended }.count <= 1
        duties.homeLabels = Dictionary(homes.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let policy = try await engine.run { try $0.policy() }
        for home in homes {
            let configured = transport(for: home)
            let routes = configured?.deliveryRoutes ?? []
            let label = home.label
            if pushAnswers[home.id] == .registered {
                duties.routes.append(RouteState(home: home.id, label: label, registered: true, detail: ""))
            } else if Set(routes.map(\.reaches)).count < 2 {
                duties.routes.append(RouteState(home: home.id, label: label, registered: false,
                    detail: "This app has fewer than two ways to reach you about changes to your account (on different devices or services). Add a second one."))
            } else if journal.routes[home.id] == true {
                duties.routes.append(RouteState(home: home.id, label: label, registered: true, detail: ""))
            } else {
                duties.routes.append(RouteState(home: home.id, label: label, registered: false,
                    detail: journal.routes[home.id] == false || configured?.registerRoutes == nil
                        ? "\(label) does not offer notices yet, so it cannot tell you about a pending change. This app checks for them itself."
                        : "Your ways to be reached are not registered with \(label) yet."))
            }
        }
        let follow = try await engine.run { try $0.removalFollowUp() }.filter { !journal.answeredRemovals.contains($0.seq) }
        if !follow.isEmpty {
            let members = Dictionary(try await engine.run { try $0.members() }.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
            let labels = Dictionary(controllers.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
            duties.removals = follow.map { r in
                RemovalFollowUp(seq: r.seq, removed: r.removed,
                    members: r.members.map { RemovalFollowUp.Item(id: $0, label: members[$0] ?? String($0.prefix(8))) },
                    controllers: r.controllers.map { RemovalFollowUp.Item(id: $0, label: labels[$0] ?? String($0.prefix(8))) })
            }
        }
        let delay = Int64(policy.recoveryDelay) / 6
        duties.pollInterval = notices.pending.isEmpty && notices.waiting.isEmpty ? .seconds(max(60, delay)) : .seconds(15)
        return duties
    }

    /// Registers this host's delivery routes with every home that offers it and has not got them (§17.5), then its push
    /// address.
    func registerRoutes() async throws -> SessionSnapshot {
        let registered = try await gated { () async throws -> SessionSnapshot in
            guard let engine, let account = accountID else { return snapshot(phase: lastPhase) }
            try loadJournal()
            for home in try await engine.run({ try $0.homes() }) where journal.routes[home.id] != true {
                guard let configured = transport(for: home), Set(configured.deliveryRoutes.map(\.reaches)).count >= 2 else { continue }
                guard let register = configured.registerRoutes else { journal.routes[home.id] = false; continue }
                journal.routes[home.id] = try await register(account, configured.deliveryRoutes)
            }
            try saveJournal()
            return try await build()
        }
        return await registerPush() ?? registered
    }

    // MARK: Push (docs/colophon-0.6-stream.md §6)

    /// What one home did with `push`: it holds this app's address, it holds none, or it refused twice.
    private enum PushAnswer { case registered, absent, refused }
    /// The home refused a request about push.
    private struct PushRefused: Error { let status: UInt32 }
    /// What the app asked at this launch, nil until it does, and each home's answer to it. Never written to disk.
    private var push: PushRoute?
    private var pushAnswers: [String: PushAnswer] = [:]
    /// Homes that refused once: before a sync a home may not know this device yet, so each is asked once more.
    private var pushRefusals: Set<String> = []
    private var askingForPush: Task<Void, Never>?

    /// The app asked for pushes, or turned them off, at this launch. Every home is asked now; one that couldn't be asked
    /// is asked after the next sync. Returns whether each home did it, and the snapshot when an answer changed.
    func setPush(_ asked: PushRoute) async -> (done: Bool, snapshot: SessionSnapshot?) {
        push = asked; pushAnswers = [:]; pushRefusals = []
        askingForPush?.cancel()
        let snapshot = await registerPush()
        guard push == asked, let homes = await pushHomes() else { return (false, snapshot) }
        return (homes.allSatisfy { pushAnswers[$0.home.id] == (asked.route == nil ? PushAnswer.absent : .registered) }, snapshot)
    }
    /// What the app asked, when this device may be registered at a home.
    var registeredPush: PushRoute? { push?.route == nil ? nil : push }

    /// Asks the homes that haven't answered yet. One round at a time, so turning off always comes after a registration
    /// under way. Nil when nothing changed.
    func registerPush() async -> SessionSnapshot? {
        while let asking = askingForPush { await asking.value }
        guard push != nil else { return nil }
        let before = pushAnswers
        let asking = Task { await askHomesForPush() }
        askingForPush = asking
        await withTaskCancellationHandler { await asking.value } onCancel: { asking.cancel() }
        guard pushAnswers != before else { return nil }
        return try? await gated {
            guard engine != nil, !locked else { throw SessionError.notReady }
            return try await build()
        }
    }

    /// The homes this session may reach; nil while the library isn't open.
    private func pushHomes() async -> [(home: Home, configured: HomeConfiguration)]? {
        guard let engine, !locked, phaseIsReady, let homes = try? await engine.run({ try $0.exchangeHomes() }) else { return nil }
        var reached: [(home: Home, configured: HomeConfiguration)] = []
        for home in homes {
            if let configured = transport(for: home), configured.isAllowed { reached.append((home, configured)) }
        }
        return reached
    }

    private func askHomesForPush() async {
        defer { askingForPush = nil }
        guard let push, let homes = await pushHomes() else { return }
        for (home, configured) in homes where pushAnswers[home.id] == nil && !waiting(for: home.id) {
            do {
                let answer = try await settle(push, at: configured, home: home.id)
                // Something else was asked meanwhile: this answer isn't for that.
                try Task.checkCancellation()
                pushAnswers[home.id] = answer
            } catch {
                guard !Task.isCancelled else { return }
                let refused = switch error {
                case is PushRefused, ColophonError.refused, ColophonError.denied: true
                default: false
                }
                if refused, !pushRefusals.insert(home.id).inserted { pushAnswers[home.id] = .refused }
            }
        }
    }

    /// Makes one home hold exactly the address in `push` for this app, or none. The home first says, to an unsigned
    /// request, whether it can push to this app; only then is anything signed. What an earlier launch registered is deleted.
    private func settle(_ push: PushRoute, at configured: HomeConfiguration, home: String) async throws -> PushAnswer {
        guard let member = memberID else { throw SessionError.notReady }
        var kept: String?
        if let route = push.route {
            guard push.isListed(in: try await ask(configured, home: home, "GET", "", signed: false).body) else { return .absent }
            let fields = ["kind": route.kind.rawValue, "address": route.address, "reaches": route.reaches]
            guard let body = Self.canonicalJSON(fields) else { throw SessionError.invalidCommand }
            let answer = try await ask(configured, home: home, "POST", "/routes", body: Data(body.utf8))
            let id = (try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any])?["id"] as? String
            kept = id.flatMap(PushRoute.checkedID)
            guard kept != nil else { throw PushRefused(status: answer.status) }
        }
        let list = try await ask(configured, home: home, "GET", "/routes")
        guard let ids = push.ids(in: list.body, by: member) else { throw PushRefused(status: list.status) }
        for id in ids where id != kept { _ = try await ask(configured, home: home, "DELETE", "/routes/" + id) }
        return kept == nil ? .absent : .registered
    }

    /// One request of this device's own, outside a pass. The gate is held only while it is signed, never while the home
    /// answers. Throws for anything but a success; a DELETE of what is gone already is one.
    private func ask(_ configured: HomeConfiguration, home: String, _ method: String, _ path: String, body: Data = Data(),
                     signed: Bool = true) async throws -> HttpAnswer {
        try Task.checkCancellation()
        let base = Self.base(configured.endpoint.absoluteString), url = base + path
        var headers: [Header] = []
        if method == "POST" { headers.append(Header(name: "Content-Type", value: "application/json")) }
        if signed {
            let call = try await homeCall(audience: base, method: method, path: path, body: body)
            headers.append(Header(name: "Authorization", value: "Colophon " + Self.base64url(call)))
        }
        let answer: HttpAnswer
        if method == "DELETE" { answer = try await configured.transport.delete(url: url, headers: headers) }
        else {
            answer = try await configured.transport.send(HttpRequest(ticket: 0, home: home, method: method == "POST" ? .post : .get,
                                                                     url: url, headers: headers, body: body))
        }
        let limit = HomeLimits.responseBytes(for: url)
        guard answer.body.count <= limit else { throw HomeTransportError.responseTooLarge(limit: limit) }
        if (200..<300).contains(answer.status) || (method == "DELETE" && answer.status == 404) { return answer }
        // The home asked for time: neither this nor a sync contacts it before then.
        let wait = HomeRefusal(status: answer.status, headers: answer.headers, body: answer.body)?.retryAfterSeconds
        if let wait { pause(HomeIssue(home: home, problem: .homeUnavailable(retryAfterSeconds: wait)), seconds: wait) }
        // 507 is the home's cap on routes: a refusal, not a home that is unavailable.
        if wait != nil || answer.status == 429 || (answer.status >= 500 && answer.status != 507) {
            throw HomeProblem.homeUnavailable(retryAfterSeconds: wait)
        }
        throw PushRefused(status: answer.status)
    }

    /// The call for a request this device makes itself, for exactly what is sent, signed by its member key and judged by
    /// the core with the home's own rule before it is returned.
    private func homeCall(audience: String, method: String, path: String, body: Data) async throws -> Data {
        try await gated {
            guard let engine, !locked, let custody = memberCustody, let id = memberID else { throw SessionError.notReady }
            let signing = try await custody.provider(for: id).publicKeys().signing
            try await advance(engine, to: nowMs)
            let written = try await engine.execute(custody: custody) { engine in
                try withEntropy(32) {
                    try engine.beginHomeCall(audience: audience, method: method, path: path, body: body, key: signing, entropy: $0)
                }
            }
            observeAuthorityChanges(written.changes, from: engine)
            guard let artifact = written.artifact else { throw ColophonError.internalFailure(code: "internal", detail: "a call returned no envelope") }
            return artifact
        }
    }

    /// The digest an object's store path names (`vetoes/<digest>.json`).
    static func objectDigest(in stores: [Store], prefix: String) -> String? {
        for store in stores where store.path.hasPrefix(prefix) {
            let name = (store.path as NSString).lastPathComponent.replacingOccurrences(of: ".json", with: "")
            if name.count == 64, name.allSatisfy({ $0.isHexDigit }) { return name }
        }
        return nil
    }

    // MARK: Requests (a member asking, an owner approving)

    private func requestPath(_ id: String) -> String { OwnRequest.path(id) }
    private func ownRequestBytes() async throws -> Data {
        #if DEBUG
        guard !configuration.rehearsal else { throw SessionError.notReady }
        #endif
        guard let account = accountID, memberID != nil else { throw SessionError.notReady }
        return try await OwnRequest.make(configuration, keys: memberKeys, account: account, nowMs: nowMs)
    }
    private func ensureOwnRequest() async throws {
        #if DEBUG
        guard !configuration.rehearsal else { throw SessionError.notReady }
        #endif
        guard let id = memberID else { return }
        guard let account = accountID else { throw SessionError.notReady }
        _ = try await OwnRequest.ensure(configuration, medium: try storage(), keys: memberKeys, account: account, memberID: id, nowMs: nowMs)
    }
    func exportRequest() async throws -> Data {
        try await gated {
            try loadJournal()
            if engine == nil { _ = try await reconcile() }
            guard let id = memberID else { throw SessionError.notReady }
            try await ensureOwnRequest()
            return try storage().read(requestPath(id))
        }
    }
    private func pendingRequests(members: [AccountMember]) async throws -> [AccessRequest] {
        let known = Set(members.map(\.id))
        var out: [AccessRequest] = []
        for entry in try storage().listing(prefix: "requests/") {
            // OwnRequest writes one flat record per member.
            guard !entry.path.dropFirst("requests/".count).contains("/") else { continue }
            guard let bytes = try? storage().read(entry.path), let info = try? accountRequestInfo(raw: bytes),
                  !known.contains(info.member), info.member != memberID else { continue }
            out.append(Self.accessRequest(info))
        }
        return out
    }
    private static func accessRequest(_ info: RequestInfo) -> AccessRequest {
        AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: info.raw)
    }

    // MARK: Pairing before approval (§7.3, §9.1)

    /// The pairing ledger of this device for its library (§7.3): five failed sessions an hour and one ceremony at a time,
    /// enforced by the core. Kept sealed under the device key in the private container (`pairing-ledger-<library>.bin`),
    /// with its generation recorded beside it (`.generation`). Each library has its own, so the count of one this device
    /// left never closes the next. It stays while the device keeps the library's device key, and `ColophonDevice.leave`, which forgets that key, removes this app's. Neither file there is a library's
    /// first ceremony on this device, also after an update from a version that kept one ledger for all: it starts with
    /// nothing counted. A ledger that is missing beside its generation, edited, older or under another device key (an app that forgot its keys, `DeviceKeychain.forget()`, and joined
    /// the same library again) opens as a spent budget, for an hour. It records sessions only, never a request.
    ///
    /// Every change happens under `withLedger`: an exclusive `flock` on `pairing-ledger.lock` in the private container,
    /// which every process and every session over that container takes, so two instances never change the ledger at
    /// once. Under the lock the ledger is reloaded whenever the stored generation is not the one held, so a ceremony
    /// another instance started is seen live (`pairing:busy`), and a change is sealed and written before the lock goes.
    /// The ledger held, and the stored generation it was loaded at or last persisted as.
    private var ledger: (account: String, limiter: PairingFailureLimiter, base: UInt64)?
    private func ledgerFile(_ account: String, _ part: String) -> URL {
        configuration.privateContainer.appendingPathComponent("pairing-ledger-\(account).\(part)")
    }

    /// The run of a program that started the live ceremony, kept beside the ledger. An app runs once at a time, so a
    /// ceremony of an earlier run of the same app is one nobody can finish any more. An extension can run several times at
    /// once, so it never takes a ceremony for left behind. (Nor is a Mac app opened twice on purpose told apart.)
    struct ProgramRun: Codable, Equatable {
        var program: String
        var run = UUID()
        var isApp: Bool
        static let current = ProgramRun(program: Bundle.main.bundleIdentifier ?? ProcessInfo.processInfo.processName,
                                        isApp: Bundle.main.bundleURL.pathExtension == "app")
    }
    private var programRun = ProgramRun.current
    func setProgramRunForTests(_ run: ProgramRun) { programRun = run }

    /// Ends a live ceremony that an earlier run of this app started (the lock is held). It stays counted.
    private func endCeremonyLeftBehind(_ account: String, _ limiter: PairingFailureLimiter) throws {
        guard programRun.isApp, try limiter.isLive(nowMs: nowMs), let bytes = try? AtomicFile.read(ledgerFile(account, "run"), maximumBytes: 4096),
              let started = try? JSONDecoder().decode(ProgramRun.self, from: bytes),
              started.isApp, started.program == programRun.program, started.run != programRun.run else { return }
        try limiter.endLive(nowMs: nowMs)
    }
    private func storedGeneration(_ account: String) -> UInt64 {
        (try? AtomicFile.read(ledgerFile(account, "generation"), maximumBytes: 64)).flatMap { UInt64(String(decoding: $0, as: UTF8.self)) } ?? 0
    }
    /// The ledger as stored now (the lock is held).
    private func loadLedger(_ account: String) throws -> PairingFailureLimiter {
        let sealed = (try? AtomicFile.read(ledgerFile(account, "bin"), maximumBytes: 1 << 20)) ?? Data()
        let key = try configuration.deviceSecrets.key(for: account)
        let opened = try key.withUnsafeData {
            try PairingFailureLimiter.open(sealed: sealed, deviceKey: $0, account: account, floor: storedGeneration(account), nowMs: nowMs)
        }
        ledger = (account, opened, try opened.generation())
        return opened
    }
    /// Persists the sealed ledger, then its generation (the lock is held). Throws when either cannot be written: a start
    /// is then never answered with a nonce (fail closed).
    private func keepLedger(_ account: String, _ limiter: PairingFailureLimiter) throws {
        let key = try configuration.deviceSecrets.key(for: account)
        let sealed = try key.withUnsafeData { k in try withEntropy(32) { try limiter.seal(deviceKey: k, account: account, entropy: $0) } }
        try AtomicFile.write(sealed, to: ledgerFile(account, "bin"))
        let generation = try limiter.generation()
        try AtomicFile.write(Data(String(generation).utf8), to: ledgerFile(account, "generation"))
        ledger = (account, limiter, generation)
    }
    /// Runs `body` on the ledger under the cross-instance lock; a change it made is persisted before the lock is released,
    /// also when it throws.
    private func withLedger<T>(_ account: String, _ body: (PairingFailureLimiter) throws -> T) throws -> T {
        try PairingLedgerFiles.locked(in: configuration.privateContainer) {
            var limiter: PairingFailureLimiter
            // The held ledger is current when the store still has the generation it was loaded or persisted at; its own
            // later changes (a confirmed pairing's release) are then kept. Otherwise another instance wrote: reload.
            if let held = ledger, held.account == account, held.base == storedGeneration(account) { limiter = held.limiter }
            else { limiter = try loadLedger(account) }
            // Also a ledger that opened as spent is kept: its hour runs from now, not from every later look at it.
            let before = storedGeneration(account)
            try endCeremonyLeftBehind(account, limiter)
            let wasLive = try limiter.isLive(nowMs: nowMs)
            do {
                let out = try body(limiter)
                // Before the ledger says that a ceremony is live.
                if !wasLive, try limiter.isLive(nowMs: nowMs) { try AtomicFile.write(JSONEncoder().encode(programRun), to: ledgerFile(account, "run")) }
                if try limiter.generation() != before { try keepLedger(account, limiter) }
                return out
            } catch {
                if (try? limiter.generation()) != before { try? keepLedger(account, limiter) }
                throw error
            }
        }
    }
    /// The joining device: a code-path pairing for its own member key. Send `commitment()` with the request.
    func beginJoinPairing() async throws -> AccountPairing {
        try await gated {
            try loadJournal()
            if engine == nil { _ = try await reconcile() }
            guard let account = accountID else { throw SessionError.notReady }
            let e = try await memberKeys.publicKeys().signing
            return try withEntropy(32) { try AccountPairing.join(account: account, e: e, nb: $0) }
        }
    }
    /// The approving device's person started a ceremony for one incoming commitment: a session that reserves one of
    /// the five an hour, and the nonce to send back. While another is live (in this session or any other instance over
    /// the same private container) this is refused (`pairing:busy`); the reservation is persisted before the nonce
    /// exists, and if it cannot be, no nonce is produced.
    func beginApproval(commitment: Data) async throws -> ApprovalStart {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let account = accountID else { throw SessionError.notReady }
            let at = nowMs
            let pairing = try withLedger(account) { limiter in
                try AccountPairing.existingReceiveCommitment(account: account, commitment: commitment, limiter: limiter, nowMs: at)
            }
            let nonce = try withEntropy(32) { try pairing.sendNonce(na: $0) }
            return ApprovalStart(pairing: pairing, nonce: nonce)
        }
    }
    /// The approving device received the joining device's reveal: the six digits both screens show. A reveal that does
    /// not open the commitment, or comes after the ten-minute timeout, aborts the session (it stays counted).
    func approvalCode(pairing: AccountPairing, e: Data, nb: Data) async throws -> String {
        try await gated {
            guard let account = accountID else { throw SessionError.notReady }
            let at = nowMs
            return try withLedger(account) { try pairing.receiveReveal(e: e, nb: nb, limiter: $0, nowMs: at) }
        }
    }
    /// The codes did not match (or the person stopped): the session ends on this device, counted.
    func rejectPairing(_ pairing: AccountPairing) async throws {
        try await gated {
            guard let account = accountID else { throw SessionError.notReady }
            let at = nowMs
            try withLedger(account) { limiter in
                switch try pairing.stage() {
                case .code, .revealed: try pairing.reject(limiter: limiter, nowMs: at)
                default: try pairing.abandon(nowMs: at)
                }
            }
        }
    }
    /// Ends a ceremony this device started, in any stage before it is confirmed (the person cancelled, the other device
    /// went away). It stays counted.
    func abandonApproval(_ pairing: AccountPairing) async throws {
        try await gated {
            let at = nowMs
            guard let account = accountID else { try pairing.abandon(nowMs: at); return }
            try withLedger(account) { _ in try pairing.abandon(nowMs: at) }
        }
    }
    /// The approving device scanned a request from the joining device's screen: its canonical envelope, the scan path's
    /// one payload (§9.1). Nothing is stored about the request; the result's pairing approves it once.
    func scanRequest(_ data: Data) async throws -> ScannedRequest {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let account = accountID else { throw SessionError.notReady }
            let at = nowMs
            let pairing = try withLedger(account) { try AccountPairing.scanRequest(account: account, request: data, limiter: $0, nowMs: at) }
            return ScannedRequest(request: Self.accessRequest(try accountRequestInfo(raw: data)), pairing: pairing)
        }
    }
    /// This device's own request, for its library's key here to sign: there is no second device to pair with, so what other
    /// pairings failed doesn't count.
    func ownRequest(_ data: Data) async throws -> ScannedRequest {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let account = accountID, let memberID else { throw SessionError.notReady }
            let request = Self.accessRequest(try accountRequestInfo(raw: data))
            guard request.id == memberID else { throw SessionError.invalidCommand }
            return ScannedRequest(request: request, pairing: try AccountPairing.scanRequest(account: account, request: data,
                                                                                           limiter: PairingFailureLimiter.fresh(), nowMs: nowMs))
        }
    }
    /// The approving device got a request that something else carried (§9.1). Nothing is stored about it; the result's
    /// pairing approves it once, after the person compared the check and `confirmPairing` ran.
    func relayedRequest(_ data: Data) async throws -> RelayedRequest {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let account = accountID else { throw SessionError.notReady }
            let at = nowMs
            let pairing = try withLedger(account) { try AccountPairing.relayedRequest(account: account, request: data, limiter: $0, nowMs: at) }
            return RelayedRequest(request: Self.accessRequest(try accountRequestInfo(raw: data)), pairing: pairing, check: try pairing.digits())
        }
    }
    /// The person said both devices show the same: the pairing is confirmed and its reservation goes back.
    func confirmPairing(_ pairing: AccountPairing) async throws {
        try await gated {
            guard let account = accountID else { throw SessionError.notReady }
            try withLedger(account) { _ in try pairing.confirm() }
        }
    }
    /// Keeps a change the app made to the ledger directly (a confirmed pairing gives its reservation back); a lost write
    /// only leaves it counted.
    private func keepLedgerChange(_ account: String) {
        guard ledger?.account == account else { return }
        _ = try? withLedger(account) { _ in () }
    }

    func termsJSON(namespaces: [String], access: [AccessKind], expires: String?, budget: UInt64?) -> String {
        Self.terms(namespaces: namespaces, access: access, expires: expires, budget: budget)
    }

    // MARK: Owner operations

    /// Read the full scope of this device's verified access without changing the app's open scope.
    /// A read-only look through this session's own open engine, for a bring-in's preview: the session was just synced,
    /// and nothing else runs on its worker meanwhile (the gate), so the preview needs no second engine loaded from disk.
    func withPlanReader<T: Sendable>(_ body: @Sendable (AccountEngine) async throws -> T) async throws -> T {
        try await gated {
            let engine = try await requireOpenEngine()
            // Look at what a reader opened now would: every file on disk (another session of this library may have
            // written since this engine's last pass) at the current time (an import grant may have ended since).
            try await OpenTiming.measure("plan.refreshEarlier") { try await refresh(engine, listing: listed(try storage().listing())) }
            try await advance(engine, to: nowMs)
            let account = try await engine.run { $0 }
            return try await body(account)
        }
    }

    /// The full-scope reader `withCombineReader` opened last, kept while this worker is unlocked so the next call
    /// (the journey's poll, a preview, the copy) refreshes it instead of loading and decrypting the whole library again.
    /// Taken out while a caller uses it; a second caller meanwhile opens its own. Dropped by `lock()`, and by
    /// `dropCombineReader()` when the app leaves the foreground or the bring-in ends: it holds the whole library
    /// decrypted, and a session that stays open no longer locks on background.
    private var heldCombineReader: CombineSigningSession?

    func dropCombineReader() async {
        guard let held = heldCombineReader else { return }
        heldCombineReader = nil
        await held.engine.lock()
    }

    /// The held reader brought to what a reader opened now would see: every file on disk, the current time, and the
    /// shares of any epoch sealed since. Nil (and dropped) when it can't be, so the caller opens a fresh one.
    private func takeHeldCombineReader(for member: ColophonEngine, custody: KeyCustody) async -> CombineSigningSession? {
        guard let held = heldCombineReader else { return nil }
        heldCombineReader = nil
        guard held.engine.account == member.account, held.keyID == member.identity.id else {
            await held.engine.lock()
            return nil
        }
        do {
            let listing = listed(try storage().listing())
            let at = nowMs
            _ = try await held.engine.run { try $0.refresh(listing: listing) }
            _ = try await held.engine.run { try $0.advance(nowMs: at) }
            let agreements = try await held.engine.run { try $0.beginUnlockEpochs() }
            if !agreements.isEmpty {
                let answers = try await custody.answer(epochs: agreements)
                _ = try await held.engine.finishUnlockEpochs(answers: answers)
            }
            return CombineSigningSession(engine: held.engine, custody: custody, keyID: held.keyID)
        } catch {
            await held.engine.lock()
            return nil
        }
    }

    /// Seals and stores a whole-library reader's state beside the worker's own. Only a cache: a failure leaves the
    /// next reader to open cold.
    private func saveReader(_ reader: ColophonEngine, account: String) async {
        await OpenTiming.measure("engine.combineReader.save") {
            do {
                let state = try await reader.run { engine in
                    _ = try engine.verifyBatch(limit: 128)
                    return try withEntropy(32) { try engine.save(nonceSeed: $0) }
                }
                try await cache.save(SavedFile.stored(state), libraryID: account, part: CheckpointCache.readerPart)
            } catch {
                Self.storageLog.notice("reader checkpoint not saved: \(String(describing: type(of: error)), privacy: .public)")
            }
        }
    }

    func withCombineReader<T: Sendable>(_ body: @Sendable (CombineSigningSession) async throws -> T) async throws -> T {
        let opening = ContinuousClock.now
        var reused = false
        let reader = try await gated {
            let member = try await requireOpenEngine()
            let custody = try requireCustody()
            if let held = await takeHeldCombineReader(for: member, custody: custody) {
                reused = true
                return held
            }
            // The reader resumes from a whole-library checkpoint, so nothing it covers is verified or opened again: the
            // worker's own when it reads every collection, else the reader's, kept beside it (a checkpoint is sealed to
            // its scope, so the worker's narrower one would only be refused).
            let part = configuration.openedNamespaces.isEmpty ? nil : CheckpointCache.readerPart
            let saved = try await loadSaved(member.account, part: part)
            let source = MediumSource(try storage())
            let snapshot = try await ColophonEngine.open(label: "org.luff.colophon.combine.reader", source: source,
                listing: listed(try storage().listing()), identity: member.identity, account: member.account,
                saved: saved, deviceKey: try configuration.deviceSecrets.key(for: member.account), nowMs: nowMs)
            try await named(snapshot)
            OpenTiming.note("engine.combineReader.open", since: opening, detail: saved == nil ? "cold" : "resumed")
            do {
                let agreements = try await snapshot.run { try $0.beginUnlockEpochs() }
                if agreements.isEmpty { try await load(snapshot) }
                else {
                    let answers = try await OpenTiming.measure("engine.combineReader.custody") {
                        try await custody.answer(epochs: agreements)
                    }
                    _ = try await OpenTiming.measure("engine.combineReader.finishUnlock") {
                        try await snapshot.finishUnlockEpochs(answers: answers)
                    }
                }
                // Saved for the next reader of a narrower worker (the worker saves its own whole-library state), when
                // this one verified anything the checkpoint didn't cover.
                if part != nil, (try? await snapshot.run({ try $0.stats() }))?.signaturesVerified ?? 1 > 0 {
                    await saveReader(snapshot, account: member.account)
                }
                return CombineSigningSession(engine: snapshot, custody: custody, keyID: member.identity.id)
            } catch {
                await snapshot.lock()
                throw error
            }
        }
        OpenTiming.note("engine.combineReader", since: opening, detail: reused ? "held" : "opened")
        do {
            let result = try await body(reader)
            // Kept for the next call unless the worker locked meanwhile or another reader is already held.
            if !locked, heldCombineReader == nil, accountID == reader.engine.account { heldCombineReader = reader }
            else { await reader.engine.lock() }
            return result
        } catch {
            await reader.engine.lock()
            throw error
        }
    }

    /// Opens a controller engine for the owner, unlocks it by the owner's slot, runs `body`, locks it.
    /// A passkey owner is asked once per call (the PRF ceremony). The owner key must be a controller of the account.
    func withOwnerForMove<T: Sendable>(_ body: @Sendable (ColophonEngine, KeyCustody, String) async throws -> T) async throws -> T {
        try await withOwner(body)
    }

    private var combining = false

    func withClosingLibrary<T: Sendable>(_ body: @Sendable () async throws -> T) async throws -> T {
        try await gated {
            guard !combining, !locked else { throw SessionError.destinationChanged }
            combining = true
        }
        defer { combining = false }
        return try await body()
    }

    func combineRecordListing() throws -> Set<MediumEntry> {
        Set(try storage().listing(prefix: "ops/"))
    }

    func storeCombine(_ stores: [Store], on owner: ColophonEngine, closingRecords: Set<MediumEntry>?) async throws {
        try await gated {
            if let closingRecords, try combineRecordListing() != closingRecords {
                throw SessionError.destinationChanged
            }
            guard !locked, owner.account == accountID else { throw SessionError.destinationChanged }
            try await keep(stores, on: owner)
        }
    }

    func publishCombine(as owner: CombineSigningSession) async throws {
        try Self.checkCombineExchange(try await settledExchange { try await exchange(signingAs: owner) })
    }

    /// Everything the closing library's homes and folder have, read by `owner`: the last read before its freeze.
    /// Returns the records it read.
    func settleClose(as owner: CombineSigningSession) async throws -> Set<MediumEntry> {
        try await publishCombine(as: owner)
        return try await gated {
            let entries = try storage().listing()
            try await refresh(owner.engine, listing: listed(entries))
            return Set(entries.filter { $0.path.hasPrefix("ops/") })
        }
    }

    /// Sends the freeze the core signed to the home it names. Nothing is stored before the home's answer.
    /// Refused when a record was saved here since `settleClose` read them.
    func sendClose(_ request: HttpRequest, as owner: CombineSigningSession, closingRecords: Set<MediumEntry>) async throws -> HttpAnswer {
        let configured = try await gated {
            guard !locked, owner.engine.account == accountID, try combineRecordListing() == closingRecords
            else { throw SessionError.destinationChanged }
            guard let home = try await owner.engine.run({ try $0.exchangeHomes() }).first(where: { $0.id == request.home }),
                  let configured = transport(for: home), configured.isAllowed, !waiting(for: home.id),
                  request.url.hasPrefix(Self.base(configured.endpoint.absoluteString) + "/")
            else { throw CombineFailure.homeRequired }
            return configured
        }
        return try await configured.transport.send(request)
    }

    /// Exchanges until a pass ends without stopping short: a large library takes more than one pass, and one cut off
    /// at its step limit or with the home holding more changes (`.more`) moved forward. Any other outcome is returned
    /// as it is. Never more than `HomeLimits.combinePasses` passes.
    private func settledExchange(_ pass: () async throws -> ExchangeResult) async throws -> ExchangeResult {
        var result = try await pass()
        var passes = 1
        while passes < HomeLimits.combinePasses, result.stoppedShort {
            passes += 1
            result = try await pass()
        }
        return result
    }

    private static func checkCombineExchange(_ result: ExchangeResult) throws {
        guard result.clean else { throw CombineFailure.homeRequired }
    }

    /// `label`: what the library's keys see the request as ("Taupe on iPhone"), never a tool's word.
    func makeCombineImporter(key: any AsyncKeyProvider, spaces: [String], account: String, label: String) async throws -> SessionWorker {
        let id = try await KeyCustody.keyID(of: key)
        let folder = configuration.privateContainer.appendingPathComponent("Combine access", isDirectory: true)
            .appendingPathComponent(id, isDirectory: true)
        var config = SessionConfiguration(memberLabel: label, namespaces: spaces,
            location: .medium(try storage()), privateContainer: folder, keys: key, ownerController: ownerController,
            homes: homeConfigurations, createWithoutHome: homeConfigurations.isEmpty,
            deviceSecrets: configuration.deviceSecrets, now: configuration.now)
        config.appName = configuration.appName
        return SessionWorker(configuration: config, expectedAccount: account)
    }

    // A temporary importer must never appear among ordinary device approvals.
    // Its key is scoped by the source, destination and sorted collections.
    private func importRequestPath(_ id: String) -> String { "requests/bring-in/\(id).json" }

    /// The bring-in request this device saved for the key `id`, its exact bytes. Nil before it asked.
    private func savedImportRequest(_ id: String) throws -> Data? {
        let medium = try storage()
        let path = importRequestPath(id)
        guard try medium.listing(prefix: "requests/bring-in/").contains(where: { $0.path == path }) else { return nil }
        return try medium.read(path)
    }

    private func checkImportRequest(_ raw: Data, account: String, spaces: [String]) throws -> String {
        let info = try accountRequestInfo(raw: raw)
        guard OwnRequest.account(raw) == account, info.kind == .device,
              info.termsJson == Self.terms(namespaces: spaces, access: [.write], expires: nil, budget: nil)
        else { throw SessionError.destinationChanged }
        return info.member
    }

    private func canApproveImport(on engine: ColophonEngine) async throws -> Bool {
        guard !(ownerController is NoOwnerHere) else { return false }
        let id = try await KeyCustody.keyID(of: ownerController)
        return try await engine.run {
            // A key without its own slot cannot open the owner engine to sign (unlockOwner): the request is kept for a
            // key elsewhere to approve instead (`colophon approve <code>`), never a dead end.
            try $0.controllers().contains {
                $0.id == id && !$0.suspended && !$0.provisional && $0.roles.contains(.control) && $0.hasSlot
            }
        }
    }

    func importRequest(key: any AsyncKeyProvider, spaces: [String]) async throws -> CombinePlan.ImportRequest? {
        let id = try await KeyCustody.keyID(of: key)
        let engine = try await requireOpenEngine()
        guard let raw = try savedImportRequest(id) else { return nil }
        guard try checkImportRequest(raw, account: engine.account, spaces: spaces) == id else {
            throw SessionError.destinationChanged
        }
        try noteOwnImport(id)
        let member = try await engine.run { try $0.members().first { $0.id == id } }
        if let member, member.revokedAt != nil || (member.expiresMs ?? 0) <= nowMs || member.grant?.import != true {
            return .init(member: id, code: nil, due: nil, state: .ended)
        }
        // The waiting change that lets in this exact request's key, even with other changes in flight.
        let change = try await engine.run { try Self.waitingChanges($0) }.first { $0.admits.contains { $0.id == id } }
        let earlier = change == nil && member == nil ? try await earlierImport(raw, on: engine) : nil
        let pending = change != nil || earlier != nil
        let local = try await canApproveImport(on: engine)
        // A declined or interrupted local grant needs confirmation again.
        if local && !pending && member == nil { return nil }
        return .init(member: id, code: local ? nil : Self.base64url(raw),
                     due: (change?.dueMs ?? earlier?.dueMs).map { Date(timeIntervalSince1970: Double($0) / 1_000) },
                     state: pending ? .pending : member == nil ? .needsOwner : .finishing)
    }

    /// The permission for this exact request that a version from before libraries had a law signed, while it may still take
    /// effect. It is no change of law, so `waitingChanges` doesn't list it, and it still does when its wait ends (`recordDue`).
    private func earlierImport(_ raw: Data, on engine: ColophonEngine) async throws -> Pending? {
        Self.earlierImport(raw, among: try await earlierChanges(engine), nowMs: nowMs) { pendingChange($0) }
    }
    static func earlierImport(_ raw: Data, among pending: [Pending], nowMs: Int64, change: (String) -> [String: Any]?) -> Pending? {
        let request = raw.base64EncodedString()
        return pending.first {
            guard $0.stillWaits(at: nowMs), let grant = change($0.digest)?["grant"] as? [String: Any],
                  (grant["terms"] as? [String: Any])?["import"] as? Bool == true else { return false }
            return grant["request"] as? String == request
        }
    }

    /// The change a waiting transition carries, from its stored file: the engine's own list gives no permission's terms.
    private func pendingChange(_ digest: String) -> [String: Any]? {
        guard let bytes = try? storage().read("transitions/\(digest).json"),
              let envelope = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let body = (envelope["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return nil }
        return value["change"] as? [String: Any]
    }

    private func authorizeImporter(_ raw: Data, id: String, spaces: [String], using owner: CombineSigningSession) async throws {
        let engine = owner.engine
        let at = nowMs
        try await advance(engine, to: at)
        // A permission an earlier version signed takes effect here once its wait is over.
        try await persistDueWrites(engine)
        let existing = try await engine.run { try $0.members().first { $0.id == id } }
        if existing == nil {
            if let waiting = try await engine.run({ try Self.waitingChanges($0) }).first(where: { $0.admits.contains { $0.id == id } }) {
                guard waiting.recorded, waiting.dueMs <= at else { return }
                try await enact(waiting.id, owner: engine, custody: owner.custody, ownerID: owner.keyID)
            } else if try await earlierImport(raw, on: engine) != nil {
                return
            } else {
                let expires = try accountFormatDate(ms: at + Int64(try await lawDelay(engine) * 1_000) + 7 * 86_400_000)
                let records = spaces.map { ["namespace": $0, "access": "write"] }
                guard let terms = Self.canonicalJSON(["records": records, "import": true, "expires": expires])
                else { throw CombineFailure.itemsUnavailable }
                let scanned = try AccountPairing.scanRequest(account: engine.account, request: raw,
                                                             limiter: PairingFailureLimiter.fresh(), nowMs: at)
                try await approveByLaw(raw, terms: terms, pairing: scanned, owner: engine, custody: owner.custody, ownerID: owner.keyID)
            }
        } else if existing?.revokedAt != nil || existing?.expiresMs.map({ $0 < nowMs }) == true {
            throw CombineFailure.itemsUnavailable
        }
        try await shareCombineAccess(with: id, using: owner)
    }

    /// Activation can be published before the owner finishes the share or display-name proof.
    func importAccessReady(member: String, spaces: [String]) async throws -> Bool {
        let engine = try await requireOpenEngine()
        return try await engine.run {
            if try $0.owedShares().contains(where: { $0.member == member && !$0.provisional }) { return false }
            if spaces.contains(LibraryCatalog.displayNames.namespace) {
                return try $0.memberLinkProofJson(member: member) != nil
            }
            return true
        }
    }

    /// The bringing device keeps its journey decisions in the kept library (`library.devices`), as the CLI's bring-in
    /// approval gives it: its own request names only the collections it brings. Only a change that takes effect now,
    /// and never a grant with a write budget, which spans every namespace it names.
    private func giveDeviceRecords(to id: String, access: AccountMember, using owner: CombineSigningSession) async throws {
        let devices = ColophonSession.deviceNamespace
        guard let grant = access.grant, !grant.limited, !grant.namespaces.contains(devices), grant.writeBudget == nil,
              try Self.declaredNames(try await owner.engine.run { try $0.namespacesJson() }).contains(devices) else { return }
        let records = try Self.writeRecordsJSON([devices])
        let arguments = Data(#"{"member":"\#(id)","records":\#(records)}"#.utf8)
        do {
            try await LeavingBehindWord.withheld {
                try await runAct("member.access", arguments: arguments, owner: owner.engine, custody: owner.custody,
                                 ownerID: owner.keyID, requireImmediate: true)
            }
        } catch {
            // The bring-in goes on without it: the decisions are then held for the run.
            NSLog("[colophon] device records: the bringing device was not widened (%@)", String(reflecting: error))
        }
    }

    private func shareCombineAccess(with id: String, using owner: CombineSigningSession) async throws {
        let engine = owner.engine
        guard try await engine.run({ try $0.owedShares().contains(where: { $0.member == id && !$0.provisional }) }) else { return }
        try await upkeep(engine, custody: owner.custody, ownerID: owner.keyID) { try await keep($0, on: engine) }
    }

    private static func combineBatches(_ json: String) throws -> [(space: String, json: String)] {
        guard let rows = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[Any]] else {
            throw CombineFailure.itemsUnavailable
        }
        return try rows.map { row in
            guard row.count == 2, let space = row[0] as? String, let batch = Self.canonicalJSON(row[1]) else {
                throw CombineFailure.itemsUnavailable
            }
            return (space: space, json: batch)
        }
    }

    private func writeCombineBatches(_ batches: [(space: String, json: String)], from source: ColophonSession) async throws {
        for batch in batches {
            let sealed = try await sealCombineBlobs(in: batch.json, space: batch.space, from: source)
            try await writeCombineBatch(sealed, space: batch.space)
        }
        try Self.checkCombineExchange(try await settledExchange { try await exchange() })
    }

    func bringInBatches(_ json: String, from source: ColophonSession) async throws {
        try await writeCombineBatches(Self.combineBatches(json), from: source)
    }

    private func grantImporter(_ raw: Data, spaces: [String], reader: ColophonEngine, owner: CombineSigningSession) async throws {
        let id = try checkImportRequest(raw, account: owner.engine.account, spaces: spaces)
        try await gated {
            // The writer whose scope we checked and the signing owner must see the same history.
            guard try await verifiedHead(reader) == verifiedHead(owner.engine) else {
                DeviceLibraryFlow.trace("approval refused: the library's history moved while it was made")
                throw SessionError.staleRevision
            }
            try await authorizeImporter(raw, id: id, spaces: spaces, using: owner)
        }
        try await publishCombine(as: owner)
        try await gated {
            try await persistDueWrites(owner.engine)
            guard let access = try await owner.engine.run({ try $0.members().first { $0.id == id } }),
                  !access.provisional, access.grant?.import == true else {
                throw CombineFailure.pendingAccess
            }
            try await shareCombineAccess(with: id, using: owner)
            try await giveDeviceRecords(to: id, access: access, using: owner)
            if spaces.contains(LibraryCatalog.displayNames.namespace) {
                try await linkCombineImporter(id, using: owner)
            }
        }
    }

    /// Saves this device's import request (once) and, when a key here can approve it, signs it.
    func requestImportAccess(key: any AsyncKeyProvider, spaces: [String], label: String) async throws {
        let engine = try await requireOpenEngine()
        guard !spaces.isEmpty, try await engine.run({ Set(spaces).isSubset(of: try $0.combineImportScope()) })
        else { throw CombineFailure.itemsUnavailable }
        let id = try await KeyCustody.keyID(of: key)
        let path = importRequestPath(id)
        let medium = try storage()
        let raw: Data
        if let saved = try savedImportRequest(id) {
            raw = saved
        } else {
            let importer = try await makeCombineImporter(key: key, spaces: spaces, account: engine.account, label: label)
            raw = try await OwnRequest.make(importer.configuration, keys: key, account: engine.account, nowMs: nowMs)
            try medium.write([MediumWrite(path: path, bytes: raw)])
        }
        guard try checkImportRequest(raw, account: engine.account, spaces: spaces) == id else {
            throw SessionError.destinationChanged
        }
        try noteOwnImport(id)
        guard try await canApproveImport(on: engine) else { return }
        try await approveImportRequest(raw, spaces: spaces)
    }

    func approveImportRequest(_ raw: Data, spaces: [String]) async throws {
        try await withCombineReader { reader in
            guard !spaces.isEmpty, try await reader.engine.run({ Set(spaces).isSubset(of: try $0.combineImportScope()) })
            else { throw CombineFailure.itemsUnavailable }
            try await self.withOwnerForMove { engine, custody, id in
                let signer = CombineSigningSession(engine: engine, custody: custody, keyID: id)
                try await self.grantImporter(raw, spaces: spaces, reader: reader.engine, owner: signer)
                try await self.publishCombine(as: signer)
            }
        }
    }

    struct TakeBackPlan: Decodable, Sendable {
        let counts: [String: Int]
        let review: String

        static func read(_ library: String, on engine: ColophonEngine) async throws -> Self {
            let json = try await engine.run { try $0.takeBackPlanJson(sourceLibrary: library) }
            return try JSONDecoder().decode(Self.self, from: Data(json.utf8))
        }
    }

    func importedReview(from library: String) async throws -> TakeBackPlan? {
        try await withCombineReader { reader in
            let plan = try await TakeBackPlan.read(library, on: reader.engine)
            return plan.counts.isEmpty ? nil : plan
        }
    }

    func takeBack(_ library: String, reviewed: String) async throws {
        try await withCombineReader { reader in
            try await self.retractImports(from: library, as: reader, reviewed: reviewed)
            try await self.publishCombine(as: reader)
        }
    }

    private func retractImports(from library: String, as reader: CombineSigningSession, reviewed: String) async throws {
        try await gated {
            let engine = reader.engine
            guard !locked, accountID == engine.account else { throw SessionError.destinationChanged }
            try await refresh(engine, listing: listed(try storage().listing()))
            let writable = configuration.access.contains(.write) ? Set(configuration.namespaces) : []
            func remaining(expected: String? = nil) async throws -> [String: Int] {
                let current = try await TakeBackPlan.read(library, on: engine)
                if let expected, expected != current.review { throw SessionError.destinationChanged }
                let plan = current.counts
                guard Set(plan.keys).isSubset(of: writable) else { throw SessionError.invalidCommand("This app needs write access to all the items it would remove.") }
                return plan
            }
            var plan = try await remaining(expected: reviewed)
            guard !plan.isEmpty else { throw SessionError.destinationChanged }
            while let space = plan.keys.sorted().first {
                try Task.checkCancellation()
                let written = try await engine.execute(custody: reader.custody) { engine in
                    try withEntropy(32) { try engine.beginTakeBack(namespace: space, sourceLibrary: library, entropy: $0) }
                }
                try await persist(written, on: engine)
                let next = try await remaining()
                guard next[space, default: 0] < plan[space, default: 0] else { throw CombineFailure.itemsUnavailable }
                plan = next
            }
        }
    }

    private func linkCombineImporter(_ id: String, using owner: CombineSigningSession) async throws {
        let engine = owner.engine
        if try await engine.run({ try $0.memberLinkProofJson(member: id) }) != nil { return }
        guard let home = try await engine.run({ try $0.homes().first(where: { $0.primary })?.endpoints.first })
        else { throw CombineFailure.homeRequired }
        let proof = try await engine.execute(custody: owner.custody) {
            try $0.beginMemberLinkProof(project: engine.account, member: id, home: Self.base(home), entropy: Data())
        }
        guard let artifact = proof.artifact else { throw CombineFailure.itemsUnavailable }
        let arguments = try JSONSerialization.data(withJSONObject: ["proof": try JSONSerialization.jsonObject(with: artifact)])
        try await runAct("member.link", arguments: arguments, owner: engine, custody: owner.custody, ownerID: owner.keyID)
    }

    /// The sections a library keeps for its owner's devices.
    private static let owners: Set<String> = ["library", "library.translations"]
    /// Which apps open a library, which is the default, and its translations are written only by the owner's own devices
    /// (`kinds/library.kinds.json`). A device that holds the owner's key says so itself (`member.link`) when it is about
    /// to write that or to answer a suggestion there, yes or no, once for each key: the mark ends with the key that made it.
    /// Any other device is refused by the engine, or suggests it. A library whose own kinds ask for nobody in particular,
    /// as those from before 1.0 do, needs no mark.
    private func markOwnersDevice(_ namespace: String, _ engine: ColophonEngine) async throws {
        guard let member = memberID, let ownerID = try? await KeyCustody.keyID(of: ownerController),
              try await engine.run({ engine in
                  // Where the write would be refused anyway, as in a library that lacks the section, nothing is signed for it.
                  try engine.writeDenial(namespace: namespace) == nil
                      && engine.ownersMark(member: member, key: ownerID, namespace: namespace) == "needed"
              }) else { return }
        // A library from before 1.0 needs an address in the link, and one with no home has none to give.
        let home = try await engine.run { try $0.homes().first(where: { $0.primary })?.endpoints.first }.map(Self.base) ?? ""
        try await withOwner { owner, custody, ownerID in
            let proof = try await owner.execute(custody: custody) {
                try $0.beginMemberLinkProof(project: owner.account, member: member, home: home, entropy: Data())
            }
            guard let artifact = proof.artifact else { throw SessionError.notReady }
            let arguments = try JSONSerialization.data(withJSONObject: ["proof": try JSONSerialization.jsonObject(with: artifact)])
            try await runAct("member.link", arguments: arguments, owner: owner, custody: custody, ownerID: ownerID,
                             requireImmediate: true)
        }
        // The engine that writes reads the change first. It keeps its place, so the caller goes on with it.
        _ = try await reconcile()
        guard self.engine === engine else { throw SessionError.staleRevision }
    }

    private func writeCombineBatch(_ json: String, space: String) async throws {
        try await gated {
            let engine = try await requireOpenEngine()
            let custody = try requireCustody()
            let written = try await engine.execute(custody: custody) { engine in
                try withEntropy(32) { try engine.beginImport(namespace: space, batchJson: json, entropy: $0) }
            }
            try await persist(written)
            guard try await engine.run({ try $0.hasImport(space: space, batchJson: json) }) else {
                throw CombineFailure.itemsUnavailable
            }
        }
    }

    func closeCombineImporter() async {
        await engine?.lock()
        engine = nil
    }
    private func withOwner<T: Sendable>(finalSyncDevice: ColophonEngine? = nil,
                                       _ body: (ColophonEngine, KeyCustody, String) async throws -> T) async throws -> T {
        guard let account = accountID, !writesHeld else { throw SessionError.notReady }
        let custody = try await ownerCustody()
        let ownerID = try await KeyCustody.keyID(of: ownerController)
        let entries = try storage().listing()
        let key = try configuration.deviceSecrets.key(for: account)
        let owner = try await ColophonEngine.open(label: "org.luff.colophon.owner", source: MediumSource(storage()), listing: listed(entries),
            identity: AccountIdentity(kind: .controller, id: ownerID), account: account, namespaces: [],
            saved: nil, deviceKey: key, nowMs: nowMs)
        do {
            try await named(owner)
            guard try await owner.run({ try $0.controllers() }).contains(where: { $0.id == ownerID }) else { throw SessionError.ownerRequired }
            let answered = journal.shownTransitions
            try await owner.run { try $0.answerCameSecond(changes: answered) }
            if let finalSyncDevice {
                // Other owner operations already hold the gate. A final sync releases it for network I/O.
                try await gated {
                    guard !locked, engine === finalSyncDevice else { throw SessionError.staleRevision }
                    finalExchange = .signing(owner)
                    try await unlockOwner(owner, custody: custody, ownerID: ownerID)
                }
            } else {
                try await unlockOwner(owner, custody: custody, ownerID: ownerID)
            }
            let result = try await body(owner, custody, ownerID)
            await owner.lock()
            return result
        } catch { await owner.lock(); throw error }
    }
    /// Remembers the waiting change this session just signed, so this device doesn't tell its person of their own act. One
    /// that can't be noted is told of.
    private func noteChangesMadeHere(_ owner: ColophonEngine, before: Set<String>) async {
        guard let waiting = try? await owner.run({ try Self.waitingChanges($0) }) else { return }
        let now = Set(waiting.map(\.id)), made = now.subtracting(before)
        // Calling changes off notes nothing: until that is saved, they still wait.
        guard !made.isEmpty else { return }
        let noted = changesMadeHere().intersection(now.union(before)).union(made)
        do { try AtomicFile.write(JSONEncoder().encode(noted), to: madeHereURL) }
        catch { NSLog("[colophon] a change made here could not be noted: %@", String(reflecting: error)) }
    }
    /// Apart from the journal, which another session on the same container may have written since this one read it.
    private var madeHereURL: URL { journalURL.deletingLastPathComponent().appendingPathComponent("changes-made-here.json") }
    /// The changes of law this app's own sessions signed that had to wait. One that no longer waits goes with the next one signed.
    private func changesMadeHere() -> Set<String> {
        (try? AtomicFile.read(madeHereURL, maximumBytes: 64 * 1024 * 1024)).flatMap { try? JSONDecoder().decode(Set<String>.self, from: $0) } ?? []
    }
    private func ownerCustody() async throws -> KeyCustody {
        var list: [any AsyncKeyProvider] = [ownerController]
        if let kit = configuration.recoveryKeys { list.append(kit) }
        return try await KeyCustody(list)
    }
    /// Opens the controller's own slot with the owner's key (a PRF ceremony for a passkey, a silent ECDH for a device key).
    private func unlockOwner(_ owner: ColophonEngine, custody: KeyCustody, ownerID: String) async throws {
        let slots = try await owner.run { try $0.slots() }
        guard let slot = slots.first(where: { $0.controllers.count == 1 && $0.controllers[0].id == ownerID })
                ?? slots.first(where: { $0.controllers.contains { $0.id == ownerID } }) else { throw SessionError.ownerRequired }
        let inputs = try await owner.run { try $0.beginUnlockSlot(index: slot.index) }
        let secrets = try await custody.answer(unlock: inputs)
        _ = try await owner.finishUnlockSlot(index: slot.index, secrets: secrets)
    }
    private func signers(_ owner: ColophonEngine, ownerID: String, need: SignerNeed) async throws -> [String] {
        let chosen = try await owner.run { try $0.suggestSigners(available: [ownerID], need: need) }
        return chosen.isEmpty ? [ownerID] : chosen
    }

    /// Approves `request`, spending `pairing`: confirmed on this device for exactly the request's key (§9.1). The core
    /// refuses any other pairing; it is spent whatever the answer.
    func approve(_ request: AccessRequest, pairing: AccountPairing, terms: String) async throws -> SessionSnapshot {
        // A key here declares the catalog first, so the device gets the namespace it asked for instead of having it dropped.
        do { _ = try await ensureCatalog(LibraryCatalog.defaultNamespaces) }
        catch { NSLog("[colophon] approve: declaring the catalog failed (%@); dropping device records", String(reflecting: error)) }
        return try await gated {
            if engine == nil { _ = try await reconcile() }
            // Every device asks for its own decisions' namespace; a library made before it existed doesn't declare it.
            // Only that one is dropped from the grant (`catalogPlan` says which devices get it later); any other undeclared
            // namespace is still refused by the core, by name.
            let granted: String
            if let engine {
                let declared = try Self.declaredNames(try await engine.run { try $0.namespacesJson() })
                granted = try Self.droppingUndeclaredDeviceRecords(terms, declared: declared)
            } else {
                granted = terms
            }
            try await withOwner { owner, custody, ownerID in
                try await approveByLaw(request.record, terms: granted, pairing: pairing, owner: owner, custody: custody, ownerID: ownerID)
            }
            // The confirmed pairing gave its reservation back; keep the ledger (a lost write only leaves it counted).
            if let account = accountID { keepLedgerChange(account) }
            return try await reconcile()
        }
    }
    /// What a key gives a change it agrees to: its signature over `statement`, a passkey's as an assertion.
    private static func vote(_ statement: Data, by id: String, custody: KeyCustody, possession: Bool = false) async throws -> Signature {
        try await custody.sign(statement, by: id, form: custody.provider(for: id).form,
                               challenge: base64url(Data(SHA256.hash(data: statement))), possession: possession)
    }
    /// Lets in the key that signed the request `raw`, spending `pairing`.
    private func approveByLaw(_ raw: Data, terms: String, pairing: AccountPairing, owner: ColophonEngine, custody: KeyCustody, ownerID: String) async throws {
        let statement = try await owner.run { try $0.approveStatement(request: raw, termsJson: terms, signers: [ownerID]) }
        let vote = try await Self.vote(statement, by: ownerID, custody: custody)
        let written = try await notingChangesMadeHere(owner) {
            try await change(on: owner, custody: custody) { engine in
                try withEntropy(32) { try engine.beginApprove(request: raw, termsJson: terms, signers: [ownerID], evidence: [vote], pairing: pairing, entropy: $0) }
            }
        }
        try await keep(written, on: owner)
    }
    /// One change of law (`lawStatement`'s JSON) by the owner key: it signs the statement, then the entry. Not persisted.
    /// `homes`: the address each home it lets in was asked at, in the order of its acts.
    private func byLaw(_ change: String, homes: [String] = [], owner: ColophonEngine, custody: KeyCustody, ownerID: String) async throws -> Written {
        let statement = try await owner.run { try $0.lawStatement(changeJson: change, keysJson: [], signers: [ownerID]) }
        let vote = try await Self.vote(statement, by: ownerID, custody: custody)
        return try await notingChangesMadeHere(owner) {
            try await self.change(on: owner, custody: custody) { engine in
                if homes.isEmpty {
                    return try withEntropy(32) { try engine.beginLaw(changeJson: change, keysJson: [], signers: [ownerID], evidence: [vote], entropy: $0) }
                }
                return try withEntropy(32) {
                    try engine.beginLawWithHomes(changeJson: change, homeAddresses: homes, keysJson: [], signers: [ownerID], evidence: [vote], entropy: $0)
                }
            }
        }
    }
    /// Only the signature of `sign` comes in between, nothing from a home or another app: what waits afterwards and didn't
    /// before was made here.
    private func notingChangesMadeHere(_ owner: ColophonEngine, _ sign: () async throws -> Written) async throws -> Written {
        let before = try? await owner.run { try Self.waitingChanges($0) }
        let written = try await sign()
        if let before { await noteChangesMadeHere(owner, before: Set(before.map(\.id))) }
        return written
    }
    /// Named acts (their `{act, args}`) that stand or fall together, persisted with what they leave owed.
    private func doActs(_ acts: [[String: Any]], homes: [String] = [], owner: ColophonEngine, custody: KeyCustody, ownerID: String) async throws {
        guard let change = Self.canonicalJSON(["operation": "do", "acts": acts]) else { throw SessionError.invalidCommand }
        try await keep(try await settled(owner, custody: custody, ownerID: ownerID) {
            try await byLaw(change, homes: homes, owner: owner, custody: custody, ownerID: ownerID)
        }, on: owner)
    }
    /// Makes one `change` on the unlocked owner engine and returns its stores with what it leaves owed, to be written
    /// together: a new vault for every surviving slot where it removed a key, new epochs, and the keys of whoever may now
    /// read. A key that can't be asked here, or a prompt that is dismissed, refuses all of it.
    private func settled(_ owner: ColophonEngine, custody: KeyCustody, ownerID: String,
                         _ change: () async throws -> Written) async throws -> [Store] {
        func retiring() async throws -> Bool {
            try await owner.run { try $0.notices(shownSeq: 0, shownTransitions: [], localKeys: []).vaultRetiring }
        }
        // What a member is owed that this device can't give.
        func beyond() async throws -> Set<[String]> {
            Set(try await owner.run { try $0.owedShares() }.filter { !$0.provisional && !$0.held }.map { [$0.member, $0.namespace, String($0.epoch)] })
        }
        let retired = try await retiring(), beyondBefore = try await beyond()
        let keysBefore = Set(try await owner.run { try $0.controllers() }.map(\.id))
        var stores = try await change().stores
        if try await retiring() {
            let slots = try await owner.run { try $0.slots() }
            if !slots.isEmpty, try await Self.slotPasskeys(owner).allSatisfy({ custody.providers[$0] != nil }) {
                // The default rotation keeps sealed slots only. Preserve every surviving PRF and combined slot.
                let plans = slots.map { SlotPlan(controllers: $0.controllers.map(\.id), label: $0.label) }
                stores += try await self.change(on: owner, custody: custody) { engine in
                    try withEntropy(64) { try engine.beginRotateVault(signer: ownerID, hasPlans: true, plans: plans, entropy: $0) }
                }.stores
            } else if !retired {
                throw SessionError.invalidCommand("Use a device that can confirm the library’s other passkeys to remove this key.")
            }
        }
        // A device key that may now change the library opens it alone from the start. A passkey needs its person for
        // that, and a key that only lets others in opens nothing.
        for key in try await owner.run({ try $0.controllers() })
        where !keysBefore.contains(key.id) && !key.hasSlot && key.form == .raw && key.roles.contains(.control) {
            guard try await !retiring(), let signer = try await slotSigner(key.id, owner: owner, custody: custody, ownerID: ownerID) else { continue }
            stores += try await self.change(on: owner, custody: custody) { engine in
                try withEntropy(32) { try engine.beginAddSlot(signer: signer, plan: SlotPlan(controllers: [key.id], label: key.label), entropy: $0) }
            }.stores
        }
        // What the library refuses for now, the first clean sync that can makes (`keepUp`): the change is kept.
        try await upkeepForNow(owner, custody: custody, ownerID: ownerID) { stores += $0.stores }
        // Only a key that can also hand out what a change gives makes it.
        if try await !beyond().isSubset(of: beyondBefore) {
            throw SessionError.invalidCommand("This device can’t open everything the change gives. Finish it on a device that can.")
        }
        return stores
    }
    /// Who signs a slot of `key`'s own: this owner key, unless that asks a person or is not enough and `key` is here itself.
    private func slotSigner(_ key: String, owner: ColophonEngine, custody: KeyCustody, ownerID: String) async throws -> String? {
        let single = try await owner.run { try $0.policy().addThreshold == 1 }
        if custody.providers[key] != nil, !single || ownerController.form != .raw { return key }
        return single ? ownerID : nil
    }
    /// The passkeys a new vault would ask for, once the keys `without` are gone: a slot they are part of goes too.
    private static func slotPasskeys(_ engine: ColophonEngine, without: [String] = []) async throws -> [String] {
        let passkeys = Set(try await engine.run { try $0.controllers() }.filter { $0.form == .webauthn }.map(\.id))
        return try await engine.run { try $0.slots() }.map { $0.controllers.map(\.id) }
            .filter { Set($0).isDisjoint(with: without) }.flatMap { $0 }.filter(passkeys.contains)
    }
    /// The epochs and shares the library owes: a new epoch where someone who may no longer read holds the latest, and
    /// the epochs a reader has not been given. `then` keeps each as soon as it is made, so a later failure loses none.
    private func upkeep(_ owner: ColophonEngine, custody: KeyCustody, ownerID: String, then: (Written) async throws -> Void) async throws {
        while let written = try await changeIfAny(on: owner, custody: custody, { engine in
            try withEntropy(32) { try engine.beginUpkeep(signers: [ownerID], entropy: $0) }
        }) { try await then(written) }
    }
    /// `upkeep` that ends early where the library refuses a key for now, as past the day's limit. Nobody asked for it, so it
    /// also ends where it would leave a device or a home behind: what is owed stays owed.
    private func upkeepForNow(_ owner: ColophonEngine, custody: KeyCustody, ownerID: String, then: (Written) async throws -> Void) async throws {
        do {
            try await LeavingBehindWord.withheld { try await upkeep(owner, custody: custody, ownerID: ownerID, then: then) }
        } catch ColophonError.malformed(_, let detail), ColophonError.refused(_, _, let detail) {
            NSLog("[colophon] some of the library's new keys wait for a later sync: %@", detail)
        } catch let error where Self.leavesOut(error) {
            Self.leftOut("upkeep", error)
        }
    }
    /// After a clean sync: makes the epochs and shares the library still owes, where this device's owner key asks nobody
    /// and it is its turn (`upkeepFallsTo`), so two never record the same thing at once. Whether
    /// anything was made, which the next exchange publishes.
    func keepUp() async throws -> Bool {
        try await gated {
            guard let engine, !locked, !combining, !writesHeld, let ownerID = try await silentOwner(engine) else { return false }
            // The device's own engine says whether anything is due, so the owner's is opened only then.
            let begun: AccountAction?
            do {
                begun = try await engine.run { account in
                    try withEntropy(32) { try account.beginUpkeep(signers: [ownerID], entropy: $0) }
                }
            } catch ColophonError.malformed, ColophonError.refused { return false }
            guard let owed = begun, try await engine.run({ try $0.upkeepFallsTo(key: ownerID) }),
                  try await !heldOff(engine).contains(where: { $0.what == "upkeep" }) else { return false }
            // Nor is it opened on every sync for what has to wait until a device or a home is updated.
            do { try await LeavingBehindWord.withheld { try await checkReaders(of: owed, on: engine) } }
            catch let error where Self.leavesOut(error) { return false }
            var made = false
            do {
                try await withOwner { owner, custody, id in
                    try await upkeepForNow(owner, custody: custody, ownerID: id) {
                        try await keep($0, on: owner, automatic: true)
                        made = true
                    }
                }
            } catch SessionError.changeRefused(let code) { try await holdOff("upkeep", on: engine, code: code) }
            return made
        }
    }
    /// This device's owner key, if it opens the library alone and asks nobody.
    private func silentOwner(_ engine: ColophonEngine) async throws -> String? {
        guard ownerController.form == .raw, let ownerID = try? await KeyCustody.keyID(of: ownerController),
              try await engine.run({ try $0.slots() }).contains(where: { $0.controllers.map(\.id) == [ownerID] }) else { return nil }
        return ownerID
    }
    // MARK: Changes some devices couldn't follow

    /// Every change of the library's rules, keys and collections finishes here, and so does an answer to suggestions. When devices that read the library now
    /// couldn't read it afterwards, it stops before the change is made and says who (`SessionError.leavesBehind`), unless
    /// the person already agreed to leave exactly those (`LeavingBehindWord`).
    private func change(on target: ColophonEngine, custody: KeyCustody,
                        _ begin: @Sendable (AccountEngine) throws -> AccountAction) async throws -> Written {
        try await finish(try await target.run(begin), on: target, custody: custody)
    }
    /// The same for a change there may be none of.
    private func changeIfAny(on target: ColophonEngine, custody: KeyCustody,
                             _ begin: @Sendable (AccountEngine) throws -> AccountAction?) async throws -> Written? {
        guard let action = try await target.run(begin) else { return nil }
        return try await finish(action, on: target, custody: custody)
    }
    private func finish(_ action: AccountAction, on target: ColophonEngine, custody: KeyCustody) async throws -> Written {
        try await checkReaders(of: action, on: target)
        do {
            let written = try await target.execute(custody: custody) { _ in action }
            if target !== engine { try await recordAtHome(target, after: written.stores) }
            return written
        }
        catch ColophonError.unavailable(_, let detail) where detail.hasPrefix("leavesBehind:") {
            // Known only once a passkey answered, and too late to ask: the action is spent.
            throw SessionError.leavesBehind([])
        } catch let error as ColophonError {
            guard case .unavailable(_, let detail) = error, detail.hasPrefix("homeNeedsUpdate:") else { throw error }
            throw SessionError.homeNeedsUpdate(try await homeBehind(action, on: target) ?? "")
        }
    }
    /// Stops `action` before anything is signed when a home can't read it, which nobody's word changes, or when devices
    /// can't that the person didn't agree to leave. A change that only takes access away is stopped by a home alone, until
    /// the person agrees to go ahead without it.
    private func checkReaders(of action: AccountAction, on target: ColophonEngine) async throws {
        if let home = try await homeBehind(action, on: target) { throw SessionError.homeNeedsUpdate(home) }
        // The engine asks for nobody's word on almost every change.
        var who = try await leftBehind(by: action, on: target)
        if try await Self.leftBehind(by: action, judge: target).isEmpty {
            // Except for a home it hasn't asked, which a change that only takes access away names here.
            let homes = try await homesKept(on: target)
            who = who.filter { $0.isHome && homes.contains($0.id) }
            guard !who.isEmpty else { return }
        }
        guard Set(who.map(\.id)).isSubset(of: LeavingBehindWord.agreed) else { throw SessionError.leavesBehind(who) }
        // Either the person agreed, or `target` counted only this app's own keys and those it had no word about.
        try action.leaveBehind()
    }
    /// The first home that can't read `action`. An owner engine has asked no home, so the session's own engine is asked too; a
    /// home the change on `target` already let go doesn't count.
    private func homeBehind(_ action: AccountAction, on target: ColophonEngine) async throws -> String? {
        let heard = try await target.run { try $0.homesBehind(action: action) }
        guard let engine, engine !== target else { return heard.first?.label }
        let own = try await engine.run { try $0.homesBehind(action: action) }
        guard !own.isEmpty || !heard.isEmpty else { return nil }
        return Self.homeBehind(own: own, heard: heard, kept: try await homesKept(on: target))
    }
    /// The one to name of the homes the session's own engine says are behind (`own`) and those the engine that makes the
    /// change `heard` of itself. Of the first, only one it still has (`kept`, by ID) counts, whichever comes first.
    nonisolated static func homeBehind(own: [Home], heard: [Home], kept: Set<String>) -> String? {
        (own.first { kept.contains($0.id) } ?? heard.first)?.label
    }
    /// The IDs of the homes `target` still has: two may have the same name.
    private func homesKept(on target: ColophonEngine) async throws -> Set<String> {
        Set(try await target.run { try $0.homes() }.filter { $0.status == .home }.map(\.id))
    }
    /// Who `action` leaves behind, by what the homes told this device. An owner engine is opened for one change and has
    /// asked no home, so it would name every device; the session's own engine holds what they noted.
    private func leftBehind(by action: AccountAction, on target: ColophonEngine) async throws -> [LibraryLeftBehind] {
        let rows = try await Self.leftBehind(by: action, judge: engine ?? target)
        // This app under this device's other key is this app too.
        let own = Set(await localKeyIDs()), app = appName
        return rows.filter { !(own.contains($0.id) && $0.app == app) }.map(\.shown)
    }
    private static func leftBehind(by action: AccountAction, judge: ColophonEngine) async throws -> [LeftBehindRow] {
        try LeftBehindRow.list(try await judge.run { try $0.leftBehindJson(action: action) })
    }
    /// Whether `error` only says that a change waits until a device or a home is updated. What nobody asked for just now is
    /// then left out and looked at again later; it is no fault of the library or the sync.
    static func leavesOut(_ error: any Error) -> Bool {
        switch error {
        case SessionError.leavesBehind, SessionError.homeNeedsUpdate: true
        default: false
        }
    }
    private static func leftOut(_ what: String, _ why: any Error) {
        if case SessionError.leavesBehind(let who) = why {
            storageLog.notice("left out: \(what, privacy: .public) (\(who.count, privacy: .public) couldn't follow the library after it)")
        } else {
            storageLog.notice("left out: \(what, privacy: .public) (a home needs an update first)")
        }
    }

    /// The app this worker runs in, as the homes and the people who read their list know it.
    private var appName: String { configuration.appName ?? SessionConfiguration.bundleAppName }
    /// Tells `engine` which app and version it runs in, before it talks to a home.
    private func named(_ engine: ColophonEngine) async throws {
        let app = appName, version = SessionConfiguration.bundleAppVersion
        // When the note of them can't be read or lacks one, the engine keeps here what anyone who is out left unsent.
        let earlier = configuration.knowsEarlierMembers ? configuration.earlierMembers : nil
        try await engine.run {
            try $0.setApp(app: app, version: version)
            if let earlier { try $0.keepUnsentOf(earlier: earlier) }
        }
    }

    private nonisolated static func waitingChanges(_ engine: AccountEngine) throws -> [WaitingChange] {
        try WaitingChange.list(try engine.lawWaitingJson())
    }
    /// The waiting change `owner` signed that lets `member` in by a request that says the same as `request` and does nothing
    /// else, as this device holds it: also before it is let in, when `notices` says nothing yet.
    func waitingAdmission(of member: String, by owner: String, request: Data) async throws -> WaitingChange? {
        try await gated {
            _ = try await reconcile()
            let all = try await engine?.run { try Self.waitingChanges($0) } ?? []
            return all.filter { $0.by == owner && $0.ownRequest(of: member, like: request) != nil }.min { $0.dueMs < $1.dueMs }
        }
    }
    /// Whether any change that waits, whoever signed it, lets `member` in.
    func isAdmissionWaiting(of member: String) async throws -> Bool {
        try await gated {
            _ = try await reconcile()
            let all = try await engine?.run { try Self.waitingChanges($0) } ?? []
            return all.contains { change in change.admits.contains { $0.id == member } }
        }
    }
    /// Whether the library let this device in and nobody handed it its keys yet.
    func isOwedKeys() async throws -> Bool {
        let me = try await KeyCustody.keyID(of: configuration.keys)
        return try await gated {
            _ = try await reconcile()
            return try await engine?.run { try $0.owedShares().contains { $0.member == me && !$0.provisional } } ?? false
        }
    }
    /// Puts a waiting change of law in force once its delay has passed (`notices.waiting`), with what it leaves owed.
    /// `keeping` are the library's other passkeys and security keys, asked for to rebuild their slots when it removes a key.
    /// It takes in what every home holds first, whatever the change looks like from here: it may take back what someone let
    /// in meanwhile, or whose access changes by itself, wrote. Then it is refused. `asSigned` leaves that out instead, and
    /// is the way when a home is gone for good.
    func enactChange(_ id: String, keeping keys: [any AsyncKeyProvider] = [], asSigned: Bool = false, automatic: Bool = false) async throws -> SessionSnapshot {
        let retained = try await KeyCustody(keys)
        let review = try await gated { () -> FinalSync? in
            guard !combining, !locked else { throw SessionError.notReady }
            _ = try await reconcile()
            let device = try await requireOpenEngine()
            guard !asSigned else { return nil }
            let homes = try await device.run { try $0.exchangeHomes() }
            // The owner's key acts here: this app's own access may have ended, and this may be what renews it.
            return homes.isEmpty ? nil : try await finalReview(device, homes: homes, memberReady: false)
        }
        guard let review else {
            return try await gated {
                guard !combining, !locked else { throw SessionError.notReady }
                try await withOwner { owner, custody, ownerID in
                    try await enact(id, owner: owner, custody: custody.keeping(retained), ownerID: ownerID, asSigned: asSigned, automatic: automatic)
                }
                return try await reconcile()
            }
        }
        return try await withClosingLibrary { try await self.finishEnact(id, review: review, keeping: retained, automatic: automatic) }
    }
    private func finishEnact(_ id: String, review: FinalSync, keeping retained: KeyCustody, automatic: Bool) async throws -> SessionSnapshot {
        try await withFinalSync(review) { owner, custody, ownerID, inputs in
            try await enact(id, owner: owner, custody: custody.keeping(retained), ownerID: ownerID, automatic: automatic, inputs: inputs)
        } then: { signer, signed in
            do { return try await reconciled(signer.engine, at: signed) }
            catch { throw SessionError.publicationUncertain }
        }
    }
    private func enact(_ id: String, owner: ColophonEngine, custody: KeyCustody, ownerID: String, asSigned: Bool = false, automatic: Bool = false,
                       inputs: Set<MediumEntry>? = nil) async throws {
        let stores = try await settled(owner, custody: custody, ownerID: ownerID) {
            try await change(on: owner, custody: custody) { try Self.beginEnact($0, id, asSigned: asSigned) }
        }
        if let inputs { try checkInputs(inputs) }
        try await keep(stores, on: owner, automatic: automatic)
    }
    /// Starts putting `id` in force. A refusal that taking it as signed would not meet is about what it would take back.
    private nonisolated static func beginEnact(_ engine: AccountEngine, _ id: String, asSigned: Bool) throws -> AccountAction {
        if !asSigned {
            do { return try engine.beginLawEnact(proposal: id, entropy: Data()) } catch AccountError.Malformed {}
        }
        let action = try refusable { try engine.beginLawEnactAsSigned(proposal: id, entropy: Data()) }
        guard asSigned else { throw SessionError.wouldTakeBack }
        return action
    }
    /// Asks the core for something it refuses while nothing is signed yet: `Malformed` is then what the caller asked for,
    /// not a fault of the library, so the session stays as it was.
    private nonisolated static func refusable<T>(_ ask: () throws -> T) throws -> T {
        do { return try ask() } catch AccountError.Malformed(_, let detail) { throw SessionError.invalidCommand(detail) }
    }
    /// The owner key this session signs with, for a screen that says what a change does to it.
    func signingKeyID() async -> String? { try? await KeyCustody.keyID(of: ownerController) }
    /// Calls off all that waits, in one entry that names no change: the core can't call off one alone. With `only`, the
    /// changes the person read, it refuses when they are shown another by now, and returns those of `only` that no longer
    /// waited. This app's own bring-in permission is stopped with the rest, unnamed: they aren't shown it as a change.
    /// `stopped`: all that the entry calls off.
    func cancelChanges(only: [String]?) async throws -> (snapshot: SessionSnapshot, gone: [String], stopped: Set<String>) {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            let (gone, stopped) = try await withOwner { owner, custody, ownerID -> ([String], Set<String>) in
                var gone: [String] = []
                if let only {
                    let waiting = Set(try await waitingNow(owner).shown.map(\.id))
                    guard !waiting.isEmpty, waiting.isSubset(of: only) else { throw SessionError.waitingChanged }
                    gone = only.filter { !waiting.contains($0) }
                }
                let all = Set(try await owner.run { try Self.waitingChanges($0) }.map(\.id))
                if all.isEmpty { return (gone, all) }
                try await keep(try await byLaw(#"{"operation":"cancel"}"#, owner: owner, custody: custody, ownerID: ownerID), on: owner)
                return (gone, all)
            }
            return (try await reconcile(), gone, stopped)
        }
    }
    /// Tests only: one change of law that no screen makes. `edit` gets what `lawShowJson` says and this key's ID, and gives the change.
    func changeLawForTests(_ edit: @Sendable (Data, String) throws -> Data) async throws {
        _ = try await gated {
            try await withOwner { owner, custody, ownerID in
                let change = try edit(Data(try await owner.run { try $0.lawShowJson() }.utf8), ownerID)
                try await keep(try await byLaw(String(decoding: change, as: UTF8.self), owner: owner, custody: custody, ownerID: ownerID), on: owner)
            }
            return try await reconcile()
        }
    }
    /// The IDs of all that waits, and whether every home this app exchanges with is known to hold the library's changes up
    /// to the last one here. When the library names homes and this app reaches none, nothing is known.
    func afterSync() async throws -> (waiting: Set<String>, homesHoldAll: Bool) {
        try await gated {
            guard let engine else { throw SessionError.notReady }
            let (waiting, head, homes, known) = try await engine.run {
                (try Self.waitingChanges($0), try $0.headSeq(), try $0.exchangeHomes(), try $0.homesHold())
            }
            let reached = homes.filter { transport(for: $0) != nil }
            let holdAll = (homes.isEmpty || !reached.isEmpty) && reached.allSatisfy { home in known.contains { $0.home == home.id && $0.seq >= head } }
            return (Set(waiting.map(\.id)), holdAll)
        }
    }
    /// The next change this device's owner key signed whose delay has passed. One device does it, so two never race to
    /// record the same change. One that would ask a person for a passkey waits for `enactChange`.
    private func nextOwnDue(besides tried: Set<String>) async throws -> String? {
        guard let engine, !locked, !combining, !writesHeld, let ownerID = try await silentOwner(engine) else { return nil }
        let due = try await due(engine, ownerID: ownerID, holds: { _ in false })
            .filter { !tried.contains($0.id) && (leftOutUntil[$0.id] ?? 0) <= nowMs }
        guard !due.isEmpty else { return nil }
        let held = try await heldNow(engine)
        let off = try await heldOff(engine).map(\.what)
        return due.first { !off.contains($0.id) && notHere[$0.id] != held }?.id
    }
    /// What a refusal to put a change in force was judged by: the library's head, how much this device holds, and which
    /// changes take something from someone, which can end by the clock alone.
    private func heldNow(_ engine: ColophonEngine) async throws -> String {
        let taking = try await engine.run { try Self.waitingChanges($0) }.filter(\.endsWriting).map(\.id)
        return "\(try await engine.run { try $0.headDigest() }) \(try storage().listing().count) \(taking.joined(separator: ","))"
    }
    /// The due changes this key could not put in force, and `heldNow` when it tried.
    private var notHere: [String: String] = [:]
    /// The due changes that would leave a device or a home behind, and when each is looked at again (milliseconds): it
    /// takes effect by itself once those are updated, or when a person says so (`enactChange`).
    private var leftOutUntil: [String: Int64] = [:]
    private static func staysWaiting(_ error: any Error) -> Bool {
        if case SessionError.invalidCommand = error { return true }
        // The engine's errors arrive wrapped (`ColophonEngine.run`).
        return error is ColophonError
    }
    /// The changes `ownerID` signed whose delay is over, that ask for no passkey but those `holds` names.
    private func due(_ engine: ColophonEngine, ownerID: String, holds: (String) -> Bool) async throws -> [WaitingChange] {
        var due: [WaitingChange] = []
        for change in try await engine.run({ try Self.waitingChanges($0) })
        where change.recorded && change.dueMs <= nowMs && change.by == ownerID && !change.dropsKeys.contains(ownerID) {
            if !change.dropsKeys.isEmpty, try await !Self.slotPasskeys(engine, without: change.dropsKeys).allSatisfy(holds) { continue }
            due.append(change)
        }
        return due
    }
    /// One named act of the library's law (`device.add`, `app.add`, `agent.add`, `home.main` …) with its arguments, as
    /// the JSON the core takes for a preview (`{"act", "args"}`) or a change (`{"operation": "do", "act", "args"}`).
    private static func actJSON(_ act: String, arguments: Data, change: Bool, approved: [[String: String]] = []) throws -> String {
        let args = try JSONSerialization.jsonObject(with: arguments)
        var object: [String: Any] = ["act": act, "args": args]
        if change { object["operation"] = "do" }
        if !approved.isEmpty { object["approvedFinalSync"] = approved }
        return String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
    }
    /// The delay and the permissions that need a final sync.
    private struct ActPlan: Decodable, Sendable {
        let held: Bool
        let endsMembership: Bool
        let endsWriting: [[String: String]]

        func requireImmediateRemoval() throws {
            if held { throw SessionError.needsProposal }
        }
    }
    /// This key's own entry for one app (the account `app.add` founds with `nonce`) and its scope by namespace, or nil
    /// while the law has none. `widen` is the scope it should hold from now on, when the key was given more since.
    func lawApp(nonce: String) async throws -> (account: String, scope: [String: String], widen: [String: String]?)? {
        guard let engine else { throw SessionError.notReady }
        struct Entry: Decodable { let account: String; let scope: [String: String]; let widen: [String: String]? }
        guard let json = try await engine.run({ try $0.lawAppJson(nonce: nonce) }) else { return nil }
        let entry = try JSONDecoder().decode(Entry.self, from: Data(json.utf8))
        return (entry.account, entry.scope, entry.widen)
    }
    /// What a named act would newly allow and refuse for every key, what doing it needs, and its warnings, in the words
    /// the core gives. `endsWriting` lists each affected member, namespace and level.
    func previewAct(_ act: String, arguments: Data) async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        let draft = try Self.actJSON(act, arguments: arguments, change: false)
        return Data(try await engine.run { engine in try Self.refusable { try engine.lawPreviewJson(draftJson: draft) } }.utf8)
    }
    /// How long the law in force makes a change wait between its proposal and its effect (`amendDelay`), in seconds.
    /// Zero when changes take effect at once.
    func lawDelay() async throws -> TimeInterval {
        guard let engine else { throw SessionError.notReady }
        return try await lawDelay(engine)
    }
    private func lawDelay(_ engine: ColophonEngine) async throws -> TimeInterval {
        struct Shown: Decodable {
            struct Law: Decodable { let amendDelay: Double? }
            let law: Law?
        }
        let shown = try JSONDecoder().decode(Shown.self, from: Data(try await engine.run { try $0.lawShowJson() }.utf8))
        return shown.law?.amendDelay ?? 0
    }

    private nonisolated static func renewalReview(_ engine: AccountEngine, member: String) throws -> LibraryRenewal {
        guard let json = try engine.renewalScopeJson(member: member) else { throw SessionError.staleRevision }
        return try JSONDecoder().decode(LibraryRenewal.self, from: Data(json.utf8))
    }

    func renewalReview(member: String) async throws -> LibraryRenewal {
        try await gated {
            guard !combining, !locked else { throw SessionError.notReady }
            _ = try await reconcile()
            guard let engine else { throw SessionError.notReady }
            return try await engine.run { try Self.renewalReview($0, member: member) }
        }
    }

    /// Gives a member already in a new end for its access (`member.access`), signed by the owner key: an end that passed starts
    /// its access again until `expiresMs`.
    func renew(member: String, expiresMs: Int64, reviewed: LibraryRenewal?, extendingActive: Bool) async throws -> SessionSnapshot {
        try await gated {
            guard !combining, !locked else { throw SessionError.notReady }
            if engine == nil { _ = try await reconcile() }
            let checkedAt = nowMs
            try await withOwner { owner, custody, ownerID in
                try await owner.run { engine in
                    guard let row = try engine.members().first(where: { $0.id == member && $0.revokedAt == nil && !$0.provisional }),
                          let previous = row.expiresMs, previous < expiresMs, expiresMs > checkedAt
                    else { throw SessionError.staleRevision }
                    if let reviewed {
                        if let limit = reviewed.limit, limit <= previous {
                            throw SessionError.invalidCommand("The library’s own limit ends this access. Change that limit to give it more time.")
                        }
                        guard (previous >= checkedAt) == extendingActive, reviewed == (try Self.renewalReview(engine, member: member)),
                              reviewed.limit.map({ expiresMs <= $0 }) ?? true else { throw SessionError.staleRevision }
                    } else if previous < checkedAt {
                        throw SessionError.staleRevision
                    }
                }
                let arguments = try JSONSerialization.data(withJSONObject: ["member": member, "expires": try accountFormatDate(ms: expiresMs)])
                try await runAct("member.access", arguments: arguments, owner: owner, custody: custody, ownerID: ownerID)
            }
            return try await reconcile()
        }
    }

    private func actPlan(_ act: String, arguments: Data, on owner: ColophonEngine, requireImmediate: Bool) async throws -> ActPlan {
        let draft = try Self.actJSON(act, arguments: arguments, change: false)
        let preview = try await owner.run { engine in try Self.refusable { try engine.lawPreviewJson(draftJson: draft) } }
        let plan = try JSONDecoder().decode(ActPlan.self, from: Data(preview.utf8))
        if requireImmediate { try plan.requireImmediateRemoval() }
        return plan
    }

    /// The key-management screen promises a completed removal. Leave a delayed proposal to the explicit law workflow.
    /// The library refuses to plan the last owner's removal, so only the wait is asked about until another key is in.
    func checkKeyReplacement(_ id: String) async throws {
        try await gated {
            guard let engine else { throw SessionError.notReady }
            guard try await engine.run({ try $0.controllers() }).contains(where: { $0.id != id && $0.roles.contains(.control) }) else {
                guard try await lawDelay(engine) == 0 else { throw SessionError.needsProposal }
                return
            }
            let args = try JSONSerialization.data(withJSONObject: ["key": id])
            _ = try await actPlan("key.remove", arguments: args, on: engine, requireImmediate: true)
        }
    }
    /// A new key as a change of law takes it: its descriptor with its own signature for this library, which proves
    /// it is held. `custody` holds the new key. With `possessionPRF`, a passkey answers once for this proof and for
    /// opening its slot.
    static func provenKey(_ spec: ControllerSpec, account: String, custody: KeyCustody) async throws -> Data {
        let descriptor = try accountControllerJson(controller: spec)
        let statement = try accountNewKeyStatement(account: account, controllerJson: descriptor)
        let proof = try await vote(statement, by: try KeyCustody.keyID(of: spec), custody: custody, possession: true)
        return Data(try accountProvenKeyJson(account: account, controllerJson: descriptor, signature: proof).utf8)
    }
    /// The act that adds `spec`, with the key's own proof: an owner (`control`), or a key that lets others in (`approve`).
    private func keyAct(_ spec: ControllerSpec, custody: KeyCustody) async throws -> [String: Any] {
        guard let account = accountID else { throw SessionError.notReady }
        let owns = spec.roles.contains(.control)
        guard owns || spec.roles.contains(.approve) else { throw SessionError.invalidCommand }
        let key = try JSONSerialization.jsonObject(with: try await Self.provenKey(spec, account: account, custody: custody))
        if owns, spec.key.form == .webauthn { return ["act": "passkey.add", "args": ["key": key]] }
        return ["act": "device.add", "args": ["key": key, "standing": owns ? "owner" : "approve"]]
    }
    /// The owner engine is temporary. Publish one batch only after every signature and slot succeeds.
    private func runAct(_ act: String, arguments: Data, owner: ColophonEngine, custody: KeyCustody, ownerID: String,
                        requireImmediate: Bool = false,
                        finalSync: (scopes: [[String: String]], inputs: Set<MediumEntry>)? = nil) async throws {
        let approved = finalSync?.scopes ?? []
        let plan = try await actPlan(act, arguments: arguments, on: owner, requireImmediate: requireImmediate)
        if finalSync == nil && !plan.endsWriting.isEmpty {
            throw SessionError.invalidCommand("Ask the owner to approve a final sync before reducing access.")
        }
        // The owner may see a newer law than the device that previewed this act.
        if finalSync == nil, plan.endsMembership, try await !owner.run({ try $0.exchangeHomes().isEmpty }) {
            throw SessionError.staleRevision
        }
        guard plan.endsWriting == approved else { throw SessionError.staleRevision }
        let change = try Self.actJSON(act, arguments: arguments, change: true, approved: approved)
        func checkInputs() throws {
            if let finalSync { try self.checkInputs(finalSync.inputs) } else { try Task.checkCancellation() }
        }
        try checkInputs()
        let removing = !plan.held && (act == "device.remove" || act == "key.remove")
        if removing, try await owner.run({ try $0.notices(shownSeq: 0, shownTransitions: [], localKeys: []).vaultRetiring }) {
            throw SessionError.invalidCommand
        }
        let stores = plan.held ? try await byLaw(change, owner: owner, custody: custody, ownerID: ownerID).stores
            : try await settled(owner, custody: custody, ownerID: ownerID) {
                try await byLaw(change, owner: owner, custody: custody, ownerID: ownerID)
            }
        try checkInputs()
        try await keep(stores, on: owner)
    }
    private struct FinalSync: Sendable {
        let device: ColophonEngine
        let head: AuthorityHead
        let homes: Set<String>
        let preview: Data
        let scopes: [[String: String]]
    }

    // Only revoke promises immediate removal. A named law act may be a proposal.
    enum ActMode: Sendable { case law, revokeLocally, revokeAndPublish, retireApp }
    struct PendingRetirement: Error { let digest: String }
    func performAct(_ act: String, arguments: Data, mode: ActMode, reviewed: LibraryRenewal? = nil,
                    keeping keys: [any AsyncKeyProvider] = [],
                    confirmFinalSync: (@MainActor @Sendable (Data) async throws -> Bool)? = nil) async throws -> SessionSnapshot {
        let retained = try await KeyCustody(keys)
        let review = try await gated { () -> FinalSync? in
            guard !combining, !locked else { throw SessionError.notReady }
            if engine == nil { _ = try await reconcile() }
            let device = try await requireOpenEngine()
            let preview = try await previewAct(act, arguments: arguments)
            let plan = try JSONDecoder().decode(ActPlan.self, from: preview)
            if mode != .law { try plan.requireImmediateRemoval() }
            guard plan.endsMembership || !plan.endsWriting.isEmpty else { return nil }
            guard reviewed == nil else { throw SessionError.staleRevision }
            let homes = try await device.run { try $0.exchangeHomes() }
            // Removal keeps the departing member's verified heads. On a shared folder the
            // owner already reads the entire medium. A hosted library must catch up first.
            if homes.isEmpty && plan.endsWriting.isEmpty { return nil }
            guard plan.endsWriting.isEmpty || homes.count == 1 else {
                throw SessionError.invalidCommand("Reducing write access requires one home.")
            }
            return try await finalReview(device, homes: homes, preview: preview, scopes: plan.endsWriting)
        }
        guard let review else {
            return try await gated {
                guard !combining, !locked else { throw SessionError.notReady }
                try await withOwner { owner, custody, ownerID in
                    if let reviewed {
                        let current = try await owner.run { try Self.renewalReview($0, member: reviewed.member) }
                        guard current == reviewed else { throw SessionError.staleRevision }
                    }
                    try await runAct(act, arguments: arguments, owner: owner, custody: custody.keeping(retained), ownerID: ownerID,
                                     requireImmediate: mode != .law)
                }
                return try await reconcile()
            }
        }
        if !review.scopes.isEmpty {
            guard let confirmFinalSync else {
                throw SessionError.invalidCommand("Ask the owner to approve a final sync before reducing access.")
            }
            let approved = try await confirmFinalSync(review.preview)
            try Task.checkCancellation()
            guard approved else { throw SessionError.finalSyncDeclined }
        }
        return try await withClosingLibrary {
            try await self.finishAct(act, arguments: arguments, review: review, mode: mode, keeping: retained)
        }
    }

    /// The library as it stands before a change that can end someone's writing. Every home must be reachable from here.
    private func finalReview(_ device: ColophonEngine, homes: [Home], preview: Data = Data(), scopes: [[String: String]] = [],
                             memberReady: Bool = true) async throws -> FinalSync {
        guard phaseIsReady || !memberReady, homes.allSatisfy({ home in
            home.status == .home && transport(for: home)?.isAllowed == true && !waiting(for: home.id)
        }) else { throw SessionError.syncRequired }
        // Skipped reads accumulate for the lifetime of an engine. Only the fresh
        // owner engine can establish completeness for this operation.
        let head = try await verifiedHead(device)
        return FinalSync(device: device, head: head, homes: Set(homes.map(\.id)), preview: preview, scopes: scopes)
    }

    // The owner reads the entire shared medium, including this device's offline writes.
    // Exchange takes the gate for individual steps. Only the final check and signing share a gate.
    // Every home also gets the last live positions `change` keeps: a device that is not an owner can't send another's.
    private func withFinalSync<T: Sendable>(_ review: FinalSync, change: String? = nil,
                                            sign: (ColophonEngine, KeyCustody, String, Set<MediumEntry>) async throws -> Void,
                                            then: (CombineSigningSession, AuthorityHead) async throws -> T) async throws -> T {
        // withClosingLibrary admits one closer. Let existing exchanges finish outside the gate.
        if exchanges > 0 { await withCheckedContinuation { finalExchange = .draining($0) } }
        finalExchange = .opening
        defer { finalExchange = nil }
        try Task.checkCancellation()
        guard engine === review.device, try await verifiedHead(review.device) == review.head else { throw SessionError.staleRevision }
        return try await withOwner(finalSyncDevice: review.device) { owner, custody, ownerID in
            guard try await verifiedHead(owner) == review.head, engine === review.device else { throw SessionError.staleRevision }
            let signer = CombineSigningSession(engine: owner, custody: custody, keyID: ownerID)
            var inputs = try await settleForSigning(signer, homes: review.homes)
            if let change {
                // Signed only once a sync brought nothing new to keep.
                for round in 0... {
                    let last = try await owner.run { try $0.lawLastPositions(changeJson: change, signers: [ownerID]) }
                    if last.isEmpty { break }
                    guard round < HomeLimits.combinePasses else { throw SessionError.syncRequired }
                    try await gated { try await persist(last, on: owner) }
                    inputs = try await settleForSigning(signer, homes: review.homes)
                }
            }
            let signed = try await gated {
                guard engine === review.device, try await verifiedHead(review.device) == review.head,
                      try await verifiedHead(owner, requireComplete: true) == review.head
                else { throw SessionError.staleRevision }
                try await sign(owner, custody, ownerID, inputs)
                do { return try await verifiedHead(owner) }
                catch { throw SessionError.publicationUncertain }
            }
            return try await then(signer, signed)
        }
    }
    private func finishAct(_ act: String, arguments: Data, review: FinalSync, mode: ActMode,
                           keeping retained: KeyCustody) async throws -> SessionSnapshot {
        let change = try Self.actJSON(act, arguments: arguments, change: true, approved: review.scopes)
        return try await withFinalSync(review, change: change) { owner, custody, ownerID, inputs in
            try await runAct(act, arguments: arguments, owner: owner, custody: custody.keeping(retained), ownerID: ownerID,
                             requireImmediate: mode != .law, finalSync: (review.scopes, inputs))
        } then: { signer, signed in
            do {
                if mode != .revokeLocally || !review.scopes.isEmpty {
                    _ = try await settleForSigning(signer, homes: review.homes)
                }
                return try await reconciled(signer.engine, at: signed)
            } catch {
                if mode == .retireApp { throw PendingRetirement(digest: signed.digest) }
                throw SessionError.publicationUncertain
            }
        }
    }
    /// The library once it stands at `signed`, here and on the `owner` engine that signed it.
    private func reconciled(_ owner: ColophonEngine, at signed: AuthorityHead) async throws -> SessionSnapshot {
        try await gated {
            let snapshot = try await reconcile()
            guard let engine, try await verifiedHead(engine) == signed, try await verifiedHead(owner) == signed
            else { throw SessionError.publicationUncertain }
            return snapshot
        }
    }
    /// Nothing arrived since the final sync that a signature was prepared by.
    private func checkInputs(_ inputs: Set<MediumEntry>) throws {
        try Task.checkCancellation()
        if try Self.signingInputs(storage().listing()) != inputs { throw SessionError.staleRevision }
    }
    /// A later home may supply records the first one hasn't seen. Require every home
    /// to finish on the same inputs in one sweep. Never carry a receipt over a retry.
    private func settleForSigning(_ signer: CombineSigningSession, homes: Set<String>) async throws -> Set<MediumEntry> {
        for _ in 0..<HomeLimits.combinePasses {
            let sweep = try await exchange(signingAs: signer)
            // A long list of changes is read in parts.
            guard sweep.clean || sweep.stoppedShort else { break }
            if sweep.clean, sweep.settledHomes == homes, let inputs = sweep.signingInputs { return inputs }
        }
        throw SessionError.syncRequired
    }
    /// Declares the catalog namespaces this library lacks (`namespace.add`) and widens this device's member to write the
    /// catalog namespaces its grant does not cover (`widen`), signed by the owner key this device holds. Only for an owner
    /// key that signs without asking (a device key): a passkey owner is never prompted for this, and nothing is done. Nil
    /// when nothing was needed or possible; otherwise the snapshot after both entries.
    func ensureCatalog(_ catalog: [CatalogNamespace], reviewedMember: String? = nil, for app: String? = nil) async throws -> SessionSnapshot? {
        let started = ContinuousClock.now
        defer { OpenTiming.note("catalog.ensure", since: started) }
        guard ownerController.form == .raw, !catalog.isEmpty else { return nil }
        // Every open asks; almost every open finds nothing to do and costs one local read.
        guard try await gated({ () -> Bool in
            _ = try await reconcile()
            guard let engine else { return false }
            return try await catalogPlan(catalog, on: engine) != nil
        }) else { return nil }
        do {
            guard reviewedMember == nil else { return try await declareCatalog(catalog, reviewedMember: reviewedMember, for: app ?? appName) }
            return try await declareAlone(catalog, for: app ?? appName)
        } catch let error where Self.leavesOut(error) {
            guard reviewedMember == nil else { throw error }
            // Nobody asked for it: the next open tries again.
            Self.leftOut("the catalog", error)
            return nil
        } catch {
            // Another app or device declared it from the same head and the home (or the device's shared copy) took
            // theirs: nothing of ours was saved. Catch up and check again, once; declareCatalog reconciles, which
            // brings in the shared copy.
            NSLog("[colophon] catalog: not taken (%@); checking again", String(reflecting: error))
            if !homeConfigurations.isEmpty { _ = try? await exchange() }
            guard reviewedMember == nil else { throw error }
            do { return try await declareAlone(catalog, for: app ?? appName) }
            catch let error where Self.leavesOut(error) {
                Self.leftOut("the catalog", error)
                return nil
            }
        }
    }
    /// The catalog as the app adds it by itself: a word a person gave another change doesn't count for it.
    private func declareAlone(_ catalog: [CatalogNamespace], for app: String) async throws -> SessionSnapshot? {
        try await LeavingBehindWord.withheld { try await declareCatalog(catalog, reviewedMember: nil, for: app) }
    }

    /// What `declareCatalog` writes: the namespaces to declare, this device's widen, and other devices' decisions widen.
    private struct CatalogPlan: Equatable {
        let member: String
        let missing: [CatalogNamespace]
        let unreachable: [String]
        let withoutDecisions: [String]
    }

    /// Whether `member` asked to write all of `namespace` when it was let in. No for one let in under conditions or with a right
    /// to pass access on (it has no renewal preview): a person set its limits.
    private nonisolated static func askedToWrite(_ namespace: String, member: String, _ engine: AccountEngine) throws -> Bool {
        struct Shown: Decodable { let asked: [LibraryRenewal.Record] }
        guard let json = try engine.renewalScopeJson(member: member) else { return false }
        return try JSONDecoder().decode(Shown.self, from: Data(json.utf8)).asked
            .contains { $0.namespace == namespace && $0.access == .write && $0.kinds == nil }
    }

    /// What `declareCatalog` would write; nil when nothing.
    private func catalogPlan(_ catalog: [CatalogNamespace], on engine: ColophonEngine) async throws -> CatalogPlan? {
        guard let member = memberID else { return nil }
        let declared = try Self.declaredNames(try await engine.run { try $0.namespacesJson() })
        let members = try await engine.run { try $0.members() }
        let current = members.first { $0.id == member && $0.revokedAt == nil && !$0.provisional }
        // Signed terms survive a member.limit. Automatic setup must never lift that ceiling,
        // even if it happens to include every collection declared so far.
        guard let grant = current?.grant, !grant.limited, !grant.import, grant.writeBudget == nil else { return nil }
        let missing = catalog.filter { !declared.contains($0.namespace) }
        let unreachable = catalog.map(\.namespace).filter { !grant.namespaces.contains($0) }
        // Every other device keeps its own decisions here too: one approved before the library declared that namespace
        // had it dropped from its grant, so this key gives it back once the namespace is (or is about to be) declared.
        // Only as asked for, and only to a device that was let in to write, with no conditions on its access and no right to
        // pass it on: nobody reviews this change. One let in for services alone has no records, and gets none.
        // One whose access ended is skipped: it can't be given more until it is renewed.
        let devices = ColophonSession.deviceNamespace
        var withoutDecisions: [String] = []
        if catalog.contains(where: { $0.namespace == devices }) {
            let at = nowMs
            let candidates = members.filter {
                $0.id != member && $0.kind == .device && $0.revokedAt == nil && !$0.provisional
                    && ($0.expiresMs.map { at <= $0 } ?? true)
                    // A write budget spans its grant: widening it would leave replicas reading only part of it.
                    && $0.grant.map { !$0.limited && !$0.import && !$0.namespaces.contains(devices) && $0.writeBudget == nil && !$0.declaredWritable.isEmpty } == true
            }.map(\.id)
            withoutDecisions = try await engine.run { engine in try candidates.filter { try Self.askedToWrite(devices, member: $0, engine) } }
        }
        guard !missing.isEmpty || !unreachable.isEmpty || !withoutDecisions.isEmpty else { return nil }
        return CatalogPlan(member: member, missing: missing, unreachable: unreachable, withoutDecisions: withoutDecisions)
    }

    /// The entries are made in a separate owner engine and held (`Staging`). With no home they go into the device's
    /// shared copy by compare-and-swap before they are saved, so two apps declaring from the same head never leave the
    /// loser holding an entry no one else has. With a home they are saved at once.
    ///
    /// A key that runs apps may do only what their entries say. So where `app` has one, it grows with the key's access in
    /// the same batch: an earlier version of an app takes a key with more than its apps' entries for one that lost its access.
    private func declareCatalog(_ catalog: [CatalogNamespace], reviewedMember: String?, for app: String) async throws -> SessionSnapshot? {
        // One gate for the whole change, as every other owner act here: an act between the plan and the save (the
        // everyday-use app.add at open) would sign the same position.
        try await gated {
            _ = try await reconcile()
            guard let engine, let plan = try await catalogPlan(catalog, on: engine) else { return nil }
            if let reviewedMember {
                guard plan.member == reviewedMember, plan.missing == catalog else { throw SessionError.destinationChanged }
            }
            let (member, missing, unreachable) = (plan.member, plan.missing, plan.unreachable)
            // The setup review names only this device.
            let withoutDecisions = reviewedMember == nil ? plan.withoutDecisions : []
            let devices = ColophonSession.deviceNamespace
            let declarations = try Self.declarationsJSON(missing)
            let records = try Self.writeRecordsJSON(unreachable)
            // An app asks for its sections each time it opens. What the home refused is not signed again each time.
            let asked = "\(declarations) \(records) \(withoutDecisions.joined(separator: " "))"
            // Read here: only the engine of this device's own key knows its entries.
            let entry = unreachable.isEmpty ? nil : try await lawApp(nonce: app.lowercased())
            let what = "sections " + Self.base64url(Data(SHA256.hash(data: Data(asked.utf8))))
            if let held = try await heldOff(engine).first(where: { $0.what == what }) { throw SessionError.changeRefused(held.code) }
            do { try await withOwner { owner, custody, ownerID in
                // A different app can update the shared library between the device read and the owner open.
                guard try await verifiedHead(engine) == verifiedHead(owner),
                      try await catalogPlan(catalog, on: owner) == plan else { throw SessionError.staleRevision }
                staging = Staging(owner: owner, stores: [])
                defer { staging = nil }
                if !missing.isEmpty {
                    let signers = try await signers(owner, ownerID: ownerID, need: .control)
                    let written = try await change(on: owner, custody: custody) { engine in
                        try withEntropy(32) { try engine.beginAddNamespaces(declarationsJson: declarations, signers: signers, entropy: $0) }
                    }
                    try await keep(written, on: owner)
                }
                if !unreachable.isEmpty {
                    // More access for a member already in is a change of law that carries its new terms.
                    let arguments = Data(#"{"member":"\#(member)","records":\#(records)}"#.utf8)
                    try await runAct("member.access", arguments: arguments, owner: owner, custody: custody, ownerID: ownerID)
                    if let entry {
                        // What an owner left out of the entry stays out: this adds only what the key was given since.
                        let scope = (entry.widen ?? entry.scope).merging(unreachable.map { ($0, "write") }) { $1 }
                        do {
                            try await runAct("app.access", arguments: DeviceLibraryFlow.everydayAccessArguments(account: entry.account, scope: scope),
                                             owner: owner, custody: custody, ownerID: ownerID, requireImmediate: true)
                        } catch let error where Self.leavesOut(error) {
                            Self.leftOut("the app's own entry", error)
                        } catch let refused as SessionError where refused == .needsProposal {
                            // The key's access waits too. `keepEverydayUse` sees to the entry once it is in force.
                        } catch SessionError.invalidCommand(let reason) {
                            NSLog("[colophon] the app's own entry is not widened here: %@", reason)
                        }
                    }
                }
                let decisions = try Self.writeRecordsJSON([devices])
                for other in withoutDecisions {
                    // Only a change that takes effect now: a law that holds it for a delay would get a new proposal on
                    // every open. Such a device keeps its decisions for the run until a person widens it.
                    do {
                        let arguments = Data(#"{"member":"\#(other)","records":\#(decisions)}"#.utf8)
                        try await runAct("member.access", arguments: arguments, owner: owner, custody: custody, ownerID: ownerID,
                                         requireImmediate: true)
                    } catch let error where Self.leavesOut(error) {
                        Self.leftOut("another device's records", error)
                    } catch SessionError.invalidCommand(let reason) {
                        NSLog("[colophon] device records: %@ is not widened here: %@", other, reason)
                    }
                }
                let staged = staging?.stores ?? []
                staging = nil
                if try await owner.run({ try $0.exchangeHomes() }).isEmpty {
                    // No home: the device's shared copy is where the apps on it meet. Swap it in first; a sibling that
                    // published since wins, and this one saves nothing.
                    try publishStagedDeviceAuthority(staged)
                }
                // With a home: offered to it, then saved here.
                try await keep(staged, on: owner, automatic: reviewedMember == nil)
            } } catch SessionError.changeRefused(let code) {
                if reviewedMember == nil { try await holdOff(what, on: engine, code: code) }
                throw SessionError.changeRefused(code)
            }
            return try await reconcile()
        }
    }
    /// Operations per collection in this device's copy (`ops/<author>/<collection>/…`), for a person's counts.
    func operationCounts() throws -> [String: Int] {
        var counts: [String: Int] = [:]
        for entry in try storage().listing(prefix: "ops/") {
            let parts = entry.path.split(separator: "/")
            guard parts.count >= 4 else { continue }
            counts[String(parts[2]), default: 0] += 1
        }
        return counts
    }

    /// Whether the folder holds a change that member wrote in the collection, readable or not.
    func holdsRecords(of member: String, in namespace: String) throws -> Bool {
        let medium = try storage()
        return try ["ops", "state"].contains { try !medium.listing(prefix: "\($0)/\(member)/\(namespace)/").isEmpty }
    }

    /// The collections this library declares.
    func declaredNamespaces() async throws -> Set<String> {
        let engine = try await requireOpenEngine()
        return try Self.declaredNames(try await engine.run { try $0.namespacesJson() })
    }
    /// An answer that does not parse is a failed read, never an empty library.
    /// The terms without their `library.devices` record when the library doesn't declare it (as the CLI's approve does,
    /// `drop_undeclared_device_notes`). Never wider than asked: only removes. When that is every record it asked for,
    /// nothing is let in (`notReady`): with its services alone it would never get them back.
    nonisolated static func droppingUndeclaredDeviceRecords(_ terms: String, declared: Set<String>) throws -> String {
        let namespace = ColophonSession.deviceNamespace
        guard !declared.contains(namespace),
              var object = try JSONSerialization.jsonObject(with: Data(terms.utf8)) as? [String: Any],
              let records = object["records"] as? [[String: Any]],
              records.contains(where: { $0["namespace"] as? String == namespace }) else { return terms }
        let kept = records.filter { $0["namespace"] as? String != namespace }
        guard !kept.isEmpty else { throw SessionError.notReady }
        object["records"] = kept
        return String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
    }
    nonisolated static func declaredNames(_ json: String) throws -> Set<String> {
        struct Declaration: Decodable { let namespace: String }
        let names = try JSONDecoder().decode([Declaration].self, from: Data(json.utf8)).map(\.namespace)
        guard !names.contains(where: { $0.isEmpty }) else { throw CocoaError(.coderReadCorrupt) }
        return Set(names)
    }
    nonisolated static func declarationsJSON(_ catalog: [CatalogNamespace]) throws -> String {
        let items: [[String: Any]] = try catalog.map {
            guard let kinds = try JSONSerialization.jsonObject(with: Data($0.kindsJSON.utf8)) as? [Any] else { throw SessionError.invalidCommand }
            return ["namespace": $0.namespace, "kinds": kinds]
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: items, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
    }
    nonisolated static func writeRecordsJSON(_ namespaces: [String]) throws -> String {
        let items = namespaces.map { ["namespace": $0, "access": "write"] }
        return String(decoding: try JSONSerialization.data(withJSONObject: items, options: [.sortedKeys]), as: UTF8.self)
    }
    private nonisolated static func usableOwnerSlots(controllers: [Controller], slots: [SlotInfo]) -> [Set<String>] {
        let active = controllers.filter { !$0.suspended && !$0.provisional }
        let activeIDs = Set(active.map(\.id))
        let owners = Set(active.filter { $0.roles.contains(.control) }.map(\.id))
        return slots.map { Set($0.controllers.map(\.id)) }
            .filter { $0.isSubset(of: activeIDs) && !$0.isDisjoint(with: owners) }
    }

    func removeLibraryKey(_ id: String, replacement: String?, keeping keys: [any AsyncKeyProvider]) async throws -> SessionSnapshot {
        let waiting = try await gated { () -> WaitingChange? in
            if engine == nil { _ = try await reconcile() }
            guard let engine else { throw SessionError.notReady }
            let ownerSlots = try await engine.run {
                Self.usableOwnerSlots(controllers: try $0.controllers(), slots: try $0.slots())
            }
            guard ownerSlots.contains(where: { !$0.contains(id) }) else { throw SessionError.invalidCommand }
            if let replacement, !ownerSlots.contains(Set([replacement])) { throw SessionError.invalidCommand }
            return try await engine.run { try Self.waitingChanges($0) }.first { $0.dropsKeys.contains(id) }
        }
        if let waiting {
            // Once its wait is over this finishes it, with the passkeys whose lock is made again. One that does more is
            // finished by name, with `enactChange`.
            guard waiting.removesKeyOnly, waiting.recorded, waiting.dueMs <= nowMs else { return try await gated { try await reconcile() } }
            return try await enactChange(waiting.id, keeping: keys)
        }
        let arguments = try JSONSerialization.data(withJSONObject: ["key": id])
        return try await performAct("key.remove", arguments: arguments, mode: .revokeLocally, keeping: keys)
    }
    /// The removal follow-up's one action (§17.5): removes every member (keeping what they wrote)
    /// and every key the removed key let in, one change of law each, then records the follow-up as answered. What
    /// the engine lists now is what is removed: an item already gone is not touched again.
    func removeFollowUp(seq: UInt64) async throws -> SessionSnapshot {
        let follow = try await gated { () -> ColophonKit.RemovalFollowUp? in
            if engine == nil { _ = try await reconcile() }
            guard let engine else { throw SessionError.notReady }
            return try await engine.run { try $0.removalFollowUp() }.first { $0.seq == seq }
        }
        for key in (follow?.members ?? []) + (follow?.controllers ?? []) {
            let arguments = try JSONSerialization.data(withJSONObject: ["key": key])
            _ = try await performAct("device.remove", arguments: arguments, mode: .law)
        }
        return try await gated {
            journal.answeredRemovals.insert(seq); try saveJournal()
            return try await reconcile()
        }
    }
    /// The person keeps what a removed key admitted: the follow-up is recorded as answered.
    func keepFollowUp(seq: UInt64) async throws -> SessionSnapshot {
        try await gated {
            try loadJournal()
            journal.answeredRemovals.insert(seq); try saveJournal()
            return try await reconcile()
        }
    }
    /// One call: sign a veto of the pending transition with the keys this device holds, store it, and let the
    /// next exchange submit it to every home (§17.5).
    func veto(_ transition: String) async throws -> (String, SessionSnapshot) {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            let digest = try await withOwner { owner, custody, ownerID in
                let signers = try await signers(owner, ownerID: ownerID, need: .veto)
                let written = try await change(on: owner, custody: custody) { try $0.beginVeto(transition: transition, signers: signers, entropy: Data()) }
                try await keep(written, on: owner)
                guard let digest = Self.objectDigest(in: written.stores, prefix: "vetoes/") else {
                    throw SessionError.invalidCommand("The signed veto has no object ID.")
                }
                return digest
            }
            return (digest, try await reconcile())
        }
    }
    /// Adds one of the library's own keys (a second device, a passkey, a security key): the new key proves it is held,
    /// then the owner key signs the change of law.
    func addController(_ spec: ControllerSpec, possession key: any AsyncKeyProvider) async throws -> SessionSnapshot {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            try await withOwner { owner, ownerCustody, ownerID in
                // The new key is held for this call only.
                let custody = KeyCustody(providers: ownerCustody.providers.merging([try KeyCustody.keyID(of: spec): key]) { _, new in new })
                try await doActs([try await keyAct(spec, custody: custody)], owner: owner, custody: custody, ownerID: ownerID)
            }
            return try await reconcile()
        }
    }
    /// The existing device's half of seed transfer: seals the vault seed to the device that confirmed `pairing`.
    func transferSeed(pairing: AccountPairing) async throws -> SealedSeed {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            return try await withOwner { owner, _, _ in
                return try await owner.run { engine in try withEntropy(32) { try engine.transferSeed(pairing: pairing, entropy: $0) } }
            }
        }
    }
    /// The new device's half: takes the seed, builds this controller's own slot so it unlocks alone from now on.
    func acceptSeedTransfer(key: PairingTransferKey, pairing: AccountPairing, sealed: SealedSeed, label: String) async throws -> SessionSnapshot {
        try await gated {
            guard let account = accountID ?? journal.account ?? (try? discoverAccount(try storage().listing())) else { throw SessionError.notReady }
            accountID = account
            let custody = try await ownerCustody()
            let ownerID = try await KeyCustody.keyID(of: configuration.ownerController)
            let secret = try configuration.deviceSecrets.key(for: account)
            let owner = try await ColophonEngine.open(label: "org.luff.colophon.owner", source: MediumSource(try storage()),
                listing: listed(try storage().listing()), identity: AccountIdentity(kind: .controller, id: ownerID), account: account,
                namespaces: [], saved: nil, deviceKey: secret, nowMs: nowMs)
            do {
                try await named(owner)
                _ = try await owner.run { try $0.acceptSeedTransfer(key: key, pairing: pairing, sealed: sealed) }
                _ = try await owner.run { try $0.load() }
                // The device that let this key in has usually given it its slot already.
                if try await !owner.run({ try $0.slots() }).contains(where: { $0.controllers.map(\.id) == [ownerID] }) {
                    let written = try await change(on: owner, custody: custody) {
                        engine in try withEntropy(32) { try engine.beginAddSlot(signer: ownerID, plan: SlotPlan(controllers: [ownerID], label: label), entropy: $0) }
                    }
                    try await keep(written, on: owner)
                }
                await owner.lock()
            } catch { await owner.lock(); throw error }
            return try await reconcile()
        }
    }

    // MARK: Appointing homes later

    /// The steps of `appointHomes`, for the tests that stop a call between two of them (a crash).
    enum AppointStep: Sendable { case signed, slotted }
    /// The changes signed before libraries had a law that the library still lists. No version writes one any more, so tests
    /// put theirs beside them.
    private func earlierChanges(_ engine: ColophonEngine) async throws -> [Pending] {
        try await engine.run { try $0.pending() } + earlierChangesForTests
    }
    private var earlierChangesForTests: [Pending] = []
    func setEarlierChangesForTests(_ changes: [Pending]) { earlierChangesForTests = changes }

    /// Tests only: `appointHomes` throws right after this step, as if the process died there.
    private var appointStopForTests: AppointStep?
    func setAppointStopForTests(_ step: AppointStep?) { appointStopForTests = step }
    struct AppointStopped: Error {}
    private func reached(_ step: AppointStep) throws { if appointStopForTests == step { throw AppointStopped() } }

    private nonisolated func covers(_ endpoints: [String], _ configured: HomeConfiguration) -> Bool {
        endpoints.contains { Self.place($0) == Self.place(configured.endpoint.absoluteString) }
    }
    /// The due changes that let in these homes or this key. A key already here, or waiting, with another label or standing
    /// is refused.
    private func dueToAppoint(_ homes: [HomeConfiguration], adding spec: ControllerSpec?, id addedID: String?) async throws -> [String] {
        guard let engine else { throw SessionError.notReady }
        guard let ownerID = try? await KeyCustody.keyID(of: ownerController) else { return [] }
        let waiting = try await engine.run { try Self.waitingChanges($0) }.filter { $0.by == ownerID }
        if let spec, let addedID {
            for change in waiting where change.addsKeys.contains(where: { $0.id == addedID }) {
                guard change.addsKeys.contains(where: { $0.id == addedID && $0.label == spec.label }),
                      change.addsOwners.contains(addedID) == spec.roles.contains(.control) else { throw SessionError.invalidCommand }
            }
            if let held = try await engine.run({ try $0.controllers() }).first(where: { $0.id == addedID }) {
                guard held.label == spec.label, held.roles.contains(.control) == spec.roles.contains(.control)
                else { throw SessionError.invalidCommand }
            }
        }
        return try await due(engine, ownerID: ownerID, holds: { $0 == addedID || $0 == ownerID }).filter { change in
            change.addsKeys.contains { $0.id == addedID } || homes.contains { covers(change.homeEndpoints, $0) }
        }.map(\.id)
    }
    /// Lets in `homes` (each one's request for this account, with its terms) and, with `adding`, adds that key, in ONE
    /// change of law the owner signs with the new key's own proof; builds the new key's own slot once it is in; and makes
    /// this session reach the homes. The change takes effect at once, unless the library's law has a delay: then the
    /// answer is `.pending` with every change it waits on, and a call once they are due puts them in force.
    ///
    /// What is done is read from the account, never from local memory, and bound to what this call asks for: a home is
    /// done when a current home, or one a waiting change of this owner lets in, names its configured endpoint (whatever
    /// member a home answers with on a later call); the key when the library, or a waiting change of this owner, has it;
    /// the slot when a slot has exactly the new key as its holder. A call after a crash between any two steps finishes the
    /// rest and never signs any of these twice. A home request that names another account or does not name the configured
    /// endpoint, and a key already present (or waiting) with another label or standing, are refused (`invalidCommand`)
    /// before anything is signed.
    func appointHomes(_ homes: [HomeConfiguration], adding: (spec: ControllerSpec, key: any AsyncKeyProvider)?)
        async throws -> (HomesAppointment, SessionSnapshot) {
        guard homes.allSatisfy(\.isAllowed) else { throw SessionError.insecureHome }
        let addedID = try adding.map { try KeyCustody.keyID(of: $0.spec) }
        // What this owner signed for these homes and this key takes effect once due. One that can't yet stays waiting, and
        // is answered so.
        let due = try await gated { () -> [String] in
            _ = try await reconcile()
            return try await dueToAppoint(homes, adding: adding?.spec, id: addedID)
        }
        for id in due {
            do { _ = try await enactChange(id, keeping: adding.map { [$0.key] } ?? []) }
            catch let refused where Self.staysWaiting(refused) {}
            catch SessionError.syncRequired, SessionError.staleRevision, SessionError.notReady, SessionError.destinationChanged, HomeTransportError.offline {}
        }
        return try await gated {
            // Its refusals again: the library may have moved on.
            _ = try await reconcile()
            _ = try await dueToAppoint(homes, adding: adding?.spec, id: addedID)
            guard let account = accountID else { throw SessionError.notReady }
            try await checkNewHomes(homes)
            let at = nowMs
            let outcome = try await withOwner { owner, ownerCustody, ownerID -> HomesAppointment in
                var custody = ownerCustody
                if let adding, let addedID { custody = KeyCustody(providers: custody.providers.merging([addedID: adding.key]) { _, new in new }) }
                func isCurrent(_ configured: HomeConfiguration, in current: [Home]) -> Bool {
                    current.contains { $0.status == .home && covers($0.endpoints, configured) }
                }
                let mine = try await owner.run { try Self.waitingChanges($0) }.filter { $0.by == ownerID }
                var inFlight: [String] = []
                // 1. Each home neither current nor waiting: its request for this account, checked, and the terms it asks.
                let current = try await owner.run { try $0.homes() }
                var acts: [[String: Any]] = [], asked: [String] = []
                for home in homes where !isCurrent(home, in: current) {
                    if let waiting = mine.first(where: { covers($0.homeEndpoints, home) }) { inFlight.append(waiting.id); continue }
                    guard let makeRequest = home.request else { throw SessionError.invalidCommand }
                    let raw = try await makeRequest(account)
                    let body = Self.requestBody(raw)
                    guard body.account == account, covers(body.endpoints, home) else { throw SessionError.invalidCommand }
                    acts.append(try Self.homeAct(raw))
                    asked.append(home.endpoint.absoluteString)
                }
                // The key: in the library or waiting, or else added here.
                var add: ControllerSpec?
                if let adding, let addedID {
                    if try await owner.run({ try $0.controllers() }).contains(where: { $0.id == addedID }) {
                        // Here already, as asked.
                    } else if let waiting = mine.first(where: { $0.addsKeys.contains { $0.id == addedID } }) {
                        inFlight.append(waiting.id)
                    } else if let earlier = try await earlierChanges(owner).first(where: { $0.adds.contains(addedID) && $0.stillWaits(at: at) }) {
                        // An earlier version signed it: it takes effect by itself, and isn't signed twice.
                        inFlight.append(earlier.digest)
                    } else {
                        add = adding.spec
                    }
                }
                // 2. One change of law, signed by the owner with the new key's own proof, persisted.
                let possessionPRF: TransitionPossessionPRF?
                if add != nil, let addedID, let adding, adding.spec.key.form == .webauthn, adding.key.supportsPRF {
                    possessionPRF = try TransitionPossessionPRF(controller: addedID)
                    custody = KeyCustody(providers: custody.providers, possessionPRF: possessionPRF)
                } else {
                    possessionPRF = nil
                }
                if let add { acts.append(try await keyAct(add, custody: custody)) }
                if !acts.isEmpty {
                    let before = Set(try await owner.run { try Self.waitingChanges($0) }.map(\.id))
                    try await doActs(acts, homes: asked, owner: owner, custody: custody, ownerID: ownerID)
                    inFlight += try await owner.run { try Self.waitingChanges($0) }.map(\.id).filter { !before.contains($0) }
                    try reached(.signed)
                }
                let now = try await owner.run { try $0.homes() }
                var controller: Controller?
                if let addedID { controller = try await owner.run { try $0.controllers() }.first { $0.id == addedID } }
                let homesDone = homes.allSatisfy { isCurrent($0, in: now) }
                let controllerDone = addedID == nil || controller?.provisional == false
                guard homesDone, controllerDone else {
                    return .pending(changes: Set(inFlight).sorted())
                }
                // 3. Give the new key a slot it can unlock alone.
                if let adding, let addedID,
                   !(try await owner.run { try $0.slots() }).contains(where: { $0.controllers.map(\.id) == [addedID] }) {
                    let written = try await controllerSlot(addedID, label: adding.spec.label, owner: owner,
                                                           custody: custody, ownerID: ownerID, possessionPRF: possessionPRF)
                    try await keep(written, on: owner)
                }
                try reached(.slotted)
                return .done
            }
            // 4. This session reaches the homes from now on (the exchange and the sync loop), without a relaunch.
            configureHomes(homes)
            return (outcome, try await reconcile())
        }
    }

    /// What a home about to keep this library, or a device about to be let in, has to read; 0 when any version will do.
    func libraryNeeds() async throws -> UInt32 {
        guard let engine else { throw SessionError.notReady }
        return try await engine.run { try $0.libraryNeeds() }
    }
    /// Asks each home that would be new here, before it is asked for anything else, whether it reads this library.
    func checkNewHomes(_ homes: [HomeConfiguration]) async throws {
        guard let engine else { throw SessionError.notReady }
        let needs = try await libraryNeeds()
        guard needs > 0 else { return }
        let ownerID = try await KeyCustody.keyID(of: ownerController)
        let current = try await engine.run { try $0.homes() }.filter { $0.status == .home }.flatMap(\.endpoints)
        let waiting = try await engine.run { try Self.waitingChanges($0) }.filter { $0.by == ownerID }.flatMap(\.homeEndpoints)
        for home in homes where !covers(current + waiting, home) { try await LibraryReads.require(home, needs: needs) }
    }

    private func controllerSlot(_ controller: String, label: String, owner: ColophonEngine, custody: KeyCustody,
                                ownerID: String, possessionPRF: TransitionPossessionPRF? = nil) async throws -> Written {
        let entrySigner = try await owner.run { engine in
            guard try engine.policy().addThreshold == 1,
                  let held = try engine.controllers().first(where: { $0.id == ownerID }),
                  held.form == .raw, held.roles.contains(.control), !held.provisional, !held.suspended
            else { return controller }
            return ownerID
        }
        let input = await possessionPRF?.input()
        let plan = SlotPlan(controllers: [controller], label: label)
        return try await change(on: owner, custody: custody) { engine in
            try withEntropy(32) {
                try engine.beginAddSlotWithSigners(entrySigners: [entrySigner], plan: plan,
                                                   prfSalt: input?.salt, prfChallenge: input?.challenge, entropy: $0)
            }
        }
    }

    func configureHomes(_ homes: [HomeConfiguration]) {
        for home in homes where !homeConfigurations.contains(where: { Self.base($0.endpoint.absoluteString) == Self.base(home.endpoint.absoluteString) }) {
            appointedHomes.append(home)
        }
    }

    /// The act that lets in the home that made the request `raw`, with the terms it asks for.
    private static func homeAct(_ raw: Data) throws -> [String: Any] {
        ["act": "home.add", "args": ["request": raw.base64EncodedString(), "terms": try homeTerms(try accountRequestInfo(raw: raw).termsJson)]]
    }

    /// The account and the `service.endpoints` a request envelope's signed body names (empty when it does not parse).
    nonisolated static func requestBody(_ raw: Data) -> (account: String?, endpoints: [String]) {
        guard let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let text = envelope["body"] as? String,
              let body = Data(base64Encoded: text), let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return (nil, []) }
        return (value["account"] as? String, ((value["service"] as? [String: Any])?["endpoints"] as? [String]) ?? [])
    }

    // MARK: Create

    func create(expires: LibraryExpirySpec? = nil) async throws -> SessionSnapshot {
        try await gated {
            #if DEBUG
            guard !configuration.rehearsal else { throw SessionError.notReady }
            #endif
            try loadJournal()
            guard engine == nil, journal.account == nil, try storage().listing().allSatisfy({ !$0.path.hasPrefix("authority/") }) else {
                throw SessionError.destinationChanged
            }
            guard !configuration.homes.isEmpty || configuration.createWithoutHome else { throw SessionError.noHome }
            guard configuration.homes.allSatisfy(\.isAllowed) else { throw SessionError.insecureHome }
            // Nothing is made that a home it goes to couldn't read.
            for home in configuration.homes where home.request != nil { try await LibraryReads.require(home, needs: LibraryReads.newLibrary) }
            journal.left = false
            let baseCustody = try await ownerCustody()
            let ownerKey = try await configuration.ownerController.keyDescriptor()
            let ownerID = try accountKeyId(signing: ownerKey.signing)
            let isPasskey = ownerKey.form == .webauthn
            // This device's own key names it as its holder, so it goes with the device. A passkey is no one
            // device's, and an app let in by itself is no device.
            let holder: String? = try await isPasskey || configuration.memberKind != .device ? nil : KeyCustody.keyID(of: memberKeys)
            var controllers = [ControllerSpec(key: ownerKey, label: "Owner", roles: [.approve, .control, .recover], verification: isPasskey, holder: holder, audiences: [])]
            var slots = [SlotPlan(controllers: [ownerID], label: "Owner")]
            if let kit = configuration.recoveryKeys {
                let descriptor = try await kit.keyDescriptor()
                let kitID = try accountKeyId(signing: descriptor.signing)
                controllers.append(ControllerSpec(key: descriptor, label: "Recovery kit", roles: [.recover], verification: descriptor.form == .webauthn, holder: nil, audiences: []))
                slots.append(SlotPlan(controllers: [kitID], label: "Recovery kit"))
            }
            var custody = baseCustody
            for extra in configuration.additionalControllers {
                let descriptor = try await extra.provider.keyDescriptor()
                let id = try accountKeyId(signing: descriptor.signing)
                controllers.append(ControllerSpec(key: descriptor, label: extra.label, roles: extra.roles, verification: descriptor.form == .webauthn, holder: nil, audiences: []))
                slots.append(SlotPlan(controllers: [id], label: extra.label))
                custody = KeyCustody(providers: custody.providers.merging([id: extra.provider]) { _, new in new })
            }
            var policy = try JSONSerialization.jsonObject(with: Data(accountDefaultPolicy().utf8)) as? [String: Any] ?? [:]
            if let delay = configuration.recoveryDelay { policy["recoveryDelay"] = delay }
            if let history = configuration.history { policy["history"] = history.rawValue }
            if let quorum = configuration.headQuorum { policy["headQuorum"] = quorum }
            let policyJSON = String(decoding: try JSONSerialization.data(withJSONObject: policy, options: [.sortedKeys]), as: UTF8.self)
            // The shared catalog is never declared bare at genesis: `ensureCatalog` declares it with its kind documents.
            let catalog = Set(LibraryCatalog.namespaces.map(\.namespace))
            let params = CreateParams(label: configuration.memberLabel, namespaces: configuration.libraryNamespaces.filter { !catalog.contains($0) }.sorted(), controllers: controllers,
                slots: slots, threshold: nil, recoverThreshold: nil, policyJson: policyJSON,
                signers: [ownerID], rekeySigners: [ownerID], expires: expires)
            let (creation, created) = try await AccountCreator.create(params: params, identity: AccountIdentity(kind: .controller, id: ownerID),
                                                                       custody: custody, nowMs: nowMs)
            // Each home is asked before anything is written: one that doesn't answer leaves no library behind, and the
            // next try makes one.
            var appoint: [[String: Any]] = [], asked: [String] = []
            for home in configuration.homes {
                guard let makeRequest = home.request else { continue }
                let raw = try await makeRequest(created.account)
                if let expires, !expires.matchesRequest(raw, library: created.account) {
                    throw LibraryExpiryFailure.home
                }
                appoint.append(try Self.homeAct(raw))
                asked.append(home.endpoint.absoluteString)
            }
            try storage().write(created.stores.map { MediumWrite(path: $0.path, bytes: $0.bytes) })
            journal.account = created.account; accountID = created.account
            try saveJournal()
            // The creation's own engine: unlocked as the creation left it, so the owner is asked once at first run.
            let owner = try await ColophonEngine.openCreated(creation, label: "org.luff.colophon.owner", source: MediumSource(try storage()),
                listing: listed(try storage().listing()), account: created.account, identity: AccountIdentity(kind: .controller, id: ownerID),
                namespaces: configuration.libraryNamespaces, deviceKey: try configuration.deviceSecrets.key(for: created.account), nowMs: nowMs)
            try await named(owner)
            try await setUpFirstDevice(owner, account: created.account, ownerID: ownerID, custody: custody,
                                       appoint: appoint, asked: asked)
            return try await reconcile()
        }
    }

    /// Lets in the homes and approves this device's member, with the creation's own
    /// engine (unlocked: the owner is not asked again). Every home comes in by one change of law.
    private func setUpFirstDevice(_ owner: ColophonEngine, account: String, ownerID: String, custody: KeyCustody,
                                  appoint: [[String: Any]], asked: [String]) async throws {
        do {
            if !appoint.isEmpty { try await doActs(appoint, homes: asked, owner: owner, custody: custody, ownerID: ownerID) }
            let memberRaw = try await ownRequestBytesFor(account: account)
            // This device made the request itself, with its own member key: there is no second device to pair with,
            // so it reads its own canonical request as the scan path does (§9.1). A fresh ledger: nothing failed.
            // The creation's engine keeps the time it opened at; bring it to the scan's time, which the pairing may not
            // precede (§9.1).
            let at = nowMs
            _ = try await owner.run { try $0.advance(nowMs: at) }
            let own = try AccountPairing.scanRequest(account: account, request: memberRaw,
                                                     limiter: PairingFailureLimiter.fresh(), nowMs: at)
            // The catalog is not declared yet at genesis (see `create`): the first device gets it from `ensureCatalog`'s widen.
            let catalog = Set(LibraryCatalog.namespaces.map(\.namespace))
            let terms = Self.terms(namespaces: configuration.requestNamespaces.filter { !catalog.contains($0) }, access: configuration.access, expires: nil,
                                  budget: nil, services: configuration.services, propose: configuration.proposeNamespaces.filter { !catalog.contains($0) })
            try await approveByLaw(memberRaw, terms: terms, pairing: own, owner: owner, custody: custody, ownerID: ownerID)
            await owner.lock()
        } catch { await owner.lock(); throw error }
    }
    private func ownRequestBytesFor(account: String) async throws -> Data {
        memberID = try await KeyCustody.keyID(of: memberKeys)
        accountID = account
        return try await ownRequestBytes()
    }

    // MARK: Leave and rejoin

    func leave() async throws {
        try await gated {
            try loadJournal()
            await engine?.lock(); engine = nil
            journal.left = true; try saveJournal()
        }
    }
    func rejoin(keys: any AsyncKeyProvider) async throws -> SessionSnapshot {
        try await gated {
            try loadJournal()
            await engine?.lock(); engine = nil; memberOpened = false
            memberKeys = SessionKeys(base: keys); memberCustody = nil
            pushAnswers = [:]; pushRefusals = []
            journal.left = false; try saveJournal()
            return try await reconcile()
        }
    }

    // MARK: Writes and queries

    func write(_ command: DomainCommand, observed: UInt64, namespaces: [String: UInt64]? = nil, ingress: IngressEnvelope? = nil, queued: UUID? = nil,
               claimed: Date? = nil) async throws -> (WriteReceipt, Result<SessionSnapshot, any Error>) {
        if let claimed, !Self.claimable(claimed, now: now) { throw SessionError.invalidCommand }
        return try await gated {
            let (engine, custody) = try await writable(observed: observed, namespaces: namespaces, touched: [command.namespace])
            try validate(command)
            if let ingress {
                guard ingress.libraryID == accountID, ingress.memberID == memberID else { throw SessionError.destinationChanged }
                try ingress.validate()
                if let operation = journal.ingress?[ingress.id] { return (.saved(operationID: operation), await settled()) }
            }
            let change = ingress?.id ?? queued
            if let change, let operation = try stored([change])[change] { return (.saved(operationID: operation), await settled()) }
            let claimedMs = claimed.map { Int64(($0.timeIntervalSince1970 * 1000).rounded(.down)) }
            if Self.owners.contains(command.namespace) { try await markOwnersDevice(command.namespace, engine) }
            let written: Written
            do { written = try await sign(command, claimedMs: claimedMs, engine: engine, custody: custody) }
            catch { if !Self.leavesEngineUnchanged(error) { await discard(engine) }; throw error }
            observeAuthorityChanges(written.changes, from: engine)
            note(change, written.stores)
            try await persistWrite(written.stores)
            return (.saved(operationID: Self.operationID(in: written.stores) ?? ""), await settled())
        }
    }

    /// The snapshot after a write, over a reopened engine when the one that signed it was discarded. A failure to build it
    /// never hides that the write is stored.
    private func settled() async -> Result<SessionSnapshot, any Error> {
        do { return .success(engine == nil ? try await reconcile() : try await build()) } catch { return .failure(error) }
    }

    /// Notes the operation signed for a queued change, before it is stored. A journal that can't be saved doesn't hold the
    /// write up: this process keeps the note, and only a relaunch before the change leaves its queue can write it again.
    private func note(_ change: UUID?, _ stores: [Store]) {
        guard let change, let path = Self.operationPath(in: stores), let bytes = stores.last(where: { $0.path == path })?.bytes else { return }
        var notes = journal.queued ?? [:]
        // Notes only matter while a change can still be drained: keep the newest few thousand.
        if notes.count >= 4096 {
            notes = Dictionary(uniqueKeysWithValues: notes.sorted { $0.value.at > $1.value.at }.prefix(2048).map { ($0.key, $0.value) })
        }
        notes[change] = QueuedNote(path: path, digest: Self.hex(Data(SHA256.hash(data: bytes))), at: now)
        journal.queued = notes; try? saveJournal()
    }

    /// The operations of those queued changes that an earlier attempt stored, also one that stopped before it could say
    /// so. The folder completes a recorded batch before it lists, and a listing it can't complete throws. Another program's
    /// file can be at the path of an operation that was not stored: only its own bytes count.
    private func stored(_ changes: [UUID]) throws -> [UUID: String] {
        let noted = changes.compactMap { change in journal.queued?[change].map { (change, $0) } }
        guard !noted.isEmpty else { return [:] }
        let medium = try storage(), held = Set(try medium.listing(prefix: "ops/").map(\.path))
        var stored: [UUID: String] = [:]
        for (change, note) in noted where held.contains(note.path) {
            // Read alone, so that a file that can't be read now is an error, not an operation that isn't there.
            let bytes: Data
            do { bytes = try medium.read(note.path) } catch StorageError.limitExceeded { continue } // no operation is that big
            if Self.hex(Data(SHA256.hash(data: bytes))) == note.digest { stored[change] = Self.operationID(at: note.path) ?? "" }
        }
        return stored
    }
    func storedChanges(_ changes: [UUID]) async throws -> [UUID: String] {
        try await gated { try loadJournal(); return try stored(changes) }
    }

    /// Proposes one command (spec §11.6) in a namespace this member asked to suggest changes to (`proposeNamespaces`):
    /// signed and admitted as a proposal, it waits until a member with write access accepts or declines it.
    func propose(_ command: DomainCommand, observed: UInt64, namespaces: [String: UInt64]? = nil, chat: ChatProposal?) async throws -> (ProposalReceipt, Result<SessionSnapshot, any Error>) {
        try await gated {
            let (engine, custody) = try await writable(observed: observed, namespaces: namespaces, touched: [command.namespace])
            guard configuration.proposeNamespaces.contains(command.namespace) || configuration.namespaces.contains(command.namespace),
                  command.payload.count <= (command.kind == "colophon.suggest" ? 1024 : 256) * 1024 else { throw SessionError.invalidCommand }
            if let chat {
                let proposal = try await proposeTool(command, chat: chat, engine: engine, custody: custody)
                return (.paired(proposal), await settled())
            }
            let written: Written
            do { written = try await sign(command, claimedMs: nil, engine: engine, custody: custody, propose: true) }
            catch { if !Self.leavesEngineUnchanged(error) { await discard(engine) }; throw error }
            observeAuthorityChanges(written.changes, from: engine)
            try await persistWrite(written.stores)
            return (.operation(Self.operationID(in: written.stores) ?? ""), await settled())
        }
    }

    /// Suggests what is missing of a list a chat app asked for (`step.list`), and gives the answer to its message. Each
    /// group is stored before the next is signed. A list that stops halfway, also at `end`, says which groups are there:
    /// their records say so themselves, so the same request makes only the others, after a relaunch too.
    func suggestList(_ step: ToolsStep, chat: ChatProposal, observed: UInt64, namespaces: [String: UInt64]?,
                     until end: ContinuousClock.Instant) async throws -> (String, Result<SessionSnapshot, any Error>) {
        try await gated {
            let (engine, custody) = try await writable(observed: observed, namespaces: namespaces, touched: [step.namespace])
            guard configuration.proposeNamespaces.contains(step.namespace) || configuration.namespaces.contains(step.namespace) else {
                throw SessionError.invalidCommand
            }
            let list = try await engine.run {
                try $0.beginToolList(tool: step.tool, namespace: step.namespace, inputJson: step.inputJson, pairing: chat.pairing, name: chat.name)
            }
            var stopped: (any Error)?
            do {
                // A batch that failed late closes the engine, though its group is stored.
                while ContinuousClock.now < end, self.engine === engine {
                    let steps = try await engine.run { account in
                        try withEntropy(32) { try account.beginListGroup(list: list, entropy: $0) }
                    }
                    if steps.isEmpty { break }
                    let signatures = try await custody.sign(steps)
                    let written = try await engine.run { try $0.finishListGroup(list: list, signatures: signatures) }
                    observeAuthorityChanges(written.changes, from: engine)
                    try await persistWrite(written.stores)
                    try list.kept()
                }
            } catch {
                if !Self.leavesEngineUnchanged(error) { await discard(engine) }
                stopped = error
            }
            let text = try list.answer(callIdJson: step.callIdJson, reason: stopped.map(LibraryTools.reason(of:)),
                                       detail: stopped.map(LibraryTools.words(for:)))
            return (text, await settled())
        }
    }

    /// The answer to a chat app's message, or the call it needs (`AccountEngine.begin_tools`).
    func beginTools(_ body: Data, tools: String, mayPropose: Bool) async throws -> ToolsStep {
        guard let engine else { throw SessionError.notReady }
        return try await engine.run { try $0.beginTools(body: body, toolsJson: tools, mayPropose: mayPropose) }
    }

    private static let toolsLog = Logger(subsystem: "works.luff.colophon", category: "chat")
    private static let storageLog = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    /// The reservation and receipt are private to this member, never shared library records.
    /// A restart between the record commit and the receipt restores the reservation and lets
    /// the core settle it from that exact record. An uncertain commit stays reserved.
    private func proposeTool(_ command: DomainCommand, chat: ChatProposal, engine: ColophonEngine, custody: KeyCustody) async throws -> ToolProposal {
        guard let accountID, let memberID else { throw SessionError.notReady }
        let file = configuration.privateContainer.appendingPathComponent("tools-\(accountID)-\(memberID).json")
        let repeatable = chat.requestID != nil
        // Another session may share this member's private container. Never sign
        // against an old ledger, and never block an actor waiting for a signature.
        let activity = repeatable ? LockActivity.hold("Colophon tool ledger lock") : nil
        let fd = repeatable ? open(file.path + ".lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600) : -1
        defer { if fd >= 0 { close(fd) }; activity?.release() }
        var saved: Data?
        if repeatable { try LockActivity.admitLock() }
        defer { if repeatable { LockActivity.releaseLock() } }
        if repeatable {
            guard fd >= 0, flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw SessionError.notReady }
            do {
                let bytes = try AtomicFile.read(file, maximumBytes: 16 * 1024 * 1024)
                try await engine.run { try $0.restoreToolLedger(ledger: bytes) }
                saved = bytes
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {}
        }

        let previous = repeatable ? try await engine.run { try $0.toolLedger() } : nil
        func rollback() {
            guard let previous else { return }
            do { try AtomicFile.write(previous, to: file) }
            catch { Self.toolsLog.error("Could not release an unsaved suggestion's reservation") }
        }
        func keepReceipt() async {
            // The proposal is already durable. If this fails, the reservation
            // still links the retry to its record and restore settles it.
            do { try AtomicFile.write(try await engine.run { try $0.toolLedger() }, to: file) }
            catch { Self.toolsLog.warning("A saved suggestion's receipt needs recovery") }
        }
        let proposal = try await engine.run { account in
            try withEntropy(32) { entropy in
                try account.beginToolProposal(tool: command.namespace + "__" + command.kind,
                                              inputJson: String(decoding: command.payload, as: UTF8.self),
                                              pairing: chat.pairing, requestId: chat.requestID, entropy: entropy, name: chat.name)
            }
        }
        let steps = try proposal.steps()
        if steps.isEmpty {
            if previous != saved { await keepReceipt() }
            return proposal
        }
        let written: Written
        do {
            if repeatable { try AtomicFile.write(try await engine.run { try $0.toolLedger() }, to: file) }
            let signatures = try await custody.sign(steps)
            written = try await engine.run { try $0.finishToolProposal(proposal: proposal, signatures: signatures) }
        } catch {
            // No proposed record reached storage. Roll back the reservation,
            // including when the key provider declined to sign.
            await discard(engine)
            rollback()
            throw error
        }
        observeAuthorityChanges(written.changes, from: engine)
        try await persistWrite(written.stores, onAbsent: rollback)
        if repeatable { await keepReceipt() }
        return proposal
    }

    /// Writes `commands` in order under one gate and one reconcile. Each command is signed and admitted on its own and its
    /// stores are persisted at once, in their own all-or-none store write, before the next command is signed. A refusal
    /// of the whole batch (not ready, a stale revision) writes nothing. A command that fails, or whose stores the store
    /// refuses, stops the batch: the commands before it are durable and the failure is a `BatchStop`.
    ///
    /// Once a command is durable its receipt is always returned: the snapshot built after the batch is a `Result`, so a
    /// failure to build it never hides what was written.
    ///
    /// `queued`: the ID of each command, for changes that wait in a queue (`note`).
    func write(_ commands: [DomainCommand], observed: UInt64, namespaces: [String: UInt64]? = nil, queued: [UUID]? = nil) async throws -> BatchWritten {
        guard commands.count <= ColophonSession.maximumBatchCount else { throw SessionError.invalidCommand }
        return try await gated {
            let (engine, custody) = try await writable(observed: observed, namespaces: namespaces, touched: Set(commands.map(\.namespace)))
            var receipts: [WriteReceipt] = []
            var failure: (index: Int, error: any Error)?
            var discarded = false
            for (index, command) in commands.enumerated() {
                let written: Written
                do {
                    try validate(command)
                    // The clock moves as it would between separate writes: a grant that expires mid-batch is refused.
                    if index > 0 { try await advance(engine, to: nowMs) }
                    written = try await sign(command, claimedMs: nil, engine: engine, custody: custody)
                } catch {
                    // A command that failed after the engine began to admit it may be held there without its stores:
                    // discard the engine, and the next operation reopens it over what is stored.
                    if !Self.leavesEngineUnchanged(error) { await discard(engine); discarded = true }
                    failure = (index, error); break
                }
                observeAuthorityChanges(written.changes, from: engine)
                note(queued?[index], written.stores)
                let beside: (any Error)?
                do { beside = try await persistWrite(written.stores) }
                catch {
                    // `persistWrite` discarded the engine: the command is not stored.
                    discarded = true; failure = (index, error); break
                }
                receipts.append(.saved(operationID: Self.operationID(in: written.stores) ?? ""))
                if let beside {
                    // This command is stored, and the engine that signed it is discarded: the next one is not written, and
                    // has to be asked for over what the folder holds.
                    Self.storageLog.error("a record beside a saved change was not stored: \(String(describing: beside), privacy: .private)")
                    discarded = true
                    if index + 1 < commands.count { failure = (index + 1, SessionError.staleRevision) }
                    break
                }
            }
            if let failure, receipts.isEmpty, !discarded { throw BatchStop(receipts: [], index: failure.index, error: failure.error, snapshot: nil) }
            let snapshot = await settled()
            if let failure { throw BatchStop(receipts: receipts, index: failure.index, error: failure.error, snapshot: snapshot) }
            return BatchWritten(receipts: receipts, snapshot: snapshot)
        }
    }

    /// Whether a failed `sign` is known to leave the engine as it was: a refusal before anything is admitted (the
    /// session's own checks, the engine's denial or admission refusal). Any other failure may come after the engine began to admit the command.
    static func leavesEngineUnchanged(_ error: any Error) -> Bool {
        if error is SessionError { return true }
        if case ColophonError.denied = error { return true }
        // The engine's admission refuses (a spent write budget, for one) before it admits anything.
        if case ColophonError.refused = error { return true }
        return false
    }
    private func discard(_ target: ColophonEngine) async {
        await target.discard()
        if engine === target { engine = nil }
    }

    /// Persists a write's stores in one all-or-none batch. It returns when the operation is stored and throws when it isn't:
    /// `StorageError.recorded` says what a batch that failed late did not store, and any other error means nothing is.
    /// When it throws, the engine is discarded, as `persist` does, so the next operation reconciles with what the store
    /// holds. When another program's file is at the path of a record beside the operation, the engine holds a record the
    /// store doesn't: it is discarded too, and the store's error is returned.
    @discardableResult
    private func persistWrite(_ stores: [Store], onAbsent: () -> Void = {}) async throws -> (any Error)? {
        guard !stores.isEmpty else { return nil }
        do { try storage().write(stores.map { MediumWrite(path: $0.path, bytes: $0.bytes) }); noteOwnWrites(stores); return nil }
        catch {
            if case StorageError.recorded(let missing, _) = error {
                if missing.isEmpty { noteOwnWrites(stores); return nil }
                if let operation = Self.operationPath(in: stores), !missing.contains(operation) {
                    noteOwnWrites(stores.filter { !missing.contains($0.path) })
                    await engine?.discard(); engine = nil
                    return error
                }
            }
            await engine?.discard(); engine = nil
            onAbsent()
            throw error
        }
    }

    /// Reconciles and checks a write may go ahead (inside the gate): the session is ready and what the caller observed is
    /// still current. With `namespaces` (the per-namespace revisions the caller saw) only the namespaces the write
    /// touches and the library's authority must be unchanged: a write to marks, a synced-in note or any other namespace
    /// moving does not make it stale. Without them the whole library's `observed` revision must be current. Only a
    /// refusal builds the full snapshot it carries.
    private func writable(observed: UInt64, namespaces: [String: UInt64]? = nil, touched: Set<String> = []) async throws -> (ColophonEngine, KeyCustody) {
        guard !combining else { throw SessionError.destinationChanged }
        guard !writesHeld else { throw SessionError.notReady }
        // A stopped account (an entry this version can't read) says so, rather than "not ready" (galley issue 178, gap 1).
        if let settled = try await reconcileEngine() {
            if settled.phase.isStopped { throw await stoppedWriteError() }
            throw SessionRefusal(snapshot: settled, error: .notReady)
        }
        guard try await readyForWrite(), let engine, let custody = memberCustody else {
            let built = try await build()
            if built.phase.isStopped { throw await stoppedWriteError() }
            throw SessionRefusal(snapshot: built, error: .notReady)
        }
        let current: Bool
        if let namespaces, !namespaces.isEmpty {
            current = touched.union(["colophon.authority"]).allSatisfy { namespaces[$0] == lastRevisions[$0] }
        } else {
            current = observed == revision
        }
        if !current {
            let moved = (namespaces ?? [:]).filter { $0.value != lastRevisions[$0.key] }.map { "\($0.key) \($0.value) now \(lastRevisions[$0.key] ?? 0)" }
            DeviceLibraryFlow.trace("write refused, the library moved: seen \(observed) now \(revision), \(moved.sorted())")
        }
        guard current else { throw SessionRefusal(snapshot: try await build(), error: .staleRevision) }
        return (engine, custody)
    }

    private func stoppedWriteError() async -> ColophonError {
        let detail = try? await engine?.run { try $0.status().detail }
        return .newerFormat(code: "newerFormat", detail: detail ?? "Update to a newer Colophon to keep writing to this library. What this device holds stays readable.")
    }

    /// A command this session may write: a configured namespace, write access, and a payload within its ceiling.
    private func validate(_ command: DomainCommand) throws {
        guard configuration.namespaces.contains(command.namespace), configuration.access.contains(.write) else { throw SessionError.invalidCommand }
        let ceiling = command.kind == "colophon.blobPublish" ? 1024 * 1024 : 256 * 1024
        guard command.payload.count <= ceiling else { throw SessionError.invalidCommand }
    }

    /// Signs one command through the engine, which admits it (its access, write budget and order) or refuses it.
    private func sign(_ command: DomainCommand, claimedMs: Int64?, engine: ColophonEngine, custody: KeyCustody,
                      propose: Bool = false) async throws -> Written {
        let payload = String(decoding: command.payload, as: UTF8.self)
        return try await engine.execute(custody: custody) {
            engine in try withEntropy(32) { entropy in
                if propose {
                    return try engine.beginPropose(namespace: command.namespace, kind: command.kind, payloadJson: payload, entropy: entropy)
                }
                if let claimedMs {
                    return try engine.beginWriteClaimed(namespace: command.namespace, kind: command.kind, payloadJson: payload, claimedMs: claimedMs, entropy: entropy)
                }
                return try engine.beginWrite(namespace: command.namespace, kind: command.kind, payloadJson: payload, entropy: entropy)
            }
        }
    }
    /// A claimed date a write may carry: finite, no later than `now`, and within the years 0001–9999 (spec §2.2), so the
    /// conversion to milliseconds can never trap.
    static func claimable(_ claimed: Date, now: Date) -> Bool {
        let seconds = claimed.timeIntervalSince1970
        return seconds.isFinite && seconds >= -62_135_596_800 && seconds < 253_402_300_800 && claimed <= now
    }
    /// `ops/<author>/<namespace>/<clock>-<id>.json`: the operation ID is the part after the clock. A write that relies on
    /// a live head retains that head under `ops/` too, and the engine lists retained records before the new operation,
    /// so the new operation is the last `ops/` store.
    static func operationPath(in stores: [Store]) -> String? {
        stores.last { $0.path.hasPrefix("ops/") && operationID(at: $0.path) != nil }?.path
    }
    static func operationID(in stores: [Store]) -> String? { operationPath(in: stores).flatMap(operationID(at:)) }
    private static func operationID(at path: String) -> String? {
        let name = (path as NSString).lastPathComponent.replacingOccurrences(of: ".json", with: "")
        return name.firstIndex(of: "-").map { String(name[name.index(after: $0)...]) }
    }

    /// The current judgement includes decided proposals as well as those waiting (§11.6).
    private func proposalList(_ namespace: String) async throws -> [[String: Any]] {
        guard let engine else { throw SessionError.notReady }
        let text = try await engine.run { try $0.proposalsJson(namespace: namespace) }
        guard let rows = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]] else {
            throw SessionError.notReady
        }
        return rows
    }

    /// A readable proposal list alone cannot rule out missing records.
    func suggestionReadComplete() async -> Bool {
        guard let engine, (try? await verifiedHead(engine, requireComplete: true)) != nil else { return false }
        return self.engine === engine && !locked
    }

    enum SuggestionOutcome: Sendable, Equatable {
        case matches, differs, split(detailsAccepted: Bool), unknown
    }

    /// One row can cover two proposals. Each has its own winning decision (§11.6).
    func suggestionOutcome(namespace: String, id: String, registrationID: String?, accept: Bool) async throws -> SuggestionOutcome {
        let rows = try await proposalList(namespace)
        guard await suggestionReadComplete() else { return .unknown }
        func accepted(_ target: String) -> Bool? {
            let row = rows.first { $0["namespace"] as? String == namespace && $0["id"] as? String == target }
            switch row?["state"] as? String {
            case "accepted": return true
            case "declined": return false
            default: return nil
            }
        }
        guard let decision = accepted(id) else { return .unknown }
        if let registrationID {
            guard let details = accepted(registrationID) else { return .unknown }
            if details != decision { return .split(detailsAccepted: details) }
        }
        return decision == accept ? .matches : .differs
    }

    /// The proposals in `namespace` that wait for a person (spec §11.6), oldest first: agents and apps with propose access
    /// suggested them, and nothing changes until a member with write access accepts.
    func suggestions(namespace: String) async throws -> [Suggestion] {
        let list = try await proposalList(namespace)
        return try list.compactMap { entry in
            guard entry["namespace"] as? String == namespace, let state = entry["state"] as? String else {
                throw SessionError.notReady
            }
            if state == "accepted" || state == "declined" { return nil }
            guard state == "pending", let id = entry["id"] as? String,
                  let proposer = entry["proposer"] as? String, let kind = entry["kind"] as? String,
                  let value = entry["payload"] else { throw SessionError.notReady }
            let payload = try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys])
            let app = (entry["chatApp"] as? [String: Any]).flatMap { app in
                (app["id"] as? String).map { Suggestion.ChatApp(id: $0, callsItself: app["callsItself"] as? String ?? "") }
            }
            let list = (entry["list"] as? [String: Any]).flatMap { list in
                (list["id"] as? String).map { Suggestion.List(id: $0, title: list["title"] as? String) }
            }
            return Suggestion(id: id, namespace: namespace, kind: kind, proposer: proposer, payload: payload, chatApp: app, list: list)
        }
    }
    func review(_ suggestion: Suggestion) async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        let (namespace, id) = (suggestion.namespace, suggestion.id)
        return Data(try await engine.run { try $0.reviewSuggestionJson(namespace: namespace, id: id) }.utf8)
    }
    /// Accepts or declines proposals in one namespace with one `colophon.accept` or `colophon.decline` write (§11.6). An
    /// accepted proposal is then folded as the proposer's write.
    func resolve(namespace: String, proposals: [String], accept: Bool, observed: UInt64, namespaces: [String: UInt64]? = nil) async throws -> Result<SessionSnapshot, any Error> {
        try await gated {
            let (engine, custody) = try await writable(observed: observed, namespaces: namespaces, touched: [namespace])
            guard configuration.namespaces.contains(namespace), configuration.access.contains(.write),
                  !proposals.isEmpty, proposals.count <= 64 else { throw SessionError.invalidCommand }
            if Self.owners.contains(namespace) { try await markOwnersDevice(namespace, engine) }
            let written: Written
            do {
                // A yes to several records at once is refused before it is signed while someone's version wouldn't show them.
                written = try await change(on: engine, custody: custody) { engine in
                    try withEntropy(32) { entropy in
                        try engine.beginResolution(namespace: namespace, accept: accept, proposals: proposals, entropy: entropy)
                    }
                }
            } catch { if !Self.leavesEngineUnchanged(error) { await discard(engine) }; throw error }
            observeAuthorityChanges(written.changes, from: engine)
            try await persistWrite(written.stores)
            return await settled()
        }
    }

    func query(namespace: String, name: String, arguments: Data) async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        let args = String(decoding: arguments, as: UTF8.self)
        // Before the deferred load, a query answers from the folds this device saved (the first rows); `null` when no
        // saved fold fits, then the full query loads the records first.
        // A saved fold answers only when the listing names exactly the operations it folded; otherwise it declines
        // (`unavailable`) and the full query answers.
        if loadDeferred, let early = try? await OpenTiming.measure("query.saved", { try engine.querySavedEarly(namespace: namespace, name: name, argsJson: args) }),
           early != "null" {
            return await OpenTiming.measure("query.result") { Self.queryResult(early) }
        }
        let text = try await engine.run { try $0.queryJson(namespace: namespace, name: name, argsJson: args) }
        return Self.queryResult(text)
    }
    func tools() async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        return Data(try await engine.run { try $0.toolsJson() }.utf8)
    }
    /// The engine's `{"ok":true,"value":X}` outcome as the bytes `DomainQueryResult` decodes.
    ///
    /// The engine writes a success as `ok` then `value` and nothing else (`colophon_core::model::Outcome`), so the value is
    /// what stands between the two ends: a whole library is 28 MB at 40,000 episodes, and parsing it only to write it again
    /// held the first rows. Any other text is parsed.
    static func queryResult(_ text: String) -> Data {
        let bytes = text.utf8, start = "{\"ok\":true,\"value\":".utf8
        if bytes.count > start.count + 1, bytes.starts(with: start), bytes.last == UInt8(ascii: "}") {
            return Data(bytes.dropFirst(start.count).dropLast())
        }
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { return Data(text.utf8) }
        if object["ok"] as? Bool == true, let value = object["value"],
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys]) { return data }
        let reason = (object["reason"] as? String) ?? "unavailable"
        let known = ["notFound", "deleted", "notGranted", "unavailable", "invalidArgument", "staleCursor", "contentTooLarge"]
        return Data("{\"ok\":false,\"reason\":\"\(known.contains(reason) ? reason : "unavailable")\"}".utf8)
    }
    /// The namespace's whole fold as the engine reports it (`view_json`), unchanged.
    func view(namespace: String) async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        return Data(try await engine.run { try $0.viewJson(namespace: namespace) }.utf8)
    }
    typealias AuthorityHead = (account: String, sequence: UInt64, digest: String)

    private func verifiedHead(_ engine: ColophonEngine, requireComplete: Bool = false) async throws -> AuthorityHead {
        guard !locked, let account = accountID, engine.account == account else { throw SessionError.notReady }
        guard !reorganizedAuthority.contains(account) else { throw SessionError.staleRevision }
        return try await engine.run {
            let status = try $0.status()
            guard status.kind == .ok, !status.rollback, status.stopped == nil else { throw SessionError.staleRevision }
            if requireComplete {
                let stats = try $0.stats()
                guard stats.unreadPaths == 0, stats.skippedReads == 0, try $0.missingCovered().isEmpty, try $0.sourceFaults().isEmpty
                else { throw SessionError.notReady }
            }
            let sequence = try $0.headSeq()
            let digest = try $0.headDigest()
            guard sequence > 0, !digest.isEmpty else { throw SessionError.notReady }
            return (account, sequence, digest)
        }
    }

    /// Reads the already-open verifier under the worker gate without reconciling or opening storage.
    /// The signed end of a test library (`colophon create --expires`, rehearsal copies), or nil for a lasting library.
    func testLibraryEnd() async -> Date? {
        let ms: UInt64? = try? await gated {
            guard let engine else { throw SessionError.notReady }
            return try await engine.run { try $0.testCopyExpiryMs() }
        }
        return ms.map { Date(timeIntervalSince1970: Double($0) / 1000) }
    }

    func acceptedAuthorityHead() async throws -> AuthorityHead {
        try await gated {
            guard let engine else { throw SessionError.notReady }
            return try await verifiedHead(engine)
        }
    }

    func ledger() async throws -> Data {
        guard let engine else { throw SessionError.notReady }
        return Data(try await engine.run { try $0.ledgerJson() }.utf8)
    }

    // MARK: Exchange

    /// What the engine's homes are, matched to the transports this host configured.
    /// How to reach `home`: the app's configuration for it, or, for a home the library names that the app was not built
    /// with (one added from another app, the CLI or a rented home), a configuration made from the home's own endpoint in
    /// the verified history, with the app's transport and no bearer token (a bearer token authorizes nothing at a home,
    /// spec §14). Nil only when the home names no endpoint this app may contact; the pass reports that as an issue.
    private func transport(for home: Home) -> HomeConfiguration? {
        func base(_ text: String) -> String { text.trimmingCharacters(in: CharacterSet(charactersIn: "/")) }
        if let configured = homeConfigurations.first(where: { configured in covers(home.endpoints, configured) }) {
            return configured
        }
        #if DEBUG
        guard !configuration.rehearsal else { return nil }
        #endif
        guard home.status != .unknown, let first = home.endpoints.first, let url = URL(string: base(first)) else { return nil }
        let template = homeConfigurations.first
        return HomeConfiguration(endpoint: url, label: home.label.isEmpty ? (url.host() ?? "Home") : home.label,
                                 transport: template?.transport, allowsLoopbackHTTP: template?.allowsLoopbackHTTP ?? false)
    }

    // MARK: Coalesced refreshes

    /// What an engine last read from the folder: the listing it was refreshed with, that engine, and the counters of
    /// paths it may have dropped (`ReadDrops`) when it held every path of that listing. A mark exists only
    /// for a listing the engine took in full; either counter moving since, or an unread path, retires it.
    private struct FolderMark {
        weak var engine: ColophonEngine?
        var versions: [String: String?]
        let drops: ReadDrops
        init(engine: ColophonEngine, entries: [MediumEntry], drops: ReadDrops) {
            self.engine = engine; self.drops = drops
            versions = Dictionary(entries.map { ($0.path, $0.version) }, uniquingKeysWith: { first, _ in first })
        }
    }
    /// A path this worker wrote since the mark: an immutable one cannot be replaced by different bytes, so any version of
    /// it holds what the engine wrote; a replaceable one (`state/`, `heads/`) is identified by its digest.
    private enum OwnWrite { case immutable, replaceable(SHA256.Digest) }
    private var folderMark: FolderMark?
    private var ownWrites: [String: OwnWrite] = [:]
    /// The engine holds something the last snapshot this worker built after a marked reconcile does not show: a write
    /// persisted since, or an exchange step that changed the engine.
    private var unpublished = false
    /// A refresh hint was answered from the mark while an exchange was running and the engine held unpublished state: the
    /// exchange's caller refreshes when it ends.
    private var deferredHint = false
    /// Exchanges in flight (a test may run two at once).
    private var exchanges = 0
    private enum FinalExchange {
        case draining(CheckedContinuation<Void, Never>)
        case opening
        case signing(ColophonEngine)
        case invalidated
    }
    private var finalExchange: FinalExchange?
    /// A pass came while a change was being signed, which lets no other in.
    private var turnedAway = false
    /// Whether a pass was turned away since this was last asked. Then it returns once that change is done.
    func waitIfTurnedAway() async -> Bool {
        guard turnedAway else { return false }
        turnedAway = false
        while finalExchange != nil {
            do { try await Task.sleep(for: .milliseconds(50)) } catch { return false }
        }
        return true
    }
    /// Tests: refreshes that ran a full reconcile, and those answered from the mark.
    private(set) var markedReconciles = 0
    private(set) var coalescedRefreshes = 0
    /// Tests: engine refreshes before a later home of an exchange, for a folder change made while an earlier one ran.
    private(set) var laterHomeRefreshes = 0
    /// Whether an exchange that ended without publishing left a refresh owed to a hint it answered.
    var owesRefresh: Bool { deferredHint }

    /// Whether the folder holds saved changes, by the last listing and the writes since.
    private var hasItems = false
    /// Records written since the last packing: a big sync leaves thousands of loose files.
    private(set) var looseWrites = 0
    /// Enough loose records were written that the folder is worth packing.
    var wantsPacking: Bool { looseWrites >= Self.packBatch }

    private func noteOwnWrites(_ stores: [Store]) {
        looseWrites += stores.count
        if !hasItems { hasItems = stores.contains { $0.path.hasPrefix("ops/") || $0.path.hasPrefix("state/") } }
        for store in stores {
            ownWrites[store.path] = RecordPaths.isReplaceable(store.path) ? .replaceable(SHA256.hash(data: store.bytes)) : .immutable
        }
        unpublished = true
        // A long run of writes with no marked reconcile: forget the mark rather than track every path.
        if ownWrites.count > 4096 { folderMark = nil; ownWrites = [:] }
    }

    /// Whether `entries` hold nothing `engine` has not already read or written itself: every path is as the mark listed
    /// it, or is one this worker wrote since (a replaceable one still holding the bytes it wrote). A deleted path, a new
    /// path from elsewhere, a version this worker did not write or a replaceable path with no version is a change.
    /// The engine must also still hold every path of the mark: no read it could not confirm and no live slot refused as
    /// stale since, and no path it retries (`unreadPaths`). A path it may have dropped is read again only by a refresh.
    private func engineHasRead(_ entries: [MediumEntry], _ engine: ColophonEngine) async -> Bool {
        guard let mark = folderMark, mark.engine === engine, await drops(engine) == mark.drops,
              (try? await engine.run({ try $0.stats() }).unreadPaths) == 0 else { return false }
        var seen = 0
        for entry in entries {
            if let listed = mark.versions[entry.path] {
                seen += 1
                if listed == entry.version, entry.version != nil || !RecordPaths.isReplaceable(entry.path) { continue }
            }
            switch ownWrites[entry.path] {
            case .immutable?: continue
            case .replaceable(let digest)?:
                guard let bytes = try? storage().read(entry.path), SHA256.hash(data: bytes) == digest else { return false }
            case nil: return false
            }
        }
        return seen == mark.versions.count
    }

    /// The engine was refreshed with `entries` (an exchange's own refresh), the drop counters `before` it: they become
    /// the mark when the refresh dropped nothing. A change the old mark did not hold is unpublished until the exchange's
    /// caller refreshes.
    private func markRead(_ entries: [MediumEntry], by engine: ColophonEngine, covered: Bool, before: ReadDrops?) async {
        if !covered { unpublished = true }
        ownWrites = [:]
        if let before, await drops(engine) == before { folderMark = FolderMark(engine: engine, entries: entries, drops: before) }
        else { folderMark = nil }
    }

    /// One listing, then a full reconcile only when the folder holds something the engine has not read, or the engine
    /// holds something not yet shown. Nil: nothing to show. A hint that arrives during an exchange and finds only what the
    /// exchange itself wrote is left to the refresh that follows the exchange. Never answers from the mark when the last
    /// built phase is not `ready`, and any failure forgets the mark, so the next refresh reconciles.
    func refreshIfStale() async throws -> SessionSnapshot? {
        try await gated {
            do {
                try loadJournal()
                let entries = try storage().listing()
                if let engine, !locked, !journal.left, phaseIsReady, exchanges > 0 || !unpublished, await engineHasRead(entries, engine) {
                    if unpublished { deferredHint = true }
                    coalescedRefreshes += 1
                    return nil
                }
                return try await reconcileMarked(entries)
            } catch {
                folderMark = nil
                throw error
            }
        }
    }

    /// A full reconcile over `entries` (inside the gate), which become the mark. Writes the reconcile itself makes (due
    /// writes) are tracked against it.
    private func reconcileMarked(_ entries: [MediumEntry]) async throws -> SessionSnapshot {
        folderMark = nil; ownWrites = [:]
        let snapshot = try await reconcile(listing: entries)
        markedReconciles += 1
        // Marked only when the engine took exactly this listing and held every path of it.
        if let engine, let taken = lastTaken, taken.engine === engine, taken.entries == entries {
            folderMark = FolderMark(engine: engine, entries: entries, drops: taken.drops)
        }
        unpublished = false; deferredHint = false
        return snapshot
    }

    struct ExchangeResult: Sendable {
        var clean: Bool { faults.isEmpty && issues.isEmpty && !failed && !stopped && !unauthorized }
        /// Only an owner closing access needs proof of a quiet pass from each home.
        var settledHomes = Set<String>()
        mutating func record(_ issue: HomeIssue) {
            if !issues.contains(issue) { issues.append(issue) }
        }
        var signingInputs: Set<MediumEntry>?
        var passes = 0; var faults: [HomeFault] = []; var issues: [HomeIssue] = []; var changed = false; var unauthorized = false
        // A waiting-for-approval issue has no associated deadline. Keep its retry state separately.
        var deferred = false
        /// Set while a home that asked for time is waited for.
        var wait: HomeWait?
        /// Which of `issues` only repeat what a home said in an earlier exchange, still waited for.
        var waited = Set<Int>()
        /// A home asked for time in this exchange.
        var paused = false
        /// This exchange asked a home something and that went wrong, whatever is still waited for.
        var askedFailed: Bool {
            let amiss: [SyncBearing] = [.fails, .unavailable, .unauthorized]
            return paused || failed || faults.contains { amiss.contains($0.bearing) }
                || issues.enumerated().contains { !waited.contains($0.offset) && amiss.contains($0.element.problem.bearing) }
        }
        /// A home refused to say what it has, so the pass did not read all of it.
        var readRefused = false
        /// The faults of the last pass with each home. Each pass reads the home anew, so what an earlier one left open and
        /// this one didn't is done.
        var standing: [HomeFault] = []
        /// The library names homes, and this device has a way to none of them.
        var noHomeHere = false
        private func has(_ bearing: SyncBearing) -> Bool {
            faults.contains { $0.bearing == bearing } || issues.contains { $0.problem.bearing == bearing }
        }
        /// A home refused something, so it did not sync that.
        var refused: Bool { has(.refused) }
        /// A home did not answer, or will answer later.
        var offline: Bool { deferred || has(.unavailable) }
        /// No sync: something could not be read or trusted, or nothing was sent.
        var failed: Bool {
            has(.fails)
                || Dictionary(grouping: standing.filter { $0.fault.kind == .cursorReset }, by: \.home).values.contains { $0.count > 1 }
        }
        /// Nothing went wrong, and something is left all the same: true when that is only of what this device sends, false
        /// when it is also of what the homes have. Nil when all is done.
        var leftOpen: Bool? {
            var all: Bool? = noHomeHere ? false : nil
            for bearing in standing.map(\.bearing) + issues.map(\.problem.bearing) {
                if case .leavesOpen(let read) = bearing { all = (all ?? true) && read }
            }
            return all
        }
        /// The account is stopped (a final layout raise this device verified, spec §1 "A stop"): no pass runs, and a pass that
        /// brought the stop in ended there. Not a failure: the session shows the stopped phase and runs no sync loop.
        var stopped = false
        /// A folder hint arrived during the exchange and was left to the refresh after it (`refreshIfStale`): the caller
        /// refreshes even when nothing changed.
        var owesRefresh = false
        /// What was deleted after an exchange that checked the unused chunks (`checkingUnused`).
        var freed: Result<BlobCollection, any Error>?
        /// The pass moved forward but stopped before the end: only `.more` faults and step-limit issues.
        var stoppedShort: Bool {
            guard !faults.isEmpty || !issues.isEmpty, !unauthorized, !stopped else { return false }
            return faults.allSatisfy { $0.fault.kind == .more } && issues.allSatisfy { $0.problem.isPassLimit }
        }
    }
    /// One pass with every home. The network calls run outside the gate; each engine step and the
    /// persistence of its stores run inside it, so an unpersisted answer is never visible to a refresh.
    /// A home is held to `HomeLimits`: steps per pass, the time of an exchange, the size of each response.
    /// Tests only: answers `exchange_next` for a home instead of the engine when it returns a step.
    private var nextStepOverride: (@Sendable (String) -> ExchangeStep?)?
    func setNextStepOverride(_ override: (@Sendable (String) -> ExchangeStep?)?) { nextStepOverride = override }

    /// Notes how far the library's history goes at its homes, as they told the engine (`DeviceKeychain.historyMark`). Every sync does
    /// this, so a device that is removed one day knows what its home had, also when it signed all of it itself.
    func keepKnownHistory() async {
        guard let deviceKeychain else { return }
        do {
            try await gated {
                guard let engine, let account = accountID else { return }
                let (seq, digest, holds, homes) = try await engine.run { (try $0.headSeq(), try $0.headDigest(), try $0.homesHold(), try $0.homes()) }
                guard let known = holds.map(\.seq).max(), known > 0 else { return }
                let further = Set(holds.filter { $0.seq == known }.map(\.home))
                let at = homes.filter { further.contains($0.id) }.flatMap(\.endpoints)
                var head = KnownHead(seq: seq, digest: digest)
                if known < seq {
                    guard let entry = try KnownHead(entry: storage().read(String(format: "authority/%08llu.json", known))) else { throw SessionError.notReady }
                    head = entry
                }
                guard head != keptHistory?.head || at != keptHistory?.homes else { return }
                try deviceKeychain.raiseHistoryMark(of: account, to: head, at: at)
                keptHistory = (head, at)
            }
        } catch { await DeviceLibraryFlow.trace(error) }
    }
    private var keptHistory: (head: KnownHead, homes: [String])?

    private static func signingInputs(_ entries: [MediumEntry]) throws -> Set<MediumEntry> {
        try Set(entries.filter { entry in
            if entry.path.hasPrefix("state/") {
                guard entry.version != nil else {
                    throw SessionError.invalidCommand("The final sync needs versions for replaceable records.")
                }
                return true
            }
            return entry.path.hasPrefix("ops/") || entry.path.hasPrefix("authority/")
        })
    }

    private func refreshForExchange(_ owner: ColophonEngine) async throws -> [MediumEntry] {
        let entries = try storage().listing()
        try await refresh(owner, listing: listed(entries))
        try await persistDueWrites(owner)
        return entries
    }

    /// `checkingUnused`: each home is asked which chunks nothing here uses it holds, and those are then deleted.
    func exchange(nowMsOverride: Int64? = nil, signingAs owner: CombineSigningSession? = nil, checkingUnused: Bool = false) async throws -> ExchangeResult {
        let trackInputs = finalExchange != nil
        if let finalExchange {
            guard case .signing(let expected) = finalExchange, owner?.engine === expected else {
                if owner == nil { turnedAway = true }
                throw SessionError.notReady
            }
        }
        exchanges += 1
        defer {
            exchanges -= 1
            heldFollowers = nil
            if exchanges == 0, case .draining(let waiter)? = finalExchange {
                finalExchange = .opening
                waiter.resume()
            }
        }
        // Each home starts from the folder as it is now. The engine is refreshed from it before the first home, and
        // before a later home only when the folder holds something besides what this worker wrote since (a revocation,
        // a fork, a head or a record another device or the file provider put there while an earlier home ran).
        var folderRead = try await gated { () -> Bool in
            guard owner == nil, engine == nil else { return false }
            let entries = try storage().listing()
            _ = try await reconcileMarked(entries)
            return true
        }
        var result = ExchangeResult()
        guard let engine = owner?.engine ?? engine else { throw SessionError.notReady }
        let homes = try await engine.run { try $0.exchangeHomes() }
        // This device asked to join and holds no grant for itself: a `refused:revoked` for its own call means "not approved yet".
        let awaitingApproval = (try? await engine.run { try $0.me() }.kind) == .unknown
        result.noHomeHere = !homes.isEmpty && homes.allSatisfy { transport(for: $0) == nil }
        for home in homes {
            guard let configured = transport(for: home) else { continue }
            // The home asked for time (`Retry-After`): it is not contacted again before then.
            // What it said stays shown until then.
            if deferred(home.id, in: &result) { continue }
            retry[home.id] = nil
            guard configured.isAllowed else {
                result.issues.append(HomeIssue(home: home.id, problem: .insecureEndpoint(configured.endpoint.absoluteString)))
                continue
            }
            // The pass starts from fresh local state: the folder as listed now, the time now.
            let laterHome = folderRead
            var passInputs: Set<MediumEntry>?
            folderRead = try await gated { () -> Bool in
                if owner != nil {
                    try await advance(engine, to: nowMs)
                    let entries = try await refreshForExchange(engine)
                    if trackInputs { passInputs = try Self.signingInputs(entries) }
                    return true
                }
                guard self.engine === engine else { throw SessionError.destinationChanged }
                let entries = try storage().listing()
                try await advance(engine, to: nowMs)
                let covered = await engineHasRead(entries, engine)
                if !laterHome || !covered {
                    let before = await drops(engine)
                    try await refresh(engine, listing: listed(entries))
                    await markRead(entries, by: engine, covered: covered, before: before)
                    if laterHome { laterHomeRefreshes += 1 }
                }
                try await unlockIfPossible()
                return true
            }
            // Computed once per home rather than per request: this home's base, and the public head URL of every
            // configured home (`headQuorum` above 1), the first configuration for a URL winning as `first(where:)` did.
            let homePrefix = Self.base(configured.endpoint.absoluteString) + "/"
            let heads = Dictionary(homeConfigurations.map { (Self.base($0.endpoint.absoluteString) + "/head", $0) },
                                   uniquingKeysWith: { first, _ in first })
            // A stopped account runs no exchange pass (spec §1 "A stop": it accepts no head and asks no call).
            if try await Self.isStopped(engine) { result.stopped = true; break }
            if let early = try await engine.run({ try $0.exchangeRetryAt(home: home.id) }) {
                // By the engine's clock it is too soon: a pass now would ask nothing and look like a sync.
                let until = min(Date(timeIntervalSince1970: Double(early) / 1000),
                                now.addingTimeInterval(HomeLimits.longestWait(asked: HomeLimits.retryAfterCapSeconds)))
                let seconds = max(1, Int(until.timeIntervalSince(now).rounded(.up)))
                let entry: Wait = (until, HomeIssue(home: home.id, problem: .homeUnavailable(retryAfterSeconds: seconds)), false)
                retry[home.id] = entry
                noteWaiting(entry, in: &result)
                continue
            }
            let started = ContinuousClock.now
            var progress = true
            var passIndex = 0
            var passFaults = result.faults.count
            var stopped: HomeProblem?
            var problemHome = home.id
            var recovered = false
            // A request left unanswered (connection failure or Retry-After) must be abandoned.
            var abandon = false
            // The engine's next step, fetched in the same gate as the answer before it rather than in a second one.
            var prefetched: Result<ExchangeStep, any Error>?
            func nextStep() async throws -> ExchangeStep {
                if let override = nextStepOverride, let step = override(home.id) { return step }
                return try await engine.run { try $0.exchangeNext(home: home.id) }
            }
            do {
            // A pass can end before everything moved (the engine plans the next stage from what the home just
            // said): run passes until one moves nothing, at most `HomeLimits.passes`.
            homeLoop: while progress, passIndex < HomeLimits.passes {
            // A previous pass may have downloaded records. Bind signing to the listing
            // the owner actually read for the pass that settles, never a later listing.
            if trackInputs && passIndex > 0 {
                let entries = try await gated { try await refreshForExchange(engine) }
                passInputs = try Self.signingInputs(entries)
            }
            progress = false; passIndex += 1; passFaults = result.faults.count
            // Every pass, since each one forgets what the home said in the one before.
            if checkingUnused { try await gated { try await engine.run { try $0.exchangeCheckUnused(home: home.id) } } }
            var steps = 0
            loop: while true {
                steps += 1
                try Task.checkCancellation()
                // A pass that already ended counts, however long it took.
                var ended = false
                if case .success(let ready)? = prefetched, ready.kind == .done { ended = true }
                if !ended, steps > HomeLimits.stepsPerPass { stopped = .tooManySteps(HomeLimits.stepsPerPass); break homeLoop }
                if !ended, ContinuousClock.now - started > HomeLimits.exchangeTime {
                    stopped = .tooSlow(seconds: Int(HomeLimits.exchangeTime.components.seconds)); break homeLoop
                }
                let step: ExchangeStep
                if let ready = prefetched { prefetched = nil; step = try ready.get() }
                else { step = try await gated { try await nextStep() } }
                // Locking invalidates even a prefetched request. Unlock opens a different session.
                if trackInputs, case .invalidated? = finalExchange { throw SessionError.staleRevision }
                switch step.kind {
                case .done:
                    if owner == nil, (try? await engine.run { try $0.exchangeHistoryRead(home: home.id) }) == true { aHomeWasRead = true }
                    if let passInputs, !progress {
                        // Once two homes disagree, only a fresh sweep can establish agreement.
                        if result.settledHomes.isEmpty { result.signingInputs = passInputs }
                        else if result.signingInputs != passInputs { result.signingInputs = nil }
                        result.settledHomes.insert(home.id)
                    }
                    break loop
                // This loop answers every request it is given, so an outstanding one belongs to a pass that was interrupted
                // (a cancelled caller): abandon it and run the pass again, once.
                // A second `Waiting` after that recovery means the pass cannot finish: a failed exchange, never "done".
                case .waiting:
                    await abortPass(engine, home: home.id)
                    if recovered { stopped = .stillWaiting; break homeLoop }
                    recovered = true; progress = true
                    break loop
                case .needCall:
                    guard let need = step.need else { break loop }
                    do { try await provideCall(for: need, home: home, configured: configured, signingAs: owner) }
                    catch let problem as HomeProblem { stopped = problem == .callRefused(code: "refused:revoked") && awaitingApproval ? .waitingForApproval : problem; break homeLoop }
                case .request:
                    guard let request = step.request else { break loop }
                    // A request is for this home, except another home's public head (`headQuorum` above 1), which goes
                    // to the transport configured for the home its URL names, with no credential.
                    let target: HomeConfiguration
                    let destination: String
                    if request.url.hasPrefix(homePrefix) {
                        target = configured
                        destination = home.id
                    } else if request.method == .get, !request.headers.contains(where: { $0.name.lowercased() == "authorization" }),
                              let other = heads[request.url], other.isAllowed,
                              let peer = homes.first(where: { $0.endpoints.contains { Self.base($0) + "/head" == request.url } }) {
                        target = other
                        destination = peer.id
                    } else {
                        stopped = .callNotBound("a request for another host than the configured home"); break homeLoop
                    }
                    // Only a public peer head may be missing. A zero status retires that ticket
                    // without supplying a head. The engine still requires a verified quorum.
                    problemHome = destination
                    let optionalPeer = owner == nil && destination != home.id
                    let answer: HttpAnswer
                    if destination != home.id && deferred(destination, in: &result) {
                        guard optionalPeer else { abandon = true; break homeLoop }
                        answer = HttpAnswer(status: 0, headers: [], body: Data())
                    } else {
                        do { answer = try await target.transport.send(request) }
                        catch HomeTransportError.offline where owner == nil && homes.count > 1 {
                            try Task.checkCancellation()
                            result.record(HomeIssue(home: destination, problem: .offline))
                            guard optionalPeer else { abandon = true; break homeLoop }
                            answer = HttpAnswer(status: 0, headers: [], body: Data())
                        }
                        catch HomeTransportError.responseTooLarge(let limit) { stopped = .responseTooLarge(limit: limit); break homeLoop }
                        catch HomeTransportError.insecureEndpoint(let url) { stopped = .insecureEndpoint(url); break homeLoop }
                    }
                    // A transport the host supplied is held to the same bound.
                    let limit = HomeLimits.responseBytes(for: request.url)
                    guard answer.body.count <= limit else { stopped = .responseTooLarge(limit: limit); break homeLoop }
                    if request.method != .get, answer.status < 400 { progress = true }
                    // A home's answer that carries a §1 result (spec §14, §19): read only the `result`, validated against
                    // the result grammar and bounded (`HomeRefusal`), never any other byte of the body. It is the home's
                    // word about one request, not a verified state of the account.
                    var pendingRefusal: (issue: HomeIssue, wait: Int?)?
                    // A busy answer from this home (429, or 503 with `Retry-After`) goes to the engine, which ends the pass
                    // and names when to try again (`exchangeRetryAt`), capped and jittered.
                    let busy = destination == home.id && (answer.status == 429 || answer.status == 503)
                    var busyIssue: HomeIssue?
                    var askedWait: Int?
                    if request.home == home.id, let refusal = HomeRefusal(status: answer.status, headers: answer.headers, body: answer.body) {
                        let wait = refusal.retryAfterSeconds
                        askedWait = wait
                        let authority = request.method == .post && request.url == homePrefix + "authority"
                            && (answer.status == 403 || answer.status == 422)
                        let signed = answer.status == 403 && request.headers.contains {
                            $0.name.lowercased() == "authorization" && $0.value.hasPrefix("Colophon ")
                        }
                        let problem: HomeProblem?
                        if let code = refusal.code, code.hasPrefix("refused:") {
                            problem = awaitingApproval && code == "refused:revoked"
                                ? .waitingForApproval : .remoteCallRefused(code: code, retryAfterSeconds: wait)
                        } else {
                            problem = refusal.isHomeUnavailable || wait != nil ? .homeUnavailable(retryAfterSeconds: wait) : nil
                        }
                        if let problem {
                            let issue = HomeIssue(home: destination, problem: problem)
                            if authority || signed {
                                // The engine handles newer-format uploads and classifies signed refusals.
                                if !authority || wait != nil { pendingRefusal = (issue, wait) }
                            } else if busy && (answer.status == 429 || wait != nil) {
                                busyIssue = issue
                            } else if wait != nil || refusal.isHomeUnavailable {
                                if let wait {
                                    pause(issue, seconds: wait)
                                    result.deferred = true; result.paused = true
                                }
                                result.record(issue)
                                if !optionalPeer { abandon = true; break homeLoop }
                            } else if answer.status != 401 {
                                result.record(issue)
                            }
                        }
                    }
                    let (report, next, busyUntil) = try await gated { () -> (Report, Result<ExchangeStep, any Error>?, UInt64?) in
                        if trackInputs, case .invalidated? = finalExchange { throw SessionError.staleRevision }
                        guard owner != nil || self.engine === engine else { throw SessionError.destinationChanged }
                        // The engine counts a busy home's time from its own clock, so that is set first: a pass can last a while.
                        if busy { try await advance(engine, to: nowMs) }
                        let report = try await trackInterruptedAuthorityChange(in: engine) {
                            try await engine.run { try $0.exchangeAnswer(home: home.id, ticket: request.ticket, answer: answer) }
                        }
                        try await persist(report, on: engine)
                        if owner != nil { try await persistDueWrites(engine) }
                        if busy, let at = try await engine.run({ try $0.exchangeRetryAt(home: home.id) }) { return (report, nil, at) }
                        // Resolve a signed refusal before asking for another step.
                        guard pendingRefusal == nil else { return (report, nil, nil) }
                        do { return (report, .success(try await nextStep()), nil) } catch { return (report, .failure(error), nil) }
                    }
                    prefetched = next
                    for fault in report.faults {
                        if optionalPeer && answer.status == 0 && fault.status == 0 { continue }
                        if fault.code == "newerFormat", fault.what == "authority", let warning = fault.why {
                            pendingRefusal = nil
                            result.record(HomeIssue(home: home.id, problem: .authorityDeferred(warning: warning)))
                            continue
                        }
                        // Peer reads use the pass owner in the engine. A missing recording
                        // instead names the home that signed the disputed head.
                        let affected = destination == home.id ? fault.home : destination
                        result.faults.append(HomeFault(home: affected, fault: fault))
                        if fault.kind == .unauthorized { result.unauthorized = true }
                        // One record that is gone is no refusal to be read.
                        if request.method == .get, destination == home.id, fault.isRefusal, fault.status != 404 { result.readRefused = true }
                    }
                    if !report.store.isEmpty || report.changes.reorganized
                        || report.changes.authorityToSeq != report.changes.authorityFromSeq || !report.changes.namespaces.isEmpty {
                        result.changed = true; progress = true; unpublished = true
                    }
                    problemHome = home.id
                    if let busyUntil {
                        // The engine's clock never goes back, so it can be ahead of this device's: never longer than was asked.
                        let until = min(Date(timeIntervalSince1970: Double(busyUntil) / 1000), now.addingTimeInterval(HomeLimits.longestWait(asked: askedWait)))
                        let seconds = max(1, Int(until.timeIntervalSince(now).rounded(.up)))
                        let issue = busyIssue ?? HomeIssue(home: home.id, problem: .homeUnavailable(retryAfterSeconds: seconds))
                        result.record(issue)
                        pause(issue, until: until)
                        result.deferred = true; result.paused = true
                        abandon = true; break homeLoop
                    }
                    if let busyIssue {
                        // It is full for one writer's records without effect, or can't sign its head now, which waiting may not fix (a fork): the pass went on without it.
                        result.record(busyIssue)
                        result.deferred = true; result.paused = true
                    }
                    if let (issue, wait) = pendingRefusal {
                        let denied = report.faults.contains { $0.kind == .unauthorized }
                        result.record(issue)
                        if let wait {
                            pause(issue, seconds: wait, denied: denied)
                            result.deferred = true; result.paused = true
                        }
                        if denied || wait != nil { abandon = true; break homeLoop }
                    }
                }
            }
            result.passes += 1
            }
            } catch {
                // A transport failure, an engine error or a cancelled caller: the request in flight is forgotten, what was
                // pulled and verified is kept, and the next pass starts clean. The abort runs even for a cancelled caller.
                await abortPass(engine, home: home.id)
                // The pass brought in the final raise that stops this account: the engine then refuses the next step
                // (`unavailable`). That is the stop, not a fault of the exchange.
                if !(error is CancellationError), (try? await Self.isStopped(engine)) == true { result.stopped = true; result.changed = true; break }
                throw error
            }
            result.standing += result.faults[passFaults...]
            if let stopped {
                result.record(HomeIssue(home: problemHome, problem: stopped))
                await abortPass(engine, home: home.id)
            } else if abandon {
                await abortPass(engine, home: home.id)
            }
        }
        if checkingUnused, !result.stopped {
            // Locked or closed before the deletion: it didn't get there, as when that happens during a pass.
            do { result.freed = .success(try await removeUnusedChunks(engine)) }
            catch is CancellationError {} catch SessionError.destinationChanged {}
            catch { result.freed = .failure(error) }
        }
        faults = result.faults
        issues = result.issues
        result.owesRefresh = deferredHint
        result.wait = homeWait(among: homes.filter { transport(for: $0) != nil }.map(\.id), failed: result.askedFailed)
        return result
    }

    /// Deletes the chunks the engine names, and nothing else (docs/bindings-05.md, "Freeing the space of unused files").
    /// Its answer holds only for the store as listed under the store's exclusive lock, so it is asked there. The whole
    /// step runs on the engine's queue: no other call of this engine can be waiting for that lock.
    private func removeUnusedChunks(_ engine: ColophonEngine) async throws -> BlobCollection {
        try await gated {
            guard self.engine === engine else { throw SessionError.destinationChanged }
            let medium = try storage(), time = nowMs
            // The call below advances the engine too and does not report what changed: with the time taken in here, nothing does.
            try await advance(engine, to: time)
            let removed = try await engine.run { engine in
                try medium.removeBlobs { held in try engine.removableBlobChunks(held: held, nowMs: time) }
            }
            return BlobCollection(removedChunks: removed.chunks, removedBytes: removed.bytes)
        }
    }

    /// Abandons the pass with `home` (`exchange_abort`) and persists what it took. It enters the gate without checking
    /// cancellation, so a cancelled caller still leaves the engine with no request outstanding.
    private func abortPass(_ engine: ColophonEngine, home: String) async {
        await enter(); defer { exit() }
        guard let report = try? await engine.run({ try $0.exchangeAbort(home: home) }) else { return }
        try? await persist(report, on: engine)
    }

    static func base(_ text: String) -> String { text.trimmingCharacters(in: CharacterSet(charactersIn: "/")) }
    /// `text` in the one spelling a home's address has in the library, to compare one an app was built with: the host in
    /// lowercase, and no port where https already says it.
    static func place(_ text: String) -> String {
        guard var parts = URLComponents(string: base(text)), let scheme = parts.scheme?.lowercased(), let host = parts.host else { return base(text) }
        parts.scheme = scheme; parts.host = host.lowercased()
        if scheme == "https", parts.port == 443 { parts.port = nil }
        return parts.string.map(base) ?? base(text)
    }
    static func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 { digest.map { String(format: "%02x", $0) }.joined() }

    /// The call a `NeedCall` asked for, built by the engine for exactly the request it will send (audience the home's
    /// base, purpose by the method, `args` `{"method","path","body"}` from the need: `exchange_begin_call`), signed by
    /// this device's member key and judged by the core with the home's own rule over what this device holds before it
    /// is returned. A need for another home or audience than the configured one is not signed (`callNotBound`); a call
    /// the core's own check refuses is `callRefused`.
    private func provideCall(for need: CallNeed, home: Home, configured: HomeConfiguration, signingAs owner: CombineSigningSession?) async throws {
        guard let engine = owner?.engine ?? engine, let custody = owner?.custody ?? memberCustody,
              let id = owner?.keyID ?? memberID else { throw SessionError.notReady }
        guard need.home == home.id, Self.base(need.audience) == Self.base(configured.endpoint.absoluteString),
              need.url == Self.base(need.audience) + need.path else {
            throw HomeProblem.callNotBound("the engine asked a call for another home than the configured one")
        }
        let signing = try await custody.provider(for: id).publicKeys().signing
        let written: Written
        do {
            written = try await gated {
                let written = try await engine.execute(custody: custody) { engine in
                    try withEntropy(32) { try engine.exchangeBeginCall(home: need.home, ticket: need.ticket, key: signing, entropy: $0) }
                }
                observeAuthorityChanges(written.changes, from: engine)
                return written
            }
        } catch let error as ColophonError {
            switch error {
            case .refused, .unavailable, .denied: throw HomeProblem.callRefused(code: error.code)
            default: throw error
            }
        }
        guard let artifact = written.artifact else { throw ColophonError.internalFailure(code: "internal", detail: "a call returned no envelope") }
        try await gated { try await engine.run { try $0.exchangeProvideCall(home: need.home, ticket: need.ticket, call: artifact) } }
    }
    /// A call (spec §12.2) for `audience` and `purpose` with `argsJSON` (a JSON object), signed by this device's member key
    /// with no links, as the envelope's bytes. The signer's own check comes first: a service this session did not ask for
    /// (`SessionConfiguration.services`) is `refused:outOfScope` before the key is asked; then the core judges the signed
    /// call by §12.3 over the history this device holds (its grant's services, expiry and conditions, a revocation it
    /// holds, fresh heads) and returns the bytes only when that judgement is `ok`. Each call has a fresh request ID.
    func signCall(audience: String, purpose: String, argsJSON: String) async throws -> Data {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let engine, let custody = memberCustody, let id = memberID else { throw SessionError.notReady }
            guard (try? JSONSerialization.jsonObject(with: Data(argsJSON.utf8))) is [String: Any] else { throw SessionError.invalidCommand }
            guard Self.servicesCover(configuration.services, audience: audience, purpose: purpose) else {
                throw ColophonError.refused(code: "refused:outOfScope", reason: "outOfScope", detail: "this session asked for no service \(purpose) at \(audience)")
            }
            let signing = try await custody.provider(for: id).publicKeys().signing
            // Judged at the session's clock, not the time of the engine's last refresh.
            try await advance(engine, to: nowMs)
            let target = CallTarget(audiences: [audience], callOrigins: [], controllerPurposes: [], homeEndpoints: [])
            let written = try await engine.execute(custody: custody) { engine in
                try withEntropy(32) { try engine.beginCall(key: signing, links: [], audience: audience, purpose: purpose, argsJson: argsJSON, target: target, entropy: $0) }
            }
            observeAuthorityChanges(written.changes, from: engine)
            guard let artifact = written.artifact else { throw ColophonError.internalFailure(code: "internal", detail: "a call returned no envelope") }
            return artifact
        }
    }
    /// A `colophon.home.read` call for `method path` with no body at this session's first home, signed by this device's
    /// member key with no links and judged by the core first: what the home's inbox of join requests takes to list the
    /// waiting requests and decline one (`HomeInbox`; the home lets only the library's keys and devices do either).
    func inboxCall(method: String, path: String) async throws -> (call: Data, home: URL) {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let engine, let custody = memberCustody, let id = memberID, let home = homeConfigurations.first else {
                throw SessionError.notReady
            }
            guard path == "/requests" || path.hasPrefix("/requests/") else { throw SessionError.invalidCommand }
            let audience = Self.base(home.endpoint.absoluteString)
            let signing = try await custody.provider(for: id).publicKeys().signing
            try await advance(engine, to: nowMs)
            // The SHA-256 of the empty body, as the home binds the call (`home_call_args`).
            let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            guard let args = Self.canonicalJSON(["method": method, "path": path, "body": empty]) else { throw SessionError.invalidCommand }
            let target = CallTarget(audiences: [audience], callOrigins: [], controllerPurposes: [], homeEndpoints: [audience])
            let written = try await engine.execute(custody: custody) { engine in
                try withEntropy(32) {
                    try engine.beginCall(key: signing, links: [], audience: audience, purpose: "colophon.home.read", argsJson: args,
                                         target: target, entropy: $0)
                }
            }
            observeAuthorityChanges(written.changes, from: engine)
            guard let artifact = written.artifact else { throw ColophonError.internalFailure(code: "internal", detail: "a call returned no envelope") }
            return (artifact, home.endpoint)
        }
    }
    static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    var homeFaults: [HomeFault] { faults }
    var homeIssues: [HomeIssue] { issues }
    var hasConfiguredHomes: Bool { !homeConfigurations.isEmpty }

    /// Records transitions that came due (§8.7) and puts in force the changes of law this device signed that are due. A schedule calls it. The snapshot is built only
    /// after the member has opened any epoch shares sealed to it since (`unlockIfPossible`), as a refresh does: a
    /// snapshot built before would describe an engine that cannot read what it holds.
    func recordDue() async throws -> SessionSnapshot {
        var tried: Set<String> = []
        var next = try await gated { () -> String? in
            guard let engine, !locked else { return nil }
            try await advance(engine, to: nowMs)
            try await persistDueWrites(engine)
            return try await nextOwnDue(besides: tried)
        }
        while let id = next {
            tried.insert(id)
            do { _ = try await LeavingBehindWord.withheld { try await enactChange(id, automatic: true) } }
            catch let error where Self.leavesOut(error) {
                leftOutUntil[id] = nowMs + 3_600_000
                Self.leftOut("a due change", error)
            } catch let refused where Self.staysWaiting(refused) {
                // It can't be made as signed, or not by this key alone. It is tried again once this device holds more.
                if let engine { notHere[id] = try await gated { try await heldNow(engine) } }
                NSLog("[colophon] a due change of the library's rules did not take effect: %@", String(reflecting: refused))
            } catch SessionError.changeRefused(let code) {
                try await gated { if let engine { try await holdOff(id, on: engine, code: code) } }
            } catch SessionError.syncRequired, SessionError.staleRevision, SessionError.notReady, SessionError.destinationChanged, HomeTransportError.offline {
                // A home could not be heard, or the library moved on meanwhile: it stays waiting for the next time.
            }
            next = try await gated { try await nextOwnDue(besides: tried) }
        }
        return try await gated {
            guard engine != nil, !locked else { return try await reconcile() }
            try await unlockIfPossible()
            return try await build()
        }
    }
    /// Count receipts for the submitted object. A veto settles when its parent leaves the pending list.
    func receipts(for object: String, vetoOf transition: String? = nil) async throws -> (receipted: Int, homes: Int, pending: Bool) {
        guard let engine else { throw SessionError.notReady }
        return try await engine.run { account in
            let pending = try account.pending().contains { $0.digest == (transition ?? object) }
            return (try account.receiptedBy(object: object).count, try account.exchangeHomes().count, pending)
        }
    }

    // MARK: The 0.6 hosts (SessionHostAccess)

    /// The `colophon.home.stream` call that mints a stream ticket for `home` (docs/bindings-05.md §10), signed by this
    /// device's member key and judged by the core at the session's clock, as the envelope's bytes.
    func streamCall(home: String) async throws -> Data {
        try await gated {
            if engine == nil { _ = try await reconcile() }
            guard let engine, let custody = memberCustody, let id = memberID else { throw SessionError.notReady }
            let signing = try await custody.provider(for: id).publicKeys().signing
            try await advance(engine, to: nowMs)
            let written = try await engine.execute(custody: custody) { engine in
                try withEntropy(32) { try engine.streamBeginCall(home: home, key: signing, entropy: $0) }
            }
            observeAuthorityChanges(written.changes, from: engine)
            guard let artifact = written.artifact else { throw ColophonError.internalFailure(code: "internal", detail: "a call returned no envelope") }
            return artifact
        }
    }
    /// A raw P-256 signature (`r || s`) by this device's member key over `body` (a session delegation, sessions §S2).
    func signRaw(_ body: Data) async throws -> Data {
        guard let custody = memberCustody, let id = memberID else { throw SessionError.notReady }
        return try await custody.provider(for: id).sign(body: body)
    }
    /// The configured transport of the home `home` (matched by its endpoints), if any.
    func transport(home: String) async -> (any HomeTransport)? {
        guard let engine, let homes = try? await engine.run({ try $0.exchangeHomes() }), let found = homes.first(where: { $0.id == home }) else { return nil }
        return transport(for: found)?.transport
    }

    // MARK: Engine access for blobs and tests

    func requireEngine() throws -> ColophonEngine { guard let engine else { throw SessionError.notReady }; return engine }
    /// The member engine for the hosts, or `EngineSuspended` when the session has none open now (locked, or opening or
    /// reopening one).
    func requireOpenEngine() async throws -> ColophonEngine {
        guard !locked, let engine else { throw EngineSuspended() }
        if await engine.isLocked { throw EngineSuspended() }
        return engine
    }
    /// Whether the member engine is open now: not locked, and not being opened or reopened.
    func hasOpenEngine() async -> Bool {
        guard let engine, !locked else { return false }
        return await !engine.isLocked
    }
    func requireCustody() throws -> KeyCustody { guard let memberCustody else { throw SessionError.notReady }; return memberCustody }
    func persistStores(_ stores: [Store]) async throws { try await persist(stores) }
    func inGate<T: Sendable>(_ body: () async throws -> T) async throws -> T { try await gated(body) }
    /// The snapshot as things stand, for a pass that changed nothing. With no engine open (locked, or discarded since the
    /// pass began) it reconciles, which answers `.locked` or opens the engine, never `.noLibrary` for a library that is
    /// there; with one, the member first opens any epoch shares sealed to it (`unlockIfPossible`), as a refresh does.
    func currentSnapshot() async throws -> SessionSnapshot {
        try await gated {
            guard engine != nil, !locked else { return try await reconcile() }
            try await unlockIfPossible()
            return try await build()
        }
    }
}

/// The engine's saved state as the checkpoint cache stores it: a part per name, written only when new.
enum SavedFile {
    static func stored(_ state: SavedState) -> CheckpointCache.Stored {
        CheckpointCache.Stored(verifier: state.verifier, checkpoint: state.checkpoint,
                               parts: Dictionary(state.parts.map { ($0.namespace, $0.bytes) }, uniquingKeysWith: { _, last in last }),
                               kept: state.kept)
    }
    static func state(_ stored: CheckpointCache.Stored) -> SavedState {
        SavedState(verifier: stored.verifier, checkpoint: stored.checkpoint,
                   parts: stored.parts.sorted { $0.key < $1.key }.map { SavedPart(namespace: $0.key, bytes: $0.value) }, kept: [])
    }
}

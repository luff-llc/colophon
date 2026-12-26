import Foundation
import Observation

/// Own exactly one instance at the app/process entry point; share it with windows and intents.
///
/// The session is the actor an app holds over one Colophon 0.5 account: it opens the account's records,
/// unlocks this device's member, keeps the engine fresh as the folder and the homes change, performs
/// writes with observed revisions, and surfaces what a person must see (pending changes, unseen
/// activations, "this account has no home", update required). Every engine call, key ceremony and file
/// operation runs off the main actor in `SessionWorker`; this type only holds published state.
@Observable @MainActor public final class ColophonSession {
    public private(set) var phase: SessionPhase = .opening
    public private(set) var revision: UInt64 = 0
    /// A reason to reread suggestions. Pending proposals and declines need not change a document.
    /// This signal is separate from the revision used when authorizing a write.
    public private(set) var suggestionUpdates: UInt64 = 0
    /// An incomplete exchange does not prevent reading local suggestions.
    public var suggestionsMayBeOutOfDate: Bool {
        hasConfiguredHomes && (lastSynced == nil || settledSyncState != .idle
            || !homeIssues.isEmpty || !homeFaults.isEmpty)
    }
    public private(set) var namespaceRevisions: [String: UInt64] = [:]
    /// Device records (pair decisions, the passkey nudge) shaped before `library.devices` was declared here, by record
    /// id, the latest last. Written once the declaration lands (`apply`), so a choice made early isn't only in memory.
    @ObservationIgnored var pendingDeviceRecords: [String: String] = [:]
    public private(set) var libraryID: String?
    public private(set) var memberID: String?
    public private(set) var members: [AccountMember] = []
    private(set) var combinedInto: LibrarySuccessor?
    /// The namespaces this device's key writes as an everyday act of an app the library granted them to. The law puts
    /// those writes at its use level: nothing there asks for a person.
    public private(set) var everydayNamespaces: [String] = []
    /// Whether everything this session works in is everyday for its key. The library granted an app these namespaces
    /// for ordinary use, so the host has no reason to lock the session when it leaves the foreground: a listening
    /// position or a reading mark is written without an unlock. False for a plain device member and for any session
    /// that works in a namespace the law holds back.
    public var staysOpen: Bool {
        let spaces = worker.configuration.namespaces.filter { $0 != Self.deviceNamespace }
        return !spaces.isEmpty && Set(spaces).isSubset(of: everydayNamespaces)
    }
    private(set) var libraryKeys: [Controller] = []
    /// The library's current passkeys that can change its keys, as verified history names them: cosigners for
    /// `addController(cosigners:)` (`PasskeyProvider(descriptor: KeyDescriptor(passkey:))`).
    public var controlPasskeys: [OwnerPasskey] { controlKeys.compactMap { OwnerPasskey(view: $0.key) } }
    /// The IDs of every key that can change the library now. Signing with all of them (at least two) is a full set.
    public var controlKeyIDs: [String] { controlKeys.map(\.id) }
    private var controlKeys: [Controller] { libraryKeys.filter { $0.roles.contains(.control) && !$0.suspended && !$0.provisional } }
    private(set) var libraryOwnerSlots: [Set<String>] = []
    public private(set) var requests: [AccessRequest] = []
    public private(set) var lastError: String?
    public private(set) var context = UUID()
    /// What a person must be shown (§17.5, §18). `notices.noHome` is the "this account has no home" warning.
    public private(set) var notices: SessionNotices = .empty
    /// Homes the account names.
    public private(set) var homes: [Home] = []
    /// Whether this session has any home transports configured.
    public var hasConfiguredHomes: Bool { homesConfigured }
    /// What the host must do and say beyond `notices` (§17.5): the sole-device warning, delivery routes per home, the
    /// outcome of each submission, dead transitions, the poll interval.
    public private(set) var duties: HostDuties = .none
    @ObservationIgnored private var submissions: [String: Submission] = [:]
    /// Home exchange state. `.disabled` without a configured home.
    public private(set) var syncState: HomeSyncState = .disabled
    @ObservationIgnored private var stateBeforeExchange: HomeSyncState = .disabled
    /// A retry can start before the caller awaiting the previous pass resumes.
    var settledSyncState: HomeSyncState { syncState == .syncing ? stateBeforeExchange : syncState }
    public private(set) var lastSynced: Date?
    /// Faults of the latest exchange: what a home did that the engine did not follow.
    public private(set) var homeFaults: [HomeFault] = []
    /// What this host refused about a home in the latest exchange (an endpoint that is not `https`, a response over its
    /// bound, a pass over its step or time budget, a call it could not bind to its request).
    public private(set) var homeIssues: [HomeIssue] = []
    /// In-progress blob downloads by digest; absent when nothing is downloading.
    public internal(set) var blobDownloads: [String: BlobAvailability] = [:]
    @ObservationIgnored let worker: SessionWorker
    @ObservationIgnored private var restoreTask: Task<Void, Never>?
    /// The open `restoreAhead` started, until `restore()` takes it.
    @ObservationIgnored private var openingAhead: Task<SessionSnapshot, any Error>?
    @ObservationIgnored private(set) var watchTask: Task<Void, Never>?
    @ObservationIgnored private(set) var batchTask: Task<Void, Never>?
    /// The exchange with the homes and the recording of transitions that came due: two jobs of the process's scheduler
    /// (`LibraryScheduler`), never loops of their own. `syncOn`/`dueOn` say whether each takes triggers now.
    @ObservationIgnored let syncJob = JobID("sync")
    @ObservationIgnored let dueJob = JobID("due")
    /// Moves settled records into a few pack files (`FolderMedium.pack`) and compacts the saved state when the engine asks:
    /// on coming to the foreground (never per write: it lists the folder), within the scheduler's budget.
    @ObservationIgnored let packJob = JobID("storage.pack")
    /// Loads the records behind the first rows (`SessionWorker.finishDeferredLoad`): an open answers from the folds it
    /// saved, then this job loads the rest. Fired once the library is open; anything that needs records loads sooner.
    @ObservationIgnored let loadJob = JobID("library.load")
    /// Reseals the saved folds that fell behind (`saveForNextOpen`), so the next open answers its first rows without
    /// loading: about 2 s after the last change, a write or a sync pass that landed records, within the budget.
    @ObservationIgnored let resealJob = JobID("library.reseal")
    nonisolated static let resealDelay: Duration = .seconds(2)
    @ObservationIgnored private(set) var syncOn = false
    @ObservationIgnored private(set) var dueOn = false
    @ObservationIgnored private var syncFailures = 0
    @ObservationIgnored private var plannedDue: Int64?
    /// Scheduler calls in the order the session made them (a start then a stop never arrive reversed).
    @ObservationIgnored private var schedulerChain: Task<Void, Never>?
    /// Whether every home this session exchanges with has a live stream (`SessionStreams`): then a home tells the
    /// session when something changed, and nothing polls.
    @ObservationIgnored package var homesLive = false
    var scheduler: LibraryScheduler { worker.configuration.scheduler }
    @ObservationIgnored private var refreshWaiters: [UUID: [CheckedContinuation<Void, Never>]] = [:]
    @ObservationIgnored private var batchNeedsRefresh = false
    @ObservationIgnored private var syncPaused = false
    private var suspended = false
    /// True while the background exchange is stopped (`stopSync()`), for tests.
    var isSyncPaused: Bool { syncPaused }
    @ObservationIgnored private var lockTask: Task<Void, Never>?
    @ObservationIgnored private var lockGeneration: UInt64 = 0
    @ObservationIgnored private(set) var checkpointTask: Task<Void, Never>?
    /// The launch's own listing of the records, used by the first restore instead of a second walk of the folder.
    @ObservationIgnored var openingListing: [MediumEntry]?
    /// The open used it: the folder is looked at once more after the first rows, for what another process wrote meanwhile.
    @ObservationIgnored private var rechecksFolder = false
    @ObservationIgnored private var packTask: Task<Void, Never>?
    /// How long a sync must bring nothing more before what it brought is packed, and how many such waits at most.
    nonisolated static let packDelay: Duration = .seconds(30)
    nonisolated static let packWaits = 4
    /// The library holds saved changes on this device. Known without reading the folder.
    private(set) var hasItems = false
    @ObservationIgnored private var usable = false
    @ObservationIgnored private var caches: [UUID: @MainActor (Set<String>, Bool) -> Void] = [:]
    @ObservationIgnored private(set) var homesConfigured: Bool
    @ObservationIgnored private var commandFailureRevision: UInt64 = 0
    /// Counts the refreshes that moved `ready` to `refreshing`; only the latest such refresh puts `ready` back.
    @ObservationIgnored private var refreshMark: UInt64 = 0
    /// The refresh a refused command started (`handleCommandError`), for hosts and tests that must see its outcome.
    @ObservationIgnored private(set) var refusalRefresh: Task<Void, Never>?
    /// A test seam: awaited by every refresh after the worker answered and before its outcome is published. Nil outside tests.
    @ObservationIgnored var refreshWillFinish: (@MainActor () async throws -> Void)?
    @ObservationIgnored private var retryCreate = false
    @ObservationIgnored private var retryExpiry: LibraryExpirySpec?

    public convenience init(configuration: SessionConfiguration) { self.init(configuration: configuration, expectedAccount: nil) }

    init(configuration: SessionConfiguration, expectedAccount: String?, deviceKeychain: DeviceKeychain? = nil) {
        worker = SessionWorker(configuration: configuration, expectedAccount: expectedAccount, deviceKeychain: deviceKeychain); homesConfigured = !configuration.homes.isEmpty
        if homesConfigured { syncState = .idle }
        let syncJob = syncJob, dueJob = dueJob, packJob = packJob, loadJob = loadJob, resealJob = resealJob
        let sync: @Sendable () async -> JobNext = { [weak self] in await self?.syncPass() ?? .idle }
        let due: @Sendable () async -> JobNext = { [weak self] in await self?.duePass() ?? .idle }
        let worker = worker
        let pack: @Sendable () async -> JobNext = { await worker.packRecords(); return .idle }
        let load: @Sendable () async -> JobNext = { [weak self] in
            let loaded = await worker.finishDeferredLoad()
            let finished = ContinuousClock.now
            await self?.deferredLoadFinished(loaded)
            OpenTiming.note("library.load.after", since: finished)
            return .idle
        }
        let screen: SessionWorker.OpeningScreenSource = { [weak self] in await self?.openingScreen?() }
        let reseal: @Sendable () async -> JobNext = { await worker.saveForNextOpen(screen: screen); return .idle }
        schedule { scheduler in
            await scheduler.register(syncJob, on: [.foreground, .homeEvent, .networkChange], paused: true, run: sync)
            await scheduler.register(dueJob, on: [.foreground], paused: true, run: due)
            await scheduler.register(packJob, on: [.foreground], run: pack)
            await scheduler.register(loadJob, on: [.foreground], run: load)
            await scheduler.register(resealJob, on: [], run: reseal)
        }
    }
    deinit {
        checkpointTask?.cancel(); restoreTask?.cancel(); watchTask?.cancel(); batchTask?.cancel(); packTask?.cancel()
        let scheduler = worker.configuration.scheduler, jobs = [syncJob, dueJob, packJob, loadJob, resealJob], previous = schedulerChain
        Task { await previous?.value; for job in jobs { await scheduler.remove(job) } }
    }

    /// Runs `step` on the scheduler after every step asked before it.
    private func schedule(_ step: @escaping @Sendable (LibraryScheduler) async -> Void) {
        let previous = schedulerChain, scheduler = self.scheduler
        schedulerChain = Task { await previous?.value; await step(scheduler) }
    }
    var relayConfigured: Bool { homesConfigured }

    private func scheduleCheckpoint() {
        guard !suspended else { return }
        checkpointTask?.cancel()
        checkpointTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            if !Task.isCancelled { try? await self?.checkpoint() }
        }
    }

    private func checkpoint() async throws {
        let lease = context, generation = lockGeneration
        do { try await worker.saveCheckpoint(screen: { [weak self] in await self?.openingScreen?() }) }
        catch {
            if canPublish(lease, generation) {
                // Cancellation cannot restore an engine the audit already discarded.
                if case ColophonError.integrity = error, phase == .ready { fail(error) }
                else if !Task.isCancelled, !(error is CancellationError),
                        !(error as? StorageError == .busy && LockActivity.isStopping) { lastError = error.localizedDescription }
            }
            throw error
        }
    }

    /// Starts opening the library now, away from the main actor: call it in the app's initializer, then `restore()`, which
    /// takes what this read. While an app sets itself up and draws its first screen the main actor is busy, and every
    /// return to it in `restore()` would wait behind that. What is written meanwhile is found as for `readAhead`, by the
    /// look at the folder after the first rows.
    public func restoreAhead() {
        guard restoreTask == nil, openingAhead == nil, openingListing == nil, !suspended else { return }
        openingAhead = Task.detached(priority: .userInitiated) { [worker] in try await worker.restoreMarked() }
    }
    /// The first rows this app last kept for `library` (`LibraryFlowSettings.openingScreen`), read without opening it and
    /// without changing anything; nil when there are none for exactly its saved state. For an app that knows which library
    /// it showed last and draws before the flow has decided. A picture: the flow still decides what opens, and the app takes
    /// the rows away when that is something else.
    nonisolated public func keptOpeningScreen(of library: String) async -> Data? {
        await DeviceLibraryFlow.keptScreen(of: library, as: worker.configuration)
    }

    /// A shared completion barrier. Dependent startup work awaits this before using the session.
    public func restore() async {
        if let restoreTask { await restoreTask.value; return }
        guard !suspended else { return }
        let lease = context, generation = lockGeneration
        let task = Task { [weak self] in
            guard let self else { return }
            await startWatching()
            guard canPublish(lease, generation) else { return }
            do {
                let listing = openingListing
                openingListing = nil
                let ahead = openingAhead
                openingAhead = nil
                rechecksFolder = listing != nil || ahead != nil
                let snapshot: SessionSnapshot
                if let ahead { snapshot = try await ahead.value } else { snapshot = try await worker.restore(listing: listing) }
                guard canPublish(lease, generation), !Task.isCancelled else { return }
                apply(snapshot)
            } catch { if canPublish(lease, generation) { fail(error) } }
            startSyncLoop(); startDueLoop()
            // The first rows answer from the saved folds off the engine's queue (`querySavedEarly`); the rest loads now.
            if await worker.hasDeferredLoad { let loadJob = loadJob; schedule { await $0.fire(loadJob, .foreground) } }
            // The scheduler starts in the foreground and fires its foreground jobs only on a change of mode: a cold
            // launch would never pack, and 40,000 loose records stay loose (each launch lists them several times). Once
            // per open, and never beside the deferred load (two whole-library passes at once doubled the peak memory):
            // after it (`deferredLoadFinished`), or now when nothing was deferred. Not a timed run: the budget would
            // defer it behind the load and the sync for as long as the app is open.
            if await !worker.hasDeferredLoad {
                let packJob = packJob; schedule { await $0.fire(packJob, .foreground) }
                recheckFolder()
            }
        }
        restoreTask = task
        await task.value
    }
    public func refresh() async { await refresh(coalescing: false) }
    /// `coalescing`: a refresh for a hint (the folder watcher, the end of an exchange) while the session is ready lists
    /// the folder once and reconciles only when it holds something the engine has not read, or the engine holds
    /// something not yet shown (`SessionWorker.refreshIfStale`). Any other phase takes the full refresh.
    private func refresh(coalescing: Bool) async {
        guard !suspended, !Task.isCancelled else { return }
        let id = UUID(), lease = context, lockEpoch = lockGeneration
        refreshWaiters[id] = []
        defer {
            if let waiters = refreshWaiters.removeValue(forKey: id) {
                for waiter in waiters { waiter.resume() }
            }
        }
        await restore()
        guard canPublish(lease, lockEpoch), !Task.isCancelled else { return }
        let failureRevision = commandFailureRevision
        // A hint's refresh that starts while another is in flight never re-marks: that would make the one in flight
        // stale and drop a snapshot its caller awaits. Both finish; the later one (behind it in the worker gate) applies.
        let marked = phase == .ready && !(coalescing && refreshWaiters.count > 1)
        if marked { phase = .refreshing; refreshMark &+= 1 }
        // This refresh's generation. A refresh that a newer one has since re-marked is stale: its outcome (snapshot or
        // error) is dropped and the phase follows the newer one.
        let generation = refreshMark
        var current: Bool { generation == refreshMark && canPublish(lease, lockEpoch) }
        // A finished refresh never leaves the phase at `refreshing`: whatever path ends it (cancelled, a snapshot apply()
        // ignored, a command failure that set no phase), the phase this refresh replaced comes back.
        defer { if marked, current, phase == .refreshing { phase = .ready } }
        // A command that failed while this refresh was in flight keeps the phase its failure set; a failure that set none
        // leaves the refresh's own outcome to decide.
        var failureHoldsPhase: Bool { failureRevision != commandFailureRevision && phase != .refreshing }
        do {
            // Only a refresh with no other in flight answers from the folder mark: one that re-marks over an unmarked
            // refresh makes that one stale, so it must bring a snapshot of its own.
            let coalesce = coalescing && marked && refreshWaiters.count == 1
            let fresh = coalesce ? try await worker.refreshIfStale() : try await worker.refresh()
            try await refreshWillFinish?()
            guard current, !Task.isCancelled else { return }
            // Nothing new: what is shown is current.
            guard let snapshot = fresh else { return }
            if snapshot.phase == .ready, failureHoldsPhase { return }
            apply(snapshot)
            suggestionUpdates &+= 1
            await startWatching()
        } catch { if current, !Task.isCancelled, !failureHoldsPhase { fail(error) } }
    }
    /// Creates the account for this device: the owner controller, this device's member, and (spec §18) the
    /// configured homes appointed at once. A passkey owner is asked more than once at first run (see
    /// `docs/session.md`); the second unlock is one function and goes away with the engine constructor
    /// over a created account.
    public func create() async {
        await create(expires: nil)
    }

    func create(expires: LibraryExpirySpec?) async {
        await restore()
        guard phase == .noLibrary else { return }
        retryCreate = true
        retryExpiry = expires
        phase = .creating
        let lease = context
        do {
            let snapshot = try await worker.create(expires: expires)
            guard lease == context else { return }
            apply(snapshot); retryCreate = false; retryExpiry = nil; await startWatching(); startSyncLoop(); startDueLoop()
            if homesConfigured, let registered = try? await worker.registerRoutes() { apply(registered) }
        } catch {
            if lease == context {
                if case SessionError.noHome = error { retryCreate = false; lastError = error.localizedDescription; phase = .noLibrary }
                else { fail(error) }
            }
        }
    }
    /// Retries the lifecycle action that failed, including an interrupted create.
    public func retry() async {
        await refresh()
        if retryCreate, phase == .noLibrary { await create(expires: retryExpiry) }
    }
    public var observedRevision: ObservedRevision { .init(context: context, revision: revision, namespaces: namespaceRevisions) }

    /// `claimed`, when given, is the operation's signed `created` instead of now: an app importing old data (a
    /// note written years ago) keeps each item's original date, which rows such as a note's `created` show.
    /// Order stays logical; only that date changes. A claimed date later than now is `SessionError.invalidCommand`.
    @discardableResult public func perform(_ command: DomainCommand, observed: ObservedRevision, claimed: Date? = nil) async throws -> WriteReceipt {
        await restore()
        guard observed.context == context else { throw SessionError.destinationChanged }
        do {
            let (receipt, snapshot) = try await worker.write(command, observed: observed.revision, namespaces: observed.namespaces, claimed: claimed)
            guard observed.context == context else { throw SessionError.destinationChanged }
            apply(snapshot)
            if homesConfigured { requestSync() }
            return receipt
        } catch let refusal as SessionRefusal {
            if observed.context == context { apply(refusal.snapshot); lastError = refusal.error.localizedDescription }
            throw refusal.error
        } catch {
            if observed.context == context { handleCommandError(error) }
            throw error
        }
    }
    /// Writes `commands` in order as one batch: for an import, a backfill or any run of many writes. Each command is
    /// signed and admitted on its own, as `perform(_:observed:claimed:)` admits it, and its records are stored before the
    /// next command is signed. The batch reconciles once, publishes one snapshot and asks for one sync. Returns a receipt
    /// per command, in order.
    ///
    /// The whole batch is refused, with nothing written, by the errors a single write gives before it signs:
    /// `SessionError.destinationChanged`, `.notReady` and `.staleRevision`, and `.invalidCommand` for more than
    /// `maximumBatchCount` commands. After that the batch stops at the first command that fails: one this session does not
    /// write (its namespace, a payload over its ceiling), one the engine refuses (a spent write budget, an expired grant;
    /// the engine's clock advances before each command, as between separate writes), a failure of the keys, or a store
    /// that refuses its records. The error is then a `BatchInterruption`: `index` names that command, `error` is what the
    /// single write would have thrown for it, and `receipts` are those of the commands before it, which are durable and
    /// visible. That command and every one after it are not written, except when the store failed in a way that cannot
    /// be read back: then `error` is `StorageError.unavailable` saying the command may have been recorded, and the next
    /// refresh shows whether it was. Once a command is durable its receipt is returned, or carried by the
    /// `BatchInterruption`, whatever happens next: a snapshot that cannot be built afterwards is reported in `lastError`
    /// and followed by a refresh, and a session that moved to another library meanwhile still returns the receipts of the
    /// one it wrote to. An empty batch writes nothing and returns no receipts. Claimed dates are not taken here; write
    /// those with `perform(_:observed:claimed:)`.
    @discardableResult public func perform(_ commands: [DomainCommand], observed: ObservedRevision) async throws -> [WriteReceipt] {
        await restore()
        guard observed.context == context else { throw SessionError.destinationChanged }
        guard commands.count <= Self.maximumBatchCount else { throw SessionError.invalidCommand }
        guard !commands.isEmpty else { return [] }
        do {
            let written = try await worker.write(commands, observed: observed.revision, namespaces: observed.namespaces)
            publishAfterBatch(written.snapshot, lease: observed.context)
            return written.receipts
        } catch let refusal as SessionRefusal {
            if observed.context == context { apply(refusal.snapshot); lastError = refusal.error.localizedDescription }
            throw refusal.error
        } catch let stop as BatchStop {
            if let snapshot = stop.snapshot { publishAfterBatch(snapshot, lease: observed.context) }
            if observed.context == context { handleCommandError(stop.error) }
            throw BatchInterruption(receipts: stop.receipts, index: stop.index, error: stop.error)
        } catch {
            if observed.context == context { handleCommandError(error) }
            throw error
        }
    }
    /// After a durable batch: publishes its snapshot and asks for a sync. A snapshot that could not be built is reported
    /// in `lastError` and a refresh publishes the next one; it never turns the durable batch into a failure. A session that
    /// moved to another library meanwhile publishes nothing.
    private func publishAfterBatch(_ snapshot: Result<SessionSnapshot, any Error>, lease: UUID) {
        guard lease == context else { return }
        switch snapshot {
        case .success(let snapshot): apply(snapshot)
        case .failure(let error):
            lastError = error.localizedDescription
            let generation = lockGeneration
            refusalRefresh = Task { [weak self] in
                guard let self, canPublish(lease, generation) else { return }
                await refresh()
            }
        }
        if homesConfigured { requestSync() }
    }
    /// Approves a member's request with the owner controller (a passkey owner is asked to confirm), spending
    /// `pairing`: confirmed on this device for exactly this request's key (spec §9.1), by the six-digit code
    /// (`beginApproval`, `approvalCode`, then `pairing.confirm()` once the person saw the same digits on both
    /// devices) or by `scanRequest`. Any other pairing is refused; a pairing is spent whatever the answer.
    /// This overload omits services. In `grant`, a field left nil inherits the request; a field given must narrow it: an expiry later than a requested
    /// one or a write budget larger than a requested one is `SessionError.invalidCommand`, and the pairing is not spent.
    public func approve(_ request: AccessRequest, pairing: AccountPairing, grant: RecordGrantOptions? = nil) async throws {
        try await approve(request, pairing: pairing, services: ServiceGrant(services: []), grant: grant)
    }
    /// Approves a request that asks for services (spec §10.1), narrowed by `services` (the services granted, an expiry,
    /// conditions) and, for its records, by `grant`. A grant wider than the request is `SessionError.invalidCommand`, and
    /// the pairing is not spent.
    public func approve(_ request: AccessRequest, pairing: AccountPairing, services: ServiceGrant, grant: RecordGrantOptions? = nil) async throws {
        try await approve(request, pairing: pairing, terms: {
            // Both are judged against the request as signed, read from the signed bytes and never from the caller's view of
            // them: a substituted request then reaches the core, which refuses it and spends the pairing (§9.1).
            let signed = try accountRequestInfo(raw: request.record).termsJson
            if let grant { try SessionWorker.checkBounds(requestTerms: signed, options: grant) }
            let records = grant.map { SessionWorker.narrowed(requestTerms: signed, options: $0) } ?? signed
            return try SessionWorker.narrowed(requestTerms: records, grant: services)
        })
    }
    private func approve(_ request: AccessRequest, pairing: AccountPairing, terms: () throws -> String) async throws {
        await restore()
        let lease = context
        do {
            let snapshot = try await worker.approve(request, pairing: pairing, terms: try terms())
            if lease == context { apply(snapshot) }
        } catch { if lease == context { handleCommandError(error) }; throw error }
    }

    /// Approves this device's own request with the owner controller (Colophon 0.5.7): the request this session made
    /// (`exportRequest()`), read as the scan path reads it, and approved with services omitted. For a device whose owner controller
    /// is a key it holds (a passkey with a slot of its own) and that is not a member yet: a recovery, or a join approved
    /// without another device (`ColophonJoin.approveOwnJoinWithPasskey`). With `expected`, only when the stored request is
    /// exactly those bytes. A session that is not waiting for approval, or a stored request that is not this device's (or
    /// not `expected`), is `SessionError.invalidCommand`, before any key is asked.
    public func approveOwnRequest(expected: Data? = nil) async throws {
        await restore()
        guard let member = memberID else { throw SessionError.notReady }
        guard phase == .waitingForApproval else { throw SessionError.invalidCommand }
        let raw = try await exportRequest()
        if let expected, raw != expected { throw SessionError.invalidCommand }
        let scanned = try await scanRequest(raw)
        guard scanned.request.id == member else { throw SessionError.invalidCommand }
        try await approve(scanned.request, pairing: scanned.pairing)
    }

    // MARK: Calls for services (§12)

    /// Signs a call (spec §12.2) for `audience` and `purpose` with `argsJSON` (a JSON object) by this device's member key
    /// and returns its bytes base64url-encoded, ready for `Authorization: Colophon <call>`. Refused locally, with nothing
    /// sent: a service this session did not ask for (`refused:outOfScope`, before the key is asked), and any call the
    /// core's own §12.3 check refuses over what this device holds (its grant's services, expiry or conditions, a
    /// revocation it holds). Sign a fresh call for each request: a home refuses a replay.
    public func signCall(audience: String, purpose: String, argsJSON: String) async throws -> String {
        await restore()
        return SessionWorker.base64url(try await worker.signCall(audience: audience, purpose: purpose, argsJSON: argsJSON))
    }

    /// The `Authorization` value for the home's inbox of join requests (`HomeInbox.list` and `decline`): a fresh
    /// `colophon.home.read` call for `method path` by this device's member key, `Colophon <call>`, and the library's place
    /// at the home it is for (pass it as their `base`). A session with no home, or a path outside `/requests`, throws.
    public func inboxCall(method: String, path: String) async throws -> (authorization: String, home: URL) {
        await restore()
        let signed = try await worker.inboxCall(method: method, path: path)
        return ("Colophon " + SessionWorker.base64url(signed.call), signed.home)
    }

    /// Provisions a slot at a home's door by this member's grant (the reference home's gate `"grant"`, relay/README.md):
    /// signs a fresh call for `audience` with purpose `home.provision` and args exactly the body
    /// `{"account","base","slot"}`, POSTs the body to `door` with `Content-Type: application/json`, its `Content-Length`
    /// and `Authorization: Colophon <call>`, and returns the home's signed member request (§9.1). So it plugs into
    /// `HomeConfiguration.request`: `request: { account in try await rig.provisionRequest(door: door, audience: audience,
    /// slot: slot, base: base, account: account) }`. A refusal is a `ProvisionRefusal` with the door's status and code;
    /// the signer's own refusal is the engine's error and sends nothing. `transport` defaults to
    /// `URLSessionHomeTransport` (`allowsLoopbackHTTP` for a test door on loopback).
    public func provisionRequest(door: URL, audience: String, slot: String, base: String, account: String,
                                 transport: (any HomeTransport)? = nil, allowsLoopbackHTTP: Bool = false) async throws -> Data {
        let body = SessionWorker.canonicalJSON(["account": account, "base": base, "slot": slot]) ?? "{}"
        let call = try await signCall(audience: audience, purpose: "home.provision", argsJSON: body)
        let bytes = Data(body.utf8)
        let sender = transport ?? URLSessionHomeTransport(allowingLoopbackHTTP: allowsLoopbackHTTP)
        let answer = try await sender.send(HttpRequest(ticket: 0, home: "", method: .post, url: door.absoluteString, headers: [
            Header(name: "Content-Type", value: "application/json"), Header(name: "Content-Length", value: String(bytes.count)),
            Header(name: "Authorization", value: "Colophon \(call)"),
        ], body: bytes))
        if answer.status == 200 { return answer.body }
        let refusal = HomeRefusal(status: answer.status, headers: answer.headers, body: answer.body)
        throw ProvisionRefusal(status: Int(answer.status), code: refusal?.code, retryAfterSeconds: refusal?.retryAfterSeconds)
    }

    // MARK: Pairing before approval (§7.3)

    /// The joining device, code path: a pairing for this device's member key. Send `pairing.commitment()` to the
    /// approving device; when its nonce arrives, `pairing.receiveNonce(na:)` gives the reveal to send back and
    /// `pairing.digits()` the six digits to show. The person compares them with the approving device's: on a
    /// match `pairing.confirm()`, otherwise `rejectPairing(_:)` (and the approving device aborts too).
    public func beginJoinPairing() async throws -> AccountPairing { await restore(); return try await worker.beginJoinPairing() }
    /// The approving device's person starts a ceremony for one incoming commitment: send `nonce` back. Call it only
    /// when the person asked (an incoming commitment is never started by itself). One ceremony at a time: while one is
    /// live (not confirmed, rejected or abandoned, and younger than ten minutes) another is refused; every start counts
    /// toward five an hour until it confirms (§7.3).
    public func beginApproval(commitment: Data) async throws -> ApprovalStart {
        await restore(); return try await worker.beginApproval(commitment: commitment)
    }
    /// The approving device received the joining device's reveal: the six digits to show. A reveal that does not
    /// open the commitment aborts (`pairing:commitmentMismatch`) and counts as a failure.
    public func approvalCode(pairing: AccountPairing, e: Data, nb: Data) async throws -> String {
        try await worker.approvalCode(pairing: pairing, e: e, nb: nb)
    }
    /// The codes differed or the person stopped: the session ends on this device and counts as a failure.
    public func rejectPairing(_ pairing: AccountPairing) async throws { try await worker.rejectPairing(pairing) }
    /// Ends a ceremony this device started (the person cancelled, the other device went away). It stays counted.
    public func abandonApproval(_ pairing: AccountPairing) async throws { try await worker.abandonApproval(pairing) }
    /// The approving device scanned a request from the joining device's screen (its canonical envelope, §9.1).
    /// Nothing is stored; approve the result's request with its pairing.
    public func scanRequest(_ data: Data) async throws -> ScannedRequest {
        await restore(); return try await worker.scanRequest(data)
    }
    /// Suggests `command` in a namespace this member may propose in (`SessionConfiguration.proposeNamespaces`): nothing
    /// changes until a person with write access accepts it (`suggestions(in:)`, `resolve`). Refused like `perform` before
    /// it signs (`destinationChanged`, `notReady`, `staleRevision`, `invalidCommand` for a namespace it may not propose in).
    @discardableResult public func propose(_ command: DomainCommand, observed: ObservedRevision) async throws -> WriteReceipt {
        guard case .operation(let id) = try await propose(command, observed: observed, chat: nil) else {
            throw SessionError.invalidCommand
        }
        return .saved(operationID: id)
    }

    /// The collections this library declares, read from its verified history. It throws when the read fails (the library
    /// isn't open, or its answer doesn't parse), so a caller can tell a library that verifiably lacks a collection (an empty
    /// or partial set) from one it couldn't read (a thrown error: show the failed lookup and Retry, never a fallback).
    public func declaredNamespaces() async throws -> Set<String> {
        await restore()
        return try await worker.declaredNamespaces()
    }

    func propose(_ command: DomainCommand, observed: ObservedRevision, chat: ChatProposal?) async throws -> ProposalReceipt {
        await restore()
        guard observed.context == context else { throw SessionError.destinationChanged }
        do {
            let (receipt, snapshot) = try await worker.propose(command, observed: observed.revision, namespaces: observed.namespaces, chat: chat)
            guard observed.context == context else { throw SessionError.destinationChanged }
            apply(snapshot)
            suggestionUpdates &+= 1
            if homesConfigured { requestSync() }
            return receipt
        } catch let refusal as SessionRefusal {
            if observed.context == context { apply(refusal.snapshot); lastError = refusal.error.localizedDescription }
            throw refusal.error
        } catch {
            if observed.context == context { handleCommandError(error) }
            throw error
        }
    }
    /// What apps and agents with propose access suggested in `namespace`, waiting for a person (spec §11.6).
    public func suggestions(in namespace: String) async throws -> [Suggestion] {
        await restore(); return try await worker.suggestions(namespace: namespace)
    }
    /// Accepts or declines `suggestions` (all in one namespace) with this member's write access. Accepting folds each as the
    /// suggester's own change; declining leaves it unfolded. Either way it no longer waits.
    public func resolve(_ suggestions: [Suggestion], accept: Bool, observed: ObservedRevision) async throws {
        await restore()
        guard observed.context == context else { throw SessionError.destinationChanged }
        guard let namespace = suggestions.first?.namespace, suggestions.allSatisfy({ $0.namespace == namespace }) else {
            throw SessionError.invalidCommand
        }
        do {
            let snapshot = try await worker.resolve(namespace: namespace, proposals: suggestions.map(\.id), accept: accept,
                                                    observed: observed.revision, namespaces: observed.namespaces)
            guard observed.context == context else { throw SessionError.destinationChanged }
            apply(snapshot)
            suggestionUpdates &+= 1
            if homesConfigured { requestSync() }
        } catch let refusal as SessionRefusal {
            if observed.context == context { apply(refusal.snapshot); lastError = refusal.error.localizedDescription }
            throw refusal.error
        } catch {
            if observed.context == context { handleCommandError(error) }
            throw error
        }
    }
    /// What one named act of the library's law would change, before anyone signs: the keys that gain or lose something,
    /// what doing it needs, and its warnings, as the core words them. `arguments` is the act's one JSON object, for
    /// example `app.add` with `{"keys": [...], "nonce": "...", "scope": {"reading.books": "write"}}`.
    public func previewAct(_ act: String, arguments: Data) async throws -> Data {
        await restore()
        return try await worker.previewAct(act, arguments: arguments)
    }
    /// When an app loses writing access, show the owner the supplied preview and ask to sync
    /// one last time. Edits still offline elsewhere will be excluded. Declining throws
    /// `SessionError.finalSyncDeclined`. A completed act remains successful if the session changes.
    public func performAct(_ act: String, arguments: Data,
                           confirmFinalSync: (@MainActor @Sendable (Data) async throws -> Bool)? = nil) async throws {
        try await applyAct(act, arguments: arguments, confirmFinalSync: confirmFinalSync)
    }
    /// Hosted libraries must reach every home to collect the member’s work before signing.
    /// By default the signed removal is sent on the next exchange. Set publish to wait
    /// for every home to receive it. A library with a delay needs an explicit law proposal.
    public func revoke(memberID: String, publish: Bool = false) async throws {
        try await removeMember(memberID, mode: publish ? .revokeAndPublish : .revokeLocally)
    }
    /// Gives `memberID` a new end for its access (`renew`): later than it had, or again after it ended.
    public func renewAccess(memberID: String, until end: Date, reviewed: LibraryRenewal? = nil,
                            extendingActive: Bool = false) async throws {
        await restore()
        let lease = context, generation = lockGeneration
        do {
            let snapshot = try await worker.renew(member: memberID, expiresMs: Int64((end.timeIntervalSince1970 * 1000).rounded()),
                                                  reviewed: reviewed, extendingActive: extendingActive)
            if canPublish(lease, generation) { apply(snapshot) }
        } catch {
            if canPublish(lease, generation) { handleCommandError(error) }
            throw error
        }
    }
    /// When the first waiting change of the library's rules takes effect; nil when none waits.
    func lawWaitingDue() async -> Date? {
        await restore()
        return try? await worker.lawWaitingDue()
    }
    /// How long this library's rules make a change wait before it takes effect; zero when changes take effect at once.
    public func changeDelay() async -> TimeInterval {
        await restore()
        return (try? await worker.lawDelay()) ?? 0
    }
    func removeMember(_ memberID: String, mode: SessionWorker.ActMode) async throws {
        let arguments = try JSONEncoder().encode(["key": memberID])
        try await applyAct("device.remove", arguments: arguments, mode: mode)
    }
    func editAccess(arguments: Data, reviewed: LibraryRenewal?) async throws {
        try await applyAct("member.access", arguments: arguments, reviewed: reviewed)
    }

    private func applyAct(_ act: String, arguments: Data, mode: SessionWorker.ActMode = .law,
                          reviewed: LibraryRenewal? = nil,
                          confirmFinalSync: (@MainActor @Sendable (Data) async throws -> Bool)? = nil) async throws {
        await restore()
        let lease = context, generation = lockGeneration
        do {
            let snapshot = try await worker.performAct(act, arguments: arguments, mode: mode, reviewed: reviewed,
                                                       confirmFinalSync: confirmFinalSync)
            if canPublish(lease, generation) { apply(snapshot) }
        } catch SessionError.finalSyncDeclined {
            throw SessionError.finalSyncDeclined
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            // A signed change is already local. Show it even when a home did not
            // acknowledge it, so the next step is a sync rather than a second signature.
            if error is SessionWorker.PendingRetirement {
                guard canPublish(lease, generation) else { throw SessionError.publicationUncertain }
                await refresh()
                guard canPublish(lease, generation) else { throw SessionError.publicationUncertain }
                throw error
            }
            if case SessionError.publicationUncertain = error, canPublish(lease, generation) { await refresh() }
            if canPublish(lease, generation) { handleCommandError(error) }
            throw error
        }
    }
    /// Declares Colophon's shared catalog (`LibraryCatalog`) in a library that lacks part of it, and gives this device
    /// write access to it, when this device holds the library's own key as a device key. A passkey owner is never asked:
    /// nothing happens then, and another device or the CLI declares it. Safe to call on every open; it writes only what is
    /// missing.
    public func ensureCatalog(_ catalog: [CatalogNamespace] = LibraryCatalog.defaultNamespaces) async throws {
        await restore()
        let lease = context
        // Housekeeping, not a command the person gave: a failure is thrown to the caller and not shown as `lastError`.
        guard let snapshot = try await worker.ensureCatalog(catalog) else { return }
        if lease == context { apply(snapshot) }
    }
    func removeLibraryKey(_ id: String, replacement: String? = nil, keeping keys: [any AsyncKeyProvider] = [],
                          forBringIn: Bool = false) async throws {
        await restore()
        let lease = context
        let snapshot = try await worker.removeLibraryKey(id, replacement: replacement, keeping: keys, forBringIn: forBringIn)
        guard lease == context else { throw SessionError.destinationChanged }
        apply(snapshot)
    }
    /// Leaves locally; does not revoke the member or delete the person's records.
    public func leave() async throws {
        await restore()
        try await worker.leave()
        stopSync()
        invalidateContext(); phase = .noLibrary
    }
    /// Revoked identities need fresh, independently persisted keys; unchanged requests are immutable.
    public func rejoin(keys: any AsyncKeyProvider) async {
        await restore()
        invalidateContext(); phase = .opening
        let lease = context
        do { let snapshot = try await worker.rejoin(keys: keys); guard lease == context else { return }; apply(snapshot); await startWatching(); startSync() }
        catch { if lease == context { fail(error) } }
    }
    /// This device's own signed membership request (its canonical envelope), to show as a QR code for the approving
    /// device to scan (`scanRequest`).
    public func exportRequest() async throws -> Data { await restore(); return try await worker.exportRequest() }

    /// The tools this device's member can call (the engine's `tools_json`: a JSON array of `{name, description, inputSchema,
    /// effect}`), which `LibraryTools` narrows for a chat app paired through the gateway.
    public func tools() async throws -> Data {
        await restore()
        guard hasUsableContent else { throw SessionError.notReady }
        return try await worker.tools()
    }
    /// Writes a display label using this member's existing grant and local controller link.
    @discardableResult public func rename(_ id: String, _ name: String) async throws -> WriteReceipt {
        let (result, observed) = try await queryObserving(
            namespace: "library.names", name: "get", arguments: Data(#"{"kind":"names","id":"names"}"#.utf8)
        )
        let record = try JSONSerialization.jsonObject(with: result, options: .fragmentsAllowed) as? [String: Any]
        guard record?["ok"] as? Bool != false else { throw SessionError.invalidCommand }
        let value = record?["value"] as? [String: Any]
        var labels = value?["labels"] as? [String: String] ?? [:]
        labels[id] = name
        struct Names: Encodable, Sendable {
            let id = "names"
            let labels: [String: String]
        }
        let command = try DomainCommand(namespace: "library.names", kind: "names", payload: Names(labels: labels))
        return try await perform(command, observed: observed)
    }

    /// A display label or the short ID. Keep the ID visible when confirming an identity.
    public func displayName(_ id: String) async -> String {
        let fallback = String(id.prefix(8))
        guard let arguments = try? JSONEncoder().encode(["id": id]),
              let result = try? await query(namespace: "library.names", name: "displayName", arguments: arguments),
              let label = (try? JSONDecoder().decode([String: String].self, from: result))?["name"]
        else { return fallback }
        return label
    }

    /// Reads a bounded core query. Results are fenced against namespace and identity changes.
    public func query(namespace: String, name: String, arguments: Data) async throws -> Data {
        try await query(namespace: namespace, name: name, arguments: arguments) { $0 }
    }
    /// `query`, with the answer read by `reading` off the main actor before it comes back: a large answer doesn't wait
    /// for the main actor twice. Fenced the same way: what `reading` made of an answer that went stale is dropped.
    public func query<Value: Sendable>(namespace: String, name: String, arguments: Data,
                                       reading: @escaping @Sendable (Data) async throws -> Value) async throws -> Value {
        await restore()
        guard hasUsableContent else { throw SessionError.notReady }
        let lease = context
        let observed = namespaceRevisions[namespace, default: 0]
        let read: Result<Value, any Error>
        do {
            read = try await Self.answer(worker, namespace: namespace, name: name, arguments: arguments, reading: reading)
            guard context == lease, hasUsableContent, namespaceRevisions[namespace, default: 0] == observed else { throw SessionError.staleRevision }
        } catch {
            if context == lease { handleReadError(error) }
            throw error
        }
        // What `reading` threw is the caller's: the session read what it was asked for.
        return try read.get()
    }
    @concurrent private nonisolated static func answer<Value: Sendable>(_ worker: SessionWorker, namespace: String, name: String, arguments: Data,
                                                                        reading: @Sendable (Data) async throws -> Value) async throws -> Result<Value, any Error> {
        let bytes = try await worker.query(namespace: namespace, name: name, arguments: arguments)
        do { return .success(try await reading(bytes)) } catch { return .failure(error) }
    }
    /// Reads a bounded core query and returns it with what it read: the `ObservedRevision` taken before the read. A
    /// namespace that moves while the query runs does not fail it (the result is a valid read of the earlier state);
    /// a write bound to the returned revision is refused as `staleRevision` if a namespace it touches has moved since.
    /// Still refused, as `query` is, when the session locks, loses access or changes library meanwhile.
    public func queryObserving(namespace: String, name: String, arguments: Data) async throws -> (result: Data, observed: ObservedRevision) {
        await restore()
        guard hasUsableContent else { throw SessionError.notReady }
        let lease = context
        let observed = observedRevision
        do {
            let bytes = try await worker.query(namespace: namespace, name: name, arguments: arguments)
            guard context == lease, hasUsableContent else { throw SessionError.staleRevision }
            return (bytes, observed)
        } catch {
            if context == lease { handleReadError(error) }
            throw error
        }
    }
    /// The namespace's fold as the engine reports it (`view_json`: `{"ok":…,"value":{"admitted":[…],…}}`), unchanged, for
    /// screens and tests that read a kind no domain kit folds. The Kotlin session's `view(namespace)`.
    /// Fenced as `query` is: a fold that returns after the session locked, lost access or changed account is `staleRevision`.
    public func view(namespace: String) async throws -> Data {
        await restore()
        guard hasUsableContent else { throw SessionError.notReady }
        let lease = context
        let observed = namespaceRevisions[namespace, default: 0]
        do {
            let bytes = try await worker.view(namespace: namespace)
            if let afterViewForTests { await afterViewForTests() }
            guard context == lease, hasUsableContent, namespaceRevisions[namespace, default: 0] == observed else { throw SessionError.staleRevision }
            return bytes
        } catch {
            if context == lease { handleCommandError(error) }
            throw error
        }
    }
    /// Tests only: runs between the worker's answer to `view` and the fence.
    @ObservationIgnored var afterViewForTests: (@MainActor () async -> Void)?
    /// The exact authority head this session's verifier has accepted, including while this member waits
    /// for approval. The read waits for initial restoration and does not refresh the record store.
    /// Throws if this verifier is stopped, has seen an authority reorganization, or cannot vouch
    /// for the current branch.
    /// When this test library ends, as its own signed history says; nil for a library that lasts. A library past its
    /// end no longer syncs: its home lets the place go.
    public func testLibraryEnd() async -> Date? { await worker.testLibraryEnd() }

    public func acceptedAuthorityHead() async throws -> (account: String, sequence: UInt64, digest: String) {
        try Task.checkCancellation()
        let lease = context
        await restore()
        try Task.checkCancellation()
        guard lease == context else { throw SessionError.destinationChanged }
        let head = try await worker.acceptedAuthorityHead()
        try Task.checkCancellation()
        guard lease == context, libraryID == head.account else { throw SessionError.destinationChanged }
        guard phase != .locked else { throw SessionError.notReady }
        return head
    }

    /// The verified history as the engine reports it (JSON). Explicit: normal screens use named queries.
    public func ledger() async throws -> Data { await restore(); return try await worker.ledger() }

    // MARK: Adding a device, pending changes

    /// Adds a controller key (a second device's owner key, a passkey, a security key). The owner confirms.
    /// Use `immediate: false` for control or recovery roles: the change is a transition, and once it is final this session
    /// builds the key's own slot by itself after a sync pass (see `appointHomes`). That waiting request lives in memory
    /// only: after a relaunch, repeat the call to finish the slot (it signs nothing twice).
    /// `cosigners`: other keys of the library this device can ask for (a passkey). When the owner and they are every key
    /// that can change the library (at least two), the transition is a full set and due at once rather than after the
    /// library's delay (spec §8.7).
    public func addController(_ key: any AsyncKeyProvider, label: String, roles: [ControllerRole] = [.approve], immediate: Bool = true,
                              cosigners: [any AsyncKeyProvider] = []) async throws {
        if !immediate, roles.contains(.control) || roles.contains(.recover) {
            _ = try await appointHomes([], adding: (key, label, roles), cosigners: cosigners)
            return
        }
        await restore()
        let descriptor = try await key.keyDescriptor()
        let spec = ControllerSpec(key: descriptor, label: label, roles: roles, verification: descriptor.form == .webauthn, holder: nil, audiences: [])
        do { apply(try await worker.addController(spec, mode: immediate ? .immediate : .transition, possession: key, cosigners: cosigners)) } catch { handleCommandError(error); throw error }
    }
    /// Appoints `homes` to an account that has none yet (one created with `createWithoutHome`), and with `adding` adds that
    /// controller (a passkey, say, with roles `[.control, .recover]`), in ONE transition (spec §8.7) the owner signs with the
    /// new key's possession proof. With no home before it, it is recorded at once and final (§13.1): the new controller then
    /// builds its own slot, so it unlocks alone, and this session starts syncing with the homes at once (no relaunch; pass
    /// the same homes in `SessionConfiguration.homes` on the next launch). With a home already current the transition waits
    /// out its delay: the call submits each transition it waits on like `proposeTransition` and answers `.pending(transitions:)`.
    /// While it waits, this session keeps the request in memory (never the key's secrets, which stay with its provider)
    /// and, after a sync pass that finds the new key current with no slot of its own, finishes that slot itself; nothing is
    /// signed again. A key that leaves the history (its transition vetoed or refused) drops the request.
    ///
    /// Idempotent: called again after a crash or a `.pending`, it finishes what the account shows is not done, and never
    /// adds the controller or appoints a home twice. A home's `request` is called only while no current or pending
    /// appointment names its endpoint; a request that names another account or not that endpoint, or a key already present
    /// with another label or roles, is `invalidCommand` before anything is signed.
    @discardableResult
    public func appointHomes(_ homes: [HomeConfiguration], adding: (key: any AsyncKeyProvider, label: String, roles: [ControllerRole])? = nil,
                             cosigners: [any AsyncKeyProvider] = []) async throws -> HomesAppointment {
        await restore()
        var added: (spec: ControllerSpec, key: any AsyncKeyProvider)?
        if let adding {
            let d = try await adding.key.keyDescriptor()
            added = (ControllerSpec(key: d, label: adding.label, roles: adding.roles, verification: d.form == .webauthn, holder: nil, audiences: []), adding.key)
        }
        var outcome: HomesAppointment
        do { let (o, snapshot) = try await worker.appointHomes(homes, adding: added, cosigners: cosigners); outcome = o; apply(snapshot) }
        catch { handleCommandError(error); throw error }
        if !homes.isEmpty, !homesConfigured { homesConfigured = true; syncState = .idle }
        startSyncLoop()
        if case .pending(let digests) = outcome {
            for digest in digests { await submitUntilReceipted(digest, kind: .transition) }
            // A full set (spec §8.7) is recorded as soon as the homes receipt it. One more pass stores the recording on
            // this device, and the same call then finishes the rest (the new key's slot) and answers `.done`; it signs
            // nothing again. A change waiting out the library's delay answers the same `.pending`.
            _ = await syncNow()
            do { let (o, snapshot) = try await worker.appointHomes(homes, adding: added, cosigners: cosigners); outcome = o; apply(snapshot) }
            catch { handleCommandError(error); throw error }
        }
        if let added, let id = try? KeyCustody.keyID(of: added.spec) {
            if case .pending = outcome { waitingSlots[id] = WaitingSlot(key: added.key, spec: added.spec, cosigners: cosigners) }
            else { waitingSlots[id] = nil }
        }
        if homesConfigured, let registered = try? await worker.registerRoutes() { apply(registered) }
        return outcome
    }
    /// A key `appointHomes` added whose own slot waits for the key to be current. In memory only: a relaunch drops it.
    private struct WaitingSlot { let key: any AsyncKeyProvider; let spec: ControllerSpec; let cosigners: [any AsyncKeyProvider] }
    @ObservationIgnored private var waitingSlots: [String: WaitingSlot] = [:]
    /// After a sync pass: one attempt for each waiting key that is now current with no slot of its own (step 5 of
    /// `appointHomes`, which signs nothing twice). A failure keeps the request for the next pass, with the error shown.
    private func finishWaitingSlots() async {
        guard !waitingSlots.isEmpty, phase == .ready else { return }
        for (id, waiting) in waitingSlots {
            do {
                switch try await worker.addedKey(id) {
                case .waiting: continue
                case .slotted, .gone: waitingSlots[id] = nil
                case .current:
                    let (outcome, snapshot) = try await worker.appointHomes([], adding: (waiting.spec, waiting.key), cosigners: waiting.cosigners)
                    apply(snapshot)
                    if outcome == .done { waitingSlots[id] = nil }
                }
            } catch {
                lastError = error.localizedDescription
            }
        }
    }
    /// The existing device's half of "add a device": after both screens showed the same digits, seals the
    /// vault seed to the new device. See `AccountPairing`.
    public func transferSeed(pairing: AccountPairing) async throws -> SealedSeed { await restore(); return try await worker.transferSeed(pairing: pairing) }
    /// The new device's half: takes the sealed seed and builds this controller's own slot.
    public func acceptSeedTransfer(key: PairingTransferKey, pairing: AccountPairing, sealed: SealedSeed, label: String) async throws {
        await restore()
        do { apply(try await worker.acceptSeedTransfer(key: key, pairing: pairing, sealed: sealed, label: label)) }
        catch { handleCommandError(error); throw error }
    }
    /// The removal follow-up (§17.5, `duties.removals`): in one action, revokes the members and removes the controllers a
    /// removed key admitted since its removal's anchor.
    public func removeFollowUp(seq: UInt64) async throws {
        await restore()
        do { apply(try await worker.removeFollowUp(seq: seq)) } catch { handleCommandError(error); throw error }
    }
    /// The person keeps what a removed key admitted; the follow-up is not shown again.
    public func keepFollowUp(seq: UInt64) async throws {
        await restore()
        do { apply(try await worker.keepFollowUp(seq: seq)) } catch { handleCommandError(error); throw error }
    }
    /// One call to veto a pending transition (§17.5): signs with the keys this device holds, stores the
    /// veto, and submits it to every home until all acknowledge it, the change settles or 300 s pass.
    public func veto(_ transition: String) async throws {
        await restore()
        let lease = context, generation = lockGeneration
        let digest: String
        do {
            let (id, snapshot) = try await worker.veto(transition)
            guard canPublish(lease, generation) else { throw SessionError.staleRevision }
            apply(snapshot)
            digest = id
        } catch {
            if canPublish(lease, generation) { handleCommandError(error) }
            throw error
        }
        await submitUntilReceipted(digest, kind: .veto, vetoOf: transition)
    }
    /// Proposes a change to the account (spec §8.7: homes, keyring, policy), signed with the owner's keys, and submits it
    /// to every current home, retrying until each has receipted it or 300 s have passed (`duties.submissions`).
    /// `cosigners`: other keys of the library this device can ask for (a passkey, a security key). Signed by the owner and
    /// all of them; when those are every key that can change the library, the change is a full set and takes effect as
    /// soon as the homes receipt it (spec §8.7).
    @discardableResult public func proposeTransition(_ changeJSON: String, cosigners: [any AsyncKeyProvider] = []) async throws -> String {
        await restore()
        let digest: String
        do { let (d, snapshot) = try await worker.submitTransition(changeJSON, cosigners: cosigners); digest = d; apply(snapshot) } catch { handleCommandError(error); throw error }
        await submitUntilReceipted(digest, kind: .transition)
        return digest
    }
    /// Signs a dead transition this device signed again (§17.5 quorum rule) and submits the new one.
    @discardableResult public func resign(_ transition: String) async throws -> String {
        await restore()
        let digest: String
        do { let (d, snapshot) = try await worker.resign(transition); digest = d; apply(snapshot) } catch { handleCommandError(error); throw error }
        await submitUntilReceipted(digest, kind: .transition)
        return digest
    }
    /// Suspends `key` while `transition` is pending (§8.7), and submits it to every home like a veto.
    public func suspend(key: String, while transition: String) async throws {
        await restore()
        let digest: String
        do { let (d, snapshot) = try await worker.suspend(key: key, transition: transition); digest = d; apply(snapshot) } catch { handleCommandError(error); throw error }
        await submitUntilReceipted(digest, kind: .suspend)
    }
    /// Records that the person has seen one activation (`notices.unseenActivations`). It marks that activation only:
    /// a pending transition stays in `notices.pending` until it is vetoed, activates or is dead.
    public func acknowledgeActivation(seq: UInt64) async {
        do { apply(try await worker.acknowledgeActivation(seq: seq)) } catch { lastError = error.localizedDescription }
    }
    /// How many homes hold a verified receipt for a transition, out of how many the account names.
    public func receipts(for object: String) async throws -> (receipted: Int, homes: Int) { let c = try await worker.receipts(for: object); return (c.receipted, c.homes) }

    /// §17.5 submission: an exchange with every home (which submits pending objects to each directly), repeated until
    /// all homes acknowledge it, the change settles or the deadline passes. The outcome is published in `duties.submissions`.
    func submitUntilReceipted(_ object: String, kind: Submission.Kind, vetoOf transition: String? = nil,
                              deadline: Duration = .seconds(300)) async {
        guard homesConfigured, !object.isEmpty else { return }
        let lease = context, generation = lockGeneration
        let end = ContinuousClock.now + deadline
        var delay = 0.5
        var last = Submission(object: object, kind: kind, receipted: 0, homes: homes.count, finished: false)
        record(last)
        while ContinuousClock.now < end, !Task.isCancelled, canPublish(lease, generation) {
            _ = await syncNow()
            if let counts = try? await worker.receipts(for: object, vetoOf: transition) {
                guard canPublish(lease, generation) else { return }
                // Once recorded, the other homes may have nothing left to receipt.
                let settled = !counts.pending && (transition != nil || (kind == .transition && counts.receipted > 0))
                last = Submission(object: object, kind: kind, receipted: counts.receipted, homes: counts.homes, finished: false)
                record(last)
                if counts.homes == 0 || last.complete || settled { break }
            }
            try? await Task.sleep(until: min(end, ContinuousClock.now + .seconds(delay)), clock: .continuous)
            delay = min(delay * 2, 15)
        }
        guard canPublish(lease, generation) else { return }
        record(Submission(object: object, kind: kind, receipted: last.receipted, homes: last.homes, finished: true))
    }
    private func record(_ submission: Submission) {
        submissions[submission.object] = submission
        duties.submissions = submissions.values.sorted { $0.object < $1.object }
    }

    // MARK: Lock

    private func recheckFolder() {
        guard rechecksFolder else { return }
        rechecksFolder = false
        externalChange()
    }

    /// Packs what a big sync wrote once a whole `packDelay` brought nothing more: otherwise every open until the next
    /// packing walks each record as its own file. A pass that wrote nothing doesn't start the wait again, and a library
    /// that never goes quiet is packed after `packWaits` of them.
    private func packAfterSync() async {
        guard packTask == nil, await worker.wantsPacking, !suspended, packTask == nil else { return }
        packTask = Task { [weak self, worker] in
            guard await Self.settled(every: Self.packDelay, atMost: Self.packWaits, written: { await worker.looseWrites }) else { return }
            guard let self else { return }
            packTask = nil
            guard !suspended, await !worker.hasDeferredLoad else { return }
            let packJob = packJob
            schedule { await $0.fire(packJob, .foreground) }
        }
    }
    /// Waits until `written` stays the same for one `delay`, or for `most` of them. False when cancelled.
    nonisolated static func settled(every delay: Duration, atMost most: Int, written: @Sendable () async -> Int) async -> Bool {
        var seen = await written()
        for _ in 0..<most {
            do { try await Task.sleep(for: delay) } catch { return false }
            let now = await written()
            if now == seen { break }
            seen = now
        }
        return !Task.isCancelled
    }

    private func deferredLoadFinished(_ loaded: Bool) async {
        // A refresh lists the folder; without one, the open's borrowed listing still has to be checked.
        if loaded { rechecksFolder = false; await refresh() } else { recheckFolder() }
        let packJob = packJob
        schedule { await $0.fire(packJob, .foreground) }
    }

    /// Seals the saved state so the next open shows its first rows from it: when the app leaves the foreground.
    public func saveForNextOpen() async { await worker.saveForNextOpen(screen: { [weak self] in await self?.openingScreen?() }) }
    /// The app's first rows as it shows them now (`LibraryFlowSettings.openingScreen`), or nil when it has none to keep.
    @ObservationIgnored var openingScreen: (@MainActor @Sendable () -> OpeningScreen?)?

    /// Hides the content and drops every secret the engine holds: call it when the app enters the background.
    /// `unlock()` opens it again (`LibraryGate` calls it on foreground entry); `restore()` and `refresh()` leave a locked session locked.
    public func lock() async {
        lockGeneration &+= 1
        if let lockTask { await lockTask.value; return }
        suspended = true
        openingAhead = nil
        if syncState == .syncing { syncState = .idle }
        let watch = watchTask, checkpoint = checkpointTask
        stopSyncLoops()
        // A pass waiting on a home that doesn't answer would hold lock() until its request times out, and the app's
        // background time with it: locking cancels the passes (their requests end with CancellationError). Nothing a
        // cancelled pass fetched is published (the lock generation moved); the next pass after unlock starts over.
        syncChain?.cancel()
        watch?.cancel(); watchTask = nil
        batchTask?.cancel(); batchNeedsRefresh = false
        checkpoint?.cancel(); checkpointTask = nil
        let task = Task {
            await watch?.value
            await checkpoint?.value
            await restoreTask?.value
            await drainSync()
            batchTask = nil
            if let snapshot = try? await worker.lock() {
                usable = false; apply(snapshot, whileSuspended: true)
            }
            lockTask = nil
        }
        lockTask = task
        await task.value
    }
    public func unlock() async {
        lockGeneration &+= 1
        let generation = lockGeneration
        await lockTask?.value
        guard generation == lockGeneration else { return }
        let lease = context
        do {
            let snapshot = try await worker.unlock()
            guard lease == context, generation == lockGeneration else { return }
            suspended = false
            apply(snapshot)
            suggestionUpdates &+= 1
            await startWatching()
            startSyncLoop(); startDueLoop()
        } catch {
            if lease == context, generation == lockGeneration { suspended = false; fail(error) }
        }
    }

    private func canPublish(_ lease: UUID, _ generation: UInt64) -> Bool {
        lease == context && generation == lockGeneration && !suspended
    }

    // MARK: Exchange with the homes

    @ObservationIgnored var onVerifiedRemoval: (@MainActor () -> Void)?

    /// Runs after an attempted exchange has settled, including any refresh it owed.
    @ObservationIgnored package var onPass: (@MainActor () -> Void)?
    /// A pass finished with every home (it sets `lastSynced`). The device flow keeps the time for the next launch.
    @ObservationIgnored package var onSynced: (@MainActor () -> Void)?

    /// Shortens the successful-pass interval while a home has no live stream.
    package var livePollCeiling: Duration? = nil {
        didSet {
            // A loss of the stream can happen during a wait of several hours. Wake that wait when tightening it.
            if let ceiling = livePollCeiling, ceiling < (oldValue ?? duties.pollInterval) { requestSync(.homeEvent) }
        }
    }

    /// Attaches transports to this live session for homes the account names.
    public func configureHomes(_ homes: [HomeConfiguration]) async {
        guard !homes.isEmpty else { return }
        await worker.configureHomes(homes)
        homesConfigured = true
        if syncState == .disabled, !phase.isStopped { syncState = .idle }
        if !suspended, !syncPaused, !phase.isStopped {
            startSyncLoop()
            requestSync()
        }
    }

    /// Runs one exchange pass with every home now and refreshes when something arrived. Returns false when it failed.
    @discardableResult public func syncNow() async -> Bool {
        guard homesConfigured, !suspended else { return false }
        // Passes never overlap: a caller waits for the pass in flight, then runs its own.
        let previous = syncChain
        let task = Task { [weak self] () -> Bool in
            // Cancelling the newest pass (lock() does) cancels the one it waits behind, so the chain ends together.
            _ = await withTaskCancellationHandler { await previous?.value } onCancel: { previous?.cancel() }
            guard let self, !Task.isCancelled else { return false }
            let ok = await self.runSync()
            await self.packAfterSync()
            await self.finishWaitingSlots()
            return ok
        }
        syncChain = task
        return await task.value
    }
    @ObservationIgnored private var syncChain: Task<Bool, Never>?
    private func runSync() async -> Bool {
        let lease = context, generation = lockGeneration
        await restore()
        guard canPublish(lease, generation) else { DeviceLibraryFlow.trace("sync: cannot publish, suspended \(suspended) phase \(phase)"); return false }
        // With no library there is nothing to exchange. A pass here would refresh to `noLibrary` and erase what a failed
        // `create()` just published (its `failed` phase and error), which an app would see as a missing error.
        guard libraryID != nil, phase != .locked else { return false }
        // A stopped account runs no exchange (spec §1 "A stop"): not a failure, and nothing to retry.
        if phase.isStopped { syncState = .disabled; return true }
        defer {
            if canPublish(lease, generation) { onPass?() }
        }
        if syncState != .syncing {
            stateBeforeExchange = syncState
            syncState = .syncing
        }
        do {
            let result = try await worker.exchange()
            guard canPublish(lease, generation) else { DeviceLibraryFlow.trace("sync: lease lost"); return false }
            let offline = result.deferred || result.issues.contains { $0.problem.isUnavailable }
            if result.unauthorized || result.failed || offline {
                DeviceLibraryFlow.trace("sync: unauthorized \(result.unauthorized) failed \(result.failed) unavailable \(offline) changed \(result.changed) stopped \(result.stopped) issues \(result.issues) faults \(result.faults)")
            }
            homeFaults = result.faults; homeIssues = result.issues
            if result.stopped { syncState = .disabled; await refresh(); return true }
            // A reachable home can supply new records even when the whole sync must retry.
            if result.unauthorized { syncState = .unauthorized }
            else if result.failed { syncState = .error(reason: "A home exchange could not finish.") }
            else if offline { syncState = .offline(reason: HomeWords.unavailable) }
            else {
                syncState = .idle
                // A home that refused this device's changes did not sync them: the last sync stays when it was.
                let refused = result.issues.contains { if case .remoteCallRefused(_, nil) = $0.problem { true } else { false } }
                if !refused { lastSynced = .now; onSynced?() }
            }
            // A folder hint answered during the pass left its refresh to this one, so a change is reconciled once.
            if phase != .ready { await refresh() }
            else if result.changed || result.owesRefresh { await refresh(coalescing: true) }
            else if let snapshot = try? await worker.currentSnapshot(), canPublish(lease, generation) { apply(snapshot) }
            return !result.unauthorized && !result.failed && !offline
        } catch SessionError.notReady {
            if canPublish(lease, generation) { syncState = stateBeforeExchange }
            return false
        } catch is CancellationError {
            return false
        } catch let error as HomeTransportError {
            DeviceLibraryFlow.trace(error)
            guard canPublish(lease, generation) else { return false }
            if case .offline(let reason) = error { syncState = .offline(reason: reason) } else { syncState = .error(reason: error.localizedDescription) }
            await refreshOwed()
            return false
        } catch let error as ColophonError {
            DeviceLibraryFlow.trace(error)
            guard canPublish(lease, generation) else { return false }
            syncState = .error(reason: error.localizedDescription)
            if error.isNewerFormat { fail(error) } else { await refreshOwed() }
            return false
        } catch {
            DeviceLibraryFlow.trace(error)
            guard canPublish(lease, generation) else { return false }
            syncState = .error(reason: error.localizedDescription)
            await refreshOwed()
            return false
        }
    }
    /// An exchange that failed after a folder hint was answered during it: the refresh that hint skipped runs now.
    private func refreshOwed() async {
        if await worker.owesRefresh { await refresh(coalescing: true) }
    }

    /// Asks for an exchange: after a change on this device by default, or for another reason a host learned (the network
    /// returned, a home said something changed). The scheduler runs it; nothing runs while the exchange is stopped.
    public func requestSync(_ reason: JobTrigger = .write) {
        guard syncOn else { return }
        let job = syncJob
        schedule { await $0.fire(job, reason) }
    }
    /// Stops the background exchange. Local storage and the session keep working.
    public func stopSync() {
        syncPaused = true
        stopSyncLoops()
    }

    private func stopSyncLoops() {
        syncOn = false; dueOn = false
        let syncJob = syncJob, dueJob = dueJob
        schedule { await $0.pause(syncJob); await $0.pause(dueJob) }
    }

    /// Restarts the exchange and due work for an active session.
    public func startSync() {
        guard !suspended, homesConfigured || libraryID != nil else { return }
        syncPaused = false
        startSyncLoop(); startDueLoop()
    }

    /// Waits for the current exchanges, refreshes and due work. A running loop's next timer is outside this barrier.
    public func drainSync() async {
        let sync = syncChain, batch = batchTask
        let refreshes = Array(refreshWaiters.keys)
        let refusal = refusalRefresh
        let chain = schedulerChain, scheduler = self.scheduler
        _ = await sync?.value
        await batch?.value
        for id in refreshes {
            await withCheckedContinuation { waiter in
                if refreshWaiters[id] != nil { refreshWaiters[id]?.append(waiter) }
                else { waiter.resume() }
            }
        }
        await refusal?.value
        await chain?.value
        await scheduler.settled(dueJob)
        await scheduler.settled(syncJob)
    }

    /// Puts the exchange in the scheduler's hands and runs a first pass, as opening always did. A pass ends by naming
    /// when it wants the next one (`syncPass`); triggers bring it sooner.
    private func startSyncLoop() {
        guard homesConfigured, !syncPaused, !suspended, !syncOn else { return }
        syncOn = true
        let job = syncJob
        schedule { await $0.resume(job); await $0.fire(job, .foreground) }
    }

    /// One exchange, then when the next one is wanted without a trigger. With every home on a live stream, never: the
    /// home says when something changed. Without one, the fallback poll, in the foreground only. A failure backs off
    /// (capped, jittered), in the foreground only: away from it the network's return or the next write tries again.
    func syncPass() async -> JobNext {
        guard syncOn, homesConfigured, !suspended else { return .idle }
        let ok = await syncNow()
        guard syncOn else { return .idle }
        if phase.isStopped { syncFailures = 0; return .idle }
        syncFailures = ok ? 0 : syncFailures + 1
        if ok {
            if homesLive { return .idle }
            let poll = duties.pollInterval
            return .after(min(poll, livePollCeiling ?? poll), inBackground: false)
        }
        let backoff = min(60.0, pow(2.0, Double(max(0, syncFailures - 1)))) * Double.random(in: 0.5...1.0)
        return .after(.milliseconds(Int64(backoff * 1_000)), inBackground: false)
    }

    /// `record_due` when a transition comes due: the scheduler wakes the session at the soonest due time the notices
    /// name, in any mode, and on a return to the foreground. Nothing wakes it while nothing is due.
    private func startDueLoop() {
        guard !syncPaused, !suspended, !dueOn else { return }
        dueOn = true
        plannedDue = nil
        let job = dueJob
        schedule { await $0.resume(job); await $0.fire(job, .time) }
    }

    func duePass() async -> JobNext {
        guard dueOn, !suspended else { return .idle }
        if phase == .ready {
            let lease = context, generation = lockGeneration
            if let snapshot = try? await worker.recordDue(), canPublish(lease, generation) { apply(snapshot) }
        }
        return nextDue()
    }

    private var soonestDue: Int64? { notices.pending.compactMap(\.dueMs).min() }

    private func nextDue() -> JobNext {
        plannedDue = soonestDue
        guard dueOn, let due = plannedDue else { return .idle }
        let wait = Double(due) / 1_000 - worker.configuration.now().timeIntervalSince1970
        // Already due but not recordable yet (a home has not receipted it): look again gently, while the person is here.
        guard wait > 0 else { return .after(.seconds(60), inBackground: false) }
        return .after(.milliseconds(Int64(wait * 1_000) + 50), inBackground: true)
    }

    /// Returns per-envelope outcomes; invalid items stay queued for user review, never acknowledged.
    public func drain(_ inbox: IngressInbox) async throws -> [UUID: WriteReceipt] {
        await refresh()
        guard phase == .ready else { throw SessionError.notReady }
        let lease = context
        var results: [UUID: WriteReceipt] = [:]
        for envelope in try await inbox.pending() {
            guard lease == context else { throw SessionError.destinationChanged }
            do {
                let (receipt, snapshot) = try await worker.write(envelope.command, observed: revision, ingress: envelope)
                guard lease == context else { throw SessionError.destinationChanged }
                apply(snapshot)
                if case .saved = receipt { try await inbox.acknowledge(envelope) }
                results[envelope.id] = receipt
            } catch let refusal as SessionRefusal {
                apply(refusal.snapshot); lastError = refusal.error.localizedDescription; results[envelope.id] = .queued
            } catch { handleCommandError(error); results[envelope.id] = .queued }
        }
        return results
    }

    private func startWatching() async {
        guard !suspended, watchTask == nil else { return }
        await withCheckedContinuation { started in
            watchTask = Task { [weak self, worker] in
                guard !Task.isCancelled else { started.resume(); return }
                do {
                    let stream = try await worker.changes()
                    started.resume()
                    for await _ in stream {
                        guard !Task.isCancelled else { return }
                        self?.externalChange()
                    }
                } catch {
                    started.resume()
                    if !Task.isCancelled { self?.lastError = error.localizedDescription }
                }
                if !Task.isCancelled { self?.watchTask = nil }
            }
        }
    }
    /// A bounded notification stream plus one trailing batch task coalesces file bursts.
    func externalChange() {
        guard !suspended else { return }
        batchNeedsRefresh = true
        guard batchTask == nil else { return }
        batchTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(75)) } catch { return }
                guard let self, !Task.isCancelled else { return }
                batchNeedsRefresh = false
                await refresh(coalescing: true)
                guard !Task.isCancelled else { return }
                if !batchNeedsRefresh { batchTask = nil; return }
            }
        }
    }
    /// Deterministic batch barrier for hosts/tests; no timing-based polling is required.
    public func flushExternalChanges() async {
        guard !suspended else { return }
        let lease = context, generation = lockGeneration
        let batch = batchTask
        batch?.cancel(); batchTask = nil; batchNeedsRefresh = false
        await batch?.value
        guard canPublish(lease, generation) else { return }
        await refresh()
    }
    public var hasUsableContent: Bool {
        !suspended && usable && ([.ready, .refreshing, .waitingForDownload, .retry].contains(phase) || phase.isStopped)
    }

    private func apply(_ snapshot: SessionSnapshot, whileSuspended: Bool = false) {
        guard !suspended || whileSuspended, snapshot.revision >= revision else { return }
        if homesConfigured, snapshot.revision != revision || snapshot.phase != phase { requestSync() }
        let changed = Set(snapshot.namespaceRevisions.keys.filter { namespaceRevisions[$0] != snapshot.namespaceRevisions[$0] })
        let lost = !snapshot.usable
        let revisionBefore = revision
        let gainedDeviceRecords = namespaceRevisions[Self.deviceNamespace] == nil
            && snapshot.namespaceRevisions[Self.deviceNamespace] != nil
        phase = snapshot.phase; revision = snapshot.revision; namespaceRevisions = snapshot.namespaceRevisions
        if gainedDeviceRecords, !pendingDeviceRecords.isEmpty { Task { await self.writePendingDeviceRecords() } }
        if snapshot.phase.isStopped { syncState = .disabled }
        libraryID = snapshot.libraryID ?? libraryID; memberID = snapshot.memberID ?? memberID
        combinedInto = snapshot.combinedInto
        if hasItems != snapshot.hasItems { hasItems = snapshot.hasItems }
        if snapshot.usable { everydayNamespaces = snapshot.everyday }
        libraryKeys = snapshot.controllers; libraryOwnerSlots = snapshot.ownerSlots
        members = snapshot.members; requests = snapshot.requests; notices = snapshot.notices; homes = snapshot.homes
        var duties = snapshot.duties; duties.submissions = submissions.values.sorted { $0.object < $1.object }; self.duties = duties
        usable = !lost
        if !lost { scheduleCheckpoint() }
        if !lost, snapshot.revision != revisionBefore {
            let resealJob = resealJob
            schedule { await $0.wake(resealJob, after: Self.resealDelay) }
        }
        for invalidate in caches.values { invalidate(changed, lost) }
        lastError = nil
        if dueOn, soonestDue != plannedDue {
            plannedDue = soonestDue
            let job = dueJob
            schedule { await $0.fire(job, .time) }
        }
        // A transport refusal, expiry or a signed successor alone does not mean removal.
        if phase == .denied, combinedInto == nil, let memberID,
           members.contains(where: { $0.id == memberID && $0.revokedAt != nil }) {
            onVerifiedRemoval?()
        }
    }
    private func invalidateContext() {
        context = UUID(); usable = false; members = []; combinedInto = nil; libraryKeys = []; libraryOwnerSlots = []; requests = []; libraryID = nil; memberID = nil; notices = .empty
        for invalidate in caches.values { invalidate([], true) }
    }
    /// A read the engine refused as malformed is the caller's mistake (an argument outside the query's
    /// spec, such as a limit over its maximum): it throws to the caller and leaves the session as it is.
    /// Anything else is handled as a refused command.
    private func handleReadError(_ error: any Error) {
        if case ColophonError.malformed = error { lastError = error.localizedDescription; return }
        handleCommandError(error)
    }
    private func handleCommandError(_ error: any Error) {
        switch error {
        case ColophonError.denied:
            // A refused command does not decide the phase: the engine's access check does, on the next refresh (a read-only
            // member keeps reading; a revoked one becomes `denied` there).
            lastError = error.localizedDescription
            let lease = context, generation = lockGeneration
            refusalRefresh = Task { [weak self] in
                guard let self, canPublish(lease, generation) else { return }
                await refresh()
            }
        case is ColophonError, is StorageError, is SessionKeyFailure, is KeyCustodyError:
            commandFailureRevision &+= 1
            fail(error)
        default: lastError = error.localizedDescription
        }
    }
    /// What last failed the session, for a caller that opened it only to read: the phase alone hides the cause.
    private(set) var lastFailure: (any Error)?
    private func fail(_ error: any Error) {
        if suspended || error is CancellationError { return }
        // The app is being suspended and refused the lock: nothing failed. The content stays, and the next foreground
        // entry (`unlock()`) or refresh redoes the work.
        if error as? StorageError == .busy, LockActivity.isStopping { return }
        // A stopped account refuses every write (`newerFormat`) and every call (`unavailable`): that is the stopped phase
        // the person already sees, not a new fault, so the phase and the readable content stay.
        if phase.isStopped, let colophon = error as? ColophonError, colophon.isNewerFormat || colophon.code.hasPrefix("unavailable") { return }
        lastError = error.localizedDescription
        lastFailure = error
        switch error {
        case let colophon as ColophonError:
            switch colophon {
            // An entry this version can't read stops the account for writes only: the refresh finds the stop and shows
            // the stopped phase, whose content stays readable. It never hides what the device holds (galley issue 178).
            case .newerFormat: Task { await self.refresh() }; return
            case .denied(_, let reason, _, let detail):
                phase = [.notReadable, .unavailable].contains(reason) ? .unavailable(reason: detail) : .denied
            case .host, .unavailable, .reentered, .integrity: phase = .retry; return
            case .locked: phase = .locked
            default: phase = .failed(error: .other(detail: colophon.localizedDescription))
            }
        case let keys as SessionKeyFailure: phase = .failed(error: .keysUnavailable(detail: keys.detail))
        case is KeyCustodyError: phase = .failed(error: .keysUnavailable(detail: error.localizedDescription))
        case StorageError.downloading: phase = .waitingForDownload; return
        case is StorageError: phase = .retry; return
        default: phase = .failed(error: .other(detail: error.localizedDescription))
        }
        usable = false
        for invalidate in caches.values { invalidate([], true) }
    }
    func registerCache(_ callback: @escaping @MainActor (Set<String>, Bool) -> Void) -> UUID {
        let id = UUID(); caches[id] = callback; return id
    }
    func unregisterCache(_ id: UUID) { caches[id] = nil }
    /// Persist acceleration state in the private cache, after durable publication.
    public func flushCheckpoint() async throws { checkpointTask?.cancel(); checkpointTask = nil; try await checkpoint() }
}

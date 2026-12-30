package com.luff.colophon.session

import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.AccountException
import com.luff.colophon.AccountDenialReason
import com.luff.colophon.AccountPairing
import com.luff.colophon.ControllerRole
import com.luff.colophon.ControllerSpec
import com.luff.colophon.PairingTransferKey
import com.luff.colophon.SealedSeed
import com.luff.colophon.SignForm
import kotlinx.coroutines.async
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random

/**
 * The one object an app holds over one Colophon 0.5 account: it opens the account's records, unlocks this device's
 * member, keeps the engine fresh as the store and the homes change, performs writes with observed revisions, and
 * surfaces what a person must see (pending changes, unseen activations, "this account has no home", update required).
 * Own exactly one per process and account.
 *
 * Threads: every public call is a `suspend` function that returns to its caller's dispatcher (the main thread is
 * fine to call from); the session's own state changes on one serial lane, and every engine call, key ceremony, file
 * operation and HTTP request runs off the main thread in the worker. Published state is [state], a `StateFlow`.
 * The Kotlin twin of the Swift SDK's `ColophonSession`, with the same names where Kotlin allows.
 */
class ColophonSession(configuration: SessionConfiguration) : AutoCloseable {
    @get:JvmSynthetic internal val worker = SessionWorker(configuration)
    @Suppress("OPT_IN_USAGE")
    private val lane = Dispatchers.Default.limitedParallelism(1, "colophon-session-facade")
    private val scope = CoroutineScope(SupervisorJob() + lane)
    @Volatile internal var homesConfigured = configuration.homes.isNotEmpty()
        private set
    private val _state = MutableStateFlow(SessionState(context = UUID.randomUUID().toString(),
        syncState = if (configuration.homes.isNotEmpty()) HomeSyncState.Idle else HomeSyncState.Disabled))
    /** Everything the session publishes. */
    val state: StateFlow<SessionState> = _state.asStateFlow()

    val phase: SessionPhase get() = _state.value.phase
    val revision: Long get() = _state.value.revision
    val libraryId: String? get() = _state.value.libraryId
    val combinedInto: LibrarySuccessor? get() = _state.value.combinedInto
    val memberId: String? get() = _state.value.memberId
    val requests: List<AccessRequest> get() = _state.value.requests
    val notices: SessionNotices get() = _state.value.notices
    val homes get() = _state.value.homes
    val libraryKeys: List<com.luff.colophon.Controller> get() = _state.value.libraryKeys
    val libraryOwnerSlots: List<Set<String>> get() = _state.value.libraryOwnerSlots
    val duties: HostDuties get() = _state.value.duties
    val homeFaults: List<HomeFault> get() = _state.value.homeFaults
    val homeIssues: List<HomeIssue> get() = _state.value.homeIssues
    val lastError: String? get() = _state.value.lastError
    val observedRevision: ObservedRevision get() = _state.value.let { ObservedRevision(it.context, it.revision) }

    private var restoreJob: Deferred<Unit>? = null
    // Background work: jobs of the app's scheduler. Nothing here loops or wakes on a fixed timer.
    private val scheduler = configuration.scheduler ?: LibraryScheduler(scope)
    private val syncJob = JobId("sync")
    private val dueJob = JobId("due")
    private val checkpointJob = JobId("checkpoint")
    private val compactJob = JobId("storage.compact")
    /** Steps for the scheduler, taken in the order they were asked. */
    private val steps = Channel<suspend (LibraryScheduler) -> Unit>(Channel.UNLIMITED)
    @Volatile private var syncOn = false
    @Volatile private var dueOn = false
    private var plannedDue: Long? = null
    @Volatile internal var syncFailures = 0
        private set
    /** Every home of this library is on a live stream, so none is polled: it says when something changed. */
    @Volatile internal var homesLive = false
        set(value) {
            val lost = field && !value
            field = value
            if (lost) requestSync(JobTrigger.HOME_EVENT)
        }
    /** What the homes that asked for time left of the last exchange. */
    @Volatile private var homeWait: SessionWorker.HomeWait? = null
    private var watchJob: Job? = null
    private var batchJob: Job? = null
    private var usable = false
    private var commandFailureRevision = 0L
    /** Counts the refreshes that moved `Ready` to `Refreshing`; only the latest such refresh puts `Ready` back. */
    private var refreshMark = 0L
    /** The refresh a refused command started ([handleCommandError]), for hosts and tests that must see its outcome. */
    internal var refusalRefresh: Job? = null
        private set
    /** A test seam: awaited by every refresh after the worker answered and before its outcome is published. Null outside tests. */
    internal var refreshWillFinish: (suspend () -> Unit)? = null
    private var retryCreate = false
    private var retryExpiry: LibraryExpirySpec? = null
    /** Why the last [create] made nothing, when a home has to be updated first. */
    internal var refusedHome: SessionError.HomeNeedsUpdate? = null
        private set
    private val submissions = LinkedHashMap<String, Submission>()
    private val syncMutex = Mutex()
    /** In-progress blob downloads by digest. */
    internal val blobDownloads = HashMap<String, BlobAvailabilityState>()

    private val stepper: Job
    init {
        steps.trySend { s ->
            s.register(syncJob, setOf(JobTrigger.FOREGROUND, JobTrigger.HOME_EVENT, JobTrigger.NETWORK_CHANGE), paused = true) { syncPass() }
            s.register(dueJob, setOf(JobTrigger.FOREGROUND), paused = true) { duePass() }
            s.register(checkpointJob, setOf()) { checkpointPass() }
            s.register(compactJob, setOf(JobTrigger.FOREGROUND)) { compactPass() }
        }
        stepper = scope.launch { for (step in steps) step(scheduler) }
    }

    internal val context: String get() = _state.value.context
    private inline fun set(change: SessionState.() -> SessionState) {
        _state.update { st -> st.change().let { if (it.syncState == HomeSyncState.Syncing) it else it.copy(settledSyncState = it.syncState) } }
        if (phase == SessionPhase.Denied) push.accessEnded = true
    }

    internal suspend fun <T> facade(body: suspend () -> T): T = withContext(lane) { body() }

    /** Stops the background loops and locks the engine, waiting for the lock. The session is unusable afterwards. */
    suspend fun shutdown() {
        stopJobs()
        try { worker.lock() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }
    /** [shutdown] without waiting (never blocks the calling thread): the engine is locked on a background thread. */
    override fun close() {
        scope.cancel()
        CoroutineScope(Dispatchers.IO).launch { stopJobs(); try { worker.lock() } catch (_: Exception) {} }
    }
    private suspend fun stopJobs() = withContext(NonCancellable) {
        syncOn = false; dueOn = false
        scope.cancel()
        // No step registers a job after these are removed.
        stepper.join()
        for (job in listOf(syncJob, dueJob, checkpointJob, compactJob)) scheduler.remove(job)
    }

    /** Saves one second after the last change: a run of changes is sealed once. */
    private fun scheduleCheckpoint() { steps.trySend { it.wake(checkpointJob, 1_000, inBackground = true) } }
    private suspend fun checkpointPass(): JobNext = facade {
        try { worker.saveCheckpoint() } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
        JobNext.Idle
    }

    private suspend fun compactPass(): JobNext = facade {
        try { worker.compactSaved() } catch (e: CancellationException) { throw e } catch (_: Exception) { /* the saved state stays as it is */ }
        JobNext.Idle
    }

    /** A shared completion barrier: dependent startup work awaits this before using the session. */
    suspend fun restore() {
        // The first call starts the restore in the session's own scope (as a Swift Task): a caller that is cancelled
        // stops waiting, the restore itself completes.
        facade { restoreJob ?: scope.async { runRestore() }.also { restoreJob = it } }.await()
    }
    private suspend fun runRestore() {
        val lease = context
        startWatching()
        try {
            val snapshot = worker.restore()
            if (lease == context) apply(snapshot)
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) { if (lease == context) fail(e) }
        startSyncLoop(); startDueLoop()
    }

    suspend fun refresh() = refresh(false)
    private suspend fun refresh(preservingCommandFailure: Boolean): Unit = facade {
        restore()
        val lease = context
        val failureRevision = commandFailureRevision
        val marked = phase == SessionPhase.Ready
        if (marked) { set { copy(phase = SessionPhase.Refreshing) }; refreshMark++ }
        // This refresh's generation. A refresh that a newer one has since re-marked is stale: its outcome (snapshot or
        // error) is dropped and the phase follows the newer one (Swift's rule).
        val generation = refreshMark
        fun current() = generation == refreshMark && lease == context
        // A command that failed while this refresh was in flight keeps the phase its failure set; a failure that set none
        // leaves the refresh's own outcome to decide.
        fun failureHoldsPhase() = failureRevision != commandFailureRevision && phase != SessionPhase.Refreshing
        try {
            val snapshot = worker.refresh()
            refreshWillFinish?.invoke()
            if (!current()) return@facade
            if (snapshot.phase == SessionPhase.Ready && failureHoldsPhase()) return@facade
            apply(snapshot)
            startWatching()
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) { if (current() && !failureHoldsPhase()) fail(e)
        } finally {
            // A finished refresh never leaves the phase at `Refreshing`: whatever path ends it (cancelled, a snapshot apply()
            // ignored, a command failure that set no phase), the phase this refresh replaced comes back.
            if (marked && current() && phase == SessionPhase.Refreshing) set { copy(phase = SessionPhase.Ready) }
        }
    }

    /**
     * Creates the account for this device: the owner controller, this device's member, and (spec §18) the configured
     * homes appointed at once, with the creation's own engine (a passkey owner is asked once).
     */
    suspend fun create(): Unit = create(expires = null)

    @JvmSynthetic
    internal suspend fun create(expires: LibraryExpirySpec?): Unit = facade {
        restore()
        if (phase != SessionPhase.NoLibrary && !setupPending()) return@facade
        retryCreate = true
        retryExpiry = expires
        refusedHome = null
        set { copy(phase = SessionPhase.Creating) }
        val lease = context
        try {
            val snapshot = worker.create(expires)
            if (lease != context) return@facade
            apply(snapshot); retryCreate = false; startWatching(); startSyncLoop(); startDueLoop()
            retryExpiry = null
            if (homesConfigured) try { apply(worker.registerRoutes()) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) {
            if (lease == context) {
                if (e is SessionError.HomeNeedsUpdate) {
                    // Nothing was made. [retry] asks the home again.
                    refusedHome = e
                    set { copy(lastError = e.message, phase = SessionPhase.NoLibrary) }
                } else if (e is SessionError.NoHome) {
                    retryCreate = false
                    retryExpiry = null
                    set { copy(lastError = e.message, phase = SessionPhase.NoLibrary) }
                } else fail(e)
            }
        }
    }
    /** Retries the lifecycle action that failed, an interrupted create included. */
    suspend fun retry() = facade {
        refresh()
        if ((retryCreate && phase == SessionPhase.NoLibrary) || setupPending()) create(retryExpiry)
    }
    /** Whether a library made here still needs its set-up finished: [create] and [retry] go on with it. */
    internal suspend fun setupPending(): Boolean = worker.setupPending()

    /**
     * One write, bound to the revision observed when the person began the action. [claimedMs], when given (ms since
     * the Unix epoch), is the operation's signed `created` instead of now: an app importing old data keeps each
     * item's original date, which rows such as a note's `created` show. Order stays logical; only that date changes.
     * A claimed date later than now is [SessionError.InvalidCommand].
     */
    suspend fun perform(command: DomainCommand, observed: ObservedRevision, claimedMs: Long? = null): WriteReceipt =
        performing(command, observed, claimedMs, null)
    /** [perform] for the outbox: [recording] keeps the signed operation's path before the library stores it. */
    @JvmSynthetic
    internal suspend fun performRecorded(command: DomainCommand, observed: ObservedRevision, recording: suspend (String) -> Unit): WriteReceipt =
        performing(command, observed, null, recording)
    private suspend fun performing(command: DomainCommand, observed: ObservedRevision, claimedMs: Long?,
                                   recording: (suspend (String) -> Unit)?): WriteReceipt =
        writing(observed) { worker.write(command, observed.revision, claimedMs, recording) }
    /**
     * Suggests one command (spec §11.6): signed, and nothing changes until a person who may write there accepts it. For an app
     * that may not make a record itself, such as its own `library.app` where the library's owner is on another device.
     */
    suspend fun propose(command: DomainCommand, observed: ObservedRevision): WriteReceipt =
        writing(observed) { worker.propose(command, observed.revision) }
    /** What is suggested in [namespace] and waits for a person. */
    suspend fun suggestions(namespace: String): List<Suggestion> = facade { restore(); worker.suggestions(namespace) }
    /**
     * Accepts or declines [suggestions], all in one namespace, with this device's write access. An accepted one then counts as
     * its writer's own change.
     */
    suspend fun resolve(suggestions: List<Suggestion>, accept: Boolean, observed: ObservedRevision) {
        val namespace = suggestions.firstOrNull()?.namespace
        if (namespace == null || suggestions.any { it.namespace != namespace }) throw SessionError.InvalidCommand()
        writing(observed) { worker.resolve(namespace, suggestions.map { it.id }, accept, observed.revision) }
    }
    private suspend fun writing(observed: ObservedRevision, write: suspend () -> Pair<WriteReceipt, SessionSnapshot>): WriteReceipt = facade {
        restore()
        if (observed.context != context) throw SessionError.DestinationChanged()
        try {
            val (receipt, snapshot) = write()
            if (observed.context != context) throw SessionError.DestinationChanged()
            apply(snapshot)
            if (homesConfigured) requestSync()
            receipt
        } catch (r: SessionRefusal) {
            if (observed.context == context) { apply(r.snapshot); set { copy(lastError = r.error.message) } }
            throw r.error
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) {
            if (observed.context == context) handleCommandError(e)
            throw e
        }
    }

    /**
     * Writes [commands] in order as one batch: for an import, or any run of many writes. Each is signed and admitted on its
     * own, as [perform] admits it, and stored before the next is signed; the batch reconciles once and asks for one sync.
     * Returns a receipt per command. The whole batch is refused, with nothing written, by what refuses a single write
     * before it signs, and by [SessionError.InvalidCommand] for more than [MAXIMUM_BATCH_COUNT]. After that it stops at the
     * first command that fails, with a [BatchInterruption].
     */
    suspend fun perform(commands: List<DomainCommand>, observed: ObservedRevision): List<WriteReceipt> = facade {
        restore()
        if (observed.context != context) throw SessionError.DestinationChanged()
        if (commands.size > MAXIMUM_BATCH_COUNT) throw SessionError.InvalidCommand()
        if (commands.isEmpty()) return@facade listOf()
        fun publish(snapshot: SessionSnapshot) {
            if (observed.context != context) return
            apply(snapshot)
            if (homesConfigured) requestSync()
        }
        try {
            val (receipts, snapshot) = worker.write(commands, observed.revision)
            publish(snapshot)
            receipts
        } catch (r: SessionRefusal) {
            if (observed.context == context) { apply(r.snapshot); set { copy(lastError = r.error.message) } }
            throw r.error
        } catch (stop: SessionWorker.BatchStop) {
            stop.snapshot?.let(::publish)
            if (observed.context == context) handleCommandError(stop.error)
            throw BatchInterruption(stop.receipts, stop.index, stop.error)
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) {
            if (observed.context == context) handleCommandError(e)
            throw e
        }
    }

    // The shared catalog

    /**
     * Declares Colophon's shared catalog ([LibraryCatalog]) in a library that lacks part of it, and gives this device write
     * access to it, when this device holds the library's own key as a device key. A passkey owner is never asked: nothing
     * happens then, and another device or the CLI declares it. Safe to call on every open; it writes only what is missing.
     */
    suspend fun ensureCatalog(catalog: List<CatalogNamespace> = LibraryCatalog.defaultNamespaces): Unit = facade {
        restore()
        val lease = context
        // Housekeeping, not a command the person gave: a failure is thrown to the caller and not shown as `lastError`.
        val snapshot = worker.ensureCatalog(catalog) ?: return@facade
        if (lease == context) apply(snapshot)
    }
    private var catalogJob: Job? = null
    /** [ensureCatalog] in the background, as a library opens. A failure is tried again at the next open. */
    internal suspend fun ensureCatalogSoon() = facade {
        if (catalogJob?.isActive == true) return@facade
        catalogJob = scope.launch { try { ensureCatalog() } catch (e: CancellationException) { throw e } catch (_: Exception) {} }
    }
    /** An owner's change waits for the catalog step of the open: both sign the next position of one history. */
    private suspend fun catalogSettled() { withTimeoutOrNull(10_000) { catalogJob?.join() } }

    /**
     * Approves a member's request with the owner controller, spending `pairing`: confirmed on this device for exactly this
     * request's key (spec §9.1), by the six-digit code (`beginApproval`, `approvalCode`, then `confirmPairing(pairing)` once the
     * person saw the same digits on both devices), by `scanRequest`, or by the check of a `relayedRequest`. Any other pairing is refused, and signing the approval
     * spends it. The default omits services. `termsJson` supplies explicit grant terms.
     */
    suspend fun approve(request: AccessRequest, pairing: AccountPairing, termsJson: String? = null) = owner { worker.approve(request, pairing, termsJson) }
    /** [approve], unless [stopped] when nothing is left but to sign: then nothing is signed, and [ApprovalStopped] is thrown. */
    @JvmSynthetic internal suspend fun approve(request: AccessRequest, pairing: AccountPairing, termsJson: String, stopped: () -> Boolean) =
        owner { worker.approve(request, pairing, termsJson, stopped) }
    /**
     * Approves a request that asks for services (spec §10.1), narrowed by `grant`: the services and records it names,
     * an expiry, conditions. A grant wider than the request is `SessionError.InvalidCommand`, and the pairing is not spent.
     */
    suspend fun approve(request: AccessRequest, pairing: AccountPairing, grant: ServiceGrant) {
        val terms = SessionWorker.narrowed(request.termsJson, grant)
        owner { worker.approve(request, pairing, terms) }
    }

    /**
     * Approves this device's own request with the owner controller (Colophon 0.5.7): the request this session made
     * (`exportRequest()`), read as the scan path reads it, and approved with services omitted. For a device whose owner controller
     * is a key it holds (a passkey with a slot of its own) and that is not a member yet: a recovery, or a join approved
     * without another device ([ColophonJoin.approveOwnJoinWithPasskey]). With [expected], only when the stored request is
     * exactly those bytes. A session that is not waiting for approval, or a stored request that is not this device's (or
     * not [expected]), is [SessionError.InvalidCommand], before any key is asked.
     */
    suspend fun approveOwnRequest(expected: ByteArray? = null) {
        restore()
        val member = memberId ?: throw SessionError.NotReady()
        if (phase != SessionPhase.WaitingForApproval) throw SessionError.InvalidCommand()
        val raw = exportRequest()
        if (expected != null && !raw.contentEquals(expected)) throw SessionError.InvalidCommand()
        val scanned = facade { worker.ownRequest(raw) }
        if (scanned.request.id != member) throw SessionError.InvalidCommand()
        approve(scanned.request, scanned.pairing)
    }

    // Calls for services (§12)

    /**
     * Signs a call (spec §12.2) for `audience` and `purpose` with `argsJson` (a JSON object) by this device's member key
     * and returns its bytes base64url-encoded, ready for `Authorization: Colophon <call>`. Refused locally, with nothing
     * sent: a service this session did not ask for (`refused:outOfScope`, before the key is asked), and any call the
     * core's own §12.3 check refuses over what this device holds (its grant's services, expiry or conditions, a
     * revocation it holds). Sign a fresh call for each request: a home refuses a replay.
     */
    suspend fun signCall(audience: String, purpose: String, argsJson: String): String = facade {
        restore()
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(worker.signCall(audience, purpose, argsJson))
    }

    /** What [HomeInbox.list] and [HomeInbox.decline] take: the `Authorization` value, and the library's place at its home. */
    class InboxCall(val authorization: String, val home: String)

    /** Signs one reading of the devices asking to join at this library's home. Sign a fresh one for each request. A session with no home throws. */
    suspend fun inboxListCall(): InboxCall = inboxCall(null)
    /** Signs one Don't Allow for the waiting request of the device [memberId], as [inboxListCall]. */
    suspend fun inboxDeclineCall(memberId: String): InboxCall = inboxCall(memberId)

    private suspend fun inboxCall(declining: String?): InboxCall = facade {
        restore()
        val (call, home) = worker.inboxCall(declining)
        InboxCall("Colophon " + P256.base64url(call), home)
    }

    /**
     * Provisions a slot at a home's door by this member's grant (the reference home's gate `"grant"`, relay/README.md):
     * signs a fresh call for `audience` with purpose `home.provision` and args exactly the body
     * `{"account","base","slot"}`, POSTs the body to `door` with `Content-Type: application/json`, its `Content-Length`
     * and `Authorization: Colophon <call>`, and returns the home's signed member request (§9.1). So it plugs into
     * `HomeConfiguration.request`: `request = { account -> rig.provisionRequest(door, audience, slot, base, account) }`.
     * A refusal is a `ProvisionRefusal` with the door's status and code; the signer's own refusal is the engine's
     * `AccountException` and sends nothing. `transport` defaults to `HttpHomeTransport` (`allowsLoopbackHttp` for a test
     * door on loopback).
     */
    suspend fun provisionRequest(door: String, audience: String, slot: String, base: String, account: String,
                                 transport: HomeTransport? = null, allowsLoopbackHttp: Boolean = false): ByteArray {
        val body = Json.write(mapOf("account" to account, "base" to base, "slot" to slot))
        val call = signCall(audience, "home.provision", body)
        val bytes = body.toByteArray(Charsets.UTF_8)
        val sender = transport ?: HttpHomeTransport(allowingLoopbackHttp = allowsLoopbackHttp)
        val answer = sender.send(com.luff.colophon.HttpRequest(0uL, "", com.luff.colophon.HttpMethod.POST, door, listOf(
            com.luff.colophon.Header("Content-Type", "application/json"), com.luff.colophon.Header("Content-Length", bytes.size.toString()),
            com.luff.colophon.Header("Authorization", "Colophon $call"),
        ), bytes))
        if (answer.status.toInt() == 200) return answer.body
        val refusal = HomeRefusal.of(answer.status.toInt(), answer.headers, answer.body)
        throw ProvisionRefusal(answer.status.toInt(), refusal?.code, refusal?.retryAfterSeconds)
    }

    // Pairing before approval (§7.3)

    /**
     * The joining device, code path: a pairing for this device's member key. Send `pairing.commitment()` to the approving
     * device; when its nonce arrives, `pairing.receiveNonce(na)` gives the reveal to send back and `pairing.digits()` the
     * six digits to show. On a match `confirmPairing(pairing)`, otherwise `rejectPairing(pairing)`.
     */
    suspend fun beginJoinPairing(): AccountPairing = facade { restore(); worker.beginJoinPairing() }
    /** The approving device's person starts a ceremony for one incoming commitment: send `nonce` back. Call it only when the person asked (an incoming commitment is never started by itself). One ceremony at a time; every start counts toward five an hour until it confirms (§7.3). */
    suspend fun beginApproval(commitment: ByteArray): ApprovalStart = facade { restore(); worker.beginApproval(commitment) }
    /** The approving device received the reveal: the six digits to show. A reveal that does not open the commitment aborts and counts as a failure. */
    suspend fun approvalCode(pairing: AccountPairing, e: ByteArray, nb: ByteArray): String = facade { worker.approvalCode(pairing, e, nb) }
    /** The codes differed or the person stopped: the session ends on this device and counts as a failure. */
    suspend fun rejectPairing(pairing: AccountPairing) = facade { worker.rejectPairing(pairing) }
    /** Ends a ceremony this device started (the person cancelled, the other device went away). It stays counted. */
    suspend fun abandonApproval(pairing: AccountPairing) = facade { worker.abandonApproval(pairing) }
    /** The approving device scanned a request from the joining device's screen (its canonical envelope, §9.1). Nothing is stored. */
    suspend fun scanRequest(data: ByteArray): ScannedRequest = facade { restore(); worker.scanRequest(data) }
    /**
     * The approving device got a request any other way than from the joining device's screen: a home, a message, a link, a
     * pasted line. Whoever carried it could have put another in its place, so show its `check` and ask the person whether
     * the joining device shows the same: `confirmPairing(pairing)` if it does, then `approve`; otherwise `rejectPairing(pairing)`.
     */
    suspend fun relayedRequest(data: ByteArray): RelayedRequest = facade { restore(); worker.relayedRequest(data) }
    /** The person says both screens show the same check or code: [approve] takes [pairing], and the next request needn't wait for it. */
    suspend fun confirmPairing(pairing: AccountPairing) = facade { worker.confirmPairing(pairing) }
    /** What one named act of the library's law would change, before anyone signs. `argsJson` is the act's one JSON object. */
    suspend fun previewAct(act: String, argsJson: String): String = facade { restore(); worker.previewAct(act, argsJson) }
    /** Does one named act of the library's law, signed by the owner key on this device. */
    suspend fun performAct(act: String, argsJson: String) = syncMutex.withLock { owner { worker.performAct(act, argsJson) } }
    /** The modules this library installs: read a document, preview, install, upgrade, remove, list. */
    val modules = Modules(this)
    internal suspend fun moduleRead(args: String): String = facade { restore(); worker.moduleRead(args) }
    internal suspend fun moduleList(): String = facade { restore(); worker.moduleList() }
    internal suspend fun modulePreview(act: String, argsJson: String): String = facade { restore(); worker.modulePreview(act, argsJson) }
    internal suspend fun performModuleAct(act: String, argsJson: String, approved: List<Any?>) =
        syncMutex.withLock { owner { worker.performAct(act, argsJson, approved = approved) } }
    internal suspend fun readyToTranslate() {
        val part = LibraryCatalog.translations
        if (!worker.asksFor(part.namespace)) throw SessionError.InvalidCommand("This app doesn't open ${part.namespace}, where a module's translations are kept.")
        if (!worker.writes(part.namespace)) ensureCatalog(listOf(part))
        if (!worker.writes(part.namespace)) throw SessionError.InvalidCommand("This device may not write ${part.namespace}, where a module's translations are kept.")
        syncMutex.withLock { owner { worker.beOwners(part.namespace) } }
    }
    internal suspend fun translate(act: String, args: String) {
        val commands = worker.moduleTranslations(act, args)
        if (commands.isNotEmpty()) perform(commands, observedRevision)
    }
    internal suspend fun addModuleKinds(args: String) = syncMutex.withLock { owner { worker.addModuleKinds(args) } }
    /**
     * Removes member [memberId] (`device.remove`): what it could read gets a new key, what it wrote stays. Its published
     * work is collected before the owner key signs; the next sync sends the removal.
     */
    suspend fun revoke(memberId: String) = syncMutex.withLock { owner { worker.revoke(memberId) } }
    /**
     * Removes the library key [id]. [keeping]: the library's other passkeys and security keys, so their slots are kept
     * when the vault is rotated. A removal the library holds waits; it shows in `notices.waiting`.
     */
    suspend fun removeLibraryKey(id: String, keeping: List<AsyncKeyProvider> = listOf()) = syncMutex.withLock { owner { worker.removeLibraryKey(id, keeping) } }

    /**
     * Gives [memberId] a new end for its access (`member.access`), later than it had. Access that ended starts again only
     * with [reviewed], what the person read of it: when it is not that any more, nothing is signed ([SessionError.StaleRevision]).
     */
    suspend fun renewAccess(memberId: String, untilMs: Long, reviewed: LibraryRenewal? = null, extendingActive: Boolean = reviewed == null) =
        syncMutex.withLock { owner { worker.renew(memberId, untilMs, reviewed, extendingActive) } }
    internal suspend fun editAccess(argsJson: String, reviewed: LibraryRenewal?) = syncMutex.withLock { owner { worker.editAccess(argsJson, reviewed) } }

    /** How long this library's rules make a change wait before it takes effect, in seconds; zero when at once. */
    suspend fun changeDelaySeconds(): Double = facade { restore(); try { worker.lawDelaySeconds() } catch (e: CancellationException) { throw e } catch (_: Exception) { 0.0 } }

    /** [changeDelaySeconds] for a step that signs by it: a wait that can't be read ends the step. */
    internal suspend fun knownChangeDelaySeconds(): Double = facade { restore(); worker.lawDelaySeconds() }

    /** The signed end of a test library (ms), or null for a library that lasts. */
    suspend fun testLibraryEndMs(): Long? = facade { try { worker.testLibraryEndMs() } catch (e: CancellationException) { throw e } catch (_: Exception) { null } }

    /** Leaves locally; does not revoke the member or delete the person's records. */
    suspend fun leave() = leave(endsPushes = true)
    /** [endsPushes]: the library's homes delete this app's push address first. False when they were just asked to. */
    internal suspend fun leave(endsPushes: Boolean) = facade {
        restore()
        val pushed = push.registered
        if (endsPushes) endPush()
        try { worker.leave() } catch (e: Exception) { pushed?.let { scope.launch { push.set(it) } }; throw e }
        stopSync(); invalidateContext(); set { copy(phase = SessionPhase.NoLibrary) }
    }
    /** A revoked identity needs fresh keys. */
    suspend fun rejoin(keys: AsyncKeyProvider) = facade {
        restore(); invalidateContext(); set { copy(phase = SessionPhase.Opening) }
        val lease = context
        try { val s = worker.rejoin(keys); if (lease == context) { apply(s); startWatching(); startSyncLoop() } }
        catch (e: CancellationException) { throw e } catch (e: Exception) { if (lease == context) fail(e) }
    }
    /** This device's own signed membership request (its canonical envelope), to show as a QR code for the approving device to scan (`scanRequest`). */
    suspend fun exportRequest(): ByteArray = facade { restore(); worker.exportRequest() }

    /** A bounded core query (`query_json`), fenced against namespace and identity changes. Returns the value's JSON. */
    suspend fun query(namespace: String, name: String, argumentsJson: String = "{}"): String = facade {
        restore()
        if (!hasUsableContent) throw SessionError.NotReady()
        val lease = context
        val observed = _state.value.namespaceRevisions[namespace]
        try {
            val result = worker.query(namespace, name, argumentsJson)
            if (context != lease || !hasUsableContent || _state.value.namespaceRevisions[namespace] != observed) throw SessionError.StaleRevision()
            result
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) { if (context == lease) handleCommandError(e); throw e }
    }

    /** Writes a display label using this member's existing grant and local controller link. */
    suspend fun rename(id: String, name: String): WriteReceipt = facade {
        restore()
        val observed = observedRevision
        val record = Json.obj(query("library.names", "get", """{"kind":"names","id":"names"}"""))
        if (record?.get("ok") == false) throw SessionError.InvalidCommand("This device cannot read library.names.")
        val value = record?.get("value") as? Map<*, *>
        val labels = (value?.get("labels") as? Map<*, *>)?.entries?.associate {
            (it.key as String) to it.value
        }.orEmpty() + (id to name)
        val command = DomainCommand("library.names", "names", Json.write(mapOf("id" to "names", "labels" to labels)))
        perform(command, observed)
    }

    /** A display label or the short ID. Keep the ID visible when confirming an identity. */
    suspend fun displayName(id: String): String = facade {
        restore()
        val fallback = id.take(8)
        if (!hasUsableContent) return@facade fallback
        try {
            val result = query("library.names", "displayName", Json.write(mapOf("id" to id)))
            Json.obj(result)?.get("name") as? String ?: fallback
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            fallback
        }
    }
    /** The namespace's fold as the engine reports it (`view_json`, `{"ok":...,"value":...}`), for screens and tests. */
    suspend fun view(namespace: String): String = facade {
        restore()
        if (!hasUsableContent) throw SessionError.NotReady()
        // Fenced as `query` is: a fold that returns after the session locked, lost access or changed account is stale.
        val lease = context
        val observed = _state.value.namespaceRevisions[namespace]
        try {
            val result = worker.view(namespace)
            afterViewForTests?.invoke()
            if (context != lease || !hasUsableContent || _state.value.namespaceRevisions[namespace] != observed) throw SessionError.StaleRevision()
            result
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) { if (context == lease) handleCommandError(e); throw e }
    }
    /** Tests only: runs between the worker's answer to `view` and the fence. */
    @Volatile internal var afterViewForTests: (suspend () -> Unit)? = null
    /** The verified history as the engine reports it (JSON). */
    suspend fun ledger(): String = facade { restore(); worker.ledger() }

    /** A verified source must still be open. A closed source can no longer supply its imported records. */
    suspend fun previewRemoveImported(source: ColophonSession): ImportRemovalReview =
        withRemovalPair(source, null) { from, into, checkPair ->
            worker.previewRemoveImported(from, into).also { checkPair() }
        }

    /** Apply only the reviewed publications. Preview again to resume after an interruption. */
    suspend fun removeImported(source: ColophonSession, review: ImportRemovalReview): Unit =
        removeImported(source, review) {}

    internal suspend fun removeImported(source: ColophonSession, review: ImportRemovalReview,
                                        checkSelection: () -> Unit): Unit =
        withRemovalPair(source, review) { _, _, checkPair ->
            val updated = worker.removeImported(review) { checkPair(); checkSelection() }
            checkPair()
            apply(updated)
            if (homesConfigured && (!syncNow() || homeFaults.isNotEmpty() || homeIssues.isNotEmpty()))
                throw SessionError.NotReady("The records were taken back here. Sync with the home to finish.")
        }

    private suspend fun syncForRemoval(): Boolean {
        val sync = homesConfigured
        if (sync && (!syncNow() || homeFaults.isNotEmpty() || homeIssues.isNotEmpty()))
            throw SessionError.NotReady("The library could not sync with its home.")
        return sync
    }

    private suspend fun <T> withRemovalPair(source: ColophonSession, review: ImportRemovalReview?,
                                            body: suspend (String, String, () -> Unit) -> T): T = facade {
        restore()
        source.restore()
        val from = source.libraryId ?: throw SessionError.NotReady()
        val into = libraryId ?: throw SessionError.NotReady()
        if (from == into || (review != null && (review.sourceLibrary != from || review.keptLibrary != into)))
            throw SessionError.DestinationChanged()
        val lease = context
        val sourceLease = source.context
        val synced = syncForRemoval()
        val sourceSynced = source.syncForRemoval()
        source.worker.checkRemovalSource(from)
        fun checkPair() {
            if (context != lease || source.context != sourceLease || libraryId != into || source.libraryId != from ||
                homesConfigured != synced || source.homesConfigured != sourceSynced ||
                combinedInto != null || source.combinedInto != null) throw SessionError.DestinationChanged()
            if (source.phase != SessionPhase.Ready && source.phase != SessionPhase.Refreshing) throw SessionError.NotReady()
        }
        checkPair()
        body(from, into, ::checkPair)
    }

    // Adding a device, pending changes

    /** Adds one of the library's own keys: a second device's owner key, or a passkey. With CONTROL it may change the rules; without, only let others in. */
    suspend fun addController(key: AsyncKeyProvider, label: String, roles: List<ControllerRole> = listOf(ControllerRole.APPROVE)) = syncMutex.withLock { owner {
        val d = key.keyDescriptor()
        worker.addController(ControllerSpec(d, label, roles, d.form == SignForm.WEBAUTHN, null, listOf()), key)
    } }
    /**
     * Puts a waiting change of law in force once it is due (`notices.waiting`). The device that signed it does this by
     * itself, unless the change removes a key and [keeping], the library's other passkeys, must confirm their new lock.
     * It syncs with every home first, and is refused if it would take back what someone wrote while it waited, or access given to someone since.
     * Call it off and make it again to keep that, or pass `asSigned` to leave it out, or when a home is gone for good.
     */
    suspend fun enactChange(id: String, keeping: List<AsyncKeyProvider> = listOf(), asSigned: Boolean = false) =
        syncMutex.withLock { owner { worker.enactChange(id, keeping, asSigned) } }
    /**
     * Calls off every waiting change of law, all at once. [only]: the IDs of those the person read (`notices.waiting`). When another
     * one waits by then, or none does, it throws [SessionError.WaitingChanged] and nothing is called off.
     */
    suspend fun cancelChanges(only: List<String>? = null) = syncMutex.withLock { owner { worker.cancelChanges(only) } }
    /**
     * Lets in `homes`, and with `adding` adds that key (a passkey, say, with roles APPROVE and CONTROL), in ONE change of law
     * the owner signs with the new key's own proof. It takes effect at once: the new key then builds its own slot, so it
     * unlocks alone, and this session starts syncing with the homes (no relaunch; pass the same homes in
     * `SessionConfiguration.homes` on the next launch). Where the library's law makes changes wait it answers
     * [HomesAppointment.Pending].
     *
     * Idempotent: called again after a crash or a `Pending`, it finishes what the account shows is not done, and never adds
     * the key or lets in a home twice. A home's `request` is called only while no current or waiting home names its
     * endpoint; a request that names another account or not that endpoint, or a key already present with another label or
     * standing, is `InvalidCommand` before anything is signed. A new home that can't read this library is
     * [SessionError.HomeNeedsUpdate], before it is asked for its request.
     */
    suspend fun appointHomes(homes: List<HomeConfiguration>, adding: AdditionalController? = null): HomesAppointment = facade {
        restore()
        catalogSettled()
        val added = adding?.let { a ->
            val d = a.provider.keyDescriptor()
            ControllerSpec(d, a.label, a.roles, d.form == SignForm.WEBAUTHN, a.holder, listOf()) to a.provider
        }
        val outcome = try { val (o, s) = worker.appointHomes(homes, added); apply(s); o }
        catch (e: CancellationException) { throw e } catch (e: Exception) { handleCommandError(e); throw e }
        if (homes.isNotEmpty() && !homesConfigured) { homesConfigured = true; set { copy(syncState = HomeSyncState.Idle) } }
        startSyncLoop()
        if (homesConfigured) try { apply(worker.registerRoutes()) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
        outcome
    }
    /** Refuses a home that can't read this library ([SessionError.HomeNeedsUpdate]), for a host that asks it for a place first. */
    internal suspend fun checkNewHome(home: HomeConfiguration) = facade { restore(); worker.checkNewHomes(listOf(home)) }
    /** Whether an older version of an app couldn't open this library. */
    internal suspend fun needsNewVersion(): Boolean = facade { restore(); worker.libraryNeeds() > 0u }
    /** The existing device's half of "add a device": seals the vault seed to the new device. */
    suspend fun transferSeed(pairing: AccountPairing): SealedSeed = facade { restore(); worker.transferSeed(pairing) }
    /** The new device's half: takes the sealed seed and builds this controller's own slot. */
    suspend fun acceptSeedTransfer(key: PairingTransferKey, pairing: AccountPairing, sealed: SealedSeed, label: String) =
        owner { worker.acceptSeedTransfer(key, pairing, sealed, label) }
    /** The removal follow-up (§17.5, `duties.removals`): revokes and removes in one action what a removed key admitted. */
    suspend fun removeFollowUp(seq: ULong) = syncMutex.withLock { owner { worker.removeFollowUp(seq) } }
    /** The person keeps what a removed key admitted; the card is not shown again. */
    suspend fun keepFollowUp(seq: ULong) = owner { worker.keepFollowUp(seq) }
    /** Submit the veto to each home until all acknowledge it, the change settles or 300 s pass (§17.5). */
    suspend fun veto(transition: String) = facade {
        restore()
        val lease = context
        val digest = try {
            val (id, snapshot) = worker.veto(transition)
            if (lease != context) throw SessionError.StaleRevision()
            apply(snapshot)
            id
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) { if (lease == context) handleCommandError(e); throw e }
        submitUntilReceipted(digest, Submission.Kind.VETO, vetoOf = transition)
    }
    /** Records that the person saw one activation. A pending transition stays until it is vetoed, activates or is dead. */
    suspend fun acknowledgeActivation(seq: ULong) = facade {
        try { apply(worker.acknowledgeActivation(seq)) } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
    }
    /**
     * Records that the person was told of these changes that came second (`notices.cameSecond.changes`, `notices.madeAfterAll`, by ID). Who they
     * would have ended may stay, so what was held back for that goes out.
     */
    suspend fun answerCameSecond(changes: List<String>) = facade {
        try { apply(worker.answerCameSecond(changes)); requestSync() } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
    }
    /** Tries now what the homes refused of this device's own work for the library (`notices.heldOff`), for a person who doesn't want to wait. */
    suspend fun retryHeldOff() = facade {
        try {
            apply(worker.retryHeldOff() ?: return@facade)
            requestSync()
            steps.trySend { it.fire(dueJob, JobTrigger.FOREGROUND) }
        } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
    }
    /**
     * Writes again, with its date, what this device wrote after a change that came second and the library can't take
     * (`cameSecond.again`). Only when the person asks. Files stay.
     */
    suspend fun writeAgain() = facade {
        try { val (made, snapshot) = worker.writeAgain(); apply(snapshot); if (made) requestSync() }
        catch (e: CancellationException) { throw e } catch (e: Exception) { handleCommandError(e); throw e }
    }
    /**
     * What this app wrote before its library removed it, and that never got there, once it is let in again. It syncs
     * first and needs every home's whole answer, because a change that only didn't arrive yet looks the same. Show the
     * person each one, and what it would go over ([UnsentChange.newer]), before [writeUnsent].
     */
    suspend fun unsentChanges(): UnsentChanges {
        wholeSync()
        return facade { worker.unsentChanges() }
    }
    /**
     * Writes the [picked] changes again as this app's own, in their old order and with today's date. Only when the person
     * asks, with the changes as they were shown: one that would go over something newer than that is left. Returns what is
     * left, with the reasons. When it was cut short, call it again: nothing is written twice.
     */
    suspend fun writeUnsent(picked: List<UnsentChange>): UnsentChanges {
        wholeSync()
        return facade {
            try {
                val wrote = worker.writeUnsent(picked)
                apply(wrote.snapshot)
                if (wrote.made) requestSync()
                val left = worker.unsentChanges()
                fun List<UnsentChange>.refused() = map { it.copy(refusal = it.refusal ?: wrote.refused[it.id]) }
                left.copy(changes = left.changes.refused(), keptOut = left.keptOut.refused())
            } catch (e: CancellationException) { throw e } catch (e: Exception) { handleCommandError(e); throw e }
        }
    }
    /**
     * Keeps [changes] out of the library, as the person was shown them. Only when they ask. They stay on this device and
     * [unsentChanges] lists them apart ([UnsentChanges.keptOut]), from where [writeUnsent] can still write them. Only this app
     * knows of it. Returns what is left as of the last sync.
     */
    suspend fun keepOut(changes: List<UnsentChange>): UnsentChanges = facade { worker.noteUnsent { it.keepOut(changes) } }
    /** Lists [changes] that were kept out with the others again. */
    suspend fun bringBack(changes: List<UnsentChange>): UnsentChanges = facade { worker.noteUnsent { it.bringBack(changes) } }
    /**
     * The person was told of those they can't pick ([UnsentChanges.unreadable], [UnsentChanges.unsettled]), as in [shown], and
     * doesn't want to be told again: [UnsentChanges.restIsKnown] says so until there are more.
     */
    suspend fun stopTelling(shown: UnsentChanges): UnsentChanges = facade { worker.noteUnsent { it.stopTelling(shown) } }
    private suspend fun wholeSync() {
        if (!syncNow() || homeFaults.isNotEmpty() || homeIssues.isNotEmpty()) throw SessionError.NotReady()
    }
    /** How many homes hold a verified receipt for a transition, out of how many the account names. */
    suspend fun receipts(obj: String): Pair<Int, Int> = worker.receipts(obj).let { it.first to it.second }

    private suspend fun owner(body: suspend () -> SessionSnapshot) = facade {
        restore()
        catalogSettled()
        val lease = context
        try { val s = body(); if (lease == context) apply(s) }
        catch (e: CancellationException) { throw e } catch (e: Exception) { if (lease == context) handleCommandError(e); throw e }
    }

    /** §17.5 submission: exchanges with every home, repeated until all acknowledge it, the veto settles or the deadline passes. */
    internal suspend fun submitUntilReceipted(obj: String, kind: Submission.Kind, deadlineMs: Long = 300_000,
                                              vetoOf: String? = null) {
        if (!homesConfigured || obj.isEmpty()) return
        val lease = context
        val end = System.nanoTime() + deadlineMs * 1_000_000
        var wait = 500L
        var last = Submission(obj, kind, 0, homes.size, false)
        record(last)
        while (System.nanoTime() < end && currentCoroutineContextActive() && lease == context) {
            syncNow()
            try {
                val (receipted, homes, settled) = worker.receipts(obj, vetoOf)
                if (lease != context) return
                last = Submission(obj, kind, receipted, homes, false)
                record(last)
                if (homes == 0 || last.complete || settled) break
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* Check again while the session is active. */ }
            delay(minOf(wait, (end - System.nanoTime()) / 1_000_000))
            wait = minOf(wait * 2, 15_000)
        }
        if (lease == context) record(last.copy(finished = true))
    }
    private suspend fun currentCoroutineContextActive() = kotlinx.coroutines.currentCoroutineContext().isActive
    private fun record(s: Submission) {
        submissions[s.obj] = s
        set { copy(duties = duties.copy(submissions = submissions.values.sortedBy { it.obj })) }
    }

    // Lock

    /** Hides the content and drops every secret the engine holds: call it when the app goes to the background. */
    suspend fun lock() = facade {
        val s = try { worker.lock() } catch (e: CancellationException) { throw e } catch (_: Exception) { return@facade }
        usable = false; apply(s)
    }
    suspend fun unlock() = facade {
        val lease = context
        try { val s = worker.unlock(); if (lease == context) { apply(s); startWatching() } }
        catch (e: CancellationException) { throw e } catch (e: Exception) { if (lease == context) fail(e) }
    }

    // Push

    private val push = PushRoutes.over(worker)
    /** The app has an address for pushes of waiting changes, or turned them off ([Library.registerForPush], [Library.turnOffPush]). Whether every home did it. */
    internal suspend fun setPush(asked: PushRequest): Boolean = facade { restore(); push.set(asked) }
    /** The key an address for pushes is to be made with. */
    internal suspend fun pushKey(): String? = facade { restore(); push.key() }
    /** How pushes stand; null until this session was asked for any. */
    internal val pushState: StateFlow<PushState?> get() = push.state
    /**
     * This app is done with the library: its homes delete every address this app has there, also one an earlier start
     * registered. Never fails, and is over after 5 seconds whatever a home does: a blocked request can't be cancelled, so
     * it is left to end by itself.
     */
    internal suspend fun endPush() {
        val pass = scope.async {
            try {
                // A home takes no call that names an old head of its own: a library just opened may have to sync first.
                if (!setPush(PushRequest(null, null, null))) { syncNow(); push.round() }
            } catch (e: CancellationException) { throw e } catch (_: Exception) { /* a home that can't be told keeps the address */ }
        }
        try { withTimeoutOrNull(5_000) { pass.await() } }
        catch (_: CancellationException) { currentCoroutineContext().ensureActive() /* else only the session ended */ }
        finally { pass.cancel() }
    }

    // Exchange with the homes

    /**
     * Runs one exchange with every home now and refreshes when something arrived. False when it failed. True also when a home
     * did not take, or not yet, what this device sent (`homeFaults`, `homeIssues`): `lastSyncedMs` moves only when every home took
     * it all. Passes never overlap.
     */
    suspend fun syncNow(): Boolean {
        if (!homesConfigured) return false
        return syncMutex.withLock { facade {
            worker.startsReadingHomes()
            runSync().also { tellWhatHomesShowed() }
        } }.also { scope.launch { try { push.afterSync(state.value) } catch (e: CancellationException) { throw e } catch (_: Exception) {} } }
    }
    /**
     * [syncNow], true only when it left nothing undone at any home, by the rule of [SessionState.syncStatus]. `syncNow` is also
     * true for an exchange that a home cut short or refused in part.
     */
    internal suspend fun syncWhole(): Boolean =
        syncNow() && state.value.let { settledWhole(it.settledSyncState, it.homeIssues, it.homeFaults) }

    /** Called after an exchange in which a home showed all its history, before the next one starts, with the notices it left. */
    internal var onNoticesSynced: (suspend (SessionNotices) -> Unit)? = null
    /** The notices of the last exchange that ended before anyone listened: the launch syncs before its session is handed out. */
    private var unheardNotices: SessionNotices? = null
    internal suspend fun takeUnheardNotices(): SessionNotices? = facade { unheardNotices.also { unheardNotices = null } }
    /** What one home has just shown is told of, however the rest of the sync ended. */
    private suspend fun tellWhatHomesShowed() {
        if (phase == SessionPhase.Locked) return
        val lease = context
        val read = try { worker.noticesReadFromHome() } catch (e: CancellationException) { throw e } catch (_: Exception) { null } ?: return
        if (lease != context) return
        onNoticesSynced?.invoke(read) ?: run { unheardNotices = read }
    }
    private suspend fun runSync(): Boolean {
        restore()
        // With no library there is nothing to exchange. A pass here would refresh to `NoLibrary` and erase what a failed
        // `create()` just published (its `Failed` phase and error), which an app would see as a missing error.
        if (_state.value.libraryId == null || phase == SessionPhase.Locked) return false
        // A stopped account runs no exchange (spec §1 "A stop"): not a failure, and nothing to retry.
        if (phase.isStopped) { set { copy(syncState = HomeSyncState.Disabled) }; return true }
        val previous = _state.value.syncState
        val started = System.currentTimeMillis()
        set { copy(syncState = HomeSyncState.Syncing) }
        return try {
            homeWait = null
            // However it ends: what a home acknowledged stands.
            val result = try { worker.exchange() } finally { withContext(NonCancellable) { worker.keepKnownHistory() } }
            homeWait = result?.wait
            // Locking can discard the engine after the phase check. Keep the last real exchange.
            if (result == null || phase == SessionPhase.Locked) {
                set { copy(syncState = previous) }
                return false
            }
            if (result.stopped) { set { copy(syncState = HomeSyncState.Disabled) }; refresh(true); return true }
            // A surviving home may have supplied new records while another still needs a retry.
            val status = when {
                result.unauthorized -> HomeSyncState.Unauthorized
                result.failed -> HomeSyncState.Error(
                    if (result.faults.any { it.cannotReadHistory }) HomeWords.CANNOT_READ else "A home exchange could not finish.")
                result.offline -> HomeSyncState.Offline(HomeWords.UNAVAILABLE)
                else -> HomeSyncState.Idle
            }
            val whole = !result.leftOpen && settledWhole(status, result.issues.toList(), result.faults.toList())
            set { copy(homeFaults = result.faults.toList(), homeIssues = result.issues.toList(), syncState = status,
                // An exchange that left something undone at a home is no sync: the last one stays when it was.
                lastSyncedMs = if (whole) worker.configuration.now() else lastSyncedMs,
                sentUpToMs = if (whole) started else sentUpToMs) }
            if (result.changed || phase != SessionPhase.Ready) refresh(true)
            else try { apply(worker.currentSnapshot()) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
            if (whole) keepUp()
            status == HomeSyncState.Idle
        } catch (e: CancellationException) { throw e
        } catch (e: HomeTransportException.Offline) { set { copy(syncState = HomeSyncState.Offline(e.reason)) }; false
        } catch (e: AccountException) {
            set { copy(syncState = HomeSyncState.Error(e.message ?: e.code)) }
            if (e is AccountException.NewerFormat) fail(e)
            false
        } catch (e: Exception) { set { copy(syncState = HomeSyncState.Error(e.message ?: e.javaClass.simpleName)) }; false }
    }

    /** The library's own keys a day's limit or an end of access left owed. They are not what this sync was for, so a failure doesn't fail it. */
    private suspend fun keepUp() {
        try { if (phase == SessionPhase.Ready && worker.keepUp()) { refresh(true); requestSync() } } catch (e: CancellationException) { throw e }
        catch (e: Exception) { set { copy(lastError = e.message) } }
    }

    /**
     * Asks for an exchange: after a change on this device by default, or for another reason a host learned (the network
     * came back, a home said something changed). The scheduler runs it; nothing runs while the exchange is stopped.
     */
    fun requestSync(reason: JobTrigger = JobTrigger.WRITE) { if (syncOn) steps.trySend { it.fire(syncJob, reason) } }
    /** Stops the background exchange. Local storage and the session keep working. */
    fun stopSync() {
        syncOn = false; dueOn = false
        steps.trySend { it.pause(syncJob); it.pause(dueJob) }
    }

    /** Undoes [stopSync]: a library read beside the working one becomes the one the app works on. */
    internal suspend fun resumeSync() = facade { startSyncLoop(); startDueLoop() }

    /** Hands the exchange to the scheduler and runs a first pass. A pass ends by naming when it wants the next one. */
    private fun startSyncLoop() {
        if (!homesConfigured || syncOn) return
        syncOn = true; syncFailures = 0
        steps.trySend { it.resume(syncJob); it.fire(syncJob, JobTrigger.FOREGROUND) }
    }

    /**
     * One exchange, then when the next one is wanted without a trigger: never while every home is on a live stream, the
     * fallback poll otherwise, and as [retrySync] says after a failure. All only in the foreground: away from it
     * the network's return, a home's event or the next write tries again.
     */
    internal suspend fun syncPass(): JobNext {
        if (!syncOn) return JobNext.Idle
        homeWait = null
        val ok = syncNow()
        return facade {
            if (!syncOn || phase.isStopped) { syncFailures = 0; return@facade JobNext.Idle }
            val wait = homeWait
            // A home still waited for is no failure of this exchange, whether the others were all in order or there is none.
            if (ok) syncFailures = 0 else if (wait?.failed != false) syncFailures++
            when {
                ok && homesLive -> JobNext.Idle
                ok -> JobNext.After(duties.pollIntervalMs)
                else -> JobNext.After(retrySync(syncFailures, Random.nextDouble(0.5, 1.0), wait, worker.configuration.now(), duties.pollIntervalMs))
            }
        }
    }

    /** `record_due` when a change comes due: woken at the soonest time the notices name, and never while nothing waits. */
    private fun startDueLoop() {
        if (dueOn) return
        dueOn = true; plannedDue = null
        steps.trySend { it.resume(dueJob); it.fire(dueJob, JobTrigger.TIME) }
    }
    private suspend fun duePass(): JobNext = facade {
        if (!dueOn) return@facade JobNext.Idle
        if (phase == SessionPhase.Ready && soonestDue() != null) try { syncMutex.withLock { apply(worker.recordDue()) } } catch (e: CancellationException) { throw e }
            // It is tried again; the person can see why it has not happened yet.
            catch (e: Exception) { set { copy(lastError = e.message) } }
        nextDue()
    }
    private fun soonestDue(): Long? = (notices.pending.mapNotNull { it.dueMs } + notices.waiting.map { it.dueMs }).minOrNull()
    private fun nextDue(): JobNext {
        val due = soonestDue()
        plannedDue = due
        if (!dueOn || due == null) return JobNext.Idle
        val wait = due - worker.configuration.now()
        // Already due but not recordable yet (a home has not receipted it): look again gently, while the person is here.
        return if (wait > 0) JobNext.After(wait + 50, inBackground = true) else JobNext.After(60_000)
    }
    /** What waits changed: the scheduler is told the new time. */
    private fun planDue() {
        if (!dueOn || soonestDue() == plannedDue) return
        (nextDue() as? JobNext.After)?.let { next -> steps.trySend { it.wake(dueJob, next.delayMs, next.inBackground) } }
    }

    private fun startWatching() {
        if (watchJob != null) return
        watchJob = scope.launch {
            try { worker.storage().changes().collect { externalChange() } } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
        }
    }
    /** One trailing batch coalesces bursts of store changes. */
    private fun externalChange() {
        if (batchJob != null) return
        batchJob = scope.launch {
            delay(75)
            batchJob = null
            refresh(true)
        }
    }
    /** A deterministic barrier for hosts and tests. */
    suspend fun flushExternalChanges() = facade { batchJob?.cancel(); batchJob = null; refresh(true) }

    val hasUsableContent: Boolean get() = usable && phase.usable

    /** The history's position in the last snapshot: a change of keys or access is sent to the homes too. */
    private var head = 0uL
    private fun apply(s: SessionSnapshot) {
        val current = _state.value
        if (s.revision < current.revision) return
        deviceFault = null
        if (homesConfigured && (s.revision != current.revision || s.phase != current.phase || s.head != head)) requestSync()
        head = s.head
        val lost = !s.usable
        set {
            copy(phase = s.phase, revision = s.revision, namespaceRevisions = s.namespaceRevisions,
                libraryId = s.libraryId ?: libraryId, memberId = s.memberId ?: memberId, members = s.members, requests = s.requests, combinedInto = s.combinedInto,
                notices = s.notices, homes = s.homes, memberServices = s.memberServices, libraryKeys = s.controllers, libraryOwnerSlots = s.ownerSlots, duties = s.duties.copy(submissions = submissions.values.sortedBy { it.obj }),
                readers = s.readers, cannotFollowSinceMs = s.cannotFollowSinceMs, lastError = null)
        }
        usable = !lost
        planDue()
        if (!lost) scheduleCheckpoint()
    }
    private fun invalidateContext() {
        usable = false
        set { copy(context = UUID.randomUUID().toString(), members = listOf(), requests = listOf(), libraryId = null, memberId = null, combinedInto = null, sentUpToMs = null, notices = SessionNotices.empty, memberServices = mapOf(), libraryKeys = listOf(), libraryOwnerSlots = listOf(),
            readers = listOf(), cannotFollowSinceMs = null) }
    }
    internal fun handleCommandError(e: Exception) {
        // The kind's rules don't take this change. Nothing was signed, and nothing is wrong with the library.
        if (e is AccountException.Refused && (e.reason == "rule" || e.reason == "outdated")) { set { copy(lastError = e.message) }; return }
        when (e) {
            // A refused command does not decide the phase: the engine's access check does, on the next refresh.
            is AccountException.Denied -> { set { copy(lastError = e.message) }; refusalRefresh = scope.launch { refresh(false) } }
            is AccountException, is StorageException, is SessionKeyFailure, is KeyCustodyException -> { commandFailureRevision++; fail(e) }
            // The homes have something this device doesn't, so it catches up before the person makes the change again.
            is SessionError.ChangeRefused -> { set { copy(lastError = e.message) }; requestSync() }
            else -> set { copy(lastError = e.message) }
        }
    }
    /**
     * What last failed the session, where that is this device's: its keys, or storage that can't answer now. The phase alone
     * hides which. Gone once the library was read again. A record that differs or isn't a file is no fault of the device.
     */
    internal var deviceFault: Exception? = null
        private set
    private fun fail(e: Exception) {
        deviceFault = e.takeIf { it is SessionKeyFailure || it is KeyCustodyException || it is StorageException.Unavailable }
        // A stopped account refuses every write (`newerFormat`) and every call (`unavailable`): that is the stopped phase the
        // person already sees, not a new fault, so the phase and the readable content stay.
        if (phase.isStopped && (e is AccountException.NewerFormat || e is AccountException.Unavailable)) return
        set { copy(lastError = e.message ?: e.javaClass.simpleName) }
        when (e) {
            // An entry this version can't read stops the account for writes only: the refresh finds the stop and shows the
            // stopped phase, whose content stays readable. It never hides what the device holds (galley issue 178, gap 1).
            is AccountException.NewerFormat -> { refusalRefresh = scope.launch { refresh(false) }; return }
            is AccountException.Denied -> set { copy(phase = if (e.reason == AccountDenialReason.NOT_READABLE || e.reason == AccountDenialReason.UNAVAILABLE) SessionPhase.Unavailable(e.detail) else SessionPhase.Denied) }
            is AccountException.Host, is AccountException.Unavailable, is AccountException.Reentered, is AccountException.Integrity -> { set { copy(phase = SessionPhase.Retry) }; return }
            is AccountException.Locked -> set { copy(phase = SessionPhase.Locked) }
            is AccountException -> set { copy(phase = SessionPhase.Failed(SessionFailure.Other(e.message ?: e.code))) }
            is SessionKeyFailure -> set { copy(phase = SessionPhase.Failed(SessionFailure.KeysUnavailable(e.detail))) }
            is KeyCustodyException -> set { copy(phase = SessionPhase.Failed(SessionFailure.KeysUnavailable(e.message ?: ""))) }
            is StorageException.Unavailable -> { set { copy(phase = if ("download pending" in e.reason) SessionPhase.WaitingForDownload else SessionPhase.Retry) }; return }
            is StorageException -> { set { copy(phase = SessionPhase.Retry) }; return }
            else -> set { copy(phase = SessionPhase.Failed(SessionFailure.Other(e.message ?: e.javaClass.simpleName))) }
        }
        usable = false
    }

    /** Saves so that the next open shows its first rows at once: when the app leaves the foreground, before the process may end. */
    suspend fun saveForNextOpen() {
        try { worker.saveForNextOpen() } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
    }
    /** Persist the sealed saved state now (it is otherwise saved one second after the last change). */
    suspend fun flushCheckpoint() = facade { worker.saveCheckpoint() }

    companion object {
        /**
         * The wait before the exchange that follows a failed one: a backoff, twice as long each time up to a minute, and never
         * before the time a home asked for. The backoff still grows under it, so a home that says "in two seconds" for an hour
         * is not asked every two seconds. While another home can be asked, its next poll comes no later for the busy one,
         * however often that failed.
         */
        internal fun retrySync(failures: Int, jitter: Double, wait: SessionWorker.HomeWait?, nowMs: Long, pollMs: Long): Long {
            val backoff = (minOf(60.0, Math.pow(2.0, maxOf(0, failures - 1).toDouble())) * jitter * 1000).toLong()
            if (wait == null) return backoff
            val next = maxOf(backoff, wait.untilMs - nowMs)
            return if (wait.everyHome) next else minOf(next, pollMs)
        }

        /** The most commands one batch [perform] takes. A longer import is split into batches of at most this many. */
        const val MAXIMUM_BATCH_COUNT = 256
    }
}

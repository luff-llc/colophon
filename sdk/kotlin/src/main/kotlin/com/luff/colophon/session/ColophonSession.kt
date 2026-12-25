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
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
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
    private var syncJob: Job? = null
    private var dueJob: Job? = null
    private var watchJob: Job? = null
    private var batchJob: Job? = null
    private var checkpointJob: Job? = null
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
    private val syncSignal = Channel<Unit>(Channel.CONFLATED)
    private val syncMutex = Mutex()
    /** In-progress blob downloads by digest. */
    internal val blobDownloads = HashMap<String, BlobAvailabilityState>()

    internal val context: String get() = _state.value.context
    private inline fun set(change: SessionState.() -> SessionState) = _state.update(change)

    internal suspend fun <T> facade(body: suspend () -> T): T = withContext(lane) { body() }

    /** Stops the background loops and locks the engine, waiting for the lock. The session is unusable afterwards. */
    suspend fun shutdown() {
        scope.cancel()
        try { worker.lock() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }
    /** [shutdown] without waiting (never blocks the calling thread): the engine is locked on a background thread. */
    override fun close() {
        scope.cancel()
        CoroutineScope(Dispatchers.IO).launch { try { worker.lock() } catch (_: Exception) {} }
    }

    private fun scheduleCheckpoint() {
        checkpointJob?.cancel()
        checkpointJob = scope.launch {
            try { delay(1000); worker.saveCheckpoint() } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
        }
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
        if (phase != SessionPhase.NoLibrary) return@facade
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
        if (retryCreate && phase == SessionPhase.NoLibrary) create(retryExpiry)
    }

    /**
     * One write, bound to the revision observed when the person began the action. [claimedMs], when given (ms since
     * the Unix epoch), is the operation's signed `created` instead of now: an app importing old data keeps each
     * item's original date, which rows such as a note's `created` show. Order stays logical; only that date changes.
     * A claimed date later than now is [SessionError.InvalidCommand].
     */
    suspend fun perform(command: DomainCommand, observed: ObservedRevision, claimedMs: Long? = null): WriteReceipt = facade {
        restore()
        if (observed.context != context) throw SessionError.DestinationChanged()
        try {
            val (receipt, snapshot) = worker.write(command, observed.revision, claimedMs)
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
     * Approves a member's request with the owner controller, spending `pairing`: confirmed on this device for exactly this
     * request's key (spec §9.1), by the six-digit code (`beginApproval`, `approvalCode`, then `confirmPairing(pairing)` once the
     * person saw the same digits on both devices), by `scanRequest`, or by the check of a `relayedRequest`. Any other pairing is refused, and signing the approval
     * spends it. The default omits services. `termsJson` supplies explicit grant terms.
     */
    suspend fun approve(request: AccessRequest, pairing: AccountPairing, termsJson: String? = null) = owner { worker.approve(request, pairing, termsJson) }
    /**
     * Approves a request that asks for services (spec §10.1), narrowed by `grant`: the services granted, an expiry,
     * conditions. A grant wider than the request is `SessionError.InvalidCommand`, and the pairing is not spent.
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
        val scanned = scanRequest(raw)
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

    /** Gives [memberId] a new end for its access (`member.access`): later than it had, or again after it ended. */
    suspend fun renewAccess(memberId: String, untilMs: Long) = syncMutex.withLock { owner { worker.renew(memberId, untilMs) } }

    /** How long this library's rules make a change wait before it takes effect, in seconds; zero when at once. */
    suspend fun changeDelaySeconds(): Double = facade { restore(); try { worker.lawDelaySeconds() } catch (e: CancellationException) { throw e } catch (_: Exception) { 0.0 } }

    /** The signed end of a test library (ms), or null for a library that lasts. */
    suspend fun testLibraryEndMs(): Long? = facade { try { worker.testLibraryEndMs() } catch (e: CancellationException) { throw e } catch (_: Exception) { null } }

    /** Leaves locally; does not revoke the member or delete the person's records. */
    suspend fun leave() = facade {
        restore(); worker.leave(); stopSync(); invalidateContext(); set { copy(phase = SessionPhase.NoLibrary) }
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
    /** Calls off every waiting change of law. */
    suspend fun cancelChanges() = syncMutex.withLock { owner { worker.cancelChanges() } }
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
        val added = adding?.let { a ->
            val d = a.provider.keyDescriptor()
            ControllerSpec(d, a.label, a.roles, d.form == SignForm.WEBAUTHN, null, listOf()) to a.provider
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
     * Records that the person was told of these changes that came second (`notices.cameSecond.changes`, by ID). Who they
     * would have ended may stay, so what was held back for that goes out.
     */
    suspend fun answerCameSecond(changes: List<String>) = facade {
        try { apply(worker.answerCameSecond(changes)); requestSync() } catch (e: CancellationException) { throw e } catch (e: Exception) { set { copy(lastError = e.message) } }
    }
    /** How many homes hold a verified receipt for a transition, out of how many the account names. */
    suspend fun receipts(obj: String): Pair<Int, Int> = worker.receipts(obj).let { it.first to it.second }

    private suspend fun owner(body: suspend () -> SessionSnapshot) = facade {
        restore()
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

    // Exchange with the homes

    /** Runs one exchange with every home now and refreshes when something arrived. False when it failed. Passes never overlap. */
    suspend fun syncNow(): Boolean {
        if (!homesConfigured) return false
        return syncMutex.withLock { facade { runSync() } }
    }
    private suspend fun runSync(): Boolean {
        restore()
        // With no library there is nothing to exchange. A pass here would refresh to `NoLibrary` and erase what a failed
        // `create()` just published (its `Failed` phase and error), which an app would see as a missing error.
        if (_state.value.libraryId == null || phase == SessionPhase.Locked) return false
        // A stopped account runs no exchange (spec §1 "A stop"): not a failure, and nothing to retry.
        if (phase.isStopped) { set { copy(syncState = HomeSyncState.Disabled) }; return true }
        val previous = _state.value.syncState
        set { copy(syncState = HomeSyncState.Syncing) }
        return try {
            val result = worker.exchange()
            // Locking can discard the engine after the phase check. Keep the last real exchange.
            if (result == null || phase == SessionPhase.Locked) {
                set { copy(syncState = previous) }
                return false
            }
            if (result.stopped) { set { copy(syncState = HomeSyncState.Disabled) }; refresh(true); return true }
            // A surviving home may have supplied new records while another still needs a retry.
            val status = when {
                result.unauthorized -> HomeSyncState.Unauthorized
                result.failed -> HomeSyncState.Error("A home exchange could not finish.")
                result.unavailable -> HomeSyncState.Offline(HomeWords.UNAVAILABLE)
                else -> HomeSyncState.Idle
            }
            set { copy(homeFaults = result.faults.toList(), homeIssues = result.issues.toList(), syncState = status,
                lastSyncedMs = if (status == HomeSyncState.Idle) System.currentTimeMillis() else lastSyncedMs) }
            if (result.changed || phase != SessionPhase.Ready) refresh(true)
            else try { apply(worker.currentSnapshot()) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
            if (status == HomeSyncState.Idle && result.faults.isEmpty() && result.issues.isEmpty()) keepUp()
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

    /** Wakes the background exchange loop (a local change, the network came back). */
    fun requestSync() { syncSignal.trySend(Unit) }
    /** Stops the background exchange. Local storage and the session keep working. */
    fun stopSync() { syncJob?.cancel(); syncJob = null; dueJob?.cancel(); dueJob = null }

    private fun startSyncLoop() {
        if (!homesConfigured || syncJob != null) return
        syncJob = scope.launch {
            var failures = 0
            while (isActive) {
                val ok = syncNow()
                // Stopped: no timer and no backoff. Only an event wakes the loop, and each pass returns at once without
                // contacting a home.
                if (phase.isStopped) { syncSignal.receive(); continue }
                failures = if (ok) 0 else failures + 1
                // Success: poll after duties.pollIntervalMs or when a local change arrives. Failure: capped, jittered backoff.
                val wait = if (ok) duties.pollIntervalMs else (minOf(60.0, Math.pow(2.0, maxOf(0, failures - 1).toDouble())) * Random.nextDouble(0.5, 1.0) * 1000).toLong()
                withTimeoutOrNull(wait) { syncSignal.receive() }
            }
        }
    }
    /** `record_due` on a schedule: transitions that came due are recorded without waiting for a pass. */
    private fun startDueLoop() {
        if (dueJob != null) return
        dueJob = scope.launch {
            while (isActive) {
                delay(60_000)
                if (phase == SessionPhase.Ready) try { syncMutex.withLock { apply(worker.recordDue()) } } catch (e: CancellationException) { throw e }
                    // It is tried again; the person can see why it has not happened yet.
                    catch (e: Exception) { set { copy(lastError = e.message) } }
            }
        }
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

    private fun apply(s: SessionSnapshot) {
        val current = _state.value
        if (s.revision < current.revision) return
        if (homesConfigured && (s.revision != current.revision || s.phase != current.phase)) syncSignal.trySend(Unit)
        val lost = !s.usable
        set {
            copy(phase = s.phase, revision = s.revision, namespaceRevisions = s.namespaceRevisions,
                libraryId = s.libraryId ?: libraryId, memberId = s.memberId ?: memberId, members = s.members, requests = s.requests, combinedInto = s.combinedInto,
                notices = s.notices, homes = s.homes, libraryKeys = s.controllers, libraryOwnerSlots = s.ownerSlots, duties = s.duties.copy(submissions = submissions.values.sortedBy { it.obj }),
                readers = s.readers, cannotFollowSinceMs = s.cannotFollowSinceMs, lastError = null)
        }
        usable = !lost
        if (!lost) scheduleCheckpoint()
    }
    private fun invalidateContext() {
        usable = false
        set { copy(context = UUID.randomUUID().toString(), members = listOf(), requests = listOf(), libraryId = null, memberId = null, combinedInto = null, notices = SessionNotices.empty, libraryKeys = listOf(), libraryOwnerSlots = listOf(),
            readers = listOf(), cannotFollowSinceMs = null) }
    }
    internal fun handleCommandError(e: Exception) {
        // The kind's rules don't take this change. Nothing was signed, and nothing is wrong with the library.
        if (e is AccountException.Refused && (e.reason == "rule" || e.reason == "outdated")) { set { copy(lastError = e.message) }; return }
        when (e) {
            // A refused command does not decide the phase: the engine's access check does, on the next refresh.
            is AccountException.Denied -> { set { copy(lastError = e.message) }; refusalRefresh = scope.launch { refresh(false) } }
            is AccountException, is StorageException, is SessionKeyFailure, is KeyCustodyException -> { commandFailureRevision++; fail(e) }
            else -> set { copy(lastError = e.message) }
        }
    }
    private fun fail(e: Exception) {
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

    /** Persist the sealed saved state now (it is otherwise saved one second after the last change). */
    suspend fun flushCheckpoint() = facade { checkpointJob?.cancel(); checkpointJob = null; worker.saveCheckpoint() }
}

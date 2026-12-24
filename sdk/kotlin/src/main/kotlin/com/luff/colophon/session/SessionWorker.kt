package com.luff.colophon.session

import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.AccessKind
import com.luff.colophon.AccountException
import com.luff.colophon.AccountIdentity
import com.luff.colophon.AccountIdentityKind
import com.luff.colophon.AccountMember
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountDenial
import com.luff.colophon.AccountRequest
import com.luff.colophon.AccountDenialReason
import com.luff.colophon.AccountCreation
import com.luff.colophon.AccountPairing
import com.luff.colophon.AccountStop
import com.luff.colophon.AuthorityObjects
import com.luff.colophon.ByteString
import com.luff.colophon.CallNeed
import com.luff.colophon.Controller
import com.luff.colophon.ControllerRole
import com.luff.colophon.ControllerSpec
import com.luff.colophon.CreateParams
import com.luff.colophon.CreateStage
import com.luff.colophon.Created
import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.ExchangeStep
import com.luff.colophon.ExchangeStepKind
import com.luff.colophon.Home
import com.luff.colophon.HttpAnswer
import com.luff.colophon.CallTarget
import com.luff.colophon.HttpMethod
import com.luff.colophon.ListedPath
import com.luff.colophon.Notices
import com.luff.colophon.PairingTransferKey
import com.luff.colophon.PairingFailureLimiter
import com.luff.colophon.PairingStage
import com.luff.colophon.Report
import com.luff.colophon.RequestInfo
import com.luff.colophon.RequestSpec
import com.luff.colophon.RuleKind
import com.luff.colophon.SealedSeed
import com.luff.colophon.SeenActivation
import com.luff.colophon.SignForm
import com.luff.colophon.Signature
import com.luff.colophon.SignerNeed
import com.luff.colophon.UnlockKind
import com.luff.colophon.SlotInfo
import com.luff.colophon.SlotPlan
import com.luff.colophon.Standing
import com.luff.colophon.StandingKind
import com.luff.colophon.StatusKind
import com.luff.colophon.Store
import com.luff.colophon.Written
import com.luff.colophon.HomeStatus
import com.luff.colophon.accountControllerJson
import com.luff.colophon.accountDefaultPolicy
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountKeyId
import com.luff.colophon.accountNewKeyStatement
import com.luff.colophon.accountProvenKeyJson
import com.luff.colophon.accountRequestInfo
import com.luff.colophon.accountVerifyHistory
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

internal data class SessionSnapshot(
    val phase: SessionPhase,
    val revision: Long,
    val namespaceRevisions: Map<String, ULong>,
    val libraryId: String?,
    val memberId: String?,
    val members: List<AccountMember> = listOf(),
    val requests: List<AccessRequest> = listOf(),
    val notices: SessionNotices = SessionNotices.empty,
    val homes: List<Home> = listOf(),
    val duties: HostDuties = HostDuties(),
    val combinedInto: LibrarySuccessor? = null,
    /** The library's keys (controllers), as the verified history names them. */
    val controllers: List<Controller> = listOf(),
    /** The slots that open the library with keys still in it, each the set of its keys' IDs, holding a key that changes keys. */
    val ownerSlots: List<Set<String>> = listOf(),
    val readers: List<LibraryReader> = listOf(),
    val cannotFollowSinceMs: Long? = null,
) {
    val usable: Boolean get() = phase.usable
}

/**
 * A member's readiness, judged as the core judges a member current (spec §10.1): a member that is missing, revoked,
 * provisional or past its expiry (inclusive: denied only once `nowMs > expiresMs`) is `Denied` before any namespace is
 * asked about, so a service or identity-only grant, or one with no namespace in [namespaces], cannot come out `Ready`.
 * Then each library namespace: a `NOT_GRANTED` one its verified grant does not name is skipped (a wider library, or an
 * approval that narrowed the request, is not a loss of access); a missing epoch key is `Unavailable`; any other
 * reason, including one this SDK does not know, is `Denied`.
 */
internal suspend fun memberReadiness(member: AccountMember?, nowMs: Long, namespaces: List<String>,
                                     access: suspend (String) -> AccountDenial?): Pair<SessionPhase, List<String>> {
    if (member == null || member.revokedAt != null || member.provisional || member.expiresMs?.let { nowMs > it } == true)
        return SessionPhase.Denied to emptyList()
    val granted = member.grant?.namespaces ?: emptyList()
    val readable = ArrayList<String>()
    for (namespace in namespaces) {
        val denial = access(namespace)
        if (denial == null) { readable.add(namespace); continue }
        if (denial.reason == AccountDenialReason.NOT_GRANTED && namespace !in granted) continue
        val phase = if (denial.reason == AccountDenialReason.NOT_READABLE || denial.reason == AccountDenialReason.UNAVAILABLE)
            SessionPhase.Unavailable(denial.detail) else SessionPhase.Denied
        return phase to emptyList()
    }
    return SessionPhase.Ready to readable
}

/** A refusal that carries the fresh snapshot so the facade shows what the person must now see. */
internal class SessionRefusal(val snapshot: SessionSnapshot, val error: SessionError) : Exception(error.message)

/**
 * Every engine call, key ceremony, file operation and HTTP request runs here, off the main thread. The gate (a
 * mutex) serialises complete operations across suspensions, including a passkey prompt and the persistence of the
 * stores a finish returned: the engine is never ahead of the disk when another operation reads it. A port of the
 * Swift SDK's `SessionWorker`, with the same names.
 */
internal class SessionWorker(val configuration: SessionConfiguration) {
    @Suppress("OPT_IN_USAGE")
    private val lane: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1, "colophon-session")
    /** Internal so a test can hold it: an operation queued behind it stays in flight exactly as long as the test says. */
    internal val gate = Mutex()
    private var memberKeys: AsyncKeyProvider = SessionKeys(configuration.keys)
    @Volatile private var engine: ColophonEngine? = null
        set(value) { field = value; if (value == null) memberOpened = false }
    @Volatile private var memberCustody: KeyCustody? = null
    var accountId: String? = null; private set
    var memberId: String? = null; private set
    private var journal = SessionJournal()
    private var journalLoaded = false
    @Volatile private var locked = false
    private var revision = 0L
    private var lastRevisions: Map<String, ULong> = mapOf()
    private var lastPhase: SessionPhase = SessionPhase.Opening
    private var memberOpened = false
    private val journalFile = File(configuration.privateDirectory, "session.json")
    private val cache = SavedStateCache(configuration.privateDirectory)
    /** A Retry-After deadline always carries the issue to show while the home is deferred. */
    private class Retry(val until: Long, val issue: HomeIssue, var denied: Boolean = false)
    private val retry = HashMap<String, Retry>()
    private fun pending(home: String) = retry[home]?.takeIf { nowMs < it.until }
    private fun deferred(home: String, result: ExchangeResult): Boolean {
        val entry = pending(home) ?: return false
        result.issues.add(entry.issue)
        result.unavailable = true
        if (entry.denied) result.unauthorized = true
        return true
    }
    /** Homes [appointHomes] appointed while this session runs, beside the configuration's: the exchange reaches them at once. */
    private val appointedHomes = ArrayList<HomeConfiguration>()
    /** Every home this session may reach: the configuration's, then those appointed since it started. */
    private val homeConfigurations: List<HomeConfiguration> get() = configuration.homes + appointedHomes
    private suspend fun isStopped(engine: ColophonEngine): Boolean = engine.run { it.status() }.stopped != null

    // Gate

    /**
     * One complete operation under the gate (a mutex). It stays cancellable, as a Swift task is: waiting on a person (a
     * passkey prompt, a key that never answers) ends when the caller is cancelled. What must not be cut in half is made
     * uncancellable where it happens: a finish and the persistence of its stores (`ColophonEngine.execute` with
     * `persistOn`), an exchange answer and its stores, `record_due` and its stores, and the abort of a pass.
     */
    private suspend fun <T> gated(body: suspend () -> T): T = withContext(lane) {
        gate.withLock {
            currentCoroutineContext().ensureActive()
            body()
        }
    }
    suspend fun <T> onLane(body: suspend () -> T): T = withContext(lane) { body() }

    // Storage

    fun storage(): RecordMedium = configuration.medium
    private fun loadJournal() {
        if (journalLoaded) return
        journal = AtomicFile.read(journalFile, 8 * 1024 * 1024)?.let { SessionJournal.decode(it) } ?: SessionJournal()
        journalLoaded = true
    }
    private fun saveJournal() = AtomicFile.write(journalFile, journal.encode())
    private val nowMs: Long get() = configuration.now()

    /** Persists the stores of one finished step, all or none. If the disk refuses, the engine is ahead of the disk: discard it. */
    private suspend fun persist(stores: List<Store>, on: ColophonEngine? = null) {
        if (stores.isEmpty()) return
        try {
            storage().write(stores.map { MediumWrite(it.path, it.bytes) })
        } catch (e: Exception) {
            if (on != null && on !== engine) on.discard() else { engine?.discard(); engine = null }
            throw e
        }
    }
    private suspend fun persist(written: Written, on: ColophonEngine? = null) = persist(written.stores, on)
    /** Persists a finish's stores in the same uncancellable step as the finish (`ColophonEngine.execute`). */
    private fun persistOn(on: ColophonEngine?): suspend (Written) -> Unit = { persist(it, on) }

    // Opening

    suspend fun restore(): SessionSnapshot = gated { reconcile() }
    suspend fun refresh(): SessionSnapshot = gated { reconcile() }

    /**
     * Locks at once, whatever holds the gate: the member engine and every open owner engine are locked (their keys and
     * opened plaintext overwritten) without waiting for the operation in flight, which then fails as `Locked`. The
     * gate is taken only briefly, if it frees soon, so the snapshot is ordered; a prompt that never returns is not
     * waited for. Never cancelled half way.
     */
    suspend fun lock(): SessionSnapshot = withContext(lane + NonCancellable) {
        locked = true
        val e = engine
        engine = null; memberOpened = false
        e?.lock()
        synchronized(openOwners) { openOwners.toList() }.forEach { it.lock() }
        val held = withTimeoutOrNull(2_000) { gate.lock(); true } ?: false
        try { snapshot(SessionPhase.Locked) } finally { if (held) gate.unlock() }
    }
    /** Owner engines open right now (each lives for one owner operation), so `lock` can lock them too. */
    private val openOwners = HashSet<ColophonEngine>()
    private fun <T : ColophonEngine?> tracked(owner: T): T { if (owner != null) synchronized(openOwners) { openOwners.add(owner) }; return owner }
    private suspend fun release(owner: ColophonEngine) { owner.lock(); synchronized(openOwners) { openOwners.remove(owner) } }
    suspend fun unlock(): SessionSnapshot = gated { locked = false; reconcile() }

    private fun listed(entries: List<MediumEntry>) = entries.map { ListedPath(it.path, it.version) }

    private suspend fun reconcile(): SessionSnapshot {
        loadJournal()
        if (journal.left) return snapshot(SessionPhase.NoLibrary)
        if (locked) return snapshot(SessionPhase.Locked)
        val entries = storage().listing()
        if (entries.none { it.path.startsWith("authority/") }) {
            if (journal.account != null) throw StorageException.Unavailable("Selected library is unavailable")
            return snapshot(SessionPhase.NoLibrary)
        }
        try {
            if (engine == null) openEngine(entries) else refreshEngine(entries)
        } catch (e: AccountException.NewerFormat) {
            engine?.discard(); engine = null
            return snapshot(SessionPhase.UpdateRequired)
        } catch (e: AccountException.Integrity) {
            engine?.discard(); engine = null
            throw e
        }
        return build()
    }

    private fun discoverAccount(entries: List<MediumEntry>): String {
        val medium = storage()
        fun objects(prefix: String) = entries.filter { it.path.startsWith(prefix) }.map { ByteString(medium.read(it.path)) }
        val pending = objects("transitions/") + objects("vetoes/") + objects("receipts/")
        val report = accountVerifyHistory(AuthorityObjects(objects("authority/"), pending, objects("heads/")), nowMs)
        // A history that stops at a final layout raise still names its account: the engine opens it, stopped (spec §1).
        if (report.kind == StatusKind.NEWER_FORMAT && report.account == null) throw AccountException.NewerFormat(report.code, report.detail ?: "")
        return report.account ?: throw AccountException.Malformed(report.code, report.detail ?: "the library's history does not verify")
    }

    private suspend fun openEngine(entries: List<MediumEntry>) {
        val account = journal.account ?: discoverAccount(entries)
        val keyId = KeyCustody.keyId(memberKeys)
        memberId = keyId
        memberCustody = KeyCustody.of(listOf(memberKeys))
        val saved = cache.load(account)
        val opened = configuration.deviceSecrets.key(account).use { key ->
            ColophonEngine.open(source = MediumSource(storage()), listing = listed(entries),
                identity = AccountIdentity(AccountIdentityKind.MEMBER, keyId), account = account,
                namespaces = configuration.libraryNamespaces, saved = saved, deviceKey = key, nowMs = nowMs)
        }
        named(opened)
        if (locked) { opened.lock(); throw AccountException.Locked("locked", "the session was locked while it opened") }
        engine = opened; accountId = account
        // A member that is not approved yet holds no keys; the records can still be read and the exchange can still
        // bring the approval in. A member opens its epoch shares in `unlockIfPossible`.
        if (opened.run { it.me() }.kind != StandingKind.MEMBER) opened.run { it.load() }
        if (journal.account == null) { journal.account = account; saveJournal() }
        unlockIfPossible()
    }

    /** Tells the engine which app it runs in, for the homes' notes of who follows the library. */
    private suspend fun named(engine: ColophonEngine) = engine.run { it.setApp(configuration.appName, configuration.appVersion) }

    private suspend fun refreshEngine(entries: List<MediumEntry>) {
        val engine = engine ?: return
        // A stopped account reads nothing new (spec §1 "A stop"): what it held when the stop was verified stays readable.
        if (isStopped(engine)) return
        val list = listed(entries)
        val at = nowMs
        engine.run { it.advance(at) }
        engine.run { it.refresh(list) }
        withContext(NonCancellable) { for (written in engine.run { it.recordDue() }) persist(written) }
        unlockIfPossible()
    }

    /** A member opens its epoch shares with its own agreement key: at first, and whenever new epochs were sealed to it. */
    private suspend fun unlockIfPossible() {
        val engine = engine ?: return
        val custody = memberCustody ?: return
        if (engine.run { it.me() }.kind != StandingKind.MEMBER) return
        val agreements = engine.run { it.beginUnlockEpochs() }
        if (agreements.isEmpty()) {
            // Revoked/no-readable-namespace members have no finish-unlock step to load records.
            // The core still requires load before notices/exchange, even when every read is denied.
            if (!memberOpened) { engine.run { it.load() }; memberOpened = true }
            return
        }
        engine.finishUnlockEpochs(custody.answerEpochs(agreements))
        memberOpened = true
    }

    suspend fun saveCheckpoint() = gated {
        val engine = engine ?: return@gated
        val account = accountId ?: return@gated
        if (lastPhase != SessionPhase.Ready && !lastPhase.isStopped) return@gated
        persistSaved(engine, account)
    }
    /** Seals and stores the engine's saved state (inside the gate). A stopped account's saved state carries the stop as a floor. */
    private suspend fun persistSaved(engine: ColophonEngine, account: String) {
        engine.run { it.verifyBatch(128u) }
        val state = engine.run { e -> withEntropy(32) { e.save(it) } }
        cache.save(account, state)
    }

    // Snapshot

    private fun snapshot(phase: SessionPhase, members: List<AccountMember> = listOf(), requests: List<AccessRequest> = listOf(),
                         notices: SessionNotices = SessionNotices.empty, revisions: Map<String, ULong> = mapOf(), homes: List<Home> = listOf(),
                         duties: HostDuties = HostDuties(), combinedInto: LibrarySuccessor? = null,
                         controllers: List<Controller> = listOf(), ownerSlots: List<Set<String>> = listOf(),
                         readers: List<LibraryReader> = listOf(), cannotFollowSinceMs: Long? = null): SessionSnapshot {
        if (phase != lastPhase || revisions != lastRevisions) revision++
        lastPhase = phase; lastRevisions = revisions
        return SessionSnapshot(phase, revision, revisions, accountId, memberId, members, requests, notices, homes, duties, combinedInto,
            controllers, ownerSlots, readers, cannotFollowSinceMs)
    }

    /**
     * The stopped phase (spec §1 "A stop"): only from the verified status. What the device holds stays readable as of the
     * stop (revisions are published for the namespaces this member may read); no notices or duties are computed: a
     * stopped reader answers no question of currency, and the host builds nothing.
     */
    private suspend fun stoppedSnapshot(engine: ColophonEngine, stop: AccountStop, standing: Standing): SessionSnapshot {
        // The moment the stop is verified it is persisted (the sealed saved state carries it as a floor).
        if (!lastPhase.isStopped) accountId?.let { persistSaved(engine, it) }
        val members = engine.run { it.members() }
        val homes = engine.run { it.homes() }
        val revisions = LinkedHashMap<String, ULong>()
        if (standing.kind == StandingKind.MEMBER && standing.member?.revokedAt == null) {
            for (r in engine.run { it.revisions() }) {
                if (r.namespace in configuration.libraryNamespaces && engine.run { it.access(r.namespace) } == null) revisions[r.namespace] = r.revision
            }
            if (revisions.isNotEmpty()) revisions["colophon.authority"] = engine.run { it.headSeq() }
        }
        return snapshot(SessionPhase.Stopped(stop.seq.toLong(), stop.layout?.toLong()), members, revisions = revisions, homes = homes)
    }

    private suspend fun build(): SessionSnapshot {
        val engine = engine ?: return snapshot(SessionPhase.NoLibrary)
        val standing = engine.run { it.me() }
        val status = engine.run { it.status() }
        status.stopped?.let { return stoppedSnapshot(engine, it, standing) }
        if (status.kind == StatusKind.NEWER_FORMAT) return snapshot(SessionPhase.UpdateRequired)
        val members = engine.run { it.members() }
        val law = Json.obj(engine.run { it.lawShowJson() }) ?: throw SessionError.NotReady()
        val successor = law.obj("combinedInto")?.let {
            LibrarySuccessor(it.getValue("into") as String, it.getValue("address") as String,
                it.getValue("at") as String, it.string("label"))
        }
        if (law["combinedFrozen"] == true) return snapshot(SessionPhase.Denied, members, combinedInto = successor)
        val pending = pendingRequests(members)
        val homes = engine.run { it.homes() }
        var phase: SessionPhase
        val readable = ArrayList<String>()
        when (standing.kind) {
            StandingKind.UNKNOWN -> {
                ensureOwnRequest()
                return snapshot(SessionPhase.WaitingForApproval, members, pending, homes = homes)
            }
            StandingKind.CONTROLLER -> phase = SessionPhase.Failed(SessionFailure.Other("this identity is a controller, not a member"))
            StandingKind.MEMBER -> {
                val readiness = memberReadiness(standing.member, nowMs, configuration.libraryNamespaces) { namespace ->
                    engine.run { it.access(namespace) }
                }
                phase = readiness.first
                readable.addAll(readiness.second)
            }
        }
        val revisions = HashMap<String, ULong>()
        if (phase == SessionPhase.Ready) for (r in engine.run { it.revisions() }) if (r.namespace in readable) revisions[r.namespace] = r.revision
        val notices = currentNotices()
        val head = engine.run { it.headSeq() }
        if (phase == SessionPhase.Ready) revisions["colophon.authority"] = head
        val duties = hostDuties(notices, homes)
        val controllers = engine.run { it.controllers() }
        val ownerSlots = usableOwnerSlots(controllers, engine.run { it.slots() })
        return snapshot(phase, members, pending, notices, if (phase == SessionPhase.Ready) revisions else mapOf(), homes, duties, successor,
            controllers, ownerSlots, LibraryReader.list(engine.run { it.readersJson() }), engine.run { it.cannotFollowSince() })
    }

    /** Slots whose keys are all still in the library and that hold a key that changes keys: what removing a key keeps. */
    private fun usableOwnerSlots(controllers: List<Controller>, slots: List<SlotInfo>): List<Set<String>> {
        val active = controllers.filter { !it.suspended && !it.provisional }
        val activeIds = active.map { it.id }.toSet()
        val owners = active.filter { ControllerRole.CONTROL in it.roles }.map { it.id }.toSet()
        return slots.map { s -> s.controllers.map { it.id }.toSet() }.filter { activeIds.containsAll(it) && it.any(owners::contains) }
    }

    /** The key owner steps are signed with when it is not the configured one ([useLibraryOwner]). */
    @Volatile private var replacementOwner: AsyncKeyProvider? = null
    private val ownerController: AsyncKeyProvider get() = replacementOwner ?: configuration.ownerController
    /** From now on [key], a current key of the library with its own slot, signs owner steps (a device that became a key, a replaced passkey). */
    suspend fun useLibraryOwner(key: AsyncKeyProvider) = gated { replacementOwner = key }

    private suspend fun ownerId(): String? = keyIdOrNull(ownerController)
    /** The owner keys this session signs or signed with: a change the configured key signed is still this device's after [useLibraryOwner]. */
    private suspend fun ownerIds(): Set<String> = listOfNotNull(ownerId(), keyIdOrNull(configuration.ownerController)).toSet()
    private suspend fun keyIdOrNull(key: AsyncKeyProvider): String? =
        try { KeyCustody.keyId(key) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }

    private suspend fun localKeyIds(): List<String> {
        val ids = ArrayList<String>()
        memberId?.let { ids.add(it) }
        ids.addAll(ownerIds())
        configuration.recoveryKeys?.let { kit -> try { ids.add(KeyCustody.keyId(kit)) } catch (e: CancellationException) { throw e } catch (_: Exception) {} }
        return ids
    }

    private suspend fun currentNotices(): SessionNotices {
        val engine = engine ?: return SessionNotices.empty
        val keys = localKeyIds()
        val seq = journal.shownSeq; val shown = journal.shownTransitions
        val raw = engine.run { it.notices(seq, shown, keys) }
        // The member engine that reads the account is not a controller, so the engine reports nothing as vetoable to
        // it. The one-tap veto is the owner controller's: offered when the owner key is a controller with `control` or
        // `recover` and the deadline the engine computed has not passed.
        val controllers = engine.run { it.controllers() }
        val owner = ownerId()
        val ownerMayVeto = controllers.firstOrNull { it.id == owner }?.let { ControllerRole.CONTROL in it.roles || ControllerRole.RECOVER in it.roles } ?: false
        val now = nowMs
        val pending = raw.pending.map { p -> p.copy(vetoable = ownerMayVeto && p.fullSet != true && (p.vetoDeadlineMs?.let { now <= it } ?: false)) }
        val activations = raw.activations.filter { it.seq !in journal.seenActivations }
        return SessionNotices(Notices(pending, activations, raw.owed, raw.controllersWithoutSlot, raw.vaultRetiring, raw.noHome), engine.run(::waitingChanges))
    }

    /** Marks one activation seen, and nothing else (a pending transition is never dismissed by it). */
    suspend fun acknowledgeActivation(seq: ULong): SessionSnapshot = gated {
        if (engine == null) return@gated snapshot(lastPhase)
        loadJournal()
        journal.seenActivations = journal.seenActivations + seq
        var floor = journal.shownSeq
        for (activation in rawActivations().sortedBy { it.seq }) {
            if (activation.seq !in journal.seenActivations) break
            floor = maxOf(floor, activation.seq)
        }
        journal.shownSeq = floor
        journal.seenActivations = journal.seenActivations.filter { it > floor }.toSet()
        saveJournal()
        build()
    }
    private suspend fun rawActivations(): List<SeenActivation> {
        val engine = engine ?: return listOf()
        val keys = localKeyIds()
        val seq = journal.shownSeq; val shown = journal.shownTransitions
        return engine.run { it.notices(seq, shown, keys) }.activations
    }

    // Host duties (§17.5)

    private suspend fun hostDuties(notices: SessionNotices, homes: List<Home>): HostDuties {
        val engine = engine ?: return HostDuties()
        val controllers = engine.run { it.controllers() }
        val policy = engine.run { it.policy() }
        val routes = homes.map { home ->
            val configured = transportFor(home)
            val list = configured?.deliveryRoutes ?: listOf()
            val label = home.label
            when {
                list.map { it.reaches }.toSet().size < 2 -> RouteState(home.id, label, false,
                    "This app has fewer than two ways to reach you about changes to your account (on different devices or services). Add a second one.")
                journal.routes[home.id] == true -> RouteState(home.id, label, true, "")
                else -> RouteState(home.id, label, false,
                    if (journal.routes[home.id] == false || configured?.registerRoutes == null)
                        "$label does not offer notices yet, so it cannot tell you about a pending change. This app checks for them itself."
                    else "Your ways to be reached are not registered with $label yet.")
            }
        }
        val follow = engine.run { it.removalFollowUp() }.filter { it.seq !in journal.answeredRemovals }
        var removals = listOf<RemovalCard>()
        if (follow.isNotEmpty()) {
            val memberLabels = engine.run { it.members() }.associate { it.id to it.label }
            val labels = controllers.associate { it.id to it.label }
            removals = follow.map { r ->
                RemovalCard(r.seq, r.removed, r.members.map { RemovalCard.Item(it, memberLabels[it] ?: it.take(8)) },
                    r.controllers.map { RemovalCard.Item(it, labels[it] ?: it.take(8)) })
            }
        }
        val delay = policy.recoveryDelay.toLong() / 6
        return HostDuties(
            soleDevice = controllers.count { ControllerRole.CONTROL in it.roles && !it.suspended } <= 1,
            routes = routes, removals = removals,
            homeLabels = homes.associate { it.id to it.label },
            pollIntervalMs = if (notices.pending.isEmpty() && notices.waiting.isEmpty()) maxOf(60L, delay) * 1000 else 15_000,
        )
    }

    /** Registers this host's delivery routes with every home that offers it and has not got them (§17.5). */
    suspend fun registerRoutes(): SessionSnapshot = gated {
        val engine = engine ?: return@gated snapshot(lastPhase)
        val account = accountId ?: return@gated snapshot(lastPhase)
        loadJournal()
        for (home in engine.run { it.homes() }) {
            if (journal.routes[home.id] == true) continue
            val configured = transportFor(home) ?: continue
            if (configured.deliveryRoutes.map { it.reaches }.toSet().size < 2) continue
            val register = configured.registerRoutes
            journal.routes = journal.routes + (home.id to (register?.invoke(account, configured.deliveryRoutes) ?: false))
        }
        saveJournal()
        build()
    }

    // Requests

    private fun requestPath(id: String) = OwnRequest.path(id)
    private suspend fun ownRequestBytes(): ByteArray {
        val account = accountId ?: throw SessionError.NotReady()
        if (memberId == null) throw SessionError.NotReady()
        return OwnRequest.make(configuration, memberKeys, account, nowMs)
    }
    private suspend fun ensureOwnRequest() {
        val id = memberId ?: return
        val account = accountId ?: throw SessionError.NotReady()
        OwnRequest.ensure(configuration, memberKeys, account, id, nowMs)
    }
    suspend fun exportRequest(): ByteArray = gated {
        loadJournal()
        if (engine == null) reconcile()
        val id = memberId ?: throw SessionError.NotReady()
        ensureOwnRequest()
        storage().read(requestPath(id))
    }
    private fun pendingRequests(members: List<AccountMember>): List<AccessRequest> {
        val known = members.map { it.id }.toSet()
        val out = ArrayList<AccessRequest>()
        for (entry in storage().listing()) {
            if (!entry.path.startsWith("requests/")) continue
            val info = try { accountRequestInfo(storage().read(entry.path)) } catch (_: Exception) { continue }
            if (info.member in known || info.member == memberId) continue
            out.add(accessRequest(info))
        }
        return out
    }
    private fun accessRequest(info: RequestInfo) = AccessRequest(info.member, info.label, info.kind, info.termsJson, info.raw)

    // Pairing before approval (§7.3, §9.1)

    /**
     * The pairing ledger of this device (§7.3): five failed sessions an hour and one ceremony at a time, enforced by the
     * core. Kept sealed under the device key in the private directory (`pairing-ledger.bin`), its generation recorded beside
     * it (`pairing-ledger.generation`): a missing, edited or older ledger opens as a spent budget. It records sessions only,
     * never a request.
     *
     * Every change happens under [withLedger]: a lock on `pairing-ledger.lock` in the private directory, taken by every
     * process ([java.nio.channels.FileChannel.lock]) and every session in this process (a JVM-wide monitor per file, since
     * one JVM cannot hold two file locks on one file), so two instances never change the ledger at once. Under the lock the
     * ledger is reloaded whenever the stored generation is not the one this worker loaded or persisted, so a ceremony
     * another instance started is seen live (`pairing:busy`), and a change is sealed and written before the lock goes.
     */
    private var ledger: Triple<String, PairingFailureLimiter, ULong>? = null
    private val ledgerFile = File(configuration.privateDirectory, "pairing-ledger.bin")
    private val ledgerFloorFile = File(configuration.privateDirectory, "pairing-ledger.generation")
    private val ledgerLockFile = File(configuration.privateDirectory, "pairing-ledger.lock")
    private fun storedGeneration(): ULong = AtomicFile.read(ledgerFloorFile, 64)?.toString(Charsets.UTF_8)?.trim()?.toULongOrNull() ?: 0uL
    private fun loadLedger(account: String): PairingFailureLimiter {
        val sealed = AtomicFile.read(ledgerFile, 1 shl 20) ?: ByteArray(0)
        val opened = configuration.deviceSecrets.key(account).use { key -> key.lend { PairingFailureLimiter.open(sealed, it, account, storedGeneration(), nowMs) } }
        ledger = Triple(account, opened, opened.generation())
        return opened
    }
    /** Persists the sealed ledger, then its generation (the lock is held). Throws when either cannot be written: a start is then never answered with a nonce (fail closed). */
    private fun keepLedger(account: String, limiter: PairingFailureLimiter) {
        val sealed = configuration.deviceSecrets.key(account).use { key -> key.lend { k -> withEntropy(32) { limiter.seal(k, account, it) } } }
        AtomicFile.write(ledgerFile, sealed)
        val generation = limiter.generation()
        AtomicFile.write(ledgerFloorFile, generation.toString().toByteArray(Charsets.UTF_8))
        ledger = Triple(account, limiter, generation)
    }
    /** Runs [body] on the ledger under the cross-instance lock; a change it made is persisted before the lock is released, also when it throws. */
    private fun <T> withLedger(account: String, body: (PairingFailureLimiter) -> T): T {
        configuration.privateDirectory.mkdirs()
        val monitor = ledgerMonitors.computeIfAbsent(ledgerLockFile.canonicalPath) { Any() }
        synchronized(monitor) {
            java.nio.channels.FileChannel.open(ledgerLockFile.toPath(), java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.WRITE).use { channel ->
                channel.lock().use {
                    // The held ledger is current when the store still has the generation it was loaded or persisted at;
                    // its own later changes (a confirmed pairing's release) are then kept. Otherwise another instance wrote.
                    val held = ledger
                    val limiter = if (held != null && held.first == account && held.third == storedGeneration()) held.second else loadLedger(account)
                    val base = ledger?.third ?: 0uL
                    try {
                        val out = body(limiter)
                        if (limiter.generation() != base) keepLedger(account, limiter)
                        return out
                    } catch (e: Exception) {
                        if (runCatching { limiter.generation() }.getOrNull() != base) runCatching { keepLedger(account, limiter) }
                        throw e
                    }
                }
            }
        }
    }
    /** Keeps a change the app made to the ledger directly (a confirmed pairing gives its reservation back); a lost write only leaves it counted. */
    private fun keepLedgerChange(account: String) {
        if (ledger?.first != account) return
        runCatching { withLedger(account) { } }
    }
    /** The joining device: a code-path pairing for its own member key. Send `commitment()` with the request. */
    suspend fun beginJoinPairing(): AccountPairing = gated {
        loadJournal()
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val e = memberKeys.publicKeys().signing
        withEntropy(32) { AccountPairing.join(account, e, it) }
    }
    /**
     * The approving device's person started a ceremony for one incoming commitment: a session that reserves one of the five
     * an hour, and the nonce to send back. While another is live (in this session or any other instance over the same
     * private directory) this is refused (`pairing:busy`); the reservation is persisted before the nonce exists, and if it
     * cannot be, no nonce is produced.
     */
    suspend fun beginApproval(commitment: ByteArray): ApprovalStart = gated {
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val at = nowMs
        val pairing = withLedger(account) { AccountPairing.existingReceiveCommitment(account, commitment, it, at) }
        ApprovalStart(pairing, withEntropy(32) { pairing.sendNonce(it) })
    }
    /** The approving device received the reveal: the six digits both screens show. A mismatch or a reveal after the ten-minute timeout aborts (it stays counted). */
    suspend fun approvalCode(pairing: AccountPairing, e: ByteArray, nb: ByteArray): String = gated {
        val account = accountId ?: throw SessionError.NotReady()
        val at = nowMs
        withLedger(account) { pairing.receiveReveal(e, nb, it, at) }
    }
    /** The codes did not match (or the person stopped): the session ends on this device, counted. */
    suspend fun rejectPairing(pairing: AccountPairing) = gated {
        val account = accountId ?: throw SessionError.NotReady()
        val at = nowMs
        withLedger(account) { limiter ->
            when (pairing.stage()) {
                PairingStage.CODE, PairingStage.REVEALED -> pairing.reject(limiter, at)
                else -> pairing.abandon(at)
            }
        }
    }
    /** Ends a ceremony this device started, in any stage before it is confirmed. It stays counted. */
    suspend fun abandonApproval(pairing: AccountPairing) = gated {
        val at = nowMs
        val account = accountId
        if (account == null) pairing.abandon(at) else withLedger(account) { pairing.abandon(at) }
    }
    /** The approving device scanned a request from the joining device's screen: its canonical envelope, the scan path's one payload (§9.1). Nothing is stored about the request. */
    suspend fun scanRequest(data: ByteArray): ScannedRequest = gated {
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val at = nowMs
        val pairing = withLedger(account) { AccountPairing.scanRequest(account, data, it, at) }
        ScannedRequest(accessRequest(accountRequestInfo(data)), pairing)
    }

    // Owner operations

    /** Opens a controller engine for the owner, unlocks it by the owner's slot (with [unlock] false, `body` does when it needs to), runs `body`, locks it. */
    private suspend fun <T> withOwner(expected: ColophonEngine? = null, unlock: Boolean = true, body: suspend (ColophonEngine, KeyCustody, String) -> T): T {
        val account = accountId ?: throw SessionError.NotReady()
        val custody = ownerCustody()
        val ownerId = KeyCustody.keyId(ownerController)
        val entries = storage().listing()
        val owner = tracked(configuration.deviceSecrets.key(account).use { key ->
            ColophonEngine.open(label = "colophon-owner", source = MediumSource(storage()), listing = listed(entries),
                identity = AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId), account = account,
                namespaces = listOf(), saved = null, deviceKey = key, nowMs = nowMs)
        })
        try {
            named(owner)
            owner.follower = engine
            if (owner.run { it.controllers() }.none { it.id == ownerId }) throw SessionError.OwnerRequired()
            if (expected != null && (locked || expected !== engine)) throw SessionError.StaleRevision()
            if (unlock) unlockOwner(owner, custody, ownerId)
            return body(owner, custody, ownerId)
        } finally {
            release(owner)
        }
    }
    private suspend fun ownerCustody(): KeyCustody =
        KeyCustody.of(listOfNotNull(SessionKeys(ownerController), configuration.recoveryKeys?.let { SessionKeys(it) }))

    /** Opens the controller's own slot with the owner's key (a PRF ceremony for a passkey, a silent ECDH for a device key). */
    private suspend fun unlockOwner(owner: ColophonEngine, custody: KeyCustody, ownerId: String) {
        val slot = ownerSlot(owner, ownerId)
        val inputs = owner.run { it.beginUnlockSlot(slot) }
        owner.finishUnlockSlot(slot, custody.answerUnlock(inputs))
    }
    private suspend fun ownerSlot(owner: ColophonEngine, ownerId: String): ULong {
        val slots = owner.run { it.slots() }
        val slot = slots.firstOrNull { it.controllers.size == 1 && it.controllers[0].id == ownerId }
            ?: slots.firstOrNull { s -> s.controllers.any { it.id == ownerId } } ?: throw SessionError.OwnerRequired()
        return slot.index
    }
    /** The owner passkey's vote over [statement] and its slot opened, from one assertion: one prompt instead of two. */
    private suspend fun voteAndUnlock(owner: ColophonEngine, custody: KeyCustody, ownerId: String, statement: ByteArray): Signature {
        val slot = ownerSlot(owner, ownerId)
        val input = owner.run { it.beginUnlockSlot(slot) }.singleOrNull()?.takeIf { it.kind == UnlockKind.PRF && it.controller == ownerId }
        if (input == null) {
            unlockOwner(owner, custody, ownerId)
            return vote(custody, ownerId, custody.provider(ownerId).form, statement)
        }
        val challenge = P256.base64url(java.security.MessageDigest.getInstance("SHA-256").digest(statement))
        val answer = custody.provider(ownerId).assert(challenge, input.salt) ?: throw KeyCustodyException.Unsupported()
        val prf = answer.prf
        if (prf == null || prf.size != 32) { prf?.close(); throw KeyCustodyException.Unsupported() }
        owner.finishUnlockSlot(slot, listOf(HostUnlockSecret(UnlockKind.PRF, prf)))
        return answer.signatureValue
    }
    private suspend fun signers(owner: ColophonEngine, ownerId: String, need: SignerNeed): List<String> {
        val chosen = owner.run { it.suggestSigners(listOf(ownerId), need) }
        return chosen.ifEmpty { listOf(ownerId) }
    }

    /** Approves `request`, spending `pairing`: confirmed on this device for exactly the request's key (§9.1). Any other pairing is refused; it is spent whatever the answer. */
    suspend fun approve(request: AccessRequest, pairing: AccountPairing, terms: String?): SessionSnapshot {
        declareAsked(terms ?: request.termsJson)
        return approveNow(request, pairing, terms)
    }
    /** A key here declares the catalog before it grants part of it, so a device gets the shared collections it asked for. */
    private suspend fun declareAsked(terms: String) {
        val asked = DeviceRecordsTerms.declaredNames(Json.write(Json.obj(terms)?.list("records").orEmpty()))
        if (LibraryCatalog.defaultNamespaces.none { it.namespace in asked }) return
        // A failure leaves the approval to say what is missing: `library.devices` is dropped, any other name is refused.
        try { ensureCatalog(LibraryCatalog.defaultNamespaces) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }
    private suspend fun approveNow(request: AccessRequest, pairing: AccountPairing, terms: String?): SessionSnapshot = gated {
        if (engine == null) reconcile()
        // Every device asks for its own decisions' namespace; a library made before it existed doesn't declare it. Only
        // that one is dropped from the grant (it comes later with the catalog and a widen); any other undeclared
        // namespace is still refused by the core, by name.
        val declared = engine?.run { e -> DeviceRecordsTerms.declaredNames(e.namespacesJson()) }
        try {
            withOwner { owner, custody, ownerId ->
                val asked = terms ?: narrowed(request.termsJson)
                val t = if (declared == null) asked else DeviceRecordsTerms.droppingUndeclaredDeviceRecords(asked, declared)
                approveByLaw(owner, custody, ownerId, request.record, t, pairing)
            }
        } finally {
            // The confirmed pairing gave its reservation back; keep the ledger (a lost write only leaves it counted).
            accountId?.let { keepLedgerChange(it) }
        }
        reconcile()
    }
    /** What a key gives a change it agrees to, or proves it is held with: its signature over [statement], a passkey's as an assertion. */
    private suspend fun vote(custody: KeyCustody, signer: String, form: SignForm, statement: ByteArray, possession: Boolean = false): Signature =
        custody.sign(statement, signer, form, P256.base64url(java.security.MessageDigest.getInstance("SHA-256").digest(statement)), possession)
    /** Lets in the key that signed the request [raw], spending [pairing]. */
    private suspend fun approveByLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: String, raw: ByteArray, terms: String, pairing: AccountPairing) {
        val statement = owner.run { it.approveStatement(raw, terms, listOf(ownerId)) }
        val vote = vote(custody, ownerId, custody.provider(ownerId).form, statement)
        owner.execute(custody, persistOn(owner)) { e -> withEntropy(32) { e.beginApprove(raw, terms, listOf(ownerId), listOf(vote), pairing, it) } }
    }
    /** One change of law (`lawStatement`'s JSON) by the owner key: it signs the statement, then the entry. [unlocking]: the owner's slot is not open yet. */
    private suspend fun byLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: String, change: String, then: (suspend (Written) -> Unit)?,
                              unlocking: Boolean = false): Written {
        val statement = owner.run { it.lawStatement(change, listOf(), listOf(ownerId)) }
        val vote = if (unlocking) voteAndUnlock(owner, custody, ownerId, statement) else vote(custody, ownerId, custody.provider(ownerId).form, statement)
        return owner.execute(custody, then) { e -> withEntropy(32) { e.beginLaw(change, listOf(), listOf(ownerId), listOf(vote), it) } }
    }
    /** Named acts (their `{act, args}`) that stand or fall together, and what they leave owed. */
    private suspend fun doActs(owner: ColophonEngine, custody: KeyCustody, ownerId: String, acts: List<Map<String, Any?>>, unlocking: Boolean = false) =
        withUpkeep(owner, custody, ownerId) { byLaw(owner, custody, ownerId, Json.write(mapOf("operation" to "do", "acts" to acts)), null, unlocking) }
    /** One change and what it leaves owed, persisted together: a change the person turns down half way leaves nothing. */
    private suspend fun withUpkeep(owner: ColophonEngine, custody: KeyCustody, ownerId: String, change: suspend () -> Written) {
        val stores = change().stores.toMutableList()
        upkeep(owner, custody, ownerId) { stores += it.stores }
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) { persist(stores, owner) }
    }
    /** The epochs and shares the library owes: a new epoch where someone who may no longer read holds the latest, and the epochs a reader has not been given. */
    private suspend fun upkeep(owner: ColophonEngine, custody: KeyCustody, ownerId: String, then: suspend (Written) -> Unit) {
        while (owner.executeIfAny(custody, then) { e -> withEntropy(32) { e.beginUpkeep(listOf(ownerId), it) } } != null) { /* the next one */ }
    }
    private fun waitingChanges(engine: com.luff.colophon.AccountEngine): List<WaitingChange> = WaitingChange.list(engine.lawWaitingJson())
    /** The changes this device's owner key signed take effect here once their delay has passed. One device does it, so two never race to record the same change. */
    private suspend fun enactOwnDue(engine: ColophonEngine, then: suspend (Written) -> Unit) {
        val due = engine.run(::waitingChanges).filter { it.dueMs <= nowMs }
        if (due.isEmpty()) return
        val owners = ownerIds()
        for (change in due) if (change.by in owners) {
            try {
                // Nobody asked for this just now: what the person agreed to for another change doesn't count here.
                withContext(LeavingBehindChosen(emptySet())) { engine.execute(KeyCustody(mapOf()), then) { it.beginLawEnact(change.id, ByteArray(0)) } }
            } catch (_: SessionError.LeavesBehind) { /* It waits for a person ([enactChange]). */ }
            catch (_: AccountException) { /* The delay counts from the home's recording: it is not over yet, or the change can't be made as signed. */ }
        }
    }
    /** Puts a waiting change of law in force once its delay has passed (`notices.waiting`). It needs no signature. */
    suspend fun enactChange(id: String): SessionSnapshot = gated {
        if (engine == null) reconcile()
        withOwner { owner, custody, ownerId ->
            withUpkeep(owner, custody, ownerId) { owner.execute(custody) { it.beginLawEnact(id, ByteArray(0)) } }
        }
        reconcile()
    }
    /** Calls off every waiting change of law, signed by the owner key. */
    suspend fun cancelChanges(): SessionSnapshot = gated {
        if (engine == null) reconcile()
        withOwner { owner, custody, ownerId -> byLaw(owner, custody, ownerId, "{\"operation\":\"cancel\"}", persistOn(owner)) }
        reconcile()
    }
    private fun actJson(act: String, argsJson: String, change: Boolean): String =
        "{${if (change) "\"operation\":\"do\"," else ""}\"act\":${Json.quote(act)},\"args\":$argsJson}"
    /** What one named act of the library's law would change, as the core words it (`{changes, adoptionNeeds, warnings, text}`). */
    suspend fun previewAct(act: String, argsJson: String): String =
        onLane { (engine ?: throw SessionError.NotReady()).run { it.lawPreviewJson(actJson(act, argsJson, false)) } }

    private data class ActPlan(val head: String, val held: Boolean, val endsMembership: Boolean, val homes: List<Home>)

    private suspend fun actPlan(source: ColophonEngine, draft: String): ActPlan = source.run { e ->
        val plan = Json.obj(e.lawPreviewJson(draft)) ?: throw SessionError.InvalidCommand()
        val losses = plan["endsWriting"] as? List<*> ?: throw SessionError.InvalidCommand()
        if (losses.isNotEmpty()) throw SessionError.InvalidCommand("Use a client that can confirm the final sync before reducing write access.")
        val held = plan["held"] as? Boolean ?: throw SessionError.InvalidCommand()
        val closing = plan["endsMembership"] as? Boolean ?: throw SessionError.InvalidCommand()
        if (closing) {
            val status = e.status()
            if (status.kind != StatusKind.OK || status.rollback || status.stopped != null) throw SessionError.StaleRevision()
        }
        ActPlan(e.headDigest(), held, closing, if (closing) e.exchangeHomes() else emptyList())
    }

    /**
     * Declares the catalog namespaces this library lacks (`namespace.add`) and widens this device's member to write the
     * catalog namespaces its grant does not cover, signed by the owner key this device holds. Only for an owner key that
     * signs without asking (a device key): a passkey owner is never prompted for this, and nothing is done. Null when
     * nothing was needed or possible; otherwise the snapshot after the entries.
     */
    suspend fun ensureCatalog(catalog: List<CatalogNamespace>): SessionSnapshot? {
        if (ownerController.form != SignForm.RAW || catalog.isEmpty()) return null
        // Every open asks; almost every open finds nothing to do and costs one local read.
        if (gated { reconcile(); engine?.let { catalogPlan(catalog, it) } } == null) return null
        return try { declareCatalog(catalog) } catch (e: CancellationException) { throw e } catch (_: Exception) {
            // Another device declared it from the same head and the home took theirs: nothing of ours was saved. Catch up
            // and check again, once.
            if (homeConfigurations.isNotEmpty()) try { exchange() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
            declareCatalog(catalog)
        }
    }

    /** What `declareCatalog` writes: the namespaces to declare, this device's widen, and other devices' decisions widen. */
    private data class CatalogPlan(val member: String, val missing: List<CatalogNamespace>, val unreachable: List<String>,
                                   val withoutDecisions: List<String>)

    /** What `declareCatalog` would write; null when nothing. */
    private suspend fun catalogPlan(catalog: List<CatalogNamespace>, on: ColophonEngine): CatalogPlan? {
        val member = memberId ?: return null
        val declared = DeviceRecordsTerms.declaredNames(on.run { it.namespacesJson() })
        val members = on.run { it.members() }.filter { it.revokedAt == null && !it.provisional }
        // Signed terms survive a member.limit. Automatic setup must never lift that ceiling, even if it happens to include
        // every collection declared so far. A write budget spans its grant: widening it would leave replicas reading only
        // part of it.
        fun widens(m: AccountMember) = m.grant?.let { !it.limited && !it.import && it.writeBudget == null } == true
        val grant = members.firstOrNull { it.id == member }?.takeIf(::widens)?.grant ?: return null
        val missing = catalog.filter { it.namespace !in declared }
        val unreachable = catalog.map { it.namespace }.filter { it !in grant.namespaces }
        // Every other device keeps its own decisions here too: one approved before the library declared that namespace had
        // it dropped from its grant, so this key gives it back once the namespace is (or is about to be) declared.
        val decisions = DeviceRecordsTerms.DEVICE_NAMESPACE
        val without = if (catalog.none { it.namespace == decisions }) listOf() else members.filter {
            it.id != member && it.kind == AccountMemberKind.DEVICE && widens(it) && decisions !in it.grant!!.namespaces
        }.map { it.id }
        if (missing.isEmpty() && unreachable.isEmpty() && without.isEmpty()) return null
        return CatalogPlan(member, missing, unreachable, without)
    }

    /**
     * The entries are made in a separate owner engine and saved together, once every one is signed. (Swift first swaps
     * them into the device's shared copy when the library has no home; apps on Android share no copy.) With a home the next
     * sync sends them.
     */
    private suspend fun declareCatalog(catalog: List<CatalogNamespace>): SessionSnapshot? = gated {
        // One gate for the whole change, as every other owner act here: an act between the plan and the save would sign the
        // same position.
        reconcile()
        val device = engine ?: return@gated null
        val plan = catalogPlan(catalog, device) ?: return@gated null
        withOwner(device) { owner, custody, ownerId ->
            if (owner.run { it.headDigest() } != device.run { it.headDigest() } || catalogPlan(catalog, owner) != plan) throw SessionError.StaleRevision()
            val stores = ArrayList<Store>()
            if (plan.missing.isNotEmpty()) {
                val declarations = Json.write(plan.missing.map { mapOf("namespace" to it.namespace, "kinds" to Json.parse(it.kindsJson)) })
                val signers = signers(owner, ownerId, SignerNeed.CONTROL)
                stores += owner.execute(custody) { e -> withEntropy(32) { e.beginAddNamespaces(declarations, signers, it) } }.stores
            }
            // More access for a member already in is a change of law that carries its new terms.
            suspend fun widen(member: String, namespaces: List<String>, proposing: Boolean) {
                val args = Json.write(mapOf("member" to member, "records" to namespaces.sorted().map { mapOf("namespace" to it, "access" to "write") }))
                val held = actPlan(owner, actJson("member.access", args, false)).held
                if (held && !proposing) return
                stores += byLaw(owner, custody, ownerId, actJson("member.access", args, true), null).stores
                if (!held) upkeep(owner, custody, ownerId) { stores += it.stores }
            }
            // A law that holds changes for a delay would get a new proposal on every open: this device proposes its own
            // only when no change of this key waits yet, and never another device's, which a person widens.
            if (plan.unreachable.isNotEmpty())
                widen(plan.member, plan.unreachable, proposing = owner.run(::waitingChanges).none { it.by == ownerId })
            for (other in plan.withoutDecisions) widen(other, listOf(DeviceRecordsTerms.DEVICE_NAMESPACE), proposing = false)
            currentCoroutineContext().ensureActive()
            if (locked || engine !== device) throw SessionError.StaleRevision()
            withContext(NonCancellable) { persist(stores, owner) }
        }
        reconcile()
    }

    /** The member may see only part of the library. Collect the departing member's writes as the owner. */
    suspend fun performAct(act: String, argsJson: String, requireRemoval: Boolean = false, keeping: List<AsyncKeyProvider> = listOf()): SessionSnapshot = onLane {
        val draft = actJson(act, argsJson, false)
        val (device, plan) = gated {
            // A sibling may have written new authority to the shared folder.
            reconcile()
            val device = engine ?: throw SessionError.NotReady()
            device to actPlan(device, draft)
        }
        val change = actJson(act, argsJson, true)
        if (requireRemoval && (plan.held || !plan.endsMembership))
            throw SessionError.InvalidCommand("The library did not allow immediate member removal.")
        if (plan.homes.any { it.status != HomeStatus.HOME || transportFor(it)?.isAllowed != true || pending(it.id) != null })
            throw SessionError.NotReady("Sync all homes before removing a member.")
        suspend fun sign(owner: ColophonEngine, custody: KeyCustody, ownerId: String, inputs: Set<MediumEntry>?) = gated {
            fun checkInputs() {
                if (locked || engine !== device || (inputs != null && signingInputs(storage().listing()) != inputs))
                    throw SessionError.StaleRevision()
            }
            val current = actPlan(owner, draft)
            if (current.head != plan.head || current.held != plan.held || current.endsMembership != plan.endsMembership ||
                current.homes != plan.homes || device.run { it.headDigest() } != plan.head) throw SessionError.StaleRevision()
            checkInputs()
            val held = current.held
            val removing = !held && (act == "device.remove" || act == "key.remove")
            suspend fun retiring() = owner.run { it.notices(0uL, emptyList(), emptyList()).vaultRetiring }
            if (removing && retiring()) throw SessionError.InvalidCommand()
            // Stage on the temporary owner so a cancelled prompt leaves the original library intact.
            val stores = byLaw(owner, custody, ownerId, change, null).stores.toMutableList()
            if (!held) {
                if (removing && retiring()) {
                    // The default plans omit PRF slots. Preserve combined slots as one plan each.
                    val plans = owner.run { it.slots() }.map { slot ->
                        SlotPlan(slot.controllers.map { it.id }, slot.label)
                    }
                    if (plans.isEmpty()) throw SessionError.InvalidCommand()
                    stores += owner.execute(custody) { e ->
                        withEntropy(64) { e.beginRotateVault(ownerId, true, plans, it) }
                    }.stores
                }
                upkeep(owner, custody, ownerId) { stores += it.stores }
            }
            currentCoroutineContext().ensureActive()
            checkInputs()
            withContext(NonCancellable) { persist(stores, owner) }
            reconcile()
        }
        val retained = KeyCustody.of(keeping)
        withOwner(device) { owner, ownerCustody, ownerId ->
            var custody = ownerCustody
            for ((keyId, provider) in retained.providers) if (!custody.holds(keyId)) custody = custody.merging(keyId, provider)
            if (owner.run { it.headDigest() } != plan.head) throw SessionError.StaleRevision()
            val inputs = if (plan.endsMembership) settleRemoval(ClosingOwner(owner, custody, ownerId, device), plan.homes) else null
            sign(owner, custody, ownerId, inputs)
        }
    }
    /**
     * Removes one key of the library (`key.remove`), which rotates the vault it opened. [keeping] are the library's other
     * passkeys and security keys, asked for to rebuild their slots. Refused when no slot that changes keys would be left.
     */
    suspend fun removeLibraryKey(id: String, keeping: List<AsyncKeyProvider>): SessionSnapshot {
        val removing = gated {
            if (engine == null) reconcile()
            val engine = engine ?: throw SessionError.NotReady()
            val ownerSlots = usableOwnerSlots(engine.run { it.controllers() }, engine.run { it.slots() })
            if (ownerSlots.none { id !in it }) throw SessionError.InvalidCommand("Removing this key would leave no key that changes keys.")
            engine.run(::waitingChanges).any { id in it.dropsKeys }
        }
        if (removing) return gated { reconcile() }
        return performAct("key.remove", Json.write(mapOf("key" to id)), keeping = keeping)
    }
    /** Gives a member already in a new end for its access (`member.access`), signed by the owner key: an access that ended starts again. */
    suspend fun renew(member: String, expiresMs: Long): SessionSnapshot =
        performAct("member.access", Json.write(mapOf("member" to member, "expires" to accountFormatDate(expiresMs))))
    /** How long the library's own rules make a change wait (`amendDelay`), in seconds; zero when changes take effect at once. */
    suspend fun lawDelaySeconds(): Double = onLane {
        val law = Json.obj((engine ?: throw SessionError.NotReady()).run { it.lawShowJson() })?.obj("law")
        (law?.get("amendDelay") as? Number)?.toDouble() ?: 0.0
    }
    /** The signed end of a test library, in ms, or null for a library that lasts. */
    suspend fun testLibraryEndMs(): Long? = onLane { engine?.run { it.testCopyExpiryMs() }?.toLong() }
    /** Removes a member: a change of law (`device.remove`). The namespaces it read get a new key; what it wrote stays. */
    suspend fun revoke(member: String): SessionSnapshot = performAct("device.remove", "{\"key\":${Json.quote(member)}}", requireRemoval = true)
    /** The removal follow-up's one action (§17.5): removes the members and controllers a removed key admitted, one change of law each. */
    suspend fun removeFollowUp(seq: ULong): SessionSnapshot {
        val follow = gated {
            if (engine == null) reconcile()
            (engine ?: throw SessionError.NotReady()).run { it.removalFollowUp() }.firstOrNull { it.seq == seq }
        }
        for (key in follow?.members.orEmpty() + follow?.controllers.orEmpty()) performAct("device.remove", Json.write(mapOf("key" to key)))
        return keepFollowUp(seq)
    }
    suspend fun keepFollowUp(seq: ULong): SessionSnapshot = gated {
        loadJournal()
        journal.answeredRemovals = journal.answeredRemovals + seq; saveJournal()
        reconcile()
    }
    /** Signs a veto of the pending transition with the keys this device holds and stores it; the next exchange submits it. */
    suspend fun veto(transition: String): Pair<String, SessionSnapshot> = gated {
        if (engine == null) reconcile()
        val digest = withOwner { owner, custody, ownerId ->
            val signers = signers(owner, ownerId, SignerNeed.VETO)
            val written = owner.execute(custody, persistOn(owner)) { it.beginVeto(transition, signers, ByteArray(0)) }
            objectDigest(written.stores, "vetoes/") ?: throw SessionError.InvalidCommand("The signed veto has no object ID.")
        }
        digest to reconcile()
    }
    /** Adds one of the library's own keys (a second device, a passkey): the new key proves it is held, then the owner key signs the change of law. */
    suspend fun addController(spec: ControllerSpec, possession: AsyncKeyProvider): SessionSnapshot = gated {
        if (engine == null) reconcile()
        withOwner { owner, ownerCustody, ownerId ->
            val custody = ownerCustody.merging(accountKeyId(spec.key.signing), SessionKeys(possession))
            doActs(owner, custody, ownerId, listOf(keyAct(custody, spec)))
        }
        reconcile()
    }
    /** The act that adds [spec], with the key's own proof. */
    private suspend fun keyAct(custody: KeyCustody, spec: ControllerSpec): Map<String, Any?> {
        val account = accountId ?: throw SessionError.NotReady()
        val owns = ControllerRole.CONTROL in spec.roles
        if (!owns && ControllerRole.APPROVE !in spec.roles) throw SessionError.InvalidCommand()
        val offered = accountControllerJson(spec)
        val proof = vote(custody, accountKeyId(spec.key.signing), spec.key.form, accountNewKeyStatement(account, offered), possession = true)
        val key = Json.parse(accountProvenKeyJson(account, offered, proof))
        return if (owns && spec.key.form == SignForm.WEBAUTHN) mapOf("act" to "passkey.add", "args" to mapOf("key" to key))
        else mapOf("act" to "device.add", "args" to mapOf("key" to key, "standing" to if (owns) "owner" else "approve"))
    }
    /** The existing device's half of seed transfer: seals the vault seed to the device that confirmed `pairing`. */
    suspend fun transferSeed(pairing: AccountPairing): SealedSeed = gated {
        if (engine == null) reconcile()
        withOwner { owner, _, _ -> owner.run { e -> withEntropy(32) { e.transferSeed(pairing, it) } } }
    }
    /** The new device's half: takes the seed and builds this controller's own slot so it unlocks alone from now on. */
    suspend fun acceptSeedTransfer(key: PairingTransferKey, pairing: AccountPairing, sealed: SealedSeed, label: String): SessionSnapshot = gated {
        loadJournal()
        val account = accountId ?: journal.account ?: try { discoverAccount(storage().listing()) } catch (_: Exception) { null } ?: throw SessionError.NotReady()
        accountId = account
        val custody = ownerCustody()
        val ownerId = KeyCustody.keyId(ownerController)
        val owner = tracked(configuration.deviceSecrets.key(account).use { secret ->
            ColophonEngine.open(label = "colophon-owner", source = MediumSource(storage()), listing = listed(storage().listing()),
                identity = AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId), account = account,
                namespaces = listOf(), saved = null, deviceKey = secret, nowMs = nowMs)
        })
        try {
            named(owner)
            owner.follower = engine
            owner.run { it.acceptSeedTransfer(key, pairing, sealed) }
            owner.run { it.load() }
            val written = owner.execute(custody, persistOn(owner)) { e -> withEntropy(32) { e.beginAddSlot(ownerId, SlotPlan(listOf(ownerId), label), it) } }
        } finally {
            release(owner)
        }
        reconcile()
    }

    // Appointing homes later

    /** The steps of [appointHomes], for the tests that stop a call between two of them (a crash). */
    internal enum class AppointStep { SIGNED, SLOTTED }
    /** Tests only: [appointHomes] throws right after this step, as if the process died there. */
    @Volatile internal var appointStopForTests: AppointStep? = null
    internal class AppointStopped : Exception("stopped for a test")
    private fun reached(step: AppointStep) { if (appointStopForTests == step) throw AppointStopped() }

    /**
     * Lets in `homes` (each one's request for this account, with its terms) and, with `adding`, adds that key, in ONE change
     * of law the owner signs with the new key's own proof; builds the new key's own slot once it is in; and makes this
     * session reach the homes. The change takes effect at once, unless the library's law has a delay: then the answer is
     * [HomesAppointment.Pending] with every change it waits on, and a call once they are due puts them in force.
     *
     * What is done is read from the account, never from local memory, and bound to what this call asks for: a home is done
     * when a current home, or one a waiting change of this owner lets in, names its configured endpoint (whatever member a
     * home answers with on a later call); the key when the library, or a waiting change of this owner, has it; the slot when
     * a slot has exactly the new key as its holder. A call after a crash between any two steps finishes the rest and never
     * signs any of these twice. A home request that names another account or does not name the configured endpoint, and a key
     * already present (or waiting) with another label or standing, are refused (`InvalidCommand`) before anything is signed.
     */
    suspend fun appointHomes(homes: List<HomeConfiguration>, adding: Pair<ControllerSpec, AsyncKeyProvider>?): Pair<HomesAppointment, SessionSnapshot> = gated {
        if (!homes.all { it.isAllowed }) throw SessionError.InsecureHome()
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val addedId = adding?.let { accountKeyId(it.first.key.signing) }
        fun covers(endpoints: List<String>, configured: HomeConfiguration) = endpoints.any { it.trim('/') == configured.endpoint.trim('/') }
        fun isCurrent(configured: HomeConfiguration, current: List<Home>) = current.any { it.status == HomeStatus.HOME && covers(it.endpoints, configured) }
        // A passkey adding a device's own key is asked as seldom as possible: its slot opens with the assertion that agrees
        // to the change, and not at all when nothing is left to sign or build (the change still waits).
        val lateUnlock = homes.isEmpty() && adding?.first?.key?.form == SignForm.RAW &&
            ownerController.form == SignForm.WEBAUTHN && ownerController.supportsPrf
        val outcome = withOwner<HomesAppointment>(unlock = !lateUnlock) { owner, ownerCustody, ownerId ->
            val custody = if (adding != null && addedId != null) ownerCustody.merging(addedId, SessionKeys(adding.second)) else ownerCustody
            // Changes of this owner that are due take effect; the others say what they already let in.
            val owners = ownerIds()
            // A due change is put in force by an open engine; the new key's slot needs it open next anyway.
            if (lateUnlock && owner.run(::waitingChanges).any { it.by in owners && it.dueMs <= nowMs }) unlockOwner(owner, custody, ownerId)
            enactOwnDue(owner, persistOn(owner))
            val mine = owner.run(::waitingChanges).filter { it.by in owners }
            val inFlight = ArrayList<String>()
            // 1. Each home neither current nor pending: its request for this account, checked, and the terms it asks.
            val current = owner.run { it.homes() }
            val acts = ArrayList<Map<String, Any?>>()
            for (home in homes) {
                if (isCurrent(home, current)) continue
                val waiting = mine.firstOrNull { covers(it.homeEndpoints, home) }
                if (waiting != null) { inFlight.add(waiting.id); continue }
                val makeRequest = home.request ?: throw SessionError.InvalidCommand()
                val raw = makeRequest(account)
                val (named, endpoints) = requestBody(raw)
                if (named != account || !covers(endpoints, home)) throw SessionError.InvalidCommand()
                val info = accountRequestInfo(raw)
                acts.add(homeAct(raw, info.termsJson))
            }
            // The key: in the library or waiting, or else added here.
            var add: ControllerSpec? = null
            if (adding != null && addedId != null) {
                val held = owner.run { it.controllers() }.firstOrNull { it.id == addedId }
                val waiting = mine.firstOrNull { change -> change.addsKeys.any { it.id == addedId } }
                when {
                    held != null -> if (held.label != adding.first.label ||
                        (ControllerRole.CONTROL in held.roles) != (ControllerRole.CONTROL in adding.first.roles)) throw SessionError.InvalidCommand()
                    waiting != null -> {
                        if (waiting.addsKeys.first { it.id == addedId }.label != adding.first.label) throw SessionError.InvalidCommand()
                        inFlight.add(waiting.id)
                    }
                    else -> add = adding.first
                }
            }
            val possessionPrf = if (add != null && addedId != null && adding != null &&
                adding.first.key.form == SignForm.WEBAUTHN && adding.second.supportsPrf) TransitionPossessionPrf(addedId) else null
            possessionPrf.use {
                val appointmentCustody = if (possessionPrf != null) KeyCustody(custody.providers, possessionPrf) else custody
                // 2. One change of law, signed by the owner with the new key's own proof, persisted.
                add?.let { acts.add(keyAct(appointmentCustody, it)) }
                if (acts.isNotEmpty()) {
                    val before = owner.run(::waitingChanges).map { it.id }.toSet()
                    doActs(owner, appointmentCustody, ownerId, acts, unlocking = !owner.run { it.isUnlocked() })
                    owner.run(::waitingChanges).map { it.id }.filterTo(inFlight) { it !in before }
                    reached(AppointStep.SIGNED)
                }
                val now = owner.run { it.homes() }
                val controller = addedId?.let { id -> owner.run { it.controllers() }.firstOrNull { it.id == id } }
                val homesDone = homes.all { isCurrent(it, now) }
                val controllerDone = addedId == null || controller?.provisional == false
                if (!homesDone || !controllerDone) return@withOwner HomesAppointment.Pending(inFlight.toSortedSet().toList())
                // 3. Give the new controller a slot it can unlock alone.
                if (adding != null && addedId != null && owner.run { it.slots() }.none { s -> s.controllers.map { it.id } == listOf(addedId) }) {
                    if (!owner.run { it.isUnlocked() }) unlockOwner(owner, appointmentCustody, ownerId)
                    val entrySigner = owner.run { engine ->
                        val held = engine.controllers().firstOrNull { it.id == ownerId }
                        if (engine.policy().addThreshold == 1uL && held?.form == SignForm.RAW &&
                            ControllerRole.CONTROL in held.roles && !held.provisional && !held.suspended) ownerId else addedId
                    }
                    val input = possessionPrf?.input
                    val plan = SlotPlan(listOf(addedId), adding.first.label)
                    owner.execute(appointmentCustody, persistOn(owner)) { engine ->
                        withEntropy(32) { engine.beginAddSlotWithSigners(listOf(entrySigner), plan, input?.salt, input?.challenge, it) }
                    }
                }
                reached(AppointStep.SLOTTED)
                HomesAppointment.Done
            }
        }
        // 4. This session reaches the homes from now on (the exchange and the sync loop), without a relaunch.
        for (home in homes) if (homeConfigurations.none { it.endpoint.trim('/') == home.endpoint.trim('/') }) appointedHomes.add(home)
        outcome to reconcile()
    }
    private fun homeAct(request: ByteArray, termsJson: String): Map<String, Any?> = mapOf("act" to "home.add",
        "args" to mapOf("request" to Base64.getEncoder().encodeToString(request), "terms" to homeTerms(termsJson)))

    // Create

    suspend fun create(expires: LibraryExpirySpec? = null): SessionSnapshot = gated {
        loadJournal()
        if (engine != null || journal.account != null || storage().listing().any { it.path.startsWith("authority/") }) throw SessionError.DestinationChanged()
        if (configuration.homes.isEmpty() && !configuration.createWithoutHome) throw SessionError.NoHome()
        if (!configuration.homes.all { it.isAllowed }) throw SessionError.InsecureHome()
        journal.left = false
        var custody = ownerCustody()
        val ownerKey = configuration.ownerController.keyDescriptor()
        val ownerId = accountKeyId(ownerKey.signing)
        val controllers = mutableListOf(ControllerSpec(ownerKey, "Owner", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL, ControllerRole.RECOVER),
            ownerKey.form == SignForm.WEBAUTHN, null, listOf()))
        val slots = mutableListOf(SlotPlan(listOf(ownerId), "Owner"))
        configuration.recoveryKeys?.let { kit ->
            val d = kit.keyDescriptor(); val kitId = accountKeyId(d.signing)
            controllers.add(ControllerSpec(d, "Recovery kit", listOf(ControllerRole.RECOVER), d.form == SignForm.WEBAUTHN, null, listOf()))
            slots.add(SlotPlan(listOf(kitId), "Recovery kit"))
        }
        for (extra in configuration.additionalControllers) {
            val d = extra.provider.keyDescriptor(); val id = accountKeyId(d.signing)
            controllers.add(ControllerSpec(d, extra.label, extra.roles, d.form == SignForm.WEBAUTHN, null, listOf()))
            slots.add(SlotPlan(listOf(id), extra.label))
            custody = custody.merging(id, SessionKeys(extra.provider))
        }
        @Suppress("UNCHECKED_CAST")
        val policy = (Json.obj(accountDefaultPolicy()) ?: mapOf()).toMutableMap()
        configuration.recoveryDelay?.let { policy["recoveryDelay"] = it }
        configuration.history?.let { policy["history"] = it.wire }
        configuration.headQuorum?.let { policy["headQuorum"] = it }
        // The shared catalog is never declared bare at genesis: `ensureCatalog` declares it with its kind documents.
        val params = CreateParams(configuration.memberLabel, LibraryCatalog.without(configuration.libraryNamespaces).sorted(), controllers, slots, null, null, null, false,
            Json.write(policy), listOf(ownerId), listOf(ownerId), expires)
        val (creation, created) = AccountCreator.create(params, AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId), custody, nowMs)
        creation.use {
            storage().write(created.stores.map { MediumWrite(it.path, it.bytes) })
            journal.account = created.account; accountId = created.account
            saveJournal()
            // The creation's own engine: unlocked as the creation left it, so the owner is asked once at first run.
            val owner = tracked(configuration.deviceSecrets.key(created.account).use { key ->
                ColophonEngine.openCreated(creation, label = "colophon-owner", source = MediumSource(storage()), listing = listed(storage().listing()),
                    account = created.account, identity = AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId),
                    namespaces = configuration.libraryNamespaces, deviceKey = key, nowMs = nowMs)
            })
            named(owner)
            setUpFirstDevice(owner, created.account, ownerId, custody, expires)
        }
        reconcile()
    }

    /** Lets in the homes by one change of law, and approves this device's member, with the creation's own engine. */
    private suspend fun setUpFirstDevice(owner: ColophonEngine, account: String, ownerId: String, custody: KeyCustody,
                                         expires: LibraryExpirySpec?) {
        try {
            val appoint = ArrayList<Map<String, Any?>>()
            var expiryHome: HomeConfiguration? = null
            for (home in configuration.homes) {
                val makeRequest = home.request ?: continue
                val raw = makeRequest(account)
                if (expires != null) {
                    val (requestedAccount, endpoints) = requestBody(raw)
                    val endpoint = endpoints.singleOrNull()
                    require(requestedAccount == account && endpoint != null && base(endpoint) == base(expires.libraryEndpoint(account))) {
                        "The signed home request must name the test library and its home."
                    }
                    expiryHome = HomeConfiguration(endpoint, home.label, transport = home.transport)
                }
                val info = accountRequestInfo(raw)
                appoint.add(homeAct(raw, info.termsJson))
            }
            if (appoint.isNotEmpty()) {
                doActs(owner, custody, ownerId, appoint)
                expiryHome?.let(appointedHomes::add)
            }
            memberId = KeyCustody.keyId(memberKeys)
            accountId = account
            val memberRaw = ownRequestBytes()
            // This device made the request itself, with its own member key: there is no second device to pair with, so it
            // reads its own canonical request as the scan path does (§9.1). A fresh ledger: nothing failed.
            // The creation's engine keeps the time it opened at; bring it to the scan's time, which the pairing may not precede (§9.1).
            val at = nowMs
            owner.run { it.advance(at) }
            val own = AccountPairing.scanRequest(account, memberRaw, PairingFailureLimiter.fresh(), at)
            // The catalog is not declared yet at genesis (see `create`): the first device gets it from `ensureCatalog`'s widen.
            val terms = terms(LibraryCatalog.without(configuration.namespaces), configuration.access, null, null, configuration.services)
            approveByLaw(owner, custody, ownerId, memberRaw, terms, own)
        } finally {
            release(owner)
        }
    }

    // Leave and rejoin

    suspend fun leave() = gated {
        loadJournal()
        engine?.lock(); engine = null
        journal.left = true; saveJournal()
    }
    suspend fun rejoin(keys: AsyncKeyProvider): SessionSnapshot = gated {
        loadJournal()
        engine?.lock(); engine = null; memberOpened = false
        memberKeys = SessionKeys(keys); memberCustody = null
        journal.left = false; saveJournal()
        reconcile()
    }

    // Writes and queries

    private suspend fun removalLibrary(expected: String): ColophonEngine {
        val fresh = reconcile()
        if (fresh.libraryId != expected || fresh.combinedInto != null) throw SessionError.DestinationChanged()
        val opened = engine ?: throw SessionError.NotReady()
        val status = opened.run { it.status() }
        if (fresh.phase != SessionPhase.Ready || (homeConfigurations.isEmpty() && fresh.homes.isNotEmpty()) ||
            status.kind != StatusKind.OK || status.rollback) throw SessionError.NotReady()
        return opened
    }

    suspend fun checkRemovalSource(expected: String): Unit = gated {
        removalLibrary(expected)
        Unit
    }

    private suspend fun ColophonEngine.removalReview(source: String): ImportRemovalReview {
        val result = Json.obj(this.run { it.takeBackPlanJson(source) }) ?: throw SessionError.NotReady()
        val token = result.string("review")?.takeIf { it.isNotBlank() } ?: throw SessionError.NotReady()
        val counts = result.obj("counts")?.mapValues { (_, n) ->
            (n as? Long)?.takeIf { it > 0 } ?: throw SessionError.NotReady()
        } ?: throw SessionError.NotReady()
        if (AccessKind.WRITE !in configuration.access || !configuration.namespaces.containsAll(counts.keys))
            throw SessionError.InvalidCommand("This app needs write access to all the records being taken back.")
        return ImportRemovalReview(source, account, java.util.Collections.unmodifiableMap(counts), token)
    }

    suspend fun previewRemoveImported(source: String, kept: String): ImportRemovalReview = gated {
        removalLibrary(kept).removalReview(source)
    }

    suspend fun removeImported(review: ImportRemovalReview, checkPair: () -> Unit): SessionSnapshot = gated {
        val engine = removalLibrary(review.keptLibrary)
        val custody = memberCustody ?: throw SessionError.NotReady()
        val current = engine.removalReview(review.sourceLibrary)
        checkPair()
        if (current.token != review.token || current.counts != review.counts) throw SessionError.DestinationChanged()
        // Each signed marker changes the review. Continue only while the remaining publication count falls.
        var remaining = current.counts
        while (remaining.isNotEmpty()) {
            val space = remaining.keys.first()
            currentCoroutineContext().ensureActive()
            checkPair()
            engine.execute(custody, persistOn(null)) { e -> withEntropy(32) { e.beginTakeBack(space, review.sourceLibrary, it) } }
            val next = engine.removalReview(review.sourceLibrary).counts
            if ((next[space] ?: 0L) >= remaining.getValue(space))
                throw SessionError.NotReady("Some records from this library still need to be taken back.")
            remaining = next
        }
        build()
    }

    suspend fun write(command: DomainCommand, observed: Long, claimedMs: Long? = null): Pair<WriteReceipt, SessionSnapshot> = gated {
        if (claimedMs != null && !claimable(claimedMs, nowMs)) throw SessionError.InvalidCommand()
        val fresh = reconcile()
        val engine = engine; val custody = memberCustody
        // A stopped account (an entry this version can't read) says so, rather than "not ready" (galley issue 178, gap 1).
        if (fresh.phase.isStopped) {
            val detail = engine?.run { it.status().detail }
                ?: "Update to a newer Colophon to keep writing to this library. What this device holds stays readable."
            throw SessionRefusal(fresh, SessionError.NotReady(detail))
        }
        if (fresh.phase != SessionPhase.Ready || engine == null || custody == null) throw SessionRefusal(fresh, SessionError.NotReady())
        if (observed != revision) throw SessionRefusal(fresh, SessionError.StaleRevision())
        if (command.namespace !in configuration.namespaces || AccessKind.WRITE !in configuration.access) throw SessionError.InvalidCommand()
        val ceiling = if (command.kind == "colophon.blobPublish") 1024 * 1024 else 256 * 1024
        if (command.payloadJson.toByteArray(Charsets.UTF_8).size > ceiling) throw SessionError.InvalidCommand()
        val written = engine.execute(custody, persistOn(null)) { e -> withEntropy(32) {
            if (claimedMs != null) e.beginWriteClaimed(command.namespace, command.kind, command.payloadJson, claimedMs, it)
            else e.beginWrite(command.namespace, command.kind, command.payloadJson, it)
        } }
        WriteReceipt.Saved(operationId(written.stores) ?: "") to build()
    }

    suspend fun query(namespace: String, name: String, argumentsJson: String): String = onLane {
        val engine = engine ?: throw SessionError.NotReady()
        queryResult(engine.run { it.queryJson(namespace, name, argumentsJson) })
    }
    /** The namespace's whole fold as the engine reports it (`view_json`), unchanged. */
    suspend fun view(namespace: String): String = onLane {
        val engine = engine ?: throw SessionError.NotReady()
        engine.run { it.viewJson(namespace) }
    }
    suspend fun ledger(): String = onLane { (engine ?: throw SessionError.NotReady()).run { it.ledgerJson() } }

    // Exchange

    private fun transportFor(home: Home): HomeConfiguration? =
        homeConfigurations.firstOrNull { configured -> home.endpoints.any { it.trim('/') == configured.endpoint.trim('/') } }

    private class ClosingOwner(val engine: ColophonEngine, val custody: KeyCustody, val id: String, val device: ColophonEngine)

    private fun signingInputs(entries: List<MediumEntry>): Set<MediumEntry> = entries.filterTo(HashSet()) {
        if (it.path.startsWith("state/") && it.version == null) throw SessionError.NotReady("Cannot confirm changes to unversioned records.")
        it.path.startsWith("state/") || it.path.startsWith("ops/") || it.path.startsWith("authority/")
    }

    private suspend fun refreshOwner(owner: ColophonEngine): Set<MediumEntry> {
        val entries = storage().listing()
        owner.run { it.refresh(listed(entries)) }
        withContext(NonCancellable) { for (written in owner.run { it.recordDue() }) persist(written, owner) }
        return signingInputs(entries)
    }

    private suspend fun settleRemoval(owner: ClosingOwner, homes: List<Home>): Set<MediumEntry> {
        if (owner.engine.run { it.exchangeHomes() } != homes) throw SessionError.StaleRevision()
        val expected = homes.map { it.id }.toSet()
        val inputs = if (expected.isEmpty()) gated { refreshOwner(owner.engine) } else {
            var settled: Set<MediumEntry>? = null
            for (attempt in 1..HomeLimits.PASSES) {
                val sweep = exchange(owner) ?: break
                if (sweep.failed || sweep.stopped || sweep.unauthorized ||
                    sweep.faults.isNotEmpty() || sweep.issues.isNotEmpty()) break
                if (sweep.settledHomes != expected) continue
                // A later home can supply a record the first home had not seen.
                settled = sweep.signingInputs
                if (settled != null) break
            }
            settled ?: throw SessionError.NotReady("Sync all homes before removing a member.")
        }
        owner.engine.run { e ->
            val status = e.status()
            val stats = e.stats()
            if (status.kind != StatusKind.OK || status.rollback || status.stopped != null || stats.unreadPaths != 0uL ||
                stats.skippedReads != 0uL || e.missingCovered().isNotEmpty() || e.sourceFaults().isNotEmpty()) throw SessionError.NotReady()
        }
        return inputs
    }

    class ExchangeResult(var passes: Int = 0, val faults: MutableList<HomeFault> = ArrayList(), val issues: MutableSet<HomeIssue> = linkedSetOf(),
                         var changed: Boolean = false, var unauthorized: Boolean = false,
                         /** A retry deadline also applies when the issue itself is WaitingForApproval. */
                         var unavailable: Boolean = false,
                         var failed: Boolean = false,
                         /** The account is stopped (a final layout raise this device verified, spec §1 "A stop"): no pass runs, and a pass that brought the stop in ended there. Not a failure. */
                         var stopped: Boolean = false) {
        val settledHomes = mutableSetOf<String>()
        var signingInputs: Set<MediumEntry>? = null
    }

    /** Tests only: answers `exchange_next` for a home instead of the engine when it returns a step. */
    @Volatile internal var nextStepOverride: ((String) -> ExchangeStep?)? = null

    /**
     * One exchange with every home. The network calls run outside the gate; each engine step and the persistence of
     * its stores run inside it, so an unpersisted answer is never visible to a refresh. A home is held to [HomeLimits].
     */
    suspend fun exchange(): ExchangeResult? = exchange(null)
    private suspend fun exchange(owner: ClosingOwner?): ExchangeResult? = onLane {
        if (owner == null) gated { if (engine == null) reconcile() }
        val engine = owner?.engine ?: engine ?: return@onLane null
        fun checkDevice() {
            if (owner != null && openEngine() !== owner.device) throw SessionError.StaleRevision()
        }
        val result = ExchangeResult()
        // A missing public peer head consumes its own ticket, without inventing a response or adding a head.
        // Status zero is local to this exchange. Keep the transport issue instead of exposing a synthetic HTTP fault.
        val missingPeerHead = HttpAnswer(0u, emptyList(), ByteArray(0))
        val homes = engine.run { it.exchangeHomes() }
        // This device asked to join and holds no grant for itself: a `refused:revoked` for its own call means "not approved yet".
        val awaitingApproval = runCatching { engine.run { it.me() }.kind == StandingKind.UNKNOWN }.getOrDefault(false)
        for (home in homes) {
            val configured = transportFor(home) ?: continue
            if (deferred(home.id, result)) continue
            retry.remove(home.id)
            if (!configured.isAllowed) {
                result.issues.add(HomeIssue(home.id, HomeProblem.InsecureEndpoint(configured.endpoint)))
                result.failed = true
                continue
            }
            // The pass starts from fresh local state.
            var passInputs = gated {
                val at = nowMs
                engine.run { it.advance(at) }
                if (owner != null) refreshOwner(engine) else {
                    val list = listed(storage().listing())
                    engine.run { it.refresh(list) }
                    unlockIfPossible()
                    null
                }
            }
            // A stopped account runs no exchange pass (spec §1 "A stop": it accepts no head and asks no call).
            if (isStopped(engine)) { result.stopped = true; break }
            val started = System.nanoTime()
            var progress = true
            var passIndex = 0
            var stopped: HomeProblem? = null
            var problemHome = home.id
            var recovered = false
            // The engine's request is still outstanding after a connection failure or Retry-After.
            var abandon = false
            try {
            // A pass can end before everything moved (the engine plans the next stage from what the home just said):
            // run passes until one moves nothing, at most HomeLimits.PASSES.
            homeLoop@ while (progress && passIndex < HomeLimits.PASSES) {
                if (owner != null && passIndex > 0) passInputs = gated { refreshOwner(engine) }
                progress = false; passIndex++
                var steps = 0
                while (true) {
                    steps++
                    currentCoroutineContext().ensureActive()
                    if (steps > HomeLimits.STEPS_PER_PASS) { stopped = HomeProblem.TooManySteps(HomeLimits.STEPS_PER_PASS); break@homeLoop }
                    if ((System.nanoTime() - started) / 1_000_000 > exchangeTimeMs) { stopped = HomeProblem.TooSlow((exchangeTimeMs / 1000).toInt()); break@homeLoop }
                    val step = gated {
                        checkDevice()
                        nextStepOverride?.invoke(home.id) ?: engine.run { it.exchangeNext(home.id) }
                    }
                    when (step.kind) {
                        ExchangeStepKind.DONE -> {
                            if (owner != null && !progress) {
                                if (result.settledHomes.isEmpty()) result.signingInputs = passInputs
                                else if (result.signingInputs != passInputs) result.signingInputs = null
                                result.settledHomes.add(home.id)
                            }
                            break
                        }
                        // This loop answers every request it is given, so an outstanding one belongs to a pass that was
                        // interrupted (a cancelled caller): abandon it and run the pass again, once. A second `Waiting` after that
                        // recovery means the pass cannot finish: a failed exchange, never "done".
                        ExchangeStepKind.WAITING -> {
                            abortPass(engine, home.id)
                            if (recovered) { stopped = HomeProblem.StillWaiting; break@homeLoop }
                            recovered = true; progress = true; break
                        }
                        ExchangeStepKind.NEED_CALL -> {
                            val need = step.need ?: break
                            try { provideCall(need, home, configured, owner) } catch (e: HomeProblemException) { stopped = if (e.problem == HomeProblem.CallRefused("refused:revoked") && awaitingApproval) HomeProblem.WaitingForApproval else e.problem; break@homeLoop }
                        }
                        ExchangeStepKind.REQUEST -> {
                            val request = step.request ?: break
                            // A request is for this home, except another home's public head (headQuorum above 1), which
                            // goes to the transport configured for the home its URL names, with no credential.
                            val target: HomeConfiguration
                            val destination: String
                            if (request.url.startsWith(base(configured.endpoint) + "/")) {
                                target = configured
                                destination = home.id
                            } else {
                                val other = homeConfigurations.firstOrNull { request.url == base(it.endpoint) + "/head" }
                                val peer = homes.firstOrNull { h -> h.endpoints.any { base(it) + "/head" == request.url } }
                                if (request.home != home.id || request.method != HttpMethod.GET || request.body.isNotEmpty() ||
                                    request.headers.any { it.name.equals("authorization", ignoreCase = true) } ||
                                    other == null || !other.isAllowed || peer == null || peer.id == home.id) {
                                    stopped = HomeProblem.CallNotBound("a request for another host than the configured home")
                                    break@homeLoop
                                }
                                target = other
                                destination = peer.id
                            }
                            val peerHead = destination != home.id
                            val skip = peerHead && deferred(destination, result)
                            if (skip && owner != null) { abandon = true; break@homeLoop }
                            problemHome = destination
                            // The exchange deadline covers the transport: a home that does not answer in the time left ends the pass.
                            val left = exchangeTimeMs - (System.nanoTime() - started) / 1_000_000
                            val sent: HttpAnswer? = if (skip) missingPeerHead else try {
                                withTimeoutOrNull(maxOf(1L, left)) { target.transport.send(request) }
                            } catch (e: HomeTransportException.Offline) {
                                currentCoroutineContext().ensureActive()
                                // Only ordinary sync can continue without a home. A final owner read needs every reply.
                                if (owner != null || homes.size == 1) throw e
                                result.issues.add(HomeIssue(destination, HomeProblem.Offline))
                                if (!peerHead) { abandon = true; break@homeLoop }
                                result.unavailable = true
                                missingPeerHead
                            } catch (e: HomeTransportException.ResponseTooLarge) { stopped = HomeProblem.ResponseTooLarge(e.limit); break@homeLoop
                            } catch (e: HomeTransportException.InsecureEndpoint) { stopped = HomeProblem.InsecureEndpoint(e.url); break@homeLoop }
                            val answer: HttpAnswer = sent ?: run { stopped = HomeProblem.TooSlow((exchangeTimeMs / 1000).toInt()); break@homeLoop }
                            val limit = HomeLimits.responseBytes(request.url)
                            if (answer.body.size > limit) { stopped = HomeProblem.ResponseTooLarge(limit); break@homeLoop }
                            if (request.method != HttpMethod.GET && answer.status < 400u) progress = true
                            // A home's answer that carries a §1 result (spec §14, §19): read only the `result`, validated
                            // against the result grammar and bounded ([HomeRefusal]), never any other byte of the body. It is
                            // the home's word about one request, not a verified state of the account.
                            val signed403 = answer.status == 403u && request.headers.any {
                                it.name.equals("authorization", ignoreCase = true) && it.value.startsWith("Colophon ")
                            }
                            var delayed: Retry? = null
                            val refusal = if (request.home == home.id) HomeRefusal.of(answer.status.toInt(), answer.headers, answer.body) else null
                            val authorityRefusal = request.method == HttpMethod.POST && request.url == base(configured.endpoint) + "/authority" &&
                                (answer.status == 422u || answer.status == 403u)
                            if (refusal != null && (!authorityRefusal || refusal.retryAfterSeconds != null)) {
                                val wait = refusal.retryAfterSeconds
                                val code = refusal.code
                                val problem = when {
                                    // Only an immediate 401 challenge can ask the engine for a call.
                                    refusal.status == 401 && wait == null -> null
                                    code == "refused:revoked" && awaitingApproval -> HomeProblem.WaitingForApproval
                                    code != null && code.startsWith("refused:") -> HomeProblem.RemoteCallRefused(code, wait)
                                    refusal.isHomeUnavailable || wait != null -> HomeProblem.HomeUnavailable(wait)
                                    else -> null
                                }
                                if (problem != null) {
                                    val issue = HomeIssue(destination, problem)
                                    if (wait != null) delayed = Retry(nowMs + wait * 1000L, issue)
                                    if (!authorityRefusal) {
                                        result.issues.add(issue)
                                        if (delayed != null) retry[destination] = delayed
                                        if (!signed403 && (wait != null || refusal.isHomeUnavailable)) {
                                            if (!peerHead || owner != null) { abandon = true; break@homeLoop }
                                            // The engine can continue on the remaining heads. Keep the peer's actual reply.
                                            result.unavailable = true
                                        }
                                    }
                                }
                            }
                            // The answer and the persistence of its stores are one step: never abandoned half way.
                            val report: Report = gated {
                                checkDevice()
                                withContext(NonCancellable) {
                                    val report = engine.run { it.exchangeAnswer(home.id, request.ticket, answer) }
                                    persist(report.store, engine)
                                    report
                                }
                            }
                            for (fault in report.faults) {
                                if (answer === missingPeerHead && fault.status == 0u) continue
                                val warning = fault.why
                                if (fault.code == "newerFormat" && fault.what == "authority" && warning != null) {
                                    // The core schedules this upload only. A different 403/422 still delays the home.
                                    if (authorityRefusal && answer.status == 422u) delayed = null
                                    result.issues.add(HomeIssue(fault.home, HomeProblem.AuthorityDeferred(warning)))
                                    continue
                                }
                                result.faults.add(HomeFault(if (peerHead) destination else fault.home, fault))
                                if (fault.kind == ExchangeFaultKind.UNAUTHORIZED) result.unauthorized = true
                            }
                            if (report.store.isNotEmpty() || report.changes.reorganized || report.changes.authorityToSeq != report.changes.authorityFromSeq || report.changes.namespaces.isNotEmpty()) {
                                result.changed = true; progress = true
                            }
                            if (authorityRefusal && delayed != null) {
                                result.issues.add(delayed.issue)
                                retry[destination] = delayed
                                abandon = true
                                break@homeLoop
                            }
                            // The engine distinguishes a denied signed call from a named PUT or batch refusal.
                            if (signed403) {
                                val denied = report.faults.any { it.kind == ExchangeFaultKind.UNAUTHORIZED }
                                delayed?.denied = denied
                                if (denied || delayed != null) { abandon = true; break@homeLoop }
                            }
                            problemHome = home.id
                        }
                    }
                }
                result.passes++
            }
            } catch (e: Throwable) {
                // A transport failure, an engine error or a cancelled caller: the request in flight is forgotten, what was
                // pulled and verified is kept, and the next pass starts clean. This runs even when the caller was cancelled.
                abortPass(engine, home.id)
                // The pass brought in the final raise that stops this account: the engine then refuses the next step
                // (`unavailable`). That is the stop, not a fault of the exchange.
                if (e !is kotlinx.coroutines.CancellationException && runCatching { isStopped(engine) }.getOrDefault(false)) {
                    result.stopped = true; result.changed = true; break
                }
                throw e
            }
            val problem = stopped
            if (problem != null) {
                result.issues.add(HomeIssue(problemHome, problem))
                when (problem) {
                    is HomeProblem.TooSlow -> result.unavailable = true
                    HomeProblem.StillWaiting, is HomeProblem.TooManySteps, is HomeProblem.CallNotBound,
                    is HomeProblem.ResponseTooLarge, is HomeProblem.InsecureEndpoint -> result.failed = true
                    else -> Unit
                }
            }
            if (abandon && !result.unauthorized) result.unavailable = true
            if (abandon || problem != null) abortPass(engine, home.id)
        }
        result
    }

    private suspend fun abortPass(engine: ColophonEngine, home: String) = withContext(NonCancellable) {
        gated { if (!engine.isLocked) persist(engine.run { it.exchangeAbort(home) }.store, engine) }
    }

    private fun base(text: String) = if (text.endsWith("/")) text.dropLast(1) else text

    /**
     * The engine builds the call for exactly the request it will send. The member signs ordinary exchanges,
     * the owner signs the final read. The core judges both by the home's own rule. A need for another
     * home or audience is not signed (`CallNotBound`); a call the core's own check refuses is `CallRefused`.
     */
    private suspend fun provideCall(need: CallNeed, home: Home, configured: HomeConfiguration, owner: ClosingOwner?) {
        val engine = owner?.engine ?: engine
        val custody = owner?.custody ?: memberCustody
        val id = owner?.id ?: memberId
        if (engine == null || custody == null || id == null) throw SessionError.NotReady()
        if (need.home != home.id || base(need.audience) != base(configured.endpoint) || need.url != base(need.audience) + need.path) {
            throw HomeProblemException(HomeProblem.CallNotBound("the engine asked a call for another home than the configured one"))
        }
        val signing = custody.provider(id).publicKeys().signing
        val written = try {
            gated { engine.execute(custody) { e -> withEntropy(32) { e.exchangeBeginCall(need.home, need.ticket, signing, it) } } }
        } catch (e: AccountException) {
            when (e) {
                is AccountException.Refused, is AccountException.Unavailable, is AccountException.Denied -> throw HomeProblemException(HomeProblem.CallRefused(e.code))
                else -> throw e
            }
        }
        val artifact = written.artifact ?: throw AccountException.Internal("internal", "a call returned no envelope")
        gated { engine.run { it.exchangeProvideCall(need.home, need.ticket, artifact) } }
    }

    /**
     * A call (spec §12.2) for `audience` and `purpose` with `argsJson` (a JSON object), signed by this device's member key
     * with no links, as the envelope's bytes. The signer's own check comes first: a service this session did not ask for
     * (`SessionConfiguration.services`) is `refused:outOfScope` before the key is asked; then the core judges the signed
     * call by §12.3 over the history this device holds (its grant's services, expiry and conditions, a revocation it
     * holds, fresh heads) and returns the bytes only when that judgement is `ok`. Each call has a fresh request ID.
     */
    suspend fun signCall(audience: String, purpose: String, argsJson: String): ByteArray = gated {
        if (engine == null) reconcile()
        val engine = engine; val custody = memberCustody; val id = memberId
        if (engine == null || custody == null || id == null) throw SessionError.NotReady()
        if (Json.obj(argsJson) == null) throw SessionError.InvalidCommand()
        if (!servicesCover(configuration.services, audience, purpose)) {
            throw AccountException.Refused("refused:outOfScope", "outOfScope", "this session asked for no service $purpose at $audience")
        }
        val signing = custody.provider(id).publicKeys().signing
        // Judged at the session's clock, not the time of the engine's last refresh.
        val at = nowMs
        engine.run { it.advance(at) }
        val target = CallTarget(listOf(audience), listOf(), listOf(), listOf())
        val written = engine.execute(custody) { e -> withEntropy(32) { e.beginCall(signing, listOf(), audience, purpose, argsJson, target, it) } }
        written.artifact ?: throw AccountException.Internal("internal", "a call returned no envelope")
    }

    /**
     * The `colophon.home.stream` call for `home` (0.6 stream §1.1), signed by this device's member key and judged by the
     * core like any call, as the envelope's bytes: what `HomeStream.ticketRequest` takes. Judged at the session's clock.
     */
    suspend fun streamCall(home: String): ByteArray = gated {
        if (engine == null) reconcile()
        val engine = engine; val custody = memberCustody; val id = memberId
        if (engine == null || custody == null || id == null) throw SessionError.NotReady()
        val signing = custody.provider(id).publicKeys().signing
        val at = nowMs
        engine.run { it.advance(at) }
        val written = engine.execute(custody) { e -> withEntropy(32) { e.streamBeginCall(home, signing, it) } }
        written.artifact ?: throw AccountException.Internal("internal", "a call returned no envelope")
    }

    /**
     * A `colophon.home.read` call for `method path` with no body at this session's first home, signed by this device's
     * member key with no links and judged by the core first: what the home's inbox of join requests takes to list the
     * waiting requests and decline one ([HomeInbox]). The call's bytes, and the home's endpoint.
     */
    suspend fun inboxCall(method: String, path: String): Pair<ByteArray, String> = gated {
        if (engine == null) reconcile()
        val engine = engine; val custody = memberCustody; val id = memberId; val home = homeConfigurations.firstOrNull()
        if (engine == null || custody == null || id == null || home == null) throw SessionError.NotReady()
        if (path != "/requests" && !path.startsWith("/requests/")) throw SessionError.InvalidCommand()
        val audience = base(home.endpoint)
        val signing = custody.provider(id).publicKeys().signing
        val at = nowMs
        engine.run { it.advance(at) }
        // The SHA-256 of the empty body, as the home binds the call (`home_call_args`).
        val empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        val args = Json.write(mapOf("method" to method, "path" to path, "body" to empty))
        val target = CallTarget(listOf(audience), listOf(), listOf(), listOf(audience))
        val written = engine.execute(custody) { e -> withEntropy(32) { e.beginCall(signing, listOf(), audience, "colophon.home.read", args, target, it) } }
        (written.artifact ?: throw AccountException.Internal("internal", "a call returned no envelope")) to home.endpoint
    }

    /** The configured transport of the home `home` (matched by its endpoints), if any: where its ticket requests go. */
    suspend fun transportOf(home: String): HomeTransport? = onLane {
        val engine = engine ?: return@onLane null
        engine.run { it.exchangeHomes() }.firstOrNull { it.id == home }?.let { transportFor(it)?.transport }
    }

    /** Records transitions that came due (§8.7) and puts in force the changes of law this device signed that are due. A schedule calls it; refresh calls it too. */
    suspend fun recordDue(): SessionSnapshot = gated {
        val engine = engine ?: return@gated reconcile()
        val at = nowMs
        engine.run { it.advance(at) }
        withContext(NonCancellable) { for (written in engine.run { it.recordDue() }) persist(written) }
        enactOwnDue(engine) { persist(it) }
        build()
    }
    /** How many homes hold a verified receipt for `object`, and how many the account names. */
    suspend fun receipts(obj: String, vetoOf: String? = null): Triple<Int, Int, Boolean> = onLane {
        requireEngine().run { engine ->
            val settled = vetoOf != null && engine.pending().none { it.digest == vetoOf }
            Triple(engine.receiptedBy(obj).size, engine.exchangeHomes().size, settled)
        }
    }

    // Test hooks
    @JvmSynthetic internal fun engineForTests(): ColophonEngine? = engine
    /** The longest one exchange with one home may take (tests shorten it). */
    internal var exchangeTimeMs: Long = HomeLimits.EXCHANGE_TIME_MS

    // Engine access for blobs

    @JvmSynthetic fun requireEngine(): ColophonEngine = engine ?: throw SessionError.NotReady()
    /** Whether the member engine is open now: not locked, and not being opened or reopened. */
    @JvmSynthetic fun hasOpenEngine(): Boolean = openEngine() != null
    /** The member engine if it is open now, read once: null while the session is locked, or opening or reopening one. */
    @JvmSynthetic fun openEngine(): ColophonEngine? { val e = engine; return if (locked || e == null || e.isLocked) null else e }
    @JvmSynthetic fun requireCustody(): KeyCustody = memberCustody ?: throw SessionError.NotReady()
    suspend fun persistStores(stores: List<Store>) = persist(stores)
    suspend fun <T> inGate(body: suspend () -> T): T = gated(body)
    suspend fun currentSnapshot(): SessionSnapshot = gated { build() }

    companion object {
        /** A member's terms (§9.1, §10.1): `records` for `namespaces` (sorted; absent when there are none) and `services` when asked, keys sorted. */
        fun terms(namespaces: List<String>, access: Set<AccessKind>, expires: String?, budget: ULong?, services: List<ServiceTerms> = listOf()): String {
            val terms = LinkedHashMap<String, Any?>()
            if (namespaces.isNotEmpty()) terms["records"] = namespaces.sorted().map { mapOf("namespace" to it, "access" to if (AccessKind.WRITE in access) "write" else "read") }
            if (services.isNotEmpty()) terms["services"] = servicesValue(services)
            expires?.let { terms["expires"] = it }
            budget?.let { terms["writes"] = it }
            return Json.write(terms)
        }
        private fun servicesValue(services: List<ServiceTerms>): List<Map<String, Any?>> =
            services.sortedBy { it.audience }.map { mapOf("audience" to it.audience, "purposes" to it.purposes.sorted()) }
        /** The `services` a member's terms ask for (spec §10.1); anything not of that shape is left out. */
        private fun homeTerms(json: String): Map<String, List<String>> {
            val expected = mapOf("serves" to listOf("home"))
            if (Json.obj(json) != expected) throw SessionError.InvalidCommand("A home appointment may grant only home service.")
            return expected
        }

        fun requestedServices(termsJson: String): List<ServiceTerms> =
            Json.obj(termsJson)?.list("services")?.mapNotNull { e ->
                @Suppress("UNCHECKED_CAST") val m = e as? Map<String, Any?> ?: return@mapNotNull null
                val audience = m.string("audience") ?: return@mapNotNull null
                val purposes = m.list("purposes")?.map { it as? String ?: return@mapNotNull null } ?: return@mapNotNull null
                ServiceTerms(audience, purposes)
            } ?: listOf()
        /** Whether `asked` purposes cover `granted` ones (§10.3: `["*"]` covers all; a granted `["*"]` needs an asked one). */
        private fun purposesCover(asked: List<String>, granted: List<String>): Boolean {
            if (granted.isEmpty()) return false
            if ("*" in asked) return true
            return "*" !in granted && granted.all { it in asked }
        }
        /** Whether `services` name `purpose` at exactly `audience`. A membership proof (`colophon.membership`) needs none. */
        fun servicesCover(services: List<ServiceTerms>, audience: String, purpose: String): Boolean =
            purpose == "colophon.membership" || services.any { it.audience == audience && purposesCover(it.purposes, listOf(purpose)) }
        /**
         * The request's terms narrowed by `grant` (`ServiceGrant`): each granted service names an audience the request asks
         * for with purposes it asks; `expires` is no later than a requested one; conditions are added to any the request
         * carries. Everything else is kept. A grant wider than the request, or one that leaves no `records`, `services` or
         * `serves`, is `InvalidCommand`.
         */
        fun narrowed(requestTerms: String, grant: ServiceGrant = ServiceGrant(services = emptyList())): String {
            val terms = LinkedHashMap(Json.obj(requestTerms) ?: throw SessionError.InvalidCommand())
            grant.services?.let { granted ->
                val asked = requestedServices(requestTerms)
                for (g in granted) {
                    val a = asked.firstOrNull { it.audience == g.audience }
                    if (a == null || !purposesCover(a.purposes, g.purposes)) throw SessionError.InvalidCommand()
                }
                if (granted.isEmpty()) terms.remove("services") else terms["services"] = servicesValue(granted)
            }
            grant.expires?.let { expires ->
                val held = terms["expires"] as? String
                if (held != null && expires > held) throw SessionError.InvalidCommand()
                terms["expires"] = expires
            }
            grant.conditionsJson?.let { text ->
                val added = (try { Json.parse(text) } catch (_: Json.ParseException) { null }) as? List<*> ?: throw SessionError.InvalidCommand()
                val held = (terms["conditions"] as? List<*>)?.toMutableList() ?: mutableListOf()
                val seen = held.map { Json.write(it) }.toMutableSet()
                for (c in added) if (seen.add(Json.write(c))) held.add(c)
                if (held.isNotEmpty()) terms["conditions"] = held
            }
            if (terms["records"] == null && terms["services"] == null && terms["serves"] == null) throw SessionError.InvalidCommand()
            return Json.write(terms)
        }
        /** The account and the `service.endpoints` a request envelope's signed body names (empty when it does not parse). */
        fun requestBody(raw: ByteArray): Pair<String?, List<String>> = try {
            val envelope = Json.obj(String(raw, Charsets.UTF_8))
            val body = Json.obj(String(Base64.getDecoder().decode(envelope?.get("body") as String), Charsets.UTF_8))
            (body?.get("account") as? String) to ((body?.get("service") as? Map<*, *>)?.get("endpoints") as? List<*>).orEmpty().filterIsInstance<String>()
        } catch (_: Exception) { null to listOf() }
        /** The key ID of a controller's protocol JSON (its `key.signing`), or null. */
        fun controllerKeyId(value: Any?): String? = try {
            ((value as? Map<*, *>)?.get("key") as? Map<*, *>)?.get("signing")?.let { accountKeyId(Base64.getDecoder().decode(it as String)) }
        } catch (_: Exception) { null }
        /** The digest an object's store path names (`transitions/<digest>.json`). */
        fun objectDigest(stores: List<Store>, prefix: String): String? {
            for (s in stores) {
                if (prefix.isNotEmpty() && !s.path.startsWith(prefix)) continue
                val name = s.path.substringAfterLast('/').removeSuffix(".json")
                if (name.length == 64 && name.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return name
            }
            return null
        }
        /** A claimed date (ms) a write may carry: no later than [nowMs] and within the years 0001–9999 (spec §2.2). */
        fun claimable(claimedMs: Long, nowMs: Long): Boolean =
            claimedMs >= -62_135_596_800_000L && claimedMs < 253_402_300_800_000L && claimedMs <= nowMs
        /** `ops/<author>/<namespace>/<clock>-<id>.json`: the operation ID is the part after the clock. */
        fun operationId(stores: List<Store>): String? {
            for (s in stores) {
                if (!s.path.startsWith("ops/")) continue
                val name = s.path.substringAfterLast('/').removeSuffix(".json")
                val dash = name.indexOf('-')
                if (dash >= 0) return name.substring(dash + 1)
            }
            return null
        }
        /** The engine's `{"ok":true,"value":X}` outcome as the value's JSON, or `{"ok":false,"reason":...}`. */
        fun queryResult(text: String): String {
            val obj = Json.obj(text) ?: return text
            if (obj["ok"] == true && obj.containsKey("value")) return Json.write(obj["value"])
            val reason = obj.string("reason") ?: "unavailable"
            val known = setOf("notFound", "deleted", "notGranted", "unavailable", "invalidArgument", "staleCursor", "contentTooLarge")
            return Json.write(mapOf("ok" to false, "reason" to if (reason in known) reason else "unavailable"))
        }
    }
}

/** Drives `AccountCreation` through its stages with the host's key custody. */
internal object AccountCreator {
    @JvmSynthetic suspend fun create(params: CreateParams, identity: AccountIdentity, custody: KeyCustody, nowMs: Long): Pair<AccountCreation, Created> {
        val creation = withEntropy(96) { AccountCreation.begin(params, identity, nowMs, it) }
        try {
            val requests = creation.prfRequests()
            if (requests.isNotEmpty()) {
                val answers = custody.answer(requests)
                answers.withRecords { creation.providePrf(it) }
            }
            repeat(8) {
                if (creation.provideSignatures(custody.sign(creation.steps())) == CreateStage.DONE) return creation to creation.takeResult()
            }
            throw AccountException.Internal("internal", "the creation did not finish")
        } catch (e: Throwable) {
            creation.close()
            throw e
        }
    }
}

/** One monitor per ledger lock file in this JVM: a JVM cannot hold two file locks on one file, so sessions in one process wait here first. */
private val ledgerMonitors = java.util.concurrent.ConcurrentHashMap<String, Any>()

internal object DeviceRecordsTerms {
    const val DEVICE_NAMESPACE = "library.devices"

    fun declaredNames(json: String): Set<String> =
        ((Json.parse(json) as? List<*>) ?: emptyList<Any?>()).mapNotNull { (it as? Map<*, *>)?.get("namespace") as? String }.toSet()

    /** The terms without their `library.devices` record when the library doesn't declare it. Never wider: only removes. */
    fun droppingUndeclaredDeviceRecords(terms: String, declared: Set<String>): String {
        if (DEVICE_NAMESPACE in declared) return terms
        val obj = Json.parse(terms) as? Map<*, *> ?: return terms
        val records = obj["records"] as? List<*> ?: return terms
        if (records.none { (it as? Map<*, *>)?.get("namespace") == DEVICE_NAMESPACE }) return terms
        val kept = records.filter { (it as? Map<*, *>)?.get("namespace") != DEVICE_NAMESPACE }
        val out = obj.entries.associate { (k, v) -> k.toString() to v }.toMutableMap()
        if (kept.isEmpty()) out.remove("records") else out["records"] = kept
        return Json.write(out)
    }
}

package com.luff.colophon.session

import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.AccessKind
import com.luff.colophon.AccountAction
import com.luff.colophon.AccountEngine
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
import com.luff.colophon.HomeHolds
import com.luff.colophon.HttpRequest
import com.luff.colophon.HttpAnswer
import com.luff.colophon.CallTarget
import com.luff.colophon.HttpMethod
import com.luff.colophon.ListedPath
import com.luff.colophon.Notices
import com.luff.colophon.OfferResult
import com.luff.colophon.PairingTransferKey
import com.luff.colophon.Pending
import com.luff.colophon.PairingFailureLimiter
import com.luff.colophon.PairingStage
import com.luff.colophon.RefusedChange
import com.luff.colophon.Report
import com.luff.colophon.RequestInfo
import com.luff.colophon.RequestSpec
import com.luff.colophon.RuleKind
import com.luff.colophon.SavedState
import com.luff.colophon.SealedSeed
import com.luff.colophon.SeenActivation
import com.luff.colophon.SignForm
import com.luff.colophon.Signature
import com.luff.colophon.SignerNeed
import com.luff.colophon.SlotInfo
import com.luff.colophon.SlotPlan
import com.luff.colophon.Standing
import com.luff.colophon.StandingKind
import com.luff.colophon.StatusKind
import com.luff.colophon.Store
import com.luff.colophon.UnsentPick
import com.luff.colophon.Written
import com.luff.colophon.HomeStatus
import com.luff.colophon.accountControllerJson
import com.luff.colophon.accountDefaultPolicy
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountKeyId
import com.luff.colophon.accountNewKeyStatement
import com.luff.colophon.accountProvenKeyJson
import com.luff.colophon.accountNewLibraryReads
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
    /** The position of the library's history: it moves with every change of keys or access. */
    val head: ULong = 0uL,
    val readers: List<LibraryReader> = listOf(),
    val cannotFollowSinceMs: Long? = null,
    /** What each device, app and agent may sign for, by member; one that isn't there can't be listed. */
    val memberServices: Map<String, List<ServiceTerms>> = mapOf(),
) {
    val usable: Boolean get() = phase.usable
}

/**
 * A member's readiness, judged as the core judges a member current (spec §10.1): a member that is missing, revoked,
 * provisional or past its expiry (inclusive: denied only once `nowMs > lastMs`) is `Denied` before any namespace is
 * asked about, so a service or identity-only grant, or one with no namespace in [namespaces], cannot come out `Ready`.
 * Then each library namespace: a `NOT_GRANTED` one its verified grant does not let it read now is skipped (a wider library, an
 * approval that narrowed the request, or one section taken away: the others stay open), unless that leaves none of those
 * the grant names; a missing epoch key is `Unavailable`; any other reason, including one this SDK does not know, is `Denied`.
 */
internal suspend fun memberReadiness(member: AccountMember?, nowMs: Long, namespaces: List<String>,
                                     access: suspend (String) -> AccountDenial?): Pair<SessionPhase, List<String>> {
    if (member == null || member.revokedAt != null || member.provisional || member.lastMs?.let { nowMs > it } == true)
        return SessionPhase.Denied to emptyList()
    val granted = member.grant?.namespaces ?: emptyList()
    val inForce = member.grant?.readable ?: emptyList()
    var lost = false
    val readable = ArrayList<String>()
    for (namespace in namespaces) {
        val denial = access(namespace)
        if (denial == null) { readable.add(namespace); continue }
        if (denial.reason == AccountDenialReason.NOT_GRANTED && namespace !in inForce) { lost = lost || namespace in granted; continue }
        val phase = if (denial.reason == AccountDenialReason.NOT_READABLE || denial.reason == AccountDenialReason.UNAVAILABLE)
            SessionPhase.Unavailable(denial.detail) else SessionPhase.Denied
        return phase to emptyList()
    }
    return (if (lost && readable.isEmpty()) SessionPhase.Denied else SessionPhase.Ready) to readable
}

/** The place in the library's history of the last change in what is sent to a home's `/authority`; null where it can't be read. */
private fun lastSent(sent: ByteArray): KnownHead? = try {
    val last = (Json.obj(sent.toString(Charsets.UTF_8))?.get("entries") as? List<*>)?.lastOrNull() as? Map<*, *>
    last?.let { KnownHead.of(Json.write(it).toByteArray()) }
} catch (_: IllegalArgumentException) { null }

/** A refusal that carries the fresh snapshot so the facade shows what the person must now see. */
internal class SessionRefusal(val snapshot: SessionSnapshot, val error: SessionError) : Exception(error.message)

/**
 * Every engine call, key ceremony, file operation and HTTP request runs here, off the main thread. The gate (a
 * mutex) serialises complete operations across suspensions, including a passkey prompt and the persistence of the
 * stores a finish returned: the engine is never ahead of the disk when another operation reads it. A port of the
 * Swift SDK's `SessionWorker`, with the same names.
 */
/** Nothing was signed: the person said no before the approval was. */
internal class ApprovalStopped : Exception("The request was turned down.")
private val MEMBER_ID = Regex("[0-9a-f]{32}")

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
    private var lastHead = 0uL
    private var lastPhase: SessionPhase = SessionPhase.Opening
    private var memberOpened = false
    private val journalFile = SessionJournal.file(configuration.privateDirectory)
    private val cache = SavedStateCache(configuration.privateDirectory)
    /** A Retry-After deadline always carries the issue to show while the home is deferred. */
    private class Retry(val until: Long, val issue: HomeIssue, var denied: Boolean = false)
    private val retry = HashMap<String, Retry>()
    /** Tests only: the engine alone still knows which homes asked for time. */
    internal suspend fun forgetWaits() = gated { retry.clear() }
    /** The homes that asked for time (`Retry-After`), as an exchange left them. */
    internal data class HomeWait(
        /** The soonest of the times (ms) they may be asked again. */
        val untilMs: Long,
        /** No other home can be asked before then. */
        val everyHome: Boolean,
        /** A home that was asked something failed. False when the only thing amiss is one still waited for since an earlier exchange. */
        val failed: Boolean)
    private fun homeWait(homes: List<String>, failed: Boolean): HomeWait? {
        val times = homes.mapNotNull { pending(it)?.until }
        return times.minOrNull()?.let { HomeWait(it, times.size == homes.size, failed) }
    }
    /** One further ahead than any home is waited for is from before a clock correction, and counts no more. */
    private fun pending(home: String) =
        retry[home]?.takeIf { it.until - nowMs in 1..HomeLimits.longestWaitMs(HomeLimits.RETRY_AFTER_CAP_SECONDS) }
    private fun deferred(home: String, result: ExchangeResult): Boolean {
        noteWaiting(pending(home) ?: return false, result)
        return true
    }
    /** Notes in [result] that a home was only waited for. */
    private fun noteWaiting(entry: Retry, result: ExchangeResult) {
        result.waited.add(result.issues.size)
        result.issues.add(entry.issue)
        if (entry.denied) result.unauthorized = true
    }
    /** Up to where each home, by library and home, took the changes offered to it ([keep]): the engine that syncs learns it only with a sync. */
    private val tookOffer = HashMap<Pair<String, String>, ULong>()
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
        journal = SessionJournal.read(journalFile) ?: SessionJournal()
        journalLoaded = true
    }
    private fun saveJournal() = AtomicFile.write(journalFile, journal.encode())
    internal val nowMs: Long get() = configuration.now()

    /** Persists the stores of one finished step, all or none. If the disk refuses, the engine is ahead of the disk: discard it. */
    @JvmSynthetic internal suspend fun persist(stores: List<Store>, on: ColophonEngine? = null) {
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
    @JvmSynthetic internal fun persistOn(owner: ColophonEngine?): suspend (Written) -> Unit = { if (owner == null) persist(it) else keep(it.stores, owner) }
    /**
     * Persists what the owner's key signed, once the homes were offered the changes of the library in it (spec §17.5
     * "Homes first"): every later change goes on from the one before, so one that is kept and that no home takes would
     * stop them all. Where they refuse it, nothing they refused is kept and the owner's engine, which holds it, ends.
     * [automatic]: nobody asked for it, so nobody is told that it was made after all.
     */
    private suspend fun keep(stores: List<Store>, owner: ColophonEngine, automatic: Boolean = false) {
        try {
            val homes = owner.run { it.homes() }
            // The further of the two for each home: either one can be behind.
            val synced = engine?.run { it.homesHold() }.orEmpty().associate { it.home to it.seq }
            val known = homes.mapNotNull { home ->
                listOfNotNull(synced[home.id], tookOffer[owner.account to home.id]).maxOrNull()?.let { HomeHolds(home.id, it) }
            }
            val result = owner.run { it.offerChange(stores, known) }.use { offer ->
                note(if (automatic) listOf() else offer.changes())
                val ask = asksHomes(owner, homes)
                while (true) offer.answered(ask(offer.next() ?: break).answer)
                offer.end()
            }
            settle(result, owner)
        } catch (e: Throwable) { owner.discard(); throw e } // It holds what is not stored.
    }
    /**
     * Sends the library's home the change [owner] just signed where it counts only once the home has recorded it, and stores it
     * with the home's receipt. The owner's engine never syncs, so nothing else would send it. [stores] is what else it made:
     * copies the change relies on, stored first, whatever the home says.
     */
    private suspend fun recordAtHome(owner: ColophonEngine, stores: List<Store>) {
        try {
            val waiting = owner.run { it.recordingChanges() }
            if (waiting.isEmpty()) return
            persist(stores + copiesForTests, owner)
            var kept = false
            note(waiting)
            val ask = asksHomes(owner, owner.run { it.homes() })
            while (true) {
                val (sent, answer) = ask(owner.run { it.recordingRequest() } ?: break)
                if (!sent) {
                    forget(noted) // No home can have it.
                    throw SessionError.ChangeRefused(if (kept) "partly" else "notSent")
                }
                val result = owner.run { it.recorded(answer) }
                settle(if (kept && result.refused != null) result.copy(refused = "partly") else result, owner, owner.run { it.recordingChanges() })
                kept = true
            }
        } catch (e: Throwable) { owner.discard(); throw e }
    }
    /** Sends one request after another, all within [HomeLimits.OFFER_TIME_MS], and heeds a home that asks to wait, whatever becomes of the change. */
    private fun asksHomes(owner: ColophonEngine, homes: List<Home>): suspend (HttpRequest) -> Asked {
        val end = System.nanoTime() + HomeLimits.OFFER_TIME_MS * 1_000_000
        taking = listOf()
        return { request ->
            val home = homes.firstOrNull { it.id == request.home }?.let(::transportFor)?.takeIf { it.isAllowed && pending(request.home) == null }
            val left = (end - System.nanoTime()) / 1_000_000
            var sent = false
            // However it fails, the home may have it.
            val answer = if (home == null || left <= 0) null else try { sent = true; withTimeoutOrNull(left) { home.transport.send(request) } }
                catch (_: Exception) { currentCoroutineContext().ensureActive(); null }
            val refusal = answer?.let { HomeRefusal.of(it.status.toInt(), it.headers, it.body) }
            // A home that can't read the change yet defers that one upload, and the sync says so: the rest goes on.
            refusal?.takeIf { it.code != "newerFormat" }?.retryAfterSeconds?.let { wait ->
                val problem = refusal.code?.takeIf { it.startsWith("refused:") }?.let { HomeProblem.RemoteCallRefused(it, wait) } ?: HomeProblem.HomeUnavailable(wait)
                retry[request.home] = Retry(nowMs + wait * 1000L, HomeIssue(request.home, problem))
            }
            if (answer?.status?.toInt() == 200) lastSent(request.body)?.let { taken ->
                tookOffer[owner.account to request.home] = taken.seq.toULong()
                taking += Taken(taken, homes.firstOrNull { it.id == request.home }?.endpoints.orEmpty(), request.home, answer)
            }
            Asked(sent, answer)
        }
    }
    /** Stores what became of a change the homes were asked to take. One they refused stays noted, as they may have it, and so do those that wait. */
    private suspend fun settle(result: OfferResult, owner: ColophonEngine, waiting: List<RefusedChange> = listOf()) {
        val taken = taking
        taking = listOf()
        persist(result.stores, owner)
        val open = (result.dropped + waiting).map { it.digest }.toSet()
        forget(noted.filter { it.digest !in open })
        // The home has it from here on, whatever it says before the next sync. Only what it signed for is noted: the note
        // never goes back, and a home that only said so may not have it.
        for (took in taken) {
            val signed = owner.run { it.signedUpTo(took.home, took.answer) } ?: continue
            if (signed < took.head.seq.toULong()) continue
            try { historyMarks.raise(owner.account, took.head, took.endpoints) } catch (_: Exception) { /* the next sync notes it */ }
        }
        result.refused?.let { throw SessionError.ChangeRefused(it) }
    }
    private class Taken(val head: KnownHead, val endpoints: List<String>, val home: String, val answer: HttpAnswer)
    /** What homes took in the offer that goes on, with their answers. */
    private var taking: List<Taken> = listOf()
    /** Whether a request was sent to a home at all, and what it answered. */
    private data class Asked(val sent: Boolean, val answer: HttpAnswer?)
    /** Tests only: more to store before a home is asked to record a change. */
    @get:JvmSynthetic @set:JvmSynthetic internal var copiesForTests: List<Store> = listOf()
    private var noted: List<RefusedChange> = listOf()
    /**
     * Remembers these changes before a home is asked to take them: if this device stops before the answer is stored, or a home
     * that refused one has it after all, only this tells the person that it was made (`refusedStands`).
     */
    private fun note(changes: List<RefusedChange>) {
        noted = changes
        if (changes.isEmpty()) return
        loadJournal()
        journal.refused = (journal.refused + changes).takeLast(64)
        saveJournal()
    }
    /** These are stored, so the library itself tells of them. */
    private fun forget(changes: List<RefusedChange>) {
        if (changes.isEmpty()) return
        val gone = changes.map { it.digest }.toSet()
        noted = noted.filter { it.digest !in gone }
        journal.refused = journal.refused.filter { it.digest !in gone }
        saveJournal()
    }
    /** What this device does by itself that the homes refused on this head. They would refuse it again with every sync. */
    private suspend fun heldOff(engine: ColophonEngine): List<SessionJournal.HeldOff> {
        if (journal.heldOff.isEmpty()) return listOf()
        val head = engine.run { it.headDigest() }
        val now = nowMs
        return journal.heldOff.filter { it.head == head && it.until in now + 1..now + HomeLimits.HOLD_OFF_MS }
    }
    /** The code to tell the person. Another device's change that came first (`fork`) is settled by the next sync, unless it stays. */
    private suspend fun toldHeldOff(engine: ColophonEngine): String? = heldOffToTell(engine).firstOrNull()?.code
    private suspend fun heldOffToTell(engine: ColophonEngine): List<SessionJournal.HeldOff> {
        val settling = nowMs + HomeLimits.HOLD_OFF_MS - HomeLimits.FORK_SETTLES_MS
        return heldOff(engine).filter { it.code != "fork" || it.until <= settling }
    }
    private suspend fun holdOff(what: String, engine: ColophonEngine, refused: SessionError.ChangeRefused) {
        val head = engine.run { it.headDigest() }
        journal.heldOff = journal.heldOff.filter { it.head == head && it.what != what } + SessionJournal.HeldOff(what, head, nowMs + HomeLimits.HOLD_OFF_MS, refused.code)
        saveJournal()
    }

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
    internal fun <T : ColophonEngine?> tracked(owner: T): T { if (owner != null) synchronized(openOwners) { openOwners.add(owner) }; return owner }
    @JvmSynthetic internal suspend fun release(owner: ColophonEngine) { owner.lock(); synchronized(openOwners) { openOwners.remove(owner) } }
    suspend fun unlock(): SessionSnapshot = gated { locked = false; reconcile() }

    internal fun listed(entries: List<MediumEntry>) = entries.map { ListedPath(it.path, it.version) }

    internal suspend fun reconcile(): SessionSnapshot {
        loadJournal()
        if (journal.left) return snapshot(SessionPhase.NoLibrary)
        if (locked) return snapshot(SessionPhase.Locked)
        val entries = storage().listing()
        if (entries.none { it.path.startsWith("authority/") }) {
            // Stopped before the library itself was written: there is none, and the next create starts afresh.
            if (journal.account != null && !journal.setupPending) throw StorageException.Unavailable("Selected library is unavailable")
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
        if (journal.setupPending) {
            // This device's member is let in last, so once it is in only the mark is left.
            if (engine?.run { it.me() }?.kind != StandingKind.MEMBER) return snapshot(SessionPhase.Failed(SessionFailure.Other(
                "Setting up this library was interrupted. Retry to finish it.")))
            journal.setupPending = false; saveJournal()
        }
        return build()
    }

    /** Whether a library made here still needs its set-up finished ([create] goes on with it). */
    suspend fun setupPending(): Boolean = gated { loadJournal(); journal.setupPending }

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
    private suspend fun named(engine: ColophonEngine) = engine.run {
        it.setApp(configuration.appName, configuration.appVersion)
        // When the note of them can't be read or lacks one, the engine keeps here what anyone who is out left unsent.
        configuration.earlierMembers?.takeIf { configuration.knowsEarlierMembers }?.let { earlier -> it.keepUnsentOf(earlier) }
    }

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

    /** Notes how far the library's history goes at its homes, as they told the engine ([HistoryMarks]). Every sync does this. */
    suspend fun keepKnownHistory() = try {
        gated {
            val engine = engine ?: return@gated
            val account = accountId ?: return@gated
            val holds = engine.run { it.homesHold() }
            val known = holds.maxOfOrNull { it.seq.toLong() }?.takeIf { it > 0 } ?: return@gated
            val further = holds.filter { it.seq.toLong() == known }.map { it.home }
            val at = engine.run { it.homes() }.filter { it.id in further }.flatMap { it.endpoints }
            if (known to at == keptHistory) return@gated
            val (seq, digest) = engine.run { it.headSeq().toLong() to it.headDigest() }
            val head = if (known >= seq) KnownHead(seq, digest) else {
                KnownHead.of(storage().read("authority/%08d.json".format(java.util.Locale.ROOT, known))) ?: throw SessionError.NotReady()
            }
            historyMarks.raise(account, head, at)
            keptHistory = known to at
        }
    } catch (e: CancellationException) { throw e } catch (_: Exception) { /* the next sync notes it */ }
    private var keptHistory: Pair<Long, List<String>>? = null
    private val historyMarks get() = HistoryMarks(configuration.privateDirectory, configuration.deviceSecrets)

    suspend fun saveCheckpoint() = gated {
        val engine = engine ?: return@gated
        val account = accountId ?: return@gated
        if (lastPhase != SessionPhase.Ready && !lastPhase.isStopped) return@gated
        persistSaved(engine, account)
    }
    /** What the last stored saved state held: an unchanged library is not sealed and written again. */
    private var savedMark: Pair<ColophonEngine, String>? = null
    /** Seals and stores the engine's saved state (inside the gate). A stopped account's saved state carries the stop as a floor. */
    private suspend fun persistSaved(engine: ColophonEngine, account: String) {
        val previous = savedMark?.takeIf { it.first === engine }?.second
        val (state, mark) = engine.run { e ->
            e.verifyBatch(128u)
            val stats = e.stats()
            val revisions = e.revisions().map { "${it.namespace}=${it.revision}" }.sorted()
            val mark = "${e.headSeq()} ${e.headDigest()} ${stats.heldPaths} ${stats.unreadPaths} $revisions"
            (if (mark == previous) null else withEntropy(32) { e.save(it) }) to mark
        }
        if (state == null) return
        cache.save(account, state)
        savedMark = engine to mark
    }

    /** Saves with every fold sealed where it stands, so the next open shows its first rows from the saved folds. */
    suspend fun saveForNextOpen() = gated { storeWhole { e, seed -> e.saveForNextOpen(seed) } }
    private suspend fun storeWhole(save: (com.luff.colophon.AccountEngine, ByteArray) -> SavedState) {
        val engine = engine ?: return
        val account = accountId ?: return
        if (lastPhase != SessionPhase.Ready) return
        cache.save(account, engine.run { e -> withEntropy(32) { save(e, it) } })
        savedMark = null
    }

    /** Rewrites the saved state in one piece when the engine says its parts have grown too many. */
    suspend fun compactSaved() = gated { if (engine?.run { it.wantsCompaction() } == true) storeWhole { e, seed -> e.compact(seed) } }

    // Snapshot

    private fun snapshot(phase: SessionPhase, members: List<AccountMember> = listOf(), requests: List<AccessRequest> = listOf(),
                         notices: SessionNotices = SessionNotices.empty, revisions: Map<String, ULong> = mapOf(), homes: List<Home> = listOf(),
                         duties: HostDuties = HostDuties(), combinedInto: LibrarySuccessor? = null,
                         controllers: List<Controller> = listOf(), ownerSlots: List<Set<String>> = listOf(),
                         readers: List<LibraryReader> = listOf(), cannotFollowSinceMs: Long? = null): SessionSnapshot {
        // A namespace that holds nothing is as one that isn't there: the library declaring it (this device's own decisions,
        // while it opens) shows the person nothing new, so a write they began stays current.
        if (phase != lastPhase || revisions.filterValues { it != 0uL } != lastRevisions.filterValues { it != 0uL }) revision++
        lastPhase = phase; lastRevisions = revisions
        return SessionSnapshot(phase, revision, revisions, accountId, memberId, members, requests, notices, homes, duties, combinedInto,
            controllers, ownerSlots, lastHead, readers, cannotFollowSinceMs, memberServices)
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
            if (revisions.isNotEmpty()) revisions["colophon.authority"] = standingFence(standing.member)
        }
        return snapshot(SessionPhase.Stopped(stop.seq.toLong(), stop.layout?.toLong()), members, revisions = revisions, homes = homes)
    }

    private var memberServices: Map<String, List<ServiceTerms>> = mapOf()
    /** The history's head and the members [memberServices] was read for: what they may sign for changes with these only. */
    private var servicesReadFor: Pair<String, List<String>>? = null
    /** Each review reads the whole history of keys and access: only when something changed. */
    private suspend fun readServices(engine: ColophonEngine, members: List<AccountMember>) {
        val ids = members.filter { it.kind in setOf(AccountMemberKind.DEVICE, AccountMemberKind.APP, AccountMemberKind.AGENT) && it.revokedAt == null && !it.provisional }.map { it.id }
        val now = engine.run { it.headDigest() } to ids
        if (now == servicesReadFor) return
        memberServices = engine.run { e ->
            ids.mapNotNull { id -> try { LibraryRenewal.of(e, id)?.let { id to it.services.map { s -> ServiceTerms(s.audience, s.purposes ?: listOf("*")) } } } catch (_: AccountException) { null } }.toMap()
        }
        servicesReadFor = now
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
        readServices(engine, members)
        lastHead = engine.run { it.headSeq() }
        if (phase == SessionPhase.Ready) revisions["colophon.authority"] = standingFence(standing.member)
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

    /** The key owner steps are signed with, when it is not the one this session was opened with. */
    @Volatile private var replacementOwner: AsyncKeyProvider? = null
    @get:JvmSynthetic internal val ownerController: AsyncKeyProvider get() = replacementOwner ?: configuration.ownerController
    /** From now on [key], a current key of this library with its own way to open it, signs owner steps. */
    @JvmSynthetic internal suspend fun useLibraryOwner(key: AsyncKeyProvider) = gated { replacementOwner = key; choosesOwner = null }
    /** Asked before the next owner step, where it isn't known yet which key this device has: its answer signs from then on. */
    @Volatile private var choosesOwner: (suspend () -> AsyncKeyProvider)? = null
    @JvmSynthetic internal suspend fun chooseLibraryOwner(choose: suspend () -> AsyncKeyProvider) = gated { choosesOwner = choose }

    private suspend fun ownerId(): String? = keyIdOrNull(ownerController)
    /** The keys this session signs owner steps with, or was opened with: a waiting change either signed is this device's own. */
    private suspend fun ownerIds(): Set<String> = listOfNotNull(ownerId(), keyIdOrNull(configuration.ownerController)).toSet()
    private suspend fun keyIdOrNull(key: AsyncKeyProvider): String? =
        try { KeyCustody.keyId(key) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }

    /** The owner key this session signs with, for a screen that says what a change does to it. */
    @JvmSynthetic internal suspend fun signingKeyId(): String? = ownerId()

    private suspend fun localKeyIds(): List<String> {
        val ids = ArrayList<String>()
        memberId?.let { ids.add(it) }
        ids.addAll(ownerIds())
        configuration.recoveryKeys?.let { kit -> try { ids.add(KeyCustody.keyId(kit)) } catch (e: CancellationException) { throw e } catch (_: Exception) {} }
        return ids
    }

    private suspend fun currentNotices(): SessionNotices {
        val engine = engine ?: return SessionNotices.empty
        val raw = rawNotices() ?: return SessionNotices.empty
        // The member engine that reads the account is not a controller, so the engine reports nothing as vetoable to
        // it. The one-tap veto is the owner controller's: offered when the owner key is a controller with `control` or
        // `recover` and the deadline the engine computed has not passed.
        val controllers = engine.run { it.controllers() }
        val owner = ownerId()
        val ownerMayVeto = controllers.firstOrNull { it.id == owner }?.let { ControllerRole.CONTROL in it.roles || ControllerRole.RECOVER in it.roles } ?: false
        val now = nowMs
        val pending = raw.pending.map { p -> p.copy(vetoable = ownerMayVeto && p.fullSet != true && (p.vetoDeadlineMs?.let { now <= it } ?: false)) }
        val activations = raw.activations.filter { it.seq !in journal.seenActivations }
        return SessionNotices(Notices(pending, activations, raw.owed, raw.controllersWithoutSlot, raw.vaultRetiring, raw.noHome, raw.cameSecond, raw.heldBack), engine.run(::waitingChanges),
            engine.run { e -> journal.refused.mapNotNull(e::refusedStands) }, toldHeldOff(engine), changesMadeHere())
    }

    /** Whether, since the notices were last told of, a home showed its head in some pass and this device then held all that head covers. */
    private var aHomeWasRead = false
    /** A sync starts: what an earlier one read no longer counts. */
    fun startsReadingHomes() { aHomeWasRead = false }
    /** The notices to tell of after an exchange; null when no home was read since the last time. */
    suspend fun noticesReadFromHome(): SessionNotices? = gated {
        if (!aHomeWasRead || engine == null) return@gated null
        currentNotices().also { aHomeWasRead = false }
    }

    /** Apart from the journal, which another session over the same files may have written since this one read it. */
    private val madeHereFile = File(configuration.privateDirectory, "changes-made-here.json")
    /** The changes of law this app's own sessions signed that had to wait. One that no longer waits goes with the next one signed. */
    private fun changesMadeHere(): Set<String> = try {
        AtomicFile.read(madeHereFile, 1 shl 20)?.let { bytes -> (Json.parse(String(bytes)) as List<*>).map { it as String }.toSet() }.orEmpty()
    } catch (_: Exception) { setOf() }
    /**
     * Remembers the waiting change [sign] makes, so this app doesn't tell its person of their own act. Only the signature
     * comes in between, nothing from a home or another app. One that can't be noted is told of.
     */
    private suspend fun notingChangesMadeHere(owner: ColophonEngine, sign: suspend () -> Written): Written {
        val before = owner.run(::waitingChanges).map { it.id }.toSet()
        val written = sign()
        try {
            val now = owner.run(::waitingChanges).map { it.id }.toSet()
            val made = now - before
            // Calling changes off notes nothing: until that is saved, they still wait.
            if (made.isNotEmpty()) AtomicFile.write(madeHereFile, Json.write((changesMadeHere().intersect(now + before) + made).sorted()).toByteArray())
        } catch (e: CancellationException) { throw e } catch (_: Exception) {}
        return written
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
    private suspend fun rawActivations(): List<SeenActivation> = rawNotices()?.activations ?: listOf()
    private suspend fun rawNotices(): Notices? {
        val engine = engine ?: return null
        val keys = localKeyIds()
        val seq = journal.shownSeq; val shown = journal.shownTransitions
        return engine.run { it.answerCameSecond(shown); it.notices(seq, shown, keys) }
    }
    /** The person was told of these changes that came second, and lets who they would have ended stay. */
    suspend fun answerCameSecond(changes: List<String>): SessionSnapshot = gated {
        if (engine == null) return@gated snapshot(lastPhase)
        loadJournal()
        journal.shownTransitions = (journal.shownTransitions + changes).distinct()
        journal.refused = journal.refused.filter { it.digest !in changes }
        saveJournal()
        build()
    }

    /**
     * The person asks for what the homes refused (`notices.heldOff`) to be tried now: the next sync does it. What the
     * person isn't told of stays, such as a `fork` that the next sync settles. `null` where there is nothing to try.
     */
    suspend fun retryHeldOff(): SessionSnapshot? = gated {
        val engine = engine ?: return@gated null
        loadJournal()
        val told = heldOffToTell(engine).map { it.what }.toSet()
        if (told.isEmpty()) return@gated null
        journal.heldOff = journal.heldOff.filter { it.what !in told }
        saveJournal()
        build()
    }

    /** Writes again what this device wrote after a change that came second, and the library can't take. Whether anything was. */
    suspend fun writeAgain(): Pair<Boolean, SessionSnapshot> = gated {
        unlockIfPossible()
        val engine = engine; val custody = memberCustody
        if (engine == null || custody == null || locked) throw SessionError.NotReady()
        var made = false
        // Each round leaves fewer waiting. One that doesn't is the last.
        var before = ULong.MAX_VALUE
        while (true) {
            val told = engine.run { it.notices(0uL, emptyList(), emptyList()).cameSecond } ?: break
            if (told.again == 0uL || told.waiting >= before) break
            before = told.waiting
            engine.executeIfAny(custody, persistOn(null)) { e -> withEntropy(32) { e.beginWriteAgain(it) } } ?: break
            made = true
        }
        made to build()
    }

    /** What an earlier key of this app wrote and the library never took. */
    suspend fun unsentChanges(): UnsentChanges = noteUnsent {}

    /**
     * Notes what the person said of what they were shown, once the library can be read, and lists what is left. It stays on
     * this device, and nothing is sent. A throw noted nothing.
     */
    suspend fun noteUnsent(note: (KeptOutFile) -> Unit): UnsentChanges = gated {
        unlockIfPossible()
        val engine = engine?.takeIf { !locked } ?: throw SessionError.NotReady()
        val account = accountId ?: throw SessionError.NotReady()
        val of = ApartRecords(storage(), earlierMembers()).unsent(WrittenAgainFile(configuration.privateDirectory).read())
        if (of.earlier.isEmpty()) return@gated UnsentChanges()
        val all = UnsentChange.list(engine.run { it.unsentJson(of) })
        KeptOutFile(configuration.privateDirectory, account).also(note).sort(all)
    }

    private fun earlierMembers() = configuration.earlierMembers ?: throw SessionError.NotReady()

    /** What came of [writeUnsent]: whether anything was written, and why the rest was left, by ID. */
    class WroteUnsent(val made: Boolean, val refused: Map<String, UnsentChange.Refusal>, val snapshot: SessionSnapshot)

    /** Writes the [picked] ones again, each as the person was shown it. */
    suspend fun writeUnsent(picked: List<UnsentChange>): WroteUnsent = gated {
        unlockIfPossible()
        if (engine == null || locked) throw SessionError.NotReady()
        val again = WrittenAgainFile(configuration.privateDirectory)
        val apart = ApartRecords(storage(), earlierMembers())
        // The chunks of a file come to the library's own records before anything names them there, and the engine is told.
        val files = (picked.flatMap { it.chunks }.toSet() - storage().listing().map { it.path }.toSet()).sorted()
            .mapNotNull { path -> apart.chunk(path)?.let { Store(path, it) } }
        if (files.isNotEmpty()) { persist(files); refreshEngine(storage().listing()) }
        val engine = engine; val custody = memberCustody
        if (engine == null || custody == null) throw SessionError.NotReady()
        val picks = picked.map { UnsentPick(it.id, it.newer?.mark) }
        var made = false
        // Each round writes one of them.
        for (round in picks) {
            engine.executeIfAny(custody, persistOn(null)) { e ->
                withEntropy(32) { e.beginUnsent(apart.unsent(again.read()), picks, it) }
                    ?.also { action -> again.note(action.info()?.again ?: throw SessionError.NotReady()) }
            } ?: break
            made = true
        }
        val refused = UnsentChange.refusals(engine.run { it.unsentRefusedJson(apart.unsent(again.read()), picks) })
        WroteUnsent(made, refused, build())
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
     * The pairing ledger of this device for its library (§7.3): five failed sessions an hour and one ceremony at a time, enforced by the
     * core. Kept sealed under the device key in the private directory (`pairing-ledger-<library>.bin`), its generation
     * recorded beside it (`.generation`). Each library has its own, and it goes when the device leaves that library.
     * A missing, edited or older ledger opens as a spent budget, for one hour from the first look at it. It records sessions
     * only, never a request.
     *
     * Every change happens under [withLedger]: a lock on `pairing-ledger.lock` in the private directory, taken by every
     * process ([java.nio.channels.FileChannel.lock]) and every session in this process (a JVM-wide monitor per file, since
     * one JVM cannot hold two file locks on one file), so two instances never change the ledger at once. Under the lock the
     * ledger is reloaded whenever the stored generation is not the one this worker loaded or persisted, so a ceremony
     * another instance started is seen live (`pairing:busy`), and a change is sealed and written before the lock goes.
     */
    private var ledger: Triple<String, PairingFailureLimiter, ULong>? = null
    private fun ledgerFile(account: String, part: String) = PairingLedgerFiles.of(configuration.privateDirectory, account, part)
    private fun storedGeneration(account: String): ULong = AtomicFile.read(ledgerFile(account, "generation"), 64)?.toString(Charsets.UTF_8)?.trim()?.toULongOrNull() ?: 0uL
    private fun loadLedger(account: String): PairingFailureLimiter {
        val sealed = AtomicFile.read(ledgerFile(account, "bin"), 1 shl 20) ?: ByteArray(0)
        val opened = configuration.deviceSecrets.key(account).use { key -> key.lend { PairingFailureLimiter.open(sealed, it, account, storedGeneration(account), nowMs) } }
        ledger = Triple(account, opened, opened.generation())
        return opened
    }
    /** Persists the sealed ledger, then its generation (the lock is held). Throws when either cannot be written: a start is then never answered with a nonce (fail closed). */
    private fun keepLedger(account: String, limiter: PairingFailureLimiter) {
        val sealed = configuration.deviceSecrets.key(account).use { key -> key.lend { k -> withEntropy(32) { limiter.seal(k, account, it) } } }
        AtomicFile.write(ledgerFile(account, "bin"), sealed)
        val generation = limiter.generation()
        AtomicFile.write(ledgerFile(account, "generation"), generation.toString().toByteArray(Charsets.UTF_8))
        ledger = Triple(account, limiter, generation)
    }
    /** Runs [body] on the ledger under the cross-instance lock; a change it made is persisted before the lock is released, also when it throws. */
    private fun <T> withLedger(account: String, body: (PairingFailureLimiter) -> T): T = PairingLedgerFiles.locked(configuration.privateDirectory) {
        // The held ledger is current when the store still has the generation it was loaded or persisted at;
        // its own later changes (a confirmed pairing's release) are then kept. Otherwise another instance wrote.
        val held = ledger
        val before = storedGeneration(account)
        val limiter = if (held != null && held.first == account && held.third == before) held.second else loadLedger(account)
        // Compared with what is stored: a ledger that opened as spent is kept too, so its hour runs from now, not
        // from every later look.
        try {
            val out = body(limiter)
            if (limiter.generation() != before) keepLedger(account, limiter)
            out
        } catch (e: Exception) {
            if (runCatching { limiter.generation() }.getOrNull() != before) runCatching { keepLedger(account, limiter) }
            throw e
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
    /**
     * The person says both screens show the same: [approve] takes [pairing] now, and the ledger is kept at once, so an
     * approval that fails or never comes doesn't hold up the next request, also after the app closes.
     */
    suspend fun confirmPairing(pairing: AccountPairing) = gated {
        val account = accountId ?: throw SessionError.NotReady()
        withLedger(account) { pairing.confirm() }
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
        val request = accessRequest(accountRequestInfo(data)) // before the ceremony: one that can't be read holds up no other
        val at = nowMs
        val pairing = withLedger(account) { AccountPairing.scanRequest(account, data, it, at) }
        ScannedRequest(request, pairing)
    }
    /**
     * This device's own request, for its library's key here to sign: there is no second device to pair with, so what other
     * pairings failed doesn't count, and neither does a ledger whose key went when the app left the library.
     */
    suspend fun ownRequest(data: ByteArray): ScannedRequest = gated {
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val request = accessRequest(accountRequestInfo(data))
        if (memberId == null || request.id != memberId) throw SessionError.InvalidCommand()
        ScannedRequest(request, AccountPairing.scanRequest(account, data, PairingFailureLimiter.fresh(), nowMs))
    }
    /** The approving device got a request that someone else carried: a ceremony at its check, which the person compares. Nothing is stored about the request. */
    suspend fun relayedRequest(data: ByteArray): RelayedRequest = gated {
        if (engine == null) reconcile()
        val account = accountId ?: throw SessionError.NotReady()
        val request = accessRequest(accountRequestInfo(data)) // before the ceremony: one that can't be read holds up no other
        val at = nowMs
        val pairing = withLedger(account) { AccountPairing.relayedRequest(account, data, it, at) }
        RelayedRequest(request, pairing, pairing.digits())
    }

    // Owner operations

    /** Opens a controller engine for the owner, unlocks it by the owner's slot, runs `body`, locks it. */
    @JvmSynthetic internal suspend fun <T> withOwner(expected: ColophonEngine? = null, body: suspend (ColophonEngine, KeyCustody, String) -> T): T {
        val account = accountId ?: throw SessionError.NotReady()
        choosesOwner?.let { choose -> replacementOwner = choose(); choosesOwner = null }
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
            owner.record = { recordAtHome(owner, it) }
            if (owner.run { it.controllers() }.none { it.id == ownerId }) throw SessionError.OwnerRequired()
            if (expected != null && (locked || expected !== engine)) throw SessionError.StaleRevision()
            val answered = journal.shownTransitions
            owner.run { it.answerCameSecond(answered) }
            unlockOwner(owner, custody, ownerId)
            return body(owner, custody, ownerId)
        } finally {
            release(owner)
        }
    }
    private suspend fun ownerCustody(): KeyCustody =
        KeyCustody.of(listOfNotNull(SessionKeys(ownerController), configuration.recoveryKeys?.let { SessionKeys(it) }))

    /** Opens the controller's own slot with the owner's key (a PRF ceremony for a passkey, a silent ECDH for a device key). */
    private suspend fun unlockOwner(owner: ColophonEngine, custody: KeyCustody, ownerId: String) {
        val slots = owner.run { it.slots() }
        val slot = slots.firstOrNull { it.controllers.size == 1 && it.controllers[0].id == ownerId }
            ?: slots.firstOrNull { s -> s.controllers.any { it.id == ownerId } } ?: throw SessionError.OwnerRequired()
        val inputs = owner.run { it.beginUnlockSlot(slot.index) }
        owner.finishUnlockSlot(slot.index, custody.answerUnlock(inputs))
    }
    @JvmSynthetic internal suspend fun signers(owner: ColophonEngine, ownerId: String, need: SignerNeed): List<String> {
        val chosen = owner.run { it.suggestSigners(listOf(ownerId), need) }
        return chosen.ifEmpty { listOf(ownerId) }
    }

    /** Approves `request`, spending `pairing`: confirmed on this device for exactly the request's key (§9.1). Any other pairing is refused. Signing the approval spends it. */
    suspend fun approve(request: AccessRequest, pairing: AccountPairing, terms: String?, stopped: () -> Boolean = { false }): SessionSnapshot = gated {
        if (engine == null) reconcile()
        // The confirmed pairing gave its reservation back; keep the ledger whatever comes of the approval (a lost write
        // only leaves it counted).
        accountId?.let { keepLedgerChange(it) }
        // Every device asks for its own decisions' namespace; a library made before it existed doesn't declare it. Only
        // that one is dropped from the grant (it comes later with the catalog and a widen); any other undeclared
        // namespace is still refused by the core, by name.
        val declared = engine?.run { e -> DeviceRecordsTerms.declaredNames(e.namespacesJson()) }
        withOwner { owner, custody, ownerId ->
            val asked = terms ?: narrowed(request.termsJson)
            val t = if (declared == null) asked else DeviceRecordsTerms.droppingUndeclaredDeviceRecords(asked, declared)
            approveByLaw(owner, custody, ownerId, request.record, t, pairing, stopped)
        }
        reconcile()
    }
    /** What a key gives a change it agrees to, or proves it is held with: its signature over [statement], a passkey's as an assertion. */
    private suspend fun vote(custody: KeyCustody, signer: String, form: SignForm, statement: ByteArray, possession: Boolean = false): Signature =
        custody.sign(statement, signer, form, P256.base64url(java.security.MessageDigest.getInstance("SHA-256").digest(statement)), possession)
    /** Lets in the key that signed the request [raw], spending [pairing]. */
    @JvmSynthetic internal suspend fun approveByLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: String, raw: ByteArray, terms: String, pairing: AccountPairing, stopped: () -> Boolean = { false }) {
        val statement = owner.run { it.approveStatement(raw, terms, listOf(ownerId)) }
        val vote = vote(custody, ownerId, custody.provider(ownerId).form, statement)
        // The person may have said no while a key was asked.
        if (stopped()) throw ApprovalStopped()
        notingChangesMadeHere(owner) {
            owner.execute(custody, persistOn(owner)) { e -> withEntropy(32) { e.beginApprove(raw, terms, listOf(ownerId), listOf(vote), pairing, it) } }
        }
    }
    /**
     * One change of law (`lawStatement`'s JSON) by the owner key: it signs the statement, then the entry. [homes]: the
     * address each home it lets in was asked at, in the order of its acts.
     */
    @JvmSynthetic internal suspend fun byLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: String, change: String, then: (suspend (Written) -> Unit)?,
                              homes: List<String> = listOf()): Written {
        val statement = owner.run { it.lawStatement(change, listOf(), listOf(ownerId)) }
        val vote = vote(custody, ownerId, custody.provider(ownerId).form, statement)
        return notingChangesMadeHere(owner) {
            owner.execute(custody, then) { e -> withEntropy(32) {
                if (homes.isEmpty()) e.beginLaw(change, listOf(), listOf(ownerId), listOf(vote), it)
                else e.beginLawWithHomes(change, homes, listOf(), listOf(ownerId), listOf(vote), it)
            } }
        }
    }
    /** Named acts (their `{act, args}`) that stand or fall together, persisted with what they leave owed. */
    @JvmSynthetic internal suspend fun doActs(owner: ColophonEngine, custody: KeyCustody, ownerId: String, acts: List<Map<String, Any?>>,
                               homes: List<String> = listOf()) =
        store(settled(owner, custody, ownerId) { byLaw(owner, custody, ownerId, Json.write(mapOf("operation" to "do", "acts" to acts)), null, homes) }, owner)
    /**
     * Makes one [change] on the unlocked owner engine and returns its stores with what it leaves owed, to be written
     * together: a new vault for every surviving slot where it removed a key, new epochs, and the keys of whoever may now
     * read. A key that can't be asked here, or a prompt that is dismissed, refuses all of it.
     */
    private suspend fun settled(owner: ColophonEngine, custody: KeyCustody, ownerId: String, change: suspend () -> Written): List<Store> {
        suspend fun retiring() = owner.run { it.notices(0uL, emptyList(), emptyList()).vaultRetiring }
        // What a member is owed that this device can't give.
        suspend fun beyond() = owner.run { it.owedShares() }.filter { !it.provisional && !it.held }.map { Triple(it.member, it.namespace, it.epoch) }.toSet()
        val retired = retiring()
        val beyondBefore = beyond()
        val keysBefore = owner.run { it.controllers() }.map { it.id }.toSet()
        val stores = change().stores.toMutableList()
        if (retiring()) {
            val slots = owner.run { it.slots() }
            if (slots.isNotEmpty() && slotPasskeys(owner).all(custody::holds)) {
                // The default plans omit PRF slots. Preserve combined slots as one plan each.
                val plans = slots.map { slot -> SlotPlan(slot.controllers.map { it.id }, slot.label) }
                stores += owner.execute(custody) { e -> withEntropy(64) { e.beginRotateVault(ownerId, true, plans, it) } }.stores
            } else if (!retired) throw SessionError.InvalidCommand("Use a device that can confirm the library’s other passkeys to remove this key.")
        }
        // A device key that may now change the library opens it alone from the start. A passkey needs its person for that,
        // and a key that only lets others in opens nothing.
        for (key in owner.run { it.controllers() }) {
            if (key.id in keysBefore || key.hasSlot || key.form != SignForm.RAW || ControllerRole.CONTROL !in key.roles || retiring()) continue
            val signer = slotSigner(key.id, owner, custody, ownerId) ?: continue
            stores += owner.execute(custody) { e -> withEntropy(32) { e.beginAddSlot(signer, SlotPlan(listOf(key.id), key.label), it) } }.stores
        }
        // What the library refuses for now, the first clean sync that can makes ([keepUp]): the change is kept.
        upkeep(owner, custody, ownerId) { stores += it.stores }
        // Only a key that can also hand out what a change gives makes it.
        if (!beyondBefore.containsAll(beyond()))
            throw SessionError.InvalidCommand("This device can’t open everything the change gives. Finish it on a device that can.")
        return stores
    }
    /**
     * The epochs and shares the library owes: a new epoch where someone who may no longer read holds the latest, and the
     * epochs a reader has not been given. Ends early where the library refuses one for now, as past the day's limit.
     */
    private suspend fun upkeep(owner: ColophonEngine, custody: KeyCustody, ownerId: String, then: suspend (Written) -> Unit) {
        try {
            while (true) owner.executeIfAny(custody, then) { e -> withEntropy(32) { e.beginUpkeep(listOf(ownerId), it) } } ?: break
        } catch (_: AccountException.Refused) {
        } catch (_: AccountException.Malformed) {
        }
    }
    /**
     * After a clean sync: makes the epochs and shares the library still owes, where this device's owner key asks nobody and
     * it is its turn (`upkeepFallsTo`), so two never record the same thing at once. Whether anything
     * was made, which the next exchange publishes. One that would leave someone behind, or that a home can't read, waits.
     */
    suspend fun keepUp(): Boolean = byItself { gated {
        val engine = engine
        if (engine == null || locked) return@gated false
        val ownerId = silentOwner(engine) ?: return@gated false
        // The device's own engine says whether anything is due, so the owner's is opened only then.
        val due = try { engine.mayMakeByItself { e -> withEntropy(32) { e.beginUpkeep(listOf(ownerId), it) } } }
        catch (_: AccountException.Refused) { false } catch (_: AccountException.Malformed) { false }
        if (!due || !engine.run { it.upkeepFallsTo(ownerId) } || heldOff(engine).any { it.what == "upkeep" }) return@gated false
        var made = false
        try { withOwner { owner, custody, id -> upkeep(owner, custody, id) { keep(it.stores, owner, automatic = true); made = true } } }
        catch (refused: SessionError.ChangeRefused) { holdOff("upkeep", engine, refused) }
        catch (_: SessionError.LeavesBehind) {} catch (_: SessionError.HomeNeedsUpdate) {}
        made
    } }
    /** What this device writes without being asked: what a person agreed to for the change around it doesn't count here. */
    private suspend fun <T> byItself(body: suspend () -> T): T = withContext(LeavingBehindChosen(emptySet())) { body() }
    /** This device's owner key, if it opens the library alone and asks nobody. */
    private suspend fun silentOwner(engine: ColophonEngine): String? {
        val ownerId = ownerId() ?: return null
        if (engine.run { it.controllers() }.firstOrNull { it.id == ownerId }?.form != SignForm.RAW) return null
        return ownerId.takeIf { engine.run { it.slots() }.any { s -> s.controllers.map { it.id } == listOf(ownerId) } }
    }
    /** Who signs a slot of [key]'s own: this owner key, unless that asks a person or is not enough and [key] is here itself. */
    private suspend fun slotSigner(key: String, owner: ColophonEngine, custody: KeyCustody, ownerId: String): String? {
        val single = owner.run { it.policy() }.addThreshold == 1uL
        if (custody.holds(key) && (!single || custody.provider(ownerId).form != SignForm.RAW)) return key
        return if (single) ownerId else null
    }
    /** The waiting change [by] signed that lets [member] in by a request that says the same as [request] and does nothing else, as this device holds it: also before it is let in. */
    suspend fun waitingAdmission(member: String, by: String, request: ByteArray): WaitingChange? = gated {
        reconcile()
        engine?.run(::waitingChanges).orEmpty().filter { it.by == by && it.ownRequest(member, request) != null }.minByOrNull { it.dueMs }
    }
    /** Whether any change that waits, whoever signed it, lets [member] in. */
    suspend fun isAdmissionWaiting(member: String): Boolean = gated {
        reconcile()
        engine?.run(::waitingChanges).orEmpty().any { change -> change.admits.any { it.id == member } }
    }
    /** Whether the library let this device in and nobody handed it its keys yet. */
    suspend fun isOwedKeys(): Boolean = gated {
        reconcile()
        val me = KeyCustody.keyId(configuration.keys)
        engine?.run { it.owedShares() }.orEmpty().any { it.member == me && !it.provisional }
    }
    @JvmSynthetic internal fun waitingChanges(engine: com.luff.colophon.AccountEngine): List<WaitingChange> = WaitingChange.list(engine.lawWaitingJson())
    /**
     * The next change this device's owner key signed whose delay has passed. One device does it, so two never race to
     * record the same change. One that would ask a person for a passkey, or leave someone behind, waits for [enactChange];
     * one that a home can't read waits for that home's update.
     */
    private suspend fun nextOwnDue(tried: Set<String>): String? {
        val engine = engine ?: return null
        val ownerId = silentOwner(engine) ?: return null
        val due = due(engine, ownerId) { false }.filter { it.id !in tried }.ifEmpty { return null }
        val held = heldNow(engine)
        val off = heldOff(engine).map { it.what }
        return due.firstOrNull { change ->
            change.id !in off && notHere[change.id] != held &&
                // What can't be started on this engine is judged with the owner's, in [enactChange].
                try { engine.mayMakeByItself { it.beginLawEnact(change.id, ByteArray(0)) } } catch (_: AccountException) { true }
        }?.id
    }
    /**
     * What a refusal to put a change in force was judged by: the library's head, how much this device holds, and which
     * changes take something from someone, which can end by the clock alone.
     */
    private suspend fun heldNow(engine: ColophonEngine): String {
        val taking = engine.run(::waitingChanges).filter { it.endsWriting }.joinToString(",") { it.id }
        return "${engine.run { it.headDigest() }} ${storage().listing().size} $taking"
    }
    /** The due changes this key could not put in force, and [heldNow] when it tried. */
    private val notHere = HashMap<String, String>()
    @JvmSynthetic internal suspend fun enact(id: String, owner: ColophonEngine, custody: KeyCustody, ownerId: String, asSigned: Boolean = false, automatic: Boolean = false, check: () -> Unit = {}) {
        val stores = settled(owner, custody, ownerId) {
            owner.execute(custody) { if (asSigned) refusable { it.beginLawEnactAsSigned(id, ByteArray(0)) } else beginEnact(it, id) }
        }
        check()
        store(stores, owner, automatic)
    }
    /** Starts putting [id] in force. A refusal that taking it as signed would not meet is about what it would take back. */
    private fun beginEnact(engine: AccountEngine, id: String): AccountAction = try {
        engine.beginLawEnact(id, ByteArray(0))
    } catch (refused: AccountException.Malformed) {
        refusable { engine.beginLawEnactAsSigned(id, ByteArray(0)) }.close()
        throw SessionError.WouldTakeBack(refused)
    }
    /**
     * Asks the core for something it refuses while nothing is signed yet: `Malformed` is then what the caller asked for, not
     * a fault of the library, so the session stays as it was.
     */
    private fun <T> refusable(ask: () -> T): T =
        try { ask() } catch (refused: AccountException.Malformed) { throw SessionError.InvalidCommand(refused.detail, refused) }
    /** The changes [ownerId] signed whose delay is over, that ask for no passkey but those [holds] names. */
    private suspend fun due(engine: ColophonEngine, ownerId: String, holds: (String) -> Boolean): List<WaitingChange> =
        engine.run(::waitingChanges).filter { change ->
            change.recorded && change.dueMs <= nowMs && change.by == ownerId && ownerId !in change.dropsKeys &&
                (change.dropsKeys.isEmpty() || slotPasskeys(engine, change.dropsKeys).all(holds))
        }
    /** The passkeys a new vault would ask for, once the keys [without] are gone: a slot they are part of goes too. */
    private suspend fun slotPasskeys(engine: ColophonEngine, without: List<String> = listOf()): List<String> {
        val passkeys = engine.run { it.controllers() }.filter { it.form == SignForm.WEBAUTHN }.map { it.id }.toSet()
        return engine.run { it.slots() }.map { s -> s.controllers.map { it.id } }.filter { ids -> ids.none { it in without } }
            .flatten().filter { it in passkeys }
    }
    /** Writes what one owner operation made, all or none. A caller cancelled before this leaves nothing. */
    @JvmSynthetic internal suspend fun store(stores: List<Store>, owner: ColophonEngine, automatic: Boolean = false) {
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) { keep(stores, owner, automatic) }
    }
    /**
     * Puts a waiting change of law in force once its delay has passed (`notices.waiting`), with what it leaves owed.
     * [keeping] are the library's other passkeys and security keys, asked for to rebuild their slots when it removes a key.
     * It takes in what every home holds first, whatever the change looks like from here: it may take back what someone let in
     * meanwhile, or whose access changes by itself, wrote. Then it is refused. [asSigned] leaves that out instead, and is
     * the way when a home is gone for good.
     */
    suspend fun enactChange(id: String, keeping: List<AsyncKeyProvider> = listOf(), asSigned: Boolean = false, automatic: Boolean = false): SessionSnapshot = onLane {
        val review = gated {
            reconcile()
            val device = engine ?: throw SessionError.NotReady()
            Closing(device, device.run { it.headDigest() }, if (asSigned) null else device.run { it.exchangeHomes() })
        }
        withFinalSync(review, KeyCustody.of(keeping)) { owner, custody, ownerId, check -> enact(id, owner, custody, ownerId, asSigned, automatic, check) }
    }
    /** Calls off every waiting change of law, signed by the owner key. */
    suspend fun cancelChanges(only: List<String>? = null): SessionSnapshot = gated {
        if (engine == null) reconcile()
        withOwner { owner, custody, ownerId ->
            val now = owner.run(::waitingChanges).map { it.id }
            if (only != null && (now.isEmpty() || !only.containsAll(now))) throw SessionError.WaitingChanged()
            byLaw(owner, custody, ownerId, "{\"operation\":\"cancel\"}", persistOn(owner))
        }
        reconcile()
    }
    internal fun actJson(act: String, argsJson: String, change: Boolean): String =
        "{${if (change) "\"operation\":\"do\"," else ""}\"act\":${Json.quote(act)},\"args\":$argsJson}"
    /** What one named act of the library's law would change, as the core words it (`{changes, adoptionNeeds, warnings, text}`). */
    suspend fun previewAct(act: String, argsJson: String): String =
        onLane { (engine ?: throw SessionError.NotReady()).run { e -> refusable { e.lawPreviewJson(actJson(act, argsJson, false)) } } }

    /** What a module's document brings; the modules installed; what a change to one would do ([Modules]). */
    suspend fun moduleRead(args: String): String = onLane { (engine ?: throw SessionError.NotReady()).run { it.moduleReadJson(args) } }
    suspend fun moduleList(): String = onLane { (engine ?: throw SessionError.NotReady()).run { it.moduleListJson() } }
    suspend fun modulePreview(act: String, argsJson: String): String =
        onLane { (engine ?: throw SessionError.NotReady()).run { it.modulePreviewJson(actJson(act, argsJson, false)) } }
    suspend fun moduleTranslations(act: String, argsJson: String): List<DomainCommand> = onLane {
        val rows = Json.parse((engine ?: throw SessionError.NotReady()).run { it.moduleTranslationsJson(actJson(act, argsJson, false)) }) as? List<*>
        rows.orEmpty().map { DomainCommand(LibraryCatalog.translations.namespace, "translation", Json.write(it)) }
    }
    /** Whether this session asks for [namespace] at all, and whether this device may write it now. */
    suspend fun asksFor(namespace: String): Boolean = onLane { namespace in configuration.namespaces && AccessKind.WRITE in configuration.access }
    suspend fun writes(namespace: String): Boolean = onLane { (engine ?: throw SessionError.NotReady()).run { it.writeDenial(namespace) } == null }
    /** Marks this device as the owner's before a change that ends in writing [namespace], or refuses while that would have to wait. */
    suspend fun beOwners(namespace: String): SessionSnapshot = gated {
        if (reconcile().phase != SessionPhase.Ready) throw SessionError.NotReady()
        markOwnersDevice(engine ?: throw SessionError.NotReady(), namespace)
        build()
    }
    /** Adds the kinds of record a module brings and the library lacks. */
    suspend fun addModuleKinds(args: String): SessionSnapshot = gated {
        if (engine == null) reconcile()
        withOwner { owner, custody, ownerId ->
            val signers = signers(owner, ownerId, SignerNeed.CONTROL)
            while (true) persistOn(owner)(owner.executeIfAny(custody) { e -> withEntropy(32) { e.beginModuleKinds(args, signers, it) } } ?: break)
        }
        reconcile()
    }

    private data class ActPlan(val head: String, val held: Boolean, val endsMembership: Boolean, val homes: List<Home>?)

    private suspend fun actPlan(source: ColophonEngine, draft: String, approved: List<Any?>): ActPlan = source.run { e ->
        val plan = Json.obj(refusable { e.lawPreviewJson(draft) }) ?: throw SessionError.InvalidCommand()
        val losses = plan["endsWriting"] as? List<*> ?: throw SessionError.InvalidCommand()
        if (losses.isNotEmpty() && approved.isEmpty()) throw SessionError.InvalidCommand("Confirm a final sync before reducing write access.")
        if (losses != approved) throw SessionError.StaleRevision()
        val held = plan["held"] as? Boolean ?: throw SessionError.InvalidCommand()
        val closing = plan["endsMembership"] as? Boolean ?: throw SessionError.InvalidCommand()
        if (closing || losses.isNotEmpty()) {
            val status = e.status()
            if (status.kind != StatusKind.OK || status.rollback || status.stopped != null) throw SessionError.StaleRevision()
        }
        val homes = if (closing || losses.isNotEmpty()) e.exchangeHomes() else null
        if (losses.isNotEmpty() && homes?.size != 1) throw SessionError.InvalidCommand("Reducing write access requires one home.")
        ActPlan(e.headDigest(), held, closing, homes)
    }

    /** What [member] has, for the person to read before it is given more, or given again; null when a date alone wouldn't restore it. */
    suspend fun renewalReview(member: String): LibraryRenewal? = gated {
        reconcile()
        (engine ?: throw SessionError.NotReady()).run { LibraryRenewal.of(it, member) }
    }

    /** [judge] is asked about the library as the signing key sees it, right before it signs. [approved]: the rows of the preview's `endsWriting` a person agreed to, with a last sync first. The member may see only part of the library. Collect the departing member's writes as the owner. */
    @JvmSynthetic
    suspend fun performAct(act: String, argsJson: String, requireRemoval: Boolean = false, keeping: List<AsyncKeyProvider> = listOf(),
                           approved: List<Any?> = listOf(), judge: (AccountEngine) -> Unit = {}): SessionSnapshot = onLane {
        val draft = actJson(act, argsJson, false)
        val (device, plan) = gated {
            // A sibling may have written new authority to the shared folder.
            reconcile()
            val device = engine ?: throw SessionError.NotReady()
            device to actPlan(device, draft, approved)
        }
        val change = actJson(act, argsJson, true).let { if (approved.isEmpty()) it else "${it.dropLast(1)},\"approvedFinalSync\":${Json.write(approved)}}" }
        if (requireRemoval && (plan.held || !plan.endsMembership))
            throw SessionError.InvalidCommand("The library did not allow immediate member removal.")
        withFinalSync(Closing(device, plan.head, plan.homes), KeyCustody.of(keeping), change) { owner, custody, ownerId, check ->
            val current = actPlan(owner, draft, approved)
            if (current.head != plan.head || current.held != plan.held || current.endsMembership != plan.endsMembership ||
                current.homes != plan.homes) throw SessionError.StaleRevision()
            check()
            owner.run(judge)
            val held = current.held
            val removing = !held && (act == "device.remove" || act == "key.remove")
            suspend fun retiring() = owner.run { it.notices(0uL, emptyList(), emptyList()).vaultRetiring }
            if (removing && retiring()) throw SessionError.InvalidCommand()
            // Stage on the temporary owner so a cancelled prompt leaves the original library intact.
            val stores = if (held) byLaw(owner, custody, ownerId, change, null).stores
                else settled(owner, custody, ownerId) { byLaw(owner, custody, ownerId, change, null) }
            check()
            store(stores, owner)
        }
    }

    /** The library one owner operation was prepared by: [device] at [head]. [homes]: it can end someone's writing, and these keep the library. */
    private class Closing(val device: ColophonEngine, val head: String, val homes: List<Home>?)

    /**
     * One owner operation, then a fresh snapshot. Where it can end someone's writing the owner key takes in what every home
     * holds first, and gives every home the last live positions [change] keeps: this device alone may not send another's.
     */
    private suspend fun withFinalSync(review: Closing, keeping: KeyCustody, change: String? = null,
                                      body: suspend (ColophonEngine, KeyCustody, String, () -> Unit) -> Unit): SessionSnapshot {
        if (review.homes.orEmpty().any { it.status != HomeStatus.HOME || transportFor(it)?.isAllowed != true || pending(it.id) != null })
            throw SessionError.NotReady("Sync with every home first.")
        return withOwner(review.device) { owner, ownerCustody, ownerId ->
            val custody = KeyCustody(keeping.providers + ownerCustody.providers)
            if (owner.run { it.headDigest() } != review.head) throw SessionError.StaleRevision()
            val inputs = review.homes?.let { settleRemoval(ClosingOwner(owner, custody, ownerId, review.device), it, change) }
            gated {
                val check = {
                    if (locked || engine !== review.device || (inputs != null && signingInputs(storage().listing()) != inputs))
                        throw SessionError.StaleRevision()
                }
                if (owner.run { it.headDigest() } != review.head || review.device.run { it.headDigest() } != review.head) throw SessionError.StaleRevision()
                check()
                body(owner, custody, ownerId, check)
                reconcile()
            }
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
            engine.run(::waitingChanges).firstOrNull { id in it.dropsKeys }
        }
        if (removing != null) {
            // Once its wait is over this finishes it, with the passkeys whose lock is made again. One that does more is
            // finished by name, with [enactChange].
            return if (removing.removesKeyOnly && removing.recorded && removing.dueMs <= nowMs) enactChange(removing.id, keeping) else gated { reconcile() }
        }
        return performAct("key.remove", Json.write(mapOf("key" to id)), keeping = keeping)
    }
    /**
     * Gives a member already in a new end for its access (`member.access`), signed by the owner key: an access that ended
     * starts again, only as [reviewed] shows it and it still is. [extendingActive]: only while it hasn't ended.
     */
    suspend fun renew(member: String, expiresMs: Long, reviewed: LibraryRenewal? = null, extendingActive: Boolean = false): SessionSnapshot {
        val checkedAt = nowMs
        return performAct("member.access", Json.write(mapOf("member" to member, "expires" to accountFormatDate(expiresMs)))) { engine ->
            val had = engine.members().firstOrNull { it.id == member && it.revokedAt == null && !it.provisional }?.expiresMs
            if (had == null || had >= expiresMs || expiresMs <= checkedAt) throw SessionError.StaleRevision()
            if (reviewed == null) { if (had < checkedAt) throw SessionError.StaleRevision(); return@performAct }
            val limit = reviewed.latestEndMs
            if (limit != null && limit <= had) throw SessionError.InvalidCommand("The library’s own limit ends this access. Change that limit to give it more time.")
            if ((had >= checkedAt) != extendingActive || limit != null && expiresMs > limit) throw SessionError.StaleRevision()
            stillAs(reviewed, engine)
        }
    }
    /** Gives a member more ([args] of `member.access`), where it still has what [reviewed] shows. */
    suspend fun editAccess(args: String, reviewed: LibraryRenewal?): SessionSnapshot =
        performAct("member.access", args) { engine -> reviewed?.let { stillAs(it, engine) } }
    private fun stillAs(reviewed: LibraryRenewal, engine: AccountEngine) {
        if (LibraryRenewal.of(engine, reviewed.member) != reviewed) throw SessionError.StaleRevision()
    }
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
        if (!owns && (ControllerRole.APPROVE !in spec.roles || ControllerRole.RECOVER in spec.roles)) throw SessionError.InvalidCommand(
            "A key that only recovers a library can't be added to one that exists. Choose the recovery key when you make the library.")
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
            owner.record = { recordAtHome(owner, it) }
            owner.run { it.acceptSeedTransfer(key, pairing, sealed) }
            owner.run { it.load() }
            // The device that let this key in has usually given it its slot already.
            if (owner.run { it.slots() }.none { s -> s.controllers.map { it.id } == listOf(ownerId) })
                owner.execute(custody, persistOn(owner)) { e -> withEntropy(32) { e.beginAddSlot(ownerId, SlotPlan(listOf(ownerId), label), it) } }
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
    /** Tests only: changes signed before libraries had a law, beside the library's own. No version writes one any more. */
    @Volatile internal var earlierChangesForTests: List<Pending> = listOf()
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
    suspend fun appointHomes(homes: List<HomeConfiguration>, adding: Pair<ControllerSpec, AsyncKeyProvider>?): Pair<HomesAppointment, SessionSnapshot> = onLane {
        if (!homes.all { it.isAllowed }) throw SessionError.InsecureHome()
        val addedId = adding?.let { accountKeyId(it.first.key.signing) }
        // What this owner signed for these homes and this key takes effect once due. One that can't yet stays waiting, and
        // is answered so.
        for (id in gated { reconcile(); dueToAppoint(homes, adding, addedId) }) {
            try { enactChange(id, listOfNotNull(adding?.second)) } catch (_: SessionError.NotReady) {
            } catch (_: HomeTransportException.Offline) {
            } catch (_: SessionError.StaleRevision) {
            } catch (_: SessionError.InvalidCommand) {
            } catch (_: AccountException) {}
        }
        gated {
            // Its refusals again: the library may have moved on.
            reconcile()
            dueToAppoint(homes, adding, addedId)
            checkNewHomes(homes)
            appoint(homes, adding, addedId)
        }
    }
    /** What a home, or an app about to be let in, has to read to follow this library; zero when any version does. */
    suspend fun libraryNeeds(): UInt = onLane { requireEngine().run { it.libraryNeeds() } }
    /** Refuses, before anything is asked of them or signed, those of [homes] not in the library yet that can't read it. */
    suspend fun checkNewHomes(homes: List<HomeConfiguration>) {
        val need = libraryNeeds()
        val current = requireEngine().run { it.homes() }
        for (home in homes) if (current.none { it.status == HomeStatus.HOME && covers(it.endpoints, home) }) HomeReads.check(home, need)
    }
    private fun covers(endpoints: List<String>, configured: HomeConfiguration) = endpoints.any { LibraryAddress.samePlace(it, configured.endpoint) }
    /** The due changes that let in these homes or this key. A key already here, or waiting, with another label or standing is refused. */
    private suspend fun dueToAppoint(homes: List<HomeConfiguration>, adding: Pair<ControllerSpec, AsyncKeyProvider>?, addedId: String?): List<String> {
        val engine = engine ?: throw SessionError.NotReady()
        val ownerId = ownerId() ?: return listOf()
        fun same(change: WaitingChange): Boolean {
            val key = change.addsKeys.firstOrNull { it.id == addedId } ?: return true
            return key.label == adding!!.first.label && (key.id in change.addsOwners) == (ControllerRole.CONTROL in adding.first.roles)
        }
        val mine = ownerIds()
        if (!engine.run(::waitingChanges).filter { it.by in mine }.all(::same)) throw SessionError.InvalidCommand()
        if (adding != null) engine.run { it.controllers() }.firstOrNull { it.id == addedId }?.let { held ->
            if (held.label != adding.first.label ||
                (ControllerRole.CONTROL in held.roles) != (ControllerRole.CONTROL in adding.first.roles)) throw SessionError.InvalidCommand()
        }
        return mine.flatMap { signer -> due(engine, signer) { it == addedId || it == ownerId } }
            .filter { change -> change.addsKeys.any { it.id == addedId } || homes.any { covers(change.homeEndpoints, it) } }.map { it.id }
    }
    private suspend fun appoint(homes: List<HomeConfiguration>, adding: Pair<ControllerSpec, AsyncKeyProvider>?, addedId: String?): Pair<HomesAppointment, SessionSnapshot> {
        val account = accountId ?: throw SessionError.NotReady()
        fun isCurrent(configured: HomeConfiguration, current: List<Home>) = current.any { it.status == HomeStatus.HOME && covers(it.endpoints, configured) }
        val outcome = withOwner<HomesAppointment> { owner, ownerCustody, ownerId ->
            val custody = if (adding != null && addedId != null) ownerCustody.merging(addedId, SessionKeys(adding.second)) else ownerCustody
            val signers = ownerIds()
            val mine = owner.run(::waitingChanges).filter { it.by in signers }
            val inFlight = ArrayList<String>()
            // 1. Each home neither current nor pending: its request for this account, checked, and the terms it asks.
            val current = owner.run { it.homes() }
            val acts = ArrayList<Map<String, Any?>>()
            val asked = ArrayList<String>()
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
                asked.add(home.endpoint)
            }
            // The key: in the library or waiting, or else added here.
            var add: ControllerSpec? = null
            if (adding != null && addedId != null) {
                val held = owner.run { it.controllers() }.firstOrNull { it.id == addedId }
                val waiting = mine.firstOrNull { change -> change.addsKeys.any { it.id == addedId } }
                when {
                    held != null -> {}
                    waiting != null -> inFlight.add(waiting.id)
                    // An earlier version signed it: it takes effect by itself, and isn't signed twice.
                    else -> (owner.run { it.pending() } + earlierChangesForTests).firstOrNull { addedId in it.adds && it.stillWaits(nowMs) }
                        ?.let { inFlight.add(it.digest) } ?: run { add = adding.first }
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
                    doActs(owner, appointmentCustody, ownerId, acts, asked)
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
        for (home in homes) if (homeConfigurations.none { LibraryAddress.samePlace(it.endpoint, home.endpoint) }) appointedHomes.add(home)
        return outcome to reconcile()
    }
    private fun homeAct(request: ByteArray, termsJson: String): Map<String, Any?> = mapOf("act" to "home.add",
        "args" to mapOf("request" to Base64.getEncoder().encodeToString(request), "terms" to homeTerms(termsJson)))

    // Create

    suspend fun create(expires: LibraryExpirySpec? = null): SessionSnapshot = gated {
        loadJournal()
        val made = storage().listing().any { it.path.startsWith("authority/") }
        if (made && journal.setupPending) {
            accountId = journal.account
            withOwner { owner, custody, ownerId -> setUpFirstDevice(owner, accountId!!, ownerId, custody, expires) }
            return@gated reconcile()
        }
        if (engine != null || made || (journal.account != null && !journal.setupPending)) throw SessionError.DestinationChanged()
        if (configuration.homes.isEmpty() && !configuration.createWithoutHome) throw SessionError.NoHome()
        if (!configuration.homes.all { it.isAllowed }) throw SessionError.InsecureHome()
        val need = accountNewLibraryReads()
        for (home in configuration.homes) if (home.request != null)
            HomeReads.check(home, need, expires?.libraryEndpoint(HomeReads.NO_LIBRARY) ?: home.endpoint)
        journal.left = false
        var custody = ownerCustody()
        val ownerKey = configuration.ownerController.keyDescriptor()
        val ownerId = accountKeyId(ownerKey.signing)
        // This device's own key names it as its holder, so it goes with the device. A passkey is no one
        // device's, and an app let in by itself is no device.
        val isPasskey = ownerKey.form == SignForm.WEBAUTHN
        val controllers = mutableListOf(ControllerSpec(ownerKey, "Owner", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL, ControllerRole.RECOVER),
            isPasskey, if (isPasskey || configuration.memberKind != AccountMemberKind.DEVICE) null else KeyCustody.keyId(memberKeys), listOf()))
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
        // The shared catalog is never declared bare at genesis: [ensureCatalog] declares it with its kind documents.
        val params = CreateParams(configuration.memberLabel, LibraryCatalog.without(configuration.libraryNamespaces).sorted(), controllers, slots, null, null,
            Json.write(policy), listOf(ownerId), listOf(ownerId), expires)
        val (creation, created) = AccountCreator.create(params, AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId), custody, nowMs)
        creation.use {
            // Marked before the library is written, so a set-up that stops anywhere after this is found and finished.
            journal.account = created.account; accountId = created.account
            journal.madeHere = true; journal.setupPending = true
            saveJournal()
            storage().write(created.stores.map { MediumWrite(it.path, it.bytes) })
            // The creation's own engine: unlocked as the creation left it, so the owner is asked once at first run.
            val owner = tracked(configuration.deviceSecrets.key(created.account).use { key ->
                ColophonEngine.openCreated(creation, label = "colophon-owner", source = MediumSource(storage()), listing = listed(storage().listing()),
                    account = created.account, identity = AccountIdentity(AccountIdentityKind.CONTROLLER, ownerId),
                    namespaces = configuration.libraryNamespaces, deviceKey = key, nowMs = nowMs)
            })
            named(owner)
            try { setUpFirstDevice(owner, created.account, ownerId, custody, expires) } finally { release(owner) }
        }
        reconcile()
    }

    /**
     * Lets in the homes by one change of law, then approves this device's member, on the unlocked [owner] engine. What an
     * earlier try already did is left as it is.
     */
    private suspend fun setUpFirstDevice(owner: ColophonEngine, account: String, ownerId: String, custody: KeyCustody,
                                         expires: LibraryExpirySpec?) {
        val appoint = ArrayList<Map<String, Any?>>()
        val asked = ArrayList<String>()
        var expiryHome: HomeConfiguration? = null
        if (owner.run { it.homes() }.isEmpty()) for (home in configuration.homes) {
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
            asked.add(home.endpoint)
        }
        if (appoint.isNotEmpty()) {
            doActs(owner, custody, ownerId, appoint, asked)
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
        // The catalog is not declared yet: this device gets it from [ensureCatalog].
        val terms = terms(LibraryCatalog.without(configuration.namespaces), configuration.access, null, null, configuration.services)
        approveByLaw(owner, custody, ownerId, memberRaw, terms, own)
    }

    // The shared catalog

    /** What [declareCatalog] writes: the namespaces to declare, this device's widening, and the devices missing their own decisions. */
    private data class CatalogPlan(val member: String, val missing: List<CatalogNamespace>, val unreachable: List<String>, val withoutDecisions: List<String>)

    /**
     * Declares the [catalog] namespaces this library lacks and widens this device's member to write those its grant does not
     * cover, signed by the owner key this device holds. Only for an owner key that signs without asking (a device key): a
     * passkey owner is never prompted for this. Null when nothing was needed or possible.
     */
    suspend fun ensureCatalog(catalog: List<CatalogNamespace>): SessionSnapshot? {
        if (catalog.isEmpty() || ownerController.keyDescriptor().form != SignForm.RAW) return null
        // Every open asks; almost every open finds nothing to do and costs one local read.
        val needed = gated {
            val shown = reconcile()
            val engine = engine
            engine != null && !shown.phase.isStopped && shown.combinedInto == null && catalogPlan(catalog, engine) != null
        }
        if (!needed) return null
        return try { declareCatalog(catalog) } catch (e: CancellationException) { throw e } catch (_: Exception) {
            // Another device may have declared it from the same head: catch up and check again, once.
            if (homeConfigurations.isNotEmpty()) try { exchange() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
            declareCatalog(catalog)
        }
    }

    private suspend fun catalogPlan(catalog: List<CatalogNamespace>, on: ColophonEngine): CatalogPlan? {
        val member = memberId ?: return null
        val owner = ownerId() ?: return null
        // Only a key of this library declares it.
        if (on.run { it.controllers() }.none { it.id == owner && ControllerRole.CONTROL in it.roles && !it.suspended && !it.provisional }) return null
        val members = on.run { it.members() }.filter { it.revokedAt == null && !it.provisional }
        // Automatic setup never lifts a limit the owner set, or spreads a write budget over more.
        fun AccountMember.open() = grant?.takeIf { !it.limited && !it.import && it.writeBudget == null }
        val grant = members.firstOrNull { it.id == member }?.open() ?: return null
        val declared = DeviceRecordsTerms.declaredNames(on.run { it.namespacesJson() })
        val widening = on.run(::waitingChanges).flatMap { it.widens }.toSet()
        val missing = catalog.filter { it.namespace !in declared }
        val unreachable = if (member in widening) listOf() else catalog.map { it.namespace }.filter { it !in grant.namespaces }
        // Every other device keeps its own decisions here too: one let in before the library declared that namespace had it
        // dropped from its grant.
        val devices = DeviceRecordsTerms.DEVICE_NAMESPACE
        val withoutDecisions = if (catalog.none { it.namespace == devices }) listOf() else members.filter {
            it.id != member && it.id !in widening && it.kind == AccountMemberKind.DEVICE && it.open()?.let { g -> devices !in g.namespaces } == true
        }.map { it.id }
        if (missing.isEmpty() && unreachable.isEmpty() && withoutDecisions.isEmpty()) return null
        return CatalogPlan(member, missing, unreachable, withoutDecisions)
    }

    /** All of it is made on a temporary owner engine and stored together: a failure leaves the library as it was. */
    private suspend fun declareCatalog(catalog: List<CatalogNamespace>): SessionSnapshot? = gated {
        reconcile()
        val device = engine ?: return@gated null
        val plan = catalogPlan(catalog, device) ?: return@gated null
        withOwner { owner, custody, ownerId ->
            if (owner.run { it.headDigest() } != device.run { it.headDigest() }) throw SessionError.StaleRevision()
            val stores = ArrayList<Store>()
            if (plan.missing.isNotEmpty()) {
                val signers = signers(owner, ownerId, SignerNeed.CONTROL)
                stores += owner.execute(custody) { e -> withEntropy(32) { e.beginAddNamespaces(LibraryCatalog.declarationsJson(plan.missing), signers, it) } }.stores
            }
            suspend fun widen(member: String, namespaces: List<String>, propose: Boolean) {
                val args = Json.write(mapOf("member" to member, "records" to namespaces.map { mapOf("namespace" to it, "access" to "write") }))
                val held = actPlan(owner, actJson("member.access", args, false), listOf()).held
                // A law that makes changes wait would get a proposal for each device: those wait for a person.
                if (held && !propose) return
                val change = actJson("member.access", args, true)
                stores += if (held) byLaw(owner, custody, ownerId, change, null).stores
                    else settled(owner, custody, ownerId) { byLaw(owner, custody, ownerId, change, null) }
            }
            if (plan.unreachable.isNotEmpty()) widen(plan.member, plan.unreachable, propose = true)
            for (other in plan.withoutDecisions) widen(other, listOf(DeviceRecordsTerms.DEVICE_NAMESPACE), propose = false)
            store(stores, owner)
        }
        reconcile()
    }

    // Leave and rejoin

    suspend fun leave() = gated {
        loadJournal()
        engine?.lock(); engine = null
        journal.left = true; journal.setupPending = false; saveJournal()
    }
    /** The records count again as a library in use, as before [leave]: the next opening reads them. False when they were in use. */
    suspend fun takeUp(): Boolean = gated {
        loadJournal()
        journal.left.also { if (it) { journal.left = false; saveJournal() } }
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

    /** [recording], when given, hears the operation's path after it is signed and before it is stored; if it throws, nothing is. */
    suspend fun write(command: DomainCommand, observed: Long, claimedMs: Long? = null,
                      recording: (suspend (String) -> Unit)? = null): Pair<WriteReceipt, SessionSnapshot> = gated {
        if (claimedMs != null && !claimable(claimedMs, nowMs)) throw SessionError.InvalidCommand()
        val (engine, custody) = writable(observed, ownersPart(listOf(command)))
        sign(command, claimedMs, engine, custody, recording) to build()
    }

    /** A batch that stopped: what came before [index] is durable, and [snapshot] shows it. */
    class BatchStop(val receipts: List<WriteReceipt>, val index: Int, val error: Exception, val snapshot: SessionSnapshot?) : Exception(error)
    /**
     * Writes [commands] in order under one gate and one reconcile. Each is signed and stored before the next is signed. A
     * refusal of the whole batch (not ready, a stale revision) writes nothing; a command that fails stops it ([BatchStop]).
     */
    suspend fun write(commands: List<DomainCommand>, observed: Long): Pair<List<WriteReceipt>, SessionSnapshot> = gated {
        val (engine, custody) = writable(observed, ownersPart(commands))
        val receipts = ArrayList<WriteReceipt>()
        for ((index, command) in commands.withIndex()) {
            try {
                // The clock moves as it would between separate writes: a grant that expires meanwhile is refused.
                if (index > 0) { val at = nowMs; engine.run { it.advance(at) } }
                receipts += sign(command, null, engine, custody)
            } catch (e: CancellationException) { throw e
            } catch (e: Exception) {
                val after = try { if (this.engine == null) reconcile() else build() } catch (c: CancellationException) { throw c } catch (_: Exception) { null }
                throw BatchStop(receipts, index, e, after)
            }
        }
        receipts to build()
    }

    /** Reconciles and checks a write may go ahead: the session is ready and what the caller observed is still current. */
    private suspend fun writable(observed: Long, ownersPart: String?): Pair<ColophonEngine, KeyCustody> {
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
        return (if (ownersPart != null) markOwnersDevice(engine, ownersPart) else engine) to custody
    }
    /** The first namespace among [commands] that is the owner's alone to write, of those this session may write at all ([sign]). */
    private fun ownersPart(commands: List<DomainCommand>): String? = commands.firstOrNull {
        it.namespace in OWNERS && it.namespace in configuration.namespaces && AccessKind.WRITE in configuration.access && fits(it) }?.namespace
    private fun fits(command: DomainCommand): Boolean =
        command.payloadJson.toByteArray(Charsets.UTF_8).size <= if (command.kind == "colophon.blobPublish") 1024 * 1024 else 256 * 1024

    /** Signs [command] as a suggestion (spec §11.6): it waits until someone who may write there accepts or declines it. */
    suspend fun propose(command: DomainCommand, observed: Long): Pair<WriteReceipt, SessionSnapshot> = gated {
        val (engine, custody) = writable(observed, null)
        if (command.namespace !in configuration.namespaces || command.payloadJson.toByteArray(Charsets.UTF_8).size > 256 * 1024)
            throw SessionError.InvalidCommand()
        val written = engine.execute(custody, { persist(it) }) { e ->
            withEntropy(32) { e.beginPropose(command.namespace, command.kind, command.payloadJson, it) } }
        WriteReceipt.Saved(operationId(written.stores) ?: "") to build()
    }
    /** What is suggested in [namespace] and waits for a person, oldest first. */
    suspend fun suggestions(namespace: String): List<Suggestion> = onLane {
        proposalList(namespace).filter { it["state"] == "pending" }.map { row ->
            fun text(name: String) = row[name] as? String ?: throw SessionError.NotReady()
            val chatApp = (row["chatApp"] as? Map<*, *>)?.let { app -> (app["id"] as? String)?.let { Suggestion.ChatApp(it, app["callsItself"] as? String ?: "") } }
            Suggestion(text("id"), text("namespace"), text("kind"), text("proposer"), Json.write(row["payload"]), chatApp)
        }
    }
    private suspend fun proposalList(namespace: String): List<Map<*, *>> {
        val rows = Json.parse((engine ?: throw SessionError.NotReady()).run { it.proposalsJson(namespace) }) as? List<*> ?: throw SessionError.NotReady()
        return rows.map { it as? Map<*, *> ?: throw SessionError.NotReady() }
    }
    /** Whether this device holds all it should of the library: a readable list alone can't rule out missing suggestions. */
    @JvmSynthetic internal suspend fun suggestionReadComplete(): Boolean = onLane {
        val open = engine ?: return@onLane false
        val whole = try { open.run { e ->
            val status = e.status()
            val stats = e.stats()
            status.kind == StatusKind.OK && !status.rollback && status.stopped == null && stats.unreadPaths == 0uL &&
                stats.skippedReads == 0uL && e.missingCovered().isEmpty() && e.sourceFaults().isEmpty()
        } } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
        whole && engine === open && !locked
    }
    /** What the library holds for the answer [accept] to suggestion [id], and to [registrationId] when one row covered both. */
    @JvmSynthetic internal suspend fun suggestionOutcome(namespace: String, id: String, registrationId: String?, accept: Boolean): SuggestionOutcome = onLane {
        val rows = proposalList(namespace)
        if (!suggestionReadComplete()) return@onLane SuggestionOutcome.Unknown
        fun accepted(target: String): Boolean? = when (rows.firstOrNull { it["namespace"] == namespace && it["id"] == target }?.get("state")) {
            "accepted" -> true
            "declined" -> false
            else -> null
        }
        val decision = accepted(id) ?: return@onLane SuggestionOutcome.Unknown
        if (registrationId != null) {
            val details = accepted(registrationId) ?: return@onLane SuggestionOutcome.Unknown
            if (details != decision) return@onLane SuggestionOutcome.Split(details)
        }
        if (decision == accept) SuggestionOutcome.Matches else SuggestionOutcome.Differs
    }
    /** Accepts or declines suggestions in one namespace, in one signed record. An accepted one then counts as its writer's. */
    suspend fun resolve(namespace: String, proposals: List<String>, accept: Boolean, observed: Long): Pair<WriteReceipt, SessionSnapshot> = gated {
        val may = namespace in configuration.namespaces && AccessKind.WRITE in configuration.access && proposals.size in 1..64
        val (engine, custody) = writable(observed, namespace.takeIf { may && it in OWNERS })
        if (!may) throw SessionError.InvalidCommand()
        val written = engine.execute(custody, { persist(it) }) { e ->
            withEntropy(32) { e.beginResolution(namespace, accept, proposals, it) } }
        WriteReceipt.Saved(operationId(written.stores) ?: "") to build()
    }

    /**
     * Which apps open a library, which is the default, and its translations are written only by the owner's own devices
     * (`kinds/library.kinds.json`). A device that holds the owner's key says so itself (`member.link`) when it is about to
     * write that or to answer a suggestion there, yes or no, once for each key: the mark ends with the key that made it, and lasts otherwise. It also lets the device
     * write what else is the owner's alone, such as access tiers. The core refuses any other device. Returns the engine that
     * has read the change.
     */
    private suspend fun markOwnersDevice(engine: ColophonEngine, namespace: String): ColophonEngine {
        val member = memberId ?: return engine
        val own = try { KeyCustody.keyId(ownerController) } catch (e: CancellationException) { throw e } catch (_: Exception) { return engine }
        if (engine.run { e -> e.writeDenial(namespace) != null || e.ownersMark(member, own, namespace) != "needed" }) return engine
        // A library from before 1.0 needs an address in the mark, and one with no home has none to give.
        val home = engine.run { it.homes() }.firstOrNull { it.primary }?.endpoints?.firstOrNull()?.trimEnd('/') ?: ""
        withOwner { owner, custody, ownerId ->
            val proof = owner.execute(custody) { it.beginMemberLinkProof(owner.account, member, home, ByteArray(0)) }.artifact
                ?: throw SessionError.NotReady()
            val link = mapOf("act" to "member.link", "args" to mapOf("proof" to RawJson(proof.toString(Charsets.UTF_8))))
            val plan = Json.obj(owner.run { refusable { it.lawPreviewJson(Json.write(mapOf("operation" to "do") + link)) } })
            // Under rules that wait it would be asked for again at every write.
            if (plan?.get("held") != false) throw SessionError.InvalidCommand(
                "This library's rules make the owner's devices wait to be marked as the owner's. Do that first.")
            doActs(owner, custody, ownerId, listOf(link))
        }
        if (reconcile().phase != SessionPhase.Ready) throw SessionError.NotReady()
        return this.engine ?: throw SessionError.NotReady()
    }
    /** Signs one command this session may write (its namespace, a payload within its ceiling) and stores it. */
    private suspend fun sign(command: DomainCommand, claimedMs: Long?, engine: ColophonEngine, custody: KeyCustody,
                             recording: (suspend (String) -> Unit)? = null): WriteReceipt {
        if (command.namespace !in configuration.namespaces || AccessKind.WRITE !in configuration.access) throw SessionError.InvalidCommand()
        if (!fits(command)) throw SessionError.InvalidCommand()
        val keep: suspend (Written) -> Unit = { finished ->
            operationPath(finished.stores)?.let { path ->
                try { recording?.invoke(path) } catch (e: Exception) {
                    // The engine holds a write the disk never will: read the library again.
                    engine.discard(); this.engine = null
                    throw e
                }
            }
            persist(finished)
        }
        val written = engine.execute(custody, keep) { e -> withEntropy(32) {
            if (claimedMs != null) e.beginWriteClaimed(command.namespace, command.kind, command.payloadJson, claimedMs, it)
            else e.beginWrite(command.namespace, command.kind, command.payloadJson, it)
        } }
        return WriteReceipt.Saved(operationId(written.stores) ?: "")
    }

    /** Whether the library's records here hold [path], a batch a failure left half done completed first. */
    suspend fun holds(path: String): Boolean = onLane { storage().holds(path) }

    suspend fun query(namespace: String, name: String, argumentsJson: String): String = onLane {
        val engine = engine ?: throw SessionError.NotReady()
        queryResult(engine.run { it.queryJson(namespace, name, argumentsJson) })
    }
    /** The writes an import makes in the library as it is now, as the core's shared import decides them. */
    suspend fun booksImportPlan(names: List<String>, lengths: List<UInt>, data: ByteArray, chosenJson: String): String = onLane {
        (engine ?: throw SessionError.NotReady()).run { it.booksImportPlan(names, lengths, data, chosenJson) }
    }
    /** The namespace's whole fold as the engine reports it (`view_json`), unchanged. */
    suspend fun view(namespace: String): String = onLane {
        val engine = engine ?: throw SessionError.NotReady()
        engine.run { it.viewJson(namespace) }
    }
    suspend fun ledger(): String = onLane { (engine ?: throw SessionError.NotReady()).run { it.ledgerJson() } }

    // Exchange

    private fun transportFor(home: Home): HomeConfiguration? =
        homeConfigurations.firstOrNull { configured -> home.endpoints.any { LibraryAddress.samePlace(it, configured.endpoint) } }

    /** Where the close that [reader] signed goes: the home it names, at that home's own address. */
    @JvmSynthetic internal suspend fun closingTransport(reader: ColophonEngine, request: HttpRequest): HomeTransport {
        val home = reader.run { it.exchangeHomes() }.firstOrNull { it.id == request.home } ?: throw CombineFailure.HomeRequired()
        val configured = transportFor(home)?.takeIf { it.isAllowed && pending(home.id) == null } ?: throw CombineFailure.HomeRequired()
        if (!request.url.startsWith(base(configured.endpoint) + "/")) throw CombineFailure.HomeRequired()
        return configured.transport
    }

    private class ClosingOwner(val engine: ColophonEngine, val custody: KeyCustody, val id: String, val device: ColophonEngine)

    private fun signingInputs(entries: List<MediumEntry>): Set<MediumEntry> = entries.filterTo(HashSet()) {
        if (it.path.startsWith("state/") && it.version == null) throw SessionError.NotReady("Cannot confirm changes to unversioned records.")
        it.path.startsWith("state/") || it.path.startsWith("ops/") || it.path.startsWith("authority/")
    }

    @JvmSynthetic internal suspend fun refreshOwner(owner: ColophonEngine): Set<MediumEntry> {
        val entries = storage().listing()
        owner.run { it.refresh(listed(entries)) }
        withContext(NonCancellable) { for (written in owner.run { it.recordDue() }) persist(written, owner) }
        return signingInputs(entries)
    }

    private suspend fun settleRemoval(owner: ClosingOwner, homes: List<Home>, change: String?): Set<MediumEntry> {
        if (owner.engine.run { it.exchangeHomes() } != homes) throw SessionError.StaleRevision()
        val expected = homes.map { it.id }.toSet()
        val inputs = if (expected.isEmpty()) gated { refreshOwner(owner.engine) } else {
            var settled: Set<MediumEntry>? = null
            for (attempt in 1..HomeLimits.FINAL_PASSES) {
                val sweep = exchange(owner) ?: break
                // A long list of changes is read in parts, and a pass takes a bounded number of steps: the next goes on from there.
                val short = sweep.issues.isNotEmpty() && sweep.issues.all { it.problem is HomeProblem.TooManySteps }
                if (sweep.stopped || sweep.unauthorized || (!short && (sweep.failed || sweep.issues.isNotEmpty())) ||
                    sweep.faults.any { it.fault.kind != ExchangeFaultKind.MORE }) break
                if (short || sweep.faults.isNotEmpty() || sweep.settledHomes != expected) continue
                val last = change?.let { owner.engine.run { e -> e.lawLastPositions(it, listOf(owner.id)) } }.orEmpty()
                if (last.isNotEmpty()) { gated { persist(last, owner.engine) }; continue }
                // A later home can supply a record the first home had not seen.
                settled = sweep.signingInputs
                if (settled != null) break
            }
            settled ?: throw SessionError.NotReady("Sync with every home first.")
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
                         /** The library names homes, and this device has a way to none of them. */
                         var noHomeHere: Boolean = false,
                         /** The account is stopped (a final layout raise this device verified, spec §1 "A stop"): no pass runs, and a pass that brought the stop in ended there. Not a failure. */
                         var stopped: Boolean = false) {
        val settledHomes = mutableSetOf<String>()
        /** Set while a home that asked for time is waited for. */
        var wait: HomeWait? = null
        var signingInputs: Set<MediumEntry>? = null
        /** The faults of the last pass with each home. Each pass reads the home anew, so what an earlier one left open and this one didn't is done. */
        val standing = ArrayList<HomeFault>()
        private fun any(bearing: SyncBearing) = faults.any { it.bearing == bearing } || issues.any { it.problem.bearing == bearing }
        /** No sync: something could not be read or trusted, or nothing was sent. */
        val failed: Boolean get() = any(SyncBearing.FAILS) ||
            standing.filter { it.fault.kind == ExchangeFaultKind.CURSOR_RESET }.groupBy { it.home }.values.any { it.size > 1 }
        /** A home will answer later. */
        val offline: Boolean get() = unavailable || waited.isNotEmpty() || any(SyncBearing.UNAVAILABLE)
        /** Which of [issues] only repeat what a home said in an earlier exchange, still waited for. */
        val waited = HashSet<Int>()
        /** This exchange asked a home something and that went wrong, whatever is still waited for. */
        val askedFailed: Boolean get() {
            val amiss = setOf(SyncBearing.FAILS, SyncBearing.UNAVAILABLE, SyncBearing.UNAUTHORIZED)
            return unavailable || failed || faults.any { it.bearing in amiss } ||
                issues.withIndex().any { (i, issue) -> i !in waited && issue.problem.bearing in amiss }
        }
        /** Nothing went wrong, and it is no sync all the same: a home said no to something, or something is left for the next one. */
        val leftOpen: Boolean get() = noHomeHere || any(SyncBearing.REFUSED) ||
            (standing.map { it.bearing } + issues.map { it.problem.bearing }).any { it == SyncBearing.LEAVES_OPEN }
    }

    /** Tests only: answers `exchange_next` for a home instead of the engine when it returns a step. */
    @Volatile internal var nextStepOverride: ((String) -> ExchangeStep?)? = null

    /**
     * One exchange with every home. The network calls run outside the gate; each engine step and the persistence of
     * its stores run inside it, so an unpersisted answer is never visible to a refresh. A home is held to [HomeLimits].
     */
    suspend fun exchange(): ExchangeResult? = exchanging.withLock { exchange(null) }
    /** The engine holds one outstanding request per home: a pass the scheduler runs and one a journey's step runs take turns. */
    private val exchanging = Mutex()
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
        result.noHomeHere = homes.isNotEmpty() && homes.all { transportFor(it) == null }
        for (home in homes) {
            val configured = transportFor(home) ?: continue
            if (deferred(home.id, result)) continue
            retry.remove(home.id)
            if (!configured.isAllowed) {
                result.issues.add(HomeIssue(home.id, HomeProblem.InsecureEndpoint(configured.endpoint)))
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
            val early = engine.run { it.exchangeRetryAt(home.id) }
            if (early != null) {
                // By the engine's clock it is too soon: a pass now would ask nothing and look like a sync.
                val until = minOf(early.toLong(), nowMs + HomeLimits.longestWaitMs(HomeLimits.RETRY_AFTER_CAP_SECONDS))
                val entry = Retry(until, HomeIssue(home.id, HomeProblem.HomeUnavailable(maxOf(1L, (until - nowMs + 999) / 1000).toInt())))
                retry[home.id] = entry
                noteWaiting(entry, result)
                continue
            }
            val started = System.nanoTime()
            var progress = true
            var passIndex = 0
            var passFaults = result.faults.size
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
                progress = false; passIndex++; passFaults = result.faults.size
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
                            if (owner == null && engine.run { it.exchangeHistoryRead(home.id) }) aHomeWasRead = true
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
                            // A busy answer from this home (429, or 503 with `Retry-After`) goes to the engine, which ends the
                            // pass and names when to try again (`exchangeRetryAt`), capped and jittered.
                            val busy = !peerHead && (answer.status == 429u || answer.status == 503u)
                            var busyIssue: HomeIssue? = null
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
                                    if (busy && (answer.status == 429u || wait != null)) busyIssue = issue
                                    else if (wait != null) delayed = Retry(nowMs + wait * 1000L, issue)
                                    if (busyIssue == null && !authorityRefusal) {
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
                            val (report: Report, busyUntil: ULong?) = gated {
                                checkDevice()
                                withContext(NonCancellable) {
                                    // The engine counts a busy home's time from its own clock, so that is set first: a pass can last a while.
                                    if (busy) { val at = nowMs; engine.run { it.advance(at) } }
                                    val report = engine.run { it.exchangeAnswer(home.id, request.ticket, answer) }
                                    persist(report.store, engine)
                                    report to (if (busy) engine.run { it.exchangeRetryAt(home.id) } else null)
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
                                val named = HomeFault(if (peerHead) destination else fault.home, fault)
                                result.faults.add(named)
                                if (fault.kind == ExchangeFaultKind.UNAUTHORIZED) result.unauthorized = true
                            }
                            if (report.store.isNotEmpty() || report.changes.reorganized || report.changes.authorityToSeq != report.changes.authorityFromSeq || report.changes.namespaces.isNotEmpty()) {
                                result.changed = true; progress = true
                            }
                            if (busyUntil != null) {
                                // The engine's clock never goes back, so it can be ahead of this device's: never longer than was asked.
                                val until = minOf(busyUntil.toLong(), nowMs + HomeLimits.longestWaitMs(refusal?.retryAfterSeconds))
                                val issue = busyIssue ?: HomeIssue(home.id, HomeProblem.HomeUnavailable(maxOf(1L, (until - nowMs + 999) / 1000).toInt()))
                                result.issues.add(issue)
                                retry[home.id] = Retry(until, issue)
                                abandon = true
                                break@homeLoop
                            }
                            busyIssue?.let {
                                // It is full for one writer's records without effect, or can't sign its head now, which waiting may not fix (a fork): the pass went on without it.
                                result.issues.add(it)
                                result.unavailable = true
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
            result.standing.addAll(result.faults.drop(passFaults))
            val problem = stopped
            if (problem != null) {
                result.issues.add(HomeIssue(problemHome, problem))
            }
            if (abandon && !result.unauthorized) result.unavailable = true
            if (abandon || problem != null) abortPass(engine, home.id)
        }
        result.wait = homeWait(homes.filter { transportFor(it) != null }.map { it.id }, result.askedFailed)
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
     * A `colophon.home.read` call at this session's first home, signed by this device's member key with no links and judged
     * by the core first: what the home's inbox of join requests takes to list the waiting requests, or to decline the one
     * of [declining] ([HomeInbox]). The call's bytes, and the home's endpoint.
     */
    suspend fun inboxCall(declining: String?): Pair<ByteArray, String> = gated {
        if (engine == null) reconcile()
        val engine = engine; val custody = memberCustody; val id = memberId; val home = homeConfigurations.firstOrNull()
        if (engine == null || custody == null || id == null || home == null) throw SessionError.NotReady()
        if (declining != null && !MEMBER_ID.matches(declining)) throw SessionError.InvalidCommand()
        val method = if (declining == null) "GET" else "POST"
        val path = if (declining == null) "/requests" else "/requests/$declining/decline"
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

    // Push (PushRoutes)

    /** The homes that may hold this app's push address, the one that orders the library's changes first; null while the library isn't open. */
    suspend fun pushHomes(): List<PushHome>? = gated {
        val engine = engine
        if (engine == null || locked || lastPhase != SessionPhase.Ready) return@gated null
        engine.run { it.exchangeHomes() }.sortedByDescending { it.primary }.mapNotNull { home ->
            transportFor(home)?.takeIf { it.isAllowed }?.let { PushHome(home.id, it, pending(home.id) != null) }
        }
    }
    /** The home asked for time: neither a sync nor anything else contacts it before then. */
    suspend fun pauseHome(home: String, seconds: Int) = gated {
        retry[home] = Retry(nowMs + seconds * 1000L, HomeIssue(home, HomeProblem.HomeUnavailable(seconds)))
    }
    /** The call for a request this app makes itself, for exactly what is sent, by its member key and judged by the core with the home's own rule. */
    suspend fun homeCall(home: HomeConfiguration, method: String, path: String, body: ByteArray): ByteArray = gated {
        val engine = engine; val custody = memberCustody; val id = memberId
        if (engine == null || locked || custody == null || id == null) throw SessionError.NotReady()
        val signing = custody.provider(id).publicKeys().signing
        val at = nowMs
        engine.run { it.advance(at) }
        val written = engine.execute(custody) { e -> withEntropy(32) { e.beginHomeCall(base(home.endpoint), method, path, body, signing, it) } }
        written.artifact ?: throw AccountException.Internal("internal", "a call returned no envelope")
    }

    /** The configured transport of the home `home` (matched by its endpoints), if any: where its ticket requests go. */
    suspend fun transportOf(home: String): HomeTransport? = onLane {
        val engine = engine ?: return@onLane null
        engine.run { it.exchangeHomes() }.firstOrNull { it.id == home }?.let { transportFor(it)?.transport }
    }

    /** Records transitions that came due (§8.7) and puts in force the changes of law this device signed that are due. A schedule calls it; refresh calls it too. */
    suspend fun recordDue(): SessionSnapshot = byItself { recordAllDue() }
    private suspend fun recordAllDue(): SessionSnapshot {
        val tried = HashSet<String>()
        var next = gated {
            val engine = engine
            if (engine == null || locked) return@gated null
            val at = nowMs
            engine.run { it.advance(at) }
            withContext(NonCancellable) { for (written in engine.run { it.recordDue() }) persist(written) }
            nextOwnDue(tried)
        }
        while (next != null) {
            val id = next
            tried.add(id)
            try { enactChange(id, automatic = true) } catch (_: SessionError.NotReady) {
                // A home could not be heard, or the library moved on meanwhile: it stays waiting for the next time.
            } catch (_: HomeTransportException.Offline) {
            } catch (refused: SessionError.ChangeRefused) {
                gated { engine?.let { holdOff(id, it, refused) } }
            } catch (_: SessionError.StaleRevision) {
            } catch (_: SessionError.LeavesBehind) { // It waits for a person.
            } catch (_: SessionError.HomeNeedsUpdate) {
            } catch (refused: Exception) {
                if (refused !is AccountException && refused !is SessionError.InvalidCommand) throw refused
                // It can't be made as signed, or not by this key alone. It is tried again once this device holds more.
                gated { engine?.let { notHere[id] = heldNow(it) } }
            }
            next = gated { nextOwnDue(tried) }
        }
        return gated { if (engine == null) reconcile() else build() }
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
        /**
         * The `colophon.authority` fence: this member's own standing (who it is, when it was let in, whether it was removed,
         * when it ends, whether it is provisional), not the length of the history. A namespace declared or another device let
         * in no longer makes a write the person already saw go stale; what the member may write is still the engine's to
         * admit or refuse when the write is signed.
         */
        fun standingFence(member: AccountMember?): ULong {
            if (member == null) return 0uL
            val text = listOf(member.id, member.since, member.revokedAt ?: "-", member.expiresMs ?: "-", if (member.provisional) "p" else "f").joinToString("|")
            var hash = 0xcbf29ce484222325uL // FNV-1a
            for (byte in text.toByteArray(Charsets.UTF_8)) hash = (hash xor byte.toUByte().toULong()) * 0x100000001b3uL
            return hash
        }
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
        /** Whether date `a` is after `b`. A date has two spellings (§2.2), with and without milliseconds, that don't sort as text; the core refuses any other. */
        private fun isLater(a: String, b: String): Boolean {
            fun full(date: String) = if (date.length == 20) date.take(19) + ".000Z" else date
            return full(a) > full(b)
        }
        /**
         * The request's terms narrowed by `grant` (`ServiceGrant`): the services it names and no other; the records it
         * names, or as asked when it names neither records nor a service; `expires` no later than a requested one;
         * conditions added to any the request carries. A grant wider than the request, or one that leaves no `records` or
         * `services`, is `InvalidCommand`.
         */
        fun narrowed(requestTerms: String, grant: ServiceGrant = ServiceGrant()): String {
            val terms = LinkedHashMap(Json.obj(requestTerms) ?: throw SessionError.InvalidCommand())
            terms.remove("serves"); terms.remove("import")
            val services = grant.services.orEmpty()
            if (grant.records != null || services.isNotEmpty()) {
                val named = grant.records.orEmpty()
                val asked = (terms["records"] as? List<*>).orEmpty().map { it to (it as? Map<*, *>)?.get("namespace") }
                if (!named.all { n -> asked.any { it.second == n } }) throw SessionError.InvalidCommand()
                terms["records"] = asked.filter { it.second in named }.map { it.first }
                if (named.isEmpty()) { terms.remove("records"); terms.remove("writes") } // the write budget is the records'
            }
            val askedServices = requestedServices(requestTerms)
            for (g in services) {
                val a = askedServices.firstOrNull { it.audience == g.audience }
                if (a == null || !purposesCover(a.purposes, g.purposes)) throw SessionError.InvalidCommand()
            }
            if (services.isEmpty()) terms.remove("services") else terms["services"] = servicesValue(services)
            // Sessions sign only for services.
            if (services.isEmpty() || !grant.sessions) terms.remove("depth")
            grant.expires?.let { expires ->
                val held = terms["expires"] as? String
                if (held != null && isLater(expires, held)) throw SessionError.InvalidCommand()
                terms["expires"] = expires
            }
            grant.conditionsJson?.let { text ->
                val added = (try { Json.parse(text) } catch (_: Json.ParseException) { null }) as? List<*> ?: throw SessionError.InvalidCommand()
                val held = (terms["conditions"] as? List<*>)?.toMutableList() ?: mutableListOf()
                val seen = held.map { Json.write(it) }.toMutableSet()
                for (c in added) if (seen.add(Json.write(c))) held.add(c)
                if (held.isNotEmpty()) terms["conditions"] = held
            }
            if (terms["records"] == null && terms["services"] == null) throw SessionError.InvalidCommand()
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
        fun operationId(stores: List<Store>): String? = operationPath(stores)?.let(::operationIdOf)
        /** The most one [FolderMedium.pack] moves: a full batch means more are loose. */
        fun operationPath(stores: List<Store>): String? = stores.firstOrNull { it.path.startsWith("ops/") }?.path
        fun operationIdOf(path: String): String? {
            val name = path.substringAfterLast('/').removeSuffix(".json")
            val dash = name.indexOf('-')
            return if (dash >= 0) name.substring(dash + 1) else null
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

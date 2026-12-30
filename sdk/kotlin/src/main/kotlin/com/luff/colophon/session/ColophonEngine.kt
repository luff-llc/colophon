package com.luff.colophon.session

import com.luff.colophon.AccountAction
import com.luff.colophon.AccountCreation
import com.luff.colophon.AccountDenialReason
import com.luff.colophon.AccountEngine
import com.luff.colophon.AccountException
import com.luff.colophon.AccountIdentity
import com.luff.colophon.Changes
import com.luff.colophon.HostSource
import com.luff.colophon.ListedPath
import com.luff.colophon.SavedState
import com.luff.colophon.HomeStatus
import com.luff.colophon.Store
import com.luff.colophon.Written
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext

/** The typed code of every engine error (`malformed`, `refused:<reason>`, `denied:<reason>`, ...). */
val AccountException.code: String
    get() = when (this) {
        is AccountException.Malformed -> code
        is AccountException.BadSignature -> code
        is AccountException.NewerFormat -> code
        is AccountException.Unavailable -> code
        is AccountException.Refused -> code
        is AccountException.Host -> code
        is AccountException.Reentered -> code
        is AccountException.Consumed -> code
        is AccountException.WrongObject -> code
        is AccountException.Bound -> code
        is AccountException.Internal -> code
        is AccountException.Denied -> code
        is AccountException.Integrity -> code
        is AccountException.Locked -> code
    }

/**
 * One `AccountEngine` on its own serial dispatcher (a single-lane view of `Dispatchers.IO`): never on the main
 * thread, and calls to one engine are strictly ordered. The Kotlin twin of the Swift SDK's `ColophonEngine` actor.
 *
 * Threads and callbacks (docs/bindings-05.md §3a): a `HostSource` callback runs on this lane while the engine is
 * inside a call. It must do its own I/O and return; it must not call back into this engine, and must not wait on
 * anything that does (a main-thread hop, a mutex held by a coroutine waiting for this engine).
 *
 * Lifecycle: [lock] before the last reference goes. Dropping it leaves the keys to UniFFI's cleaner at no fixed time.
 */
class ColophonEngine private constructor(val account: String, val identity: AccountIdentity, label: String) {
    @Suppress("OPT_IN_USAGE")
    private val lane: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1, label)
    @Volatile private var engine: AccountEngine? = null
    /**
     * The device's own engine, for an owner engine: only it has talked to the homes, so only it knows which versions the
     * library's devices use. Null: this engine judges its own writes.
     */
    @Volatile @get:JvmSynthetic @set:JvmSynthetic internal var follower: ColophonEngine? = null
    /**
     * For an owner engine: sends the home a change that counts only once the home has recorded it, and stores it then. Until
     * that is done the change has not happened, and this engine never syncs, so every finish waits for it.
     */
    @Volatile @get:JvmSynthetic @set:JvmSynthetic internal var record: (suspend (List<Store>) -> Unit)? = null

    companion object {
        /** Opens the engine over `source` on its own lane. See `AccountEngine.open` for the arguments. */
        suspend fun open(label: String = "colophon-engine", source: HostSource, listing: List<ListedPath>, identity: AccountIdentity,
                         account: String, namespaces: List<String> = listOf(), batch: ULong = 0u, saved: SavedState? = null,
                         deviceKey: SecretBytes, nowMs: Long): ColophonEngine {
            val e = ColophonEngine(account, identity, label)
            withContext(e.lane) {
                e.engine = deviceKey.lend { key ->
                    AccountEngine.open(source, listing, identity, account, namespaces, batch,
                        saved ?: SavedState(ByteArray(0), ByteArray(0), listOf(), listOf()), key, nowMs)
                }
            }
            return e
        }

        /**
         * Opens the engine over the stores `creation.takeResult()` returned (stored and listed by the host), unlocked
         * as the creation left it (`AccountCreation.open_engine`): the owner is asked once at first run. One shot.
         */
        suspend fun openCreated(creation: AccountCreation, label: String = "colophon-engine", source: HostSource, listing: List<ListedPath>,
                                account: String, identity: AccountIdentity, namespaces: List<String> = listOf(), batch: ULong = 0u,
                                deviceKey: SecretBytes, nowMs: Long): ColophonEngine {
            val e = ColophonEngine(account, identity, label)
            withContext(e.lane) { e.engine = deviceKey.lend { key -> creation.openEngine(source, listing, namespaces, batch, key, nowMs) } }
            return e
        }
    }

    /** Runs `body` on the engine's lane. A locked or discarded engine is `AccountException.Locked`. */
    suspend fun <T> run(body: (AccountEngine) -> T): T = withContext(lane) {
        val e = engine ?: throw AccountException.Locked("locked", "this engine was locked or discarded; open a new one")
        body(e)
    }

    val isLocked: Boolean get() = engine == null

    /**
     * The engine itself, for the 0.6 hosts' stream and endpoint calls, which take it as an argument from their own
     * serial context (`AccountEngine` serializes its calls; an endpoint reads its gate, never its lock). Read again for
     * every call: a locked or discarded engine is `AccountException.Locked`.
     */
    @JvmSynthetic internal fun current(): AccountEngine =
        engine ?: throw AccountException.Locked("locked", "this engine was locked or discarded; open a new one")

    /** Overwrites the engine's keys and opened plaintext and releases it. Further calls are `Locked`. */
    suspend fun lock() = withContext(lane + NonCancellable) {
        val e = engine ?: return@withContext
        engine = null
        try { e.lock() } catch (_: AccountException) {}
        e.close()
    }

    /** Drops the engine after a call that ended in `Integrity` (it is unusable; `lock` is not called). */
    suspend fun discard() = withContext(lane + NonCancellable) { engine?.close(); engine = null }

    suspend fun finishUnlockSlot(index: ULong, secrets: List<HostUnlockSecret>): Changes =
        try { run { e -> secrets.withRecords { e.finishUnlockSlot(index, it) } } } finally { secrets.closeAll() }

    suspend fun finishUnlockEpochs(answers: List<HostEpochAnswer>): Changes =
        try { run { e -> answers.withRecords { e.finishUnlockEpochs(it) } } } finally { answers.closeAll() }

    /**
     * An action from `begin` to `Written`: prepare, answer PRF requests, sign every step, finish. The key ceremonies
     * in between run in `custody`, off the engine's lane, so a person's pause never holds the engine. A write refused
     * for access reasons throws `AccountException.Denied` (a value in the bindings). A failed finish changes nothing
     * and consumes the action. `then` runs with the finished stores inside the same uncancellable step.
     */
    suspend fun execute(custody: KeyCustody, then: (suspend (Written) -> Unit)? = null, begin: (AccountEngine) -> AccountAction): Written =
        execute(run(begin), custody, then)
    /** The same for an action there may be none of: then nothing happens. */
    @JvmSynthetic
    suspend fun executeIfAny(custody: KeyCustody, then: (suspend (Written) -> Unit)? = null, begin: (AccountEngine) -> AccountAction?): Written? =
        run(begin)?.let { execute(it, custody, then) }
    private suspend fun execute(action: AccountAction, custody: KeyCustody, then: (suspend (Written) -> Unit)?): Written {
        try {
            run { action.denial() }?.let { d ->
                throw AccountException.Denied("denied:" + (d.reasonRaw ?: d.reason.wire), d.reason, d.reasonRaw, d.detail)
            }
            val requests = run { action.prfRequests() }
            if (requests.isNotEmpty()) {
                val answers = custody.answer(requests)
                try { run { e -> answers.withRecords { e.providePrf(action, it) } } } finally { answers.closeAll() }
            }
            // Asked before the change itself is signed, so one the person turns down changes nothing. Only this device's vote on a
            // change that needs evidence is signed earlier; it goes nowhere when they turn it down.
            judge(action)
            val signatures = custody.sign(run { action.steps() })
            // The finish and what the caller does with its stores (`then`: persist them) are one uncancellable step: a
            // cancelled caller never leaves the engine ahead of the disk. Waiting on the person above stays cancellable.
            return withContext(NonCancellable) {
                val written = this@ColophonEngine.run { it.finish(action, signatures) }
                record?.invoke(written.stores)
                then?.invoke(written)
                written
            }
        } finally {
            action.close()
        }
    }

    /**
     * Refuses a write that would leave someone behind, unless the person saw them and chose it ([leavingBehind]), and one
     * that a home of the library can't read, which nothing passes. What an app writes by itself is left out then.
     */
    private suspend fun judge(action: AccountAction) {
        val own = follower
        val judge = own?.takeIf { !it.isLocked } ?: this
        // The device's own engine may still count a home this engine's change has just removed. By ID: two homes may have one name.
        val still = if (judge === this) null else run { e -> e.homes().filter { it.status == HomeStatus.HOME }.map { it.id }.toSet() }
        val home = judge.run { it.homesBehind(action) }.firstOrNull { still == null || it.id in still }
            ?: if (judge === this) null else run { it.homesBehind(action) }.firstOrNull()
        if (home != null) throw SessionError.HomeNeedsUpdate(home.label)
        val left = LibraryLeftBehind.list(judge.run { it.leftBehindJson(action) }).filter { !it.isHome || still == null || it.id in still }
        val chosen = currentCoroutineContext()[LeavingBehindChosen]?.ids.orEmpty()
        if (left.any { it.id !in chosen }) throw SessionError.LeavesBehind(left)
        // With nobody left behind, this only answers for an owner engine, which has no home's word and would refuse.
        if (left.isNotEmpty() || judge !== this) run { action.leaveBehind() }
    }

    /**
     * Whether there is something to write by itself, as [begin] starts it, that leaves nobody behind and every home reads.
     * Nothing is signed or written. What must wait is asked about again each time, so it is made once everyone is updated.
     */
    @JvmSynthetic internal suspend fun mayMakeByItself(begin: (AccountEngine) -> AccountAction?): Boolean {
        val action = run(begin) ?: return false
        return try { judge(action); true } catch (_: SessionError.LeavesBehind) { false } catch (_: SessionError.HomeNeedsUpdate) { false }
        finally { action.close() }
    }
}

/** The §19 access reason as the protocol writes it. */
internal val AccountDenialReason.wire: String
    get() = when (this) {
        AccountDenialReason.NOT_GRANTED -> "notGranted"
        AccountDenialReason.REVOKED -> "revoked"
        AccountDenialReason.EXPIRED -> "expired"
        AccountDenialReason.BUDGET_SPENT -> "budgetSpent"
        AccountDenialReason.NOT_READABLE -> "notReadable"
        AccountDenialReason.UNAVAILABLE -> "unavailable"
        AccountDenialReason.UNKNOWN -> "unknown"
    }

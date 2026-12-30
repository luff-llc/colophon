package com.luff.colophon.session

import com.luff.colophon.AccountDenialReason
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** What became of a change the outbox took. */
sealed class OutboxFate {
    /** Kept on this device; it goes into the library as soon as the library can take it. */
    data object Waiting : OutboxFate()
    /** In the library on this device (a signed operation). Homes receive it on the next exchange. */
    data class Applied(val operationId: String) : OutboxFate()
    /** A home has it: an exchange finished after it was applied. */
    data class Sent(val operationId: String) : OutboxFate()
    /** Never made, for this reason. Nothing is dropped silently. */
    class Refused(val reason: LibraryReason) : OutboxFate() {
        override fun equals(other: Any?) = other is Refused && other.reason.fields == reason.fields
        override fun hashCode() = reason.fields.hashCode()
        override fun toString() = "Refused(${reason.code})"
    }
    /** A newer change with the same coalescing key took its place before it was applied (positions). */
    data class Replaced(val by: String) : OutboxFate()

    val isFinal: Boolean get() = this !is Waiting && this !is Applied
}

/** A change the outbox took, and its fate when it was taken. */
data class OutboxTicket(val id: String, val fate: OutboxFate)

/** One change of fate. */
data class OutboxChange(val id: String, val fate: OutboxFate)

/** A change that still waits on this device. */
data class OutboxItem(
    val id: String,
    val namespace: String,
    val kind: String,
    val madeMs: Long,
    /** Its signed operation once it is in the library here and waits for a home; null while it waits for the library. */
    val operationId: String?,
    /** Why it waits, from the core's closed list; null when it is simply next. */
    val reason: LibraryReason?,
)

/** What waits on this device, and anything wrong with keeping it. */
data class OutboxStatus(
    val items: List<OutboxItem> = listOf(),
    /** The last failure to save what waits; null once a save succeeds. */
    val problem: LibraryReason? = null,
    /** Changes an earlier run kept can't be read any more: this device no longer has the key they were sealed with. */
    val lost: Boolean = false,
    /**
     * Changes that were in this device's damaged copy of the library when it was set aside, and that no home is known to
     * have. They aren't in the library any more. Listed until the app says that the person knows ([LibraryOutbox.forgetLeftBehind]).
     */
    val leftBehind: List<OutboxItem> = listOf(),
)

/**
 * The device's outbox (foundation entry `foundation.outbox`), as the Swift SDK has it. A write is accepted whenever it
 * is made: opening, syncing, before the library is known. It is kept on disk before [add] returns, sealed with a key
 * the device keeps ([DeviceSecretStore], `colophon.outbox`), and applied in order once the library can take it. A change
 * that can't be kept is refused with the reason, never held in memory only.
 *
 * Each change goes in once. Its operation is recorded here before the library stores it, so a run stopped between the
 * two (the process killed, the disk full) finds out from the library itself whether the change is in. Once in, it stays
 * listed until an exchange that began afterwards finished with every home.
 *
 * Everyday changes carry no revision: they apply over whatever the library holds then. A change that reflects what the
 * person saw opts in with a fence, and is refused with `changedSinceSeen` rather than applied over a change made since.
 *
 * The outbox holds changes for one library: a change made before the library is known is bound to the first library it
 * is applied to; one made for a library this device no longer has open is refused (`forAnotherLibrary`).
 */
class LibraryOutbox(folder: File, private val secrets: DeviceSecretStore, capacity: Int = 4_096) {
    private class Entry(
        val id: String,
        var library: String?,
        val command: DomainCommand,
        val fence: ObservedRevision?,
        val coalesce: String?,
        val madeMs: Long,
        /** The path of the operation a run signed for it: in the library if that path is, and never made if it isn't. */
        var path: String? = null,
    )
    /** A change in the library here that no home is known to have yet. */
    private class Unsent(val id: String, val library: String, val namespace: String, val kind: String, val madeMs: Long,
                         val operation: String, val appliedMs: Long)

    val file = File(folder, "outbox.sealed")
    val capacity = maxOf(16, capacity)
    private val mutex = Mutex()
    private val drainMutex = Mutex()
    private var loaded = false
    private val entries = ArrayList<Entry>()
    private val inFlight = HashSet<String>()
    private val fates = LinkedHashMap<String, OutboxFate>()
    private val unsent = ArrayList<Unsent>()
    /** Those of [unsent] that a copy set aside kept ([copySetAside]). */
    private val leftBehind = ArrayList<Unsent>()
    /** Why the library as a whole can't take a change ([waits]), and why the one tried last did not go in. */
    private var applyReason: LibraryReason? = null
    private var triedReason: LibraryReason? = null
    private var sendReason: LibraryReason? = null
    private val _status = MutableStateFlow(OutboxStatus())
    /** What waits on this device and why, oldest first. */
    val status: StateFlow<OutboxStatus> = _status.asStateFlow()
    private val _changes = MutableSharedFlow<OutboxChange>(extraBufferCapacity = 256)
    /** Every change of fate from now on. */
    val changes: SharedFlow<OutboxChange> = _changes.asSharedFlow()

    // Taking changes

    /**
     * Takes [command], kept on disk before this returns. [library]: the library it is for when the caller knows it.
     * [fence]: only for a change that reflects what the person saw. [coalescing]: a key naming what the change replaces
     * (an episode's position); a waiting change with the same key gives way to this one.
     */
    suspend fun add(command: DomainCommand, library: String? = null, fence: ObservedRevision? = null,
                    coalescing: String? = null, madeMs: Long = System.currentTimeMillis()): OutboxTicket = mutex.withLock {
        val id = UUID.randomUUID().toString()
        fun refused(reason: LibraryReason): OutboxTicket {
            val fate = OutboxFate.Refused(reason)
            setFate(fate, id)
            return OutboxTicket(id, fate)
        }
        try { load() } catch (e: Exception) { return@withLock refused(keepingReason(e)) }
        val entry = Entry(id, library, command, fence, coalescing, madeMs)
        val at = if (coalescing == null) -1 else entries.indexOfFirst {
            it.coalesce == coalescing && it.id !in inFlight && it.path == null && it.library == library }
        if (at < 0 && entries.size >= capacity) return@withLock refused(reason("tooManyWaiting"))
        val old = if (at >= 0) entries.removeAt(at) else null
        entries.add(entry)
        try { save() } catch (e: Exception) {
            // Not kept, so not taken: what it would have replaced stays.
            entries.remove(entry)
            old?.let { entries.add(at, it) }
            return@withLock refused(keepingReason(e))
        }
        old?.let { setFate(OutboxFate.Replaced(id), it.id) }
        setFate(OutboxFate.Waiting, id)
        OutboxTicket(id, OutboxFate.Waiting)
    }

    /** The last fate known for [id] (recent changes only). */
    suspend fun fate(id: String): OutboxFate? = mutex.withLock { fates[id] }

    /** How many changes wait to go into the library. */
    suspend fun waitingCount(): Int = mutex.withLock { load(); entries.size }

    /** Reads what an earlier run kept, so [status] tells it before anything opens. Throws when it can't be read now. */
    suspend fun restore() = mutex.withLock { load() }

    /** Why the library can't take a change now, and why a home can't be sent one: null when nothing is in the way. */
    suspend fun waits(applying: LibraryReason?, sending: LibraryReason?) = mutex.withLock {
        applyReason = applying; sendReason = sending
        publish()
    }

    /** Waits for the fate of [id] to be final, or applied when [untilApplied]. Null for an unknown id. */
    suspend fun settled(id: String, untilApplied: Boolean = true): OutboxFate? {
        fun done(fate: OutboxFate) = fate.isFinal || (untilApplied && fate != OutboxFate.Waiting)
        var known: OutboxFate? = null
        val change = changes
            .onSubscription {
                known = mutex.withLock { fates[id] }
                known?.let { if (done(it)) emit(OutboxChange(id, it)) }
            }
            .first { (known == null) || (it.id == id && done(it.fate)) }
        return if (known == null) null else change.fate
    }

    // Applying

    /**
     * Applies what waits, in order, into [session], as far as it can take them now. Returns when this pass stops: all
     * applied, or the library can't take the next one yet (it is kept, and the next pass starts from it). A call while a
     * pass runs waits for it and then looks again, so nothing added meanwhile is left behind.
     */
    suspend fun drain(session: ColophonSession) = drain(session, from = { null }, cameIn = { false })

    /**
     * [drain] into a library that [from]'s records were brought into: a change taken for [from] goes in here too, also one
     * added while this runs. One already signed for [from] came in with its records when [cameIn] says so of its path.
     */
    internal suspend fun drain(session: ColophonSession, from: () -> String?, cameIn: (String) -> Boolean) = drainMutex.withLock {
        var attempts = 0
        while (attempts < 3) {
            val entry = mutex.withLock {
                try {
                    load()
                    session.libraryId?.let { library -> from()?.let { move(it, library, cameIn) } }
                } catch (e: Exception) { problem(e); return@withLock null }
                next()
            } ?: return@withLock
            when (apply(entry, session)) {
                Run.PROGRESSED -> attempts = 0
                Run.RETRY -> attempts += 1
                Run.BLOCKED -> return@withLock
            }
        }
    }

    private fun next(): Entry? = entries.firstOrNull { it.id !in inFlight }

    private fun move(from: String, to: String, cameIn: (String) -> Boolean) {
        for (entry in entries.filter { it.library == from && it.id !in inFlight }) {
            val path = entry.path
            if (path != null && cameIn(path)) finish(entry, OutboxFate.Applied(SessionWorker.operationIdOf(path) ?: ""))
            else { entry.library = to; entry.path = null }
        }
    }

    private enum class Run { PROGRESSED, RETRY, BLOCKED }

    private suspend fun apply(entry: Entry, session: ColophonSession): Run {
        val library = session.libraryId
        if (!session.hasUsableContent || library == null) return Run.BLOCKED
        mutex.withLock {
            // Bind a change made before the library was known; refuse one made for another library.
            if (entry.library == null) entry.library = library
            else if (entry.library != library) return finish(entry, OutboxFate.Refused(reason("forAnotherLibrary")))
            inFlight.add(entry.id)
        }
        try {
            // An earlier run signed it and stopped before it knew: the library says whether it is in.
            if (isIn(entry, session)) return applied(entry, library, session.homesConfigured)
            val fence = entry.fence
            if (fence != null && fence.context != session.observedRevision.context) return refuse(entry, "changedSinceSeen")
            try {
                session.performRecorded(entry.command, fence ?: session.observedRevision) { path -> recording(entry, path) }
                return applied(entry, library, session.homesConfigured)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // It may have gone in before what followed failed.
                if (isIn(entry, session)) return applied(entry, library, session.homesConfigured)
                // The library moved between reading its revision and writing: read it again. A fenced change was refused.
                if (e is SessionError.StaleRevision) return if (fence != null) refuse(entry, "changedSinceSeen") else Run.RETRY
                val final = finalReason(e)
                if (final != null) return mutex.withLock { finish(entry, OutboxFate.Refused(final)) }
                mutex.withLock { triedReason = waitingReason(e); publish() }
                return Run.BLOCKED
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            mutex.withLock { triedReason = waitingReason(e); publish() }
            return Run.BLOCKED
        } finally {
            withContext(NonCancellable) { mutex.withLock { inFlight.remove(entry.id) } }
        }
    }

    /** Keeps the operation signed for [entry] before the library stores it. A failure here stops the store too. */
    private suspend fun recording(entry: Entry, path: String) = mutex.withLock {
        val before = entry.path
        entry.path = path
        try { save() } catch (e: Exception) { entry.path = before; throw e }
    }

    private suspend fun isIn(entry: Entry, session: ColophonSession): Boolean {
        val path = mutex.withLock { entry.path } ?: return false
        return session.worker.holds(path)
    }

    private suspend fun applied(entry: Entry, library: String, hasHome: Boolean): Run = mutex.withLock {
        val operation = SessionWorker.operationIdOf(entry.path ?: "") ?: ""
        if (hasHome) unsent.add(Unsent(entry.id, library, entry.command.namespace, entry.command.kind, entry.madeMs, operation, System.currentTimeMillis()))
        if (unsent.size > 1_024) unsent.subList(0, unsent.size - 1_024).clear()
        triedReason = null
        finish(entry, OutboxFate.Applied(operation))
    }

    private suspend fun refuse(entry: Entry, code: String): Run = mutex.withLock { finish(entry, OutboxFate.Refused(reason(code))) }

    /**
     * An exchange with [library]'s homes that began at [startedMs] finished, with nothing refused: every change in the
     * library before it began is sent.
     */
    suspend fun synced(library: String, startedMs: Long) = mutex.withLock {
        try { load() } catch (e: Exception) { problem(e); return@withLock }
        val sent = unsent.filter { it.library == library && it.appliedMs < startedMs }
        if (sent.isEmpty()) return@withLock
        unsent.removeAll(sent.toSet())
        for (item in sent) setFate(OutboxFate.Sent(item.operation), item.id)
        saveOrSay()
    }

    /**
     * This device's copy of [library] was damaged and was set aside at [atMs]: the changes that were in it, and that no home is
     * known to have, are not in the fresh copy. They are refused with `copyDamaged`, never said to be sent, and listed in
     * [OutboxStatus.leftBehind], also after the app starts again. What still waits to go into the library stays. False when
     * that couldn't be kept: ask again.
     */
    suspend fun copySetAside(library: String, atMs: Long = System.currentTimeMillis()): Boolean = mutex.withLock {
        try { load() } catch (e: Exception) { problem(e); return@withLock false }
        val left = unsent.filter { it.library == library && it.appliedMs <= atMs }
        if (left.isEmpty()) return@withLock true
        unsent.removeAll(left.toSet())
        leftBehind.addAll(left)
        try { save() } catch (e: Exception) {
            leftBehind.removeAll(left.toSet()); unsent.addAll(0, left)
            problem(e)
            return@withLock false
        }
        for (item in left) setFate(damaged(), item.id)
        true
    }
    private fun damaged() = OutboxFate.Refused(LibraryReason(mapOf("code" to "copyDamaged", "homeHasIt" to true)))

    /** The person knows of these ([OutboxStatus.leftBehind]), by their IDs: they aren't listed any more. The copy that has them stays. */
    suspend fun forgetLeftBehind(ids: Collection<String>) = mutex.withLock {
        try { load() } catch (e: Exception) { problem(e); return@withLock }
        if (leftBehind.removeAll { it.id in ids }) saveOrSay()
    }

    /** This app left [library] on this device: what waits for it, or for its home, goes. Null: everything goes. */
    suspend fun removeAll(library: String? = null) = mutex.withLock {
        // What can't be read can't be kept apart by library: it is refused for another one when it can be.
        if (library != null) try { load() } catch (e: Exception) { problem(e); return@withLock }
        val gone = entries.filter { library == null || it.library == library }
        entries.removeAll(gone.toSet())
        unsent.removeAll { library == null || it.library == library }
        leftBehind.removeAll { library == null || it.library == library }
        for (entry in gone) setFate(OutboxFate.Refused(reason("forAnotherLibrary")), entry.id)
        loaded = true
        saveOrSay()
    }

    // Fates

    /** Its change is settled. A failure to save that is told, and costs nothing: the next run reads the library again. */
    private fun finish(entry: Entry, fate: OutboxFate): Run {
        entries.remove(entry)
        setFate(fate, entry.id)
        saveOrSay()
        return Run.PROGRESSED
    }

    private fun setFate(fate: OutboxFate, id: String) {
        fates.remove(id)
        fates[id] = fate
        if (fates.size > 512 + entries.size) {
            val stale = fates.entries.take(fates.size - 512 - entries.size).filter { it.value.isFinal }.map { it.key }
            stale.forEach(fates::remove)
        }
        _changes.tryEmit(OutboxChange(id, fate))
    }

    // Keeping

    private inline fun <T> withKey(body: (ByteArray) -> T): T {
        val key = secrets.key(KEY_NAME).use { secret -> secret.lend { it.copyOf() } }
        try { return body(key) } finally { key.fill(0) }
    }

    /** Reads what an earlier run left. Throws when the key or the file can't be read now: neither is ever taken as empty. */
    private fun load() {
        if (loaded) return
        if (file.isFile) {
            val sealed = file.readBytes()
            try {
                withKey { decode(open(sealed, it)) }
            } catch (_: AEADBadTagException) {
                // Sealed with a key this device no longer has: no one can read it. Said, not hidden.
                file.delete()
                _status.value = _status.value.copy(lost = true)
            }
        }
        loaded = true
        for (entry in entries) setFate(OutboxFate.Waiting, entry.id)
        for (item in unsent) setFate(OutboxFate.Applied(item.operation), item.id)
        for (item in leftBehind) setFate(damaged(), item.id)
        publish()
    }

    /** Writes everything that waits, sealed. Throws when it could not: the caller decides what that means. */
    private fun save() {
        if (entries.isEmpty() && unsent.isEmpty() && leftBehind.isEmpty()) Files.deleteIfExists(file.toPath())
        else withKey { AtomicFile.write(file, seal(encode().toByteArray(), it)) }
        _status.value = _status.value.copy(problem = null)
        publish()
    }

    private fun saveOrSay() { try { save() } catch (e: Exception) { problem(e) } }

    private fun problem(error: Exception) {
        _status.value = _status.value.copy(problem = keepingReason(error))
        publish()
    }

    private fun publish() {
        _status.value = _status.value.copy(leftBehind = leftBehind.map { OutboxItem(it.id, it.namespace, it.kind, it.madeMs, it.operation, damaged().reason) }, items =
            unsent.map { OutboxItem(it.id, it.namespace, it.kind, it.madeMs, it.operation, sendReason) } +
                entries.map { OutboxItem(it.id, it.command.namespace, it.command.kind, it.madeMs, null, applyReason ?: triedReason) })
    }

    private fun encode(): String = Json.write(mapOf("entries" to entries.map { e ->
        mapOf(
            "path" to e.path,
            "id" to e.id, "library" to e.library, "namespace" to e.command.namespace, "kind" to e.command.kind,
            "payload" to e.command.payloadJson, "coalesce" to e.coalesce, "madeMs" to e.madeMs,
            "fence" to e.fence?.let { mapOf("context" to it.context, "revision" to it.revision) },
        )
    }, "unsent" to unsent.map(::fields), "leftBehind" to leftBehind.map(::fields)))
    private fun fields(u: Unsent) = mapOf("id" to u.id, "library" to u.library, "namespace" to u.namespace, "kind" to u.kind, "madeMs" to u.madeMs,
        "operation" to u.operation, "appliedMs" to u.appliedMs)

    @Suppress("UNCHECKED_CAST")
    private fun decode(bytes: ByteArray) {
        val root = Json.obj(String(bytes, Charsets.UTF_8)) ?: throw StorageException.Unavailable("the outbox is not readable")
        // A read that stopped half way starts again.
        entries.clear(); unsent.clear(); leftBehind.clear()
        for ((name, list) in listOf("unsent" to unsent, "leftBehind" to leftBehind)) for (u in root[name] as? List<Map<String, Any?>> ?: emptyList()) {
            list.add(Unsent(u["id"] as? String ?: continue, u["library"] as? String ?: continue, u["namespace"] as? String ?: "",
                u["kind"] as? String ?: "", (u["madeMs"] as? Number)?.toLong() ?: 0, u["operation"] as? String ?: "",
                (u["appliedMs"] as? Number)?.toLong() ?: 0))
        }
        (root["entries"] as? List<Map<String, Any?>> ?: emptyList()).mapNotNullTo(entries) { e ->
            val id = e["id"] as? String ?: return@mapNotNullTo null
            val namespace = e["namespace"] as? String ?: return@mapNotNullTo null
            val kind = e["kind"] as? String ?: return@mapNotNullTo null
            val payload = e["payload"] as? String ?: return@mapNotNullTo null
            val fence = (e["fence"] as? Map<String, Any?>)?.let { f ->
                val context = f["context"] as? String ?: return@let null
                ObservedRevision(context, (f["revision"] as? Number)?.toLong() ?: 0)
            }
            Entry(id, e["library"] as? String, DomainCommand(namespace, kind, payload), fence, e["coalesce"] as? String,
                (e["madeMs"] as? Number)?.toLong() ?: 0, e["path"] as? String)
        }
    }

    companion object {
        private const val KEY_NAME = "colophon.outbox"
        private val random = SecureRandom()

        internal fun reason(code: String) = LibraryReason(mapOf("code" to code))

        /** The reason a change will never be made, or null when the library may take it later. */
        internal fun finalReason(error: Exception): LibraryReason? = when (error) {
            is SessionError.InvalidCommand -> reason("invalidChange")
            // A key that hasn't reached this device yet is not a refusal: the change waits for it.
            is com.luff.colophon.AccountException.Denied ->
                if (error.reason == AccountDenialReason.NOT_READABLE || error.reason == AccountDenialReason.UNAVAILABLE) null else reason("writeRefused")
            is com.luff.colophon.AccountException.Refused -> reason("writeRefused")
            is com.luff.colophon.AccountException.Malformed, is com.luff.colophon.AccountException.WrongObject,
            is com.luff.colophon.AccountException.Bound -> reason("invalidChange")
            else -> null
        }

        /** Why a change couldn't be kept on this device. */
        internal fun keepingReason(error: Exception): LibraryReason = when (DeviceMachine.fault(error)) {
            DeviceMachine.Fault.DeviceFull -> reason("deviceFull")
            DeviceMachine.Fault.KeysUnavailable -> reason("keysUnavailable")
            else -> reason("storageUnavailable")
        }

        /** Why a change the library may take later isn't in yet; null when the library's own state says it. */
        internal fun waitingReason(error: Exception): LibraryReason? = when (val fault = DeviceMachine.fault(error)) {
            DeviceMachine.Fault.DeviceFull -> reason("deviceFull")
            DeviceMachine.Fault.KeysUnavailable -> reason("keysUnavailable")
            DeviceMachine.Fault.StorageUnavailable -> reason("storageUnavailable")
            DeviceMachine.Fault.NewerFormat -> reason("updateRequired")
            // A record that isn't what it was, which the library's state doesn't say.
            is DeviceMachine.Fault.Unexpected ->
                if (error is StorageException) LibraryReason(mapOf("code" to "unexpected", "typeName" to fault.typeName)) else null
            else -> null
        }

        internal fun seal(plain: ByteArray, key: ByteArray): ByteArray {
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            return nonce + cipher.doFinal(plain)
        }

        internal fun open(sealed: ByteArray, key: ByteArray): ByteArray {
            if (sealed.size < 28) throw AEADBadTagException("too short to be sealed")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, sealed, 0, 12))
            return cipher.doFinal(sealed, 12, sealed.size - 12)
        }
    }
}

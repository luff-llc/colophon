package com.luff.colophon.session

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.security.SecureRandom
import java.util.UUID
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

/**
 * The device's outbox (foundation entry `foundation.outbox`), as the Swift SDK has it. A write is accepted whenever it
 * is made: opening, syncing, before the library is known. It is kept on disk before [add] returns, sealed with a key
 * the device keeps ([DeviceSecretStore], `colophon.outbox`), and applied in order once the library can take it.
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
    )

    val file = File(folder, "outbox.sealed")
    val capacity = maxOf(16, capacity)
    private val mutex = Mutex()
    private val drainMutex = Mutex()
    private var loaded = false
    private val entries = ArrayList<Entry>()
    private val inFlight = HashSet<String>()
    private val fates = LinkedHashMap<String, OutboxFate>()
    private val appliedAt = ArrayList<Triple<String, String, Long>>()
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
        loadIfNeeded()
        val entry = Entry(UUID.randomUUID().toString(), library, command, fence, coalescing, madeMs)
        val old = coalescing?.let { key -> entries.firstOrNull { it.coalesce == key && it.id !in inFlight && it.library == library } }
        if (old != null) {
            entries.remove(old)
            setFate(OutboxFate.Replaced(entry.id), old.id)
        } else if (entries.size >= capacity) {
            val fate = OutboxFate.Refused(reason("tooManyWaiting"))
            setFate(fate, entry.id)
            return@withLock OutboxTicket(entry.id, fate)
        }
        entries.add(entry)
        setFate(OutboxFate.Waiting, entry.id)
        save()
        OutboxTicket(entry.id, OutboxFate.Waiting)
    }

    /** The last fate known for [id] (recent changes only). */
    suspend fun fate(id: String): OutboxFate? = mutex.withLock { fates[id] }

    /** How many changes wait to go into the library. */
    suspend fun waitingCount(): Int = mutex.withLock { loadIfNeeded(); entries.size }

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
     * applied, or the library can't take the next one yet (it is kept, and the next pass starts from it).
     */
    suspend fun drain(session: ColophonSession) = drainMutex.withLock {
        var attempts = 0
        while (attempts < 3) {
            val entry = mutex.withLock { loadIfNeeded(); entries.firstOrNull { it.id !in inFlight } } ?: return@withLock
            when (apply(entry, session)) {
                Run.PROGRESSED -> attempts = 0
                Run.RETRY -> attempts += 1
                Run.BLOCKED -> return@withLock
            }
        }
    }

    private enum class Run { PROGRESSED, RETRY, BLOCKED }

    private suspend fun apply(entry: Entry, session: ColophonSession): Run {
        val library = session.libraryId
        if (!session.hasUsableContent || library == null) return Run.BLOCKED
        mutex.withLock {
            // Bind a change made before the library was known; refuse one made for another library.
            if (entry.library == null) entry.library = library
            else if (entry.library != library) {
                finish(entry.id, OutboxFate.Refused(reason("forAnotherLibrary")))
                save()
                return Run.PROGRESSED
            }
            inFlight.add(entry.id)
        }
        val fence = entry.fence
        val result = try {
            if (fence != null && fence.context != session.observedRevision.context) {
                mutex.withLock { finish(entry.id, OutboxFate.Refused(reason("changedSinceSeen"))) }
                Run.PROGRESSED
            } else {
                when (val receipt = session.perform(entry.command, fence ?: session.observedRevision)) {
                    is WriteReceipt.Saved -> mutex.withLock {
                        finish(entry.id, OutboxFate.Applied(receipt.operationId))
                        appliedAt.add(Triple(entry.id, receipt.operationId, System.currentTimeMillis()))
                        if (appliedAt.size > 1_024) appliedAt.subList(0, appliedAt.size - 1_024).clear()
                        Run.PROGRESSED
                    }
                    WriteReceipt.Queued -> Run.BLOCKED
                }
            }
        } catch (e: CancellationException) {
            mutex.withLock { inFlight.remove(entry.id) }
            throw e
        } catch (e: SessionError.StaleRevision) {
            // The library moved between reading its revision and writing: read it again. A fenced change was refused.
            if (fence != null) {
                mutex.withLock { finish(entry.id, OutboxFate.Refused(reason("changedSinceSeen"))) }
                Run.PROGRESSED
            } else Run.RETRY
        } catch (e: Exception) {
            val final = finalReason(e)
            if (final != null) {
                mutex.withLock { finish(entry.id, OutboxFate.Refused(final)) }
                Run.PROGRESSED
            } else Run.BLOCKED
        }
        mutex.withLock { inFlight.remove(entry.id); save() }
        return result
    }

    /** An exchange with a home finished at [atMs]: every change applied before it is sent. */
    suspend fun synced(atMs: Long) = mutex.withLock {
        val sent = appliedAt.filter { it.third <= atMs }
        appliedAt.removeAll { it.third <= atMs }
        for ((id, operation, _) in sent) setFate(OutboxFate.Sent(operation), id)
    }

    /** Leaving the library on this device: what waits for it goes. */
    suspend fun removeAll() = mutex.withLock {
        for (entry in entries) setFate(OutboxFate.Refused(reason("forAnotherLibrary")), entry.id)
        entries.clear()
        file.delete()
    }

    // Fates

    private fun finish(id: String, fate: OutboxFate) {
        entries.removeAll { it.id == id }
        setFate(fate, id)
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

    private fun sealingKey(): ByteArray? = try {
        secrets.key(KEY_NAME).use { secret -> secret.lend { it.copyOf() } }
    } catch (_: Exception) {
        null
    }

    /** Reads what an earlier run left, once its key can be read. Changes taken before then go after the ones read. */
    private fun loadIfNeeded() {
        if (loaded) return
        val key = sealingKey() ?: return
        loaded = true
        if (!file.isFile) return
        try {
            val stored = decode(open(file.readBytes(), key))
            val taken = entries.toList()
            entries.clear()
            entries.addAll(stored)
            entries.addAll(taken.filter { new -> stored.none { it.id == new.id } })
            for (entry in stored) setFate(OutboxFate.Waiting, entry.id)
        } catch (_: Exception) {
            // Sealed with a key this device no longer has: it can't be read by anyone.
            file.delete()
        } finally {
            key.fill(0)
        }
    }

    private fun save() {
        if (!loaded) return
        val key = sealingKey() ?: return
        try {
            if (entries.isEmpty()) { file.delete(); return }
            AtomicFile.write(file, seal(encode(entries).toByteArray(), key))
        } catch (_: Exception) {
            // Kept in memory; the next change saves again.
        } finally {
            key.fill(0)
        }
    }

    private fun encode(entries: List<Entry>): String = Json.write(mapOf("entries" to entries.map { e ->
        mapOf(
            "id" to e.id, "library" to e.library, "namespace" to e.command.namespace, "kind" to e.command.kind,
            "payload" to e.command.payloadJson, "coalesce" to e.coalesce, "madeMs" to e.madeMs,
            "fence" to e.fence?.let { mapOf("context" to it.context, "revision" to it.revision) },
        )
    }))

    @Suppress("UNCHECKED_CAST")
    private fun decode(bytes: ByteArray): List<Entry> {
        val root = Json.obj(String(bytes, Charsets.UTF_8)) ?: return emptyList()
        return (root["entries"] as? List<Map<String, Any?>> ?: emptyList()).mapNotNull { e ->
            val id = e["id"] as? String ?: return@mapNotNull null
            val namespace = e["namespace"] as? String ?: return@mapNotNull null
            val kind = e["kind"] as? String ?: return@mapNotNull null
            val payload = e["payload"] as? String ?: return@mapNotNull null
            val fence = (e["fence"] as? Map<String, Any?>)?.let { f ->
                val context = f["context"] as? String ?: return@let null
                ObservedRevision(context, (f["revision"] as? Number)?.toLong() ?: 0)
            }
            Entry(id, e["library"] as? String, DomainCommand(namespace, kind, payload), fence, e["coalesce"] as? String,
                (e["madeMs"] as? Number)?.toLong() ?: 0)
        }
    }

    companion object {
        private const val KEY_NAME = "colophon.outbox"
        private val random = SecureRandom()

        internal fun reason(code: String) = LibraryReason(mapOf("code" to code))

        /** The reason a change will never be made, or null when the library may take it later. */
        internal fun finalReason(error: Exception): LibraryReason? = when (error) {
            is SessionError.InvalidCommand -> reason("invalidChange")
            is com.luff.colophon.AccountException.Denied, is com.luff.colophon.AccountException.Refused -> reason("writeRefused")
            is com.luff.colophon.AccountException.Malformed, is com.luff.colophon.AccountException.WrongObject,
            is com.luff.colophon.AccountException.Bound -> reason("invalidChange")
            else -> null
        }

        private fun seal(plain: ByteArray, key: ByteArray): ByteArray {
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            return nonce + cipher.doFinal(plain)
        }

        private fun open(sealed: ByteArray, key: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, sealed, 0, 12))
            return cipher.doFinal(sealed, 12, sealed.size - 12)
        }
    }
}

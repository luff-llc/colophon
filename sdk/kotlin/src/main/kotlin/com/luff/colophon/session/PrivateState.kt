package com.luff.colophon.session

import com.luff.colophon.RefusedChange
import com.luff.colophon.SavedPart
import com.luff.colophon.SavedState
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Where the 32-byte device-held key that seals saved state lives (spec §17.2). A cache key, not an identity: losing
 * it makes the engine replay the history. It must never leave this device. On Android: `KeystoreDeviceSecrets`.
 */
interface DeviceSecretStore {
    /** The key for `account`, created on first use. The caller closes the returned copy. */
    fun key(account: String): SecretBytes
    fun remove(account: String)
}

/** A process-lifetime store for tests and previews. */
class MemoryDeviceSecrets : DeviceSecretStore {
    private val keys = HashMap<String, ByteArray>()
    @Synchronized override fun key(account: String): SecretBytes =
        SecretBytes.adopt(keys.getOrPut(account) { ByteArray(32).also(java.security.SecureRandom()::nextBytes) }.copyOf())
    @Synchronized override fun remove(account: String) { keys.remove(account)?.fill(0) }
}

/** Where the sessions of an app keep the count of pairings for each library, and the one lock they change it under. */
internal object PairingLedgerFiles {
    /** A JVM can't hold two file locks on one file, so sessions in one process wait here first. */
    private val monitors = java.util.concurrent.ConcurrentHashMap<String, Any>()

    fun of(directory: File, library: String, part: String) = File(directory, "pairing-ledger-$library.$part")

    fun <T> locked(directory: File, body: () -> T): T {
        directory.mkdirs()
        val file = File(directory, "pairing-ledger.lock")
        synchronized(monitors.computeIfAbsent(file.canonicalPath) { Any() }) {
            java.nio.channels.FileChannel.open(file.toPath(), java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.WRITE).use { channel ->
                return channel.lock().use { body() }
            }
        }
    }

    /**
     * Forgets [library]'s count, then its device key by [forgetKey], in one step for the other sessions. A count that can't be
     * deleted keeps no key here: it then closes the first hour after the app came back.
     */
    fun forget(directory: File, library: String, forgetKey: () -> Unit) {
        try {
            locked(directory) {
                // The mark goes first: a count without one still opens, one that is missing beside it counts as spent.
                for (part in listOf("generation", "bin")) Files.deleteIfExists(of(directory, library, part).toPath())
                forgetKey()
            }
        } catch (_: java.io.IOException) { forgetKey() }
    }
}

/** An entry of a library's history that its home served or took: its number and its digest. */
internal data class KnownHead(val seq: Long, val digest: String) {
    companion object {
        /** Where the history goes with [entry], as its file holds it. */
        fun of(entry: ByteArray): KnownHead? = try {
            val body = java.util.Base64.getDecoder().decode(Json.obj(entry.toString(Charsets.UTF_8))?.string("body") ?: "")
            (Json.obj(body.toString(Charsets.UTF_8))?.get("seq") as? Number)?.let { seq ->
                KnownHead(seq.toLong(), java.security.MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }) }
        } catch (_: IllegalArgumentException) { null }
    }
}

/** How far a library's history went at its homes, and the addresses of the [homes] that had it that far. */
internal data class HistoryMark(val head: KnownHead, val homes: List<String>)

/**
 * How far the history of each library went at its homes, as they told this app: one small file for each library, outside
 * its records and the engine's saved state. It only ever goes on, and stays when the library is left or its records are set
 * aside, so a home that later serves less is found out. Each is authenticated with a key of this device
 * ([DeviceSecretStore], `colophon.history`): one that was changed or can't be read counts as none, and the next sync writes it
 * anew. A key that can't be read now is thrown as it came, for it says nothing of the file.
 */
internal class HistoryMarks(private val directory: File, private val secrets: DeviceSecretStore) {
    private fun file(library: String) = File(directory, "history-$library.json")

    fun read(library: String): HistoryMark? {
        val fields = try { AtomicFile.read(file(library), 65_536)?.let { Json.obj(it.toString(Charsets.UTF_8)) } } catch (_: java.io.IOException) { null } ?: return null
        val seq = fields.string("seq")?.toLongOrNull()?.takeIf { it > 0 } ?: return null
        val mark = HistoryMark(KnownHead(seq, fields.string("digest") ?: return null), fields.list("homes").orEmpty().filterIsInstance<String>())
        val held = fields.string("mac") ?: return null
        return mark.takeIf { java.security.MessageDigest.isEqual(mac(library, mark).toByteArray(), held.toByteArray()) }
    }

    /** [homes] had the history as far as [head]. */
    fun raise(library: String, head: KnownHead, homes: List<String>) = synchronized(writing) {
        val old = read(library)
        val mark = when {
            old == null || old.head.seq < head.seq -> HistoryMark(head, homes.distinct().take(MAXIMUM_HOMES))
            old.head == head -> HistoryMark(head, (old.homes + homes).distinct().take(MAXIMUM_HOMES))
            else -> old
        }
        if (mark != old) AtomicFile.write(file(library), Json.write(mapOf("seq" to mark.head.seq.toString(), "digest" to mark.head.digest,
            "homes" to mark.homes, "mac" to mac(library, mark))).toByteArray())
    }

    private fun mac(library: String, mark: HistoryMark): String = secrets.key("colophon.history").use { secret ->
        secret.lend { key ->
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            mac.init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
            mac.doFinal(Json.write(listOf(library, mark.head.seq.toString(), mark.head.digest, mark.homes)).toByteArray())
                .joinToString("") { "%02x".format(it) }
        }
    }

    private companion object { val writing = Any(); const val MAXIMUM_HOMES = 8 }
}

/** Replaces a small private file atomically (write a sibling, sync, rename). */
internal object AtomicFile {
    fun write(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.${System.nanoTime()}.tmp")
        FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
        try {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        syncDirectory(file.parentFile)
    }
    /** Makes the rename durable: the directory entry is flushed, as the Swift store does (a crash cannot bring the old file back). */
    private fun syncDirectory(dir: File?) {
        if (dir == null) return
        try {
            java.nio.channels.FileChannel.open(dir.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
        } catch (_: java.io.IOException) {
            // A platform that cannot open a directory (not Linux, Android or macOS) has no directory flush to give.
        }
    }
    fun read(file: File, maximumBytes: Int): ByteArray? {
        if (!file.isFile) return null
        if (file.length() > maximumBytes) throw StorageException.LimitExceeded()
        return file.readBytes()
    }
}

/** Small durable state in the private directory: which account, whether the person left, what was shown. */
internal class SessionJournal(
    var account: String? = null,
    var left: Boolean = false,
    var shownSeq: ULong = 0u,
    var shownTransitions: List<String> = listOf(),
    /** Activations above `shownSeq` the person marked seen one by one. */
    var seenActivations: Set<ULong> = setOf(),
    /** Homes that hold this host's delivery routes (true), or said they offer no registration (false). */
    var routes: Map<String, Boolean> = mapOf(),
    /** Removal follow-ups the person answered, by activation seq. */
    var answeredRemovals: Set<ULong> = setOf(),
    /** Changes signed here that no home took, the newest: a note for telling the person when one stands after all. */
    var refused: List<RefusedChange> = listOf(),
    /** What this device does by itself and the homes refused. */
    var heldOff: List<HeldOff> = listOf(),
    /** This host made the library. */
    var madeHere: Boolean = false,
    /** The library was made here and its set-up (its homes, this device's member) is not finished: the next create goes on with it. */
    var setupPending: Boolean = false,
) {
    /** [what] (`upkeep`, or a due change's ID) is not done again on [head] before [until]. */
    data class HeldOff(val what: String, val head: String, val until: Long, val code: String)


    fun encode(): ByteArray = Json.write(mapOf(
        "account" to account, "left" to left, "shownSeq" to shownSeq.toString(), "shownTransitions" to shownTransitions,
        "seenActivations" to seenActivations.map { it.toString() }, "routes" to routes,
        "answeredRemovals" to answeredRemovals.map { it.toString() },
        "refused" to refused.map { mapOf("seq" to it.seq.toString(), "digest" to it.digest) },
        "heldOff" to heldOff.map { mapOf("what" to it.what, "head" to it.head, "until" to it.until.toString(), "code" to it.code) },
        "madeHere" to madeHere, "setupPending" to setupPending,
    )).toByteArray(Charsets.UTF_8)

    companion object {
        @Suppress("UNCHECKED_CAST")
        fun decode(bytes: ByteArray): SessionJournal {
            val m = Json.obj(bytes.toString(Charsets.UTF_8)) ?: throw StorageException.Unavailable("the session journal is not readable")
            return SessionJournal(
                account = m.string("account"),
                left = m["left"] as? Boolean ?: false,
                shownSeq = m.string("shownSeq")?.toULongOrNull() ?: 0u,
                shownTransitions = (m.list("shownTransitions") ?: listOf()).filterIsInstance<String>(),
                seenActivations = (m.list("seenActivations") ?: listOf()).mapNotNull { (it as? String)?.toULongOrNull() }.toSet(),
                routes = (m.obj("routes") ?: mapOf()).mapNotNull { (k, v) -> (v as? Boolean)?.let { k to it } }.toMap(),
                answeredRemovals = (m.list("answeredRemovals") ?: listOf()).mapNotNull { (it as? String)?.toULongOrNull() }.toSet(),
                refused = (m.list("refused") ?: listOf()).mapNotNull { r ->
                    val change = r as? Map<String, Any?> ?: return@mapNotNull null
                    RefusedChange(change.string("seq")?.toULongOrNull() ?: return@mapNotNull null, change.string("digest") ?: return@mapNotNull null)
                },
                heldOff = (m.list("heldOff") ?: listOf()).mapNotNull { r ->
                    val held = r as? Map<String, Any?> ?: return@mapNotNull null
                    HeldOff(held.string("what") ?: return@mapNotNull null, held.string("head") ?: return@mapNotNull null,
                        held.string("until")?.toLongOrNull() ?: return@mapNotNull null, held.string("code") ?: return@mapNotNull null)
                },
                madeHere = m["madeHere"] as? Boolean ?: false,
                setupPending = m["setupPending"] as? Boolean ?: false,
            )
        }
        private const val MAXIMUM_BYTES = 8 * 1024 * 1024
        fun file(privateDirectory: File) = File(privateDirectory, "session.json")
        fun read(file: File): SessionJournal? = AtomicFile.read(file, MAXIMUM_BYTES)?.let(::decode)
    }
}

/**
 * The engine's sealed saved state per account, in the private directory: a cache, never an authority. A missing or
 * wrong one makes the engine replay the history.
 *
 * One folder per account, named with this layout's number: `verifier` and `checkpoint` (small, written each save) and
 * one file per part under `parts/`. A part's name ends in an ID made from its content, so a save writes only the parts
 * the engine made since the last one and removes those the state no longer names. Parts are written before the header, so
 * a save cut short leaves a state that still opens. Anything an earlier layout left is deleted, never read.
 *
 * `verifier` alone is a state too: the history this app verified and how far each home had it. The engine then reads every
 * record again.
 */
internal class SavedStateCache(private val directory: File) {
    private fun folder(account: String): File {
        require(account.length == 64 && account.all { it in '0'..'9' || it in 'a'..'f' }) { "an account ID is 64 hex" }
        return File(directory, "saved-$LAYOUT-$account")
    }

    fun load(account: String): SavedState? = try {
        val folder = folder(account)
        directory.listFiles { f -> f.name.startsWith("saved-") && f.name != folder.name && account in f.name }?.forEach { it.deleteRecursively() }
        val verifier = AtomicFile.read(File(folder, "verifier"), MAXIMUM_BYTES)
        val checkpoint = AtomicFile.read(File(folder, "checkpoint"), MAXIMUM_BYTES)
        if (verifier == null) null else SavedState(verifier, checkpoint ?: ByteArray(0),
            if (checkpoint == null) listOf() else parts(folder).map { SavedPart(it.name.replace('~', '/'), it.readBytes()) }, listOf())
    } catch (_: java.io.IOException) {
        null
    }

    /** Stores [state]: the parts it made, then its header, then without the parts it neither made nor kept. */
    fun save(account: String, state: SavedState) {
        val folder = folder(account)
        val made = state.parts.associateBy { fileName(it.namespace) }
        for ((name, part) in made) AtomicFile.write(File(folder, "parts/$name"), part.bytes)
        AtomicFile.write(File(folder, "verifier"), state.verifier)
        AtomicFile.write(File(folder, "checkpoint"), state.checkpoint)
        val named = made.keys + state.kept.map(::fileName)
        for (file in parts(folder)) if (file.name !in named) file.delete()
    }

    fun remove(account: String) { folder(account).deleteRecursively() }

    /**
     * Before this app's records are set aside with [label]: what the engine had read of them goes beside too, for it says
     * nothing of the records that come in their place. The `verifier` stays, so a home that shows less of the history than
     * this app knows still isn't believed.
     */
    fun setAside(label: String) {
        for (folder in directory.listFiles { f -> f.isDirectory && f.name.startsWith("saved-$LAYOUT-") }.orEmpty()) {
            val beside = File(directory, "engine $label/${folder.name}")
            for (name in listOf("checkpoint", "parts")) {
                val from = File(folder, name)
                if (!from.exists()) continue
                if (!beside.isDirectory && !beside.mkdirs() || !from.renameTo(File(beside, name))) throw StorageException.Unavailable("cannot set $name aside")
            }
        }
    }

    private fun parts(folder: File): List<File> = File(folder, "parts").listFiles()?.filter { !it.name.startsWith(".") }?.sortedBy { it.name } ?: listOf()
    /** A part's name as a file name: its `/` become `~`, which no part name holds. */
    private fun fileName(part: String) = part.replace('/', '~')

    private companion object {
        const val LAYOUT = 2
        const val MAXIMUM_BYTES = 64 * 1024 * 1024
    }
}

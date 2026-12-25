package com.luff.colophon.session

import com.luff.colophon.RefusedChange
import com.luff.colophon.SavedPart
import com.luff.colophon.SavedState
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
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
) {
    /** [what] (`upkeep`, or a due change's ID) is not done again on [head] before [until]. */
    data class HeldOff(val what: String, val head: String, val until: Long, val code: String)


    fun encode(): ByteArray = Json.write(mapOf(
        "account" to account, "left" to left, "shownSeq" to shownSeq.toString(), "shownTransitions" to shownTransitions,
        "seenActivations" to seenActivations.map { it.toString() }, "routes" to routes,
        "answeredRemovals" to answeredRemovals.map { it.toString() },
        "refused" to refused.map { mapOf("seq" to it.seq.toString(), "digest" to it.digest) },
        "heldOff" to heldOff.map { mapOf("what" to it.what, "head" to it.head, "until" to it.until.toString(), "code" to it.code) },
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
            )
        }
    }
}

/**
 * The engine's sealed saved state per account, in the private directory. It is sealed under the device key by the
 * core; a file that fails its seal is ignored by the engine (the history replays), and a file this code cannot parse
 * is ignored here.
 */
internal class SavedStateCache(private val directory: File) {
    private fun file(account: String): File {
        require(account.length == 64 && account.all { it in '0'..'9' || it in 'a'..'f' }) { "an account ID is 64 hex" }
        return File(directory, "saved-$account.bin")
    }
    fun load(account: String): SavedState? = try {
        AtomicFile.read(file(account), 64 * 1024 * 1024)?.let { decode(it) }
    } catch (_: Exception) {
        null
    }
    /** A save hands only the parts it made and names the earlier ones it still uses (`kept`): this one file holds them all. */
    fun save(account: String, state: SavedState) {
        val made = state.parts.map { it.namespace }.toSet()
        val keep = state.kept.toSet()
        val earlier = if (keep.isEmpty()) emptyList() else load(account)?.parts.orEmpty().filter { it.namespace in keep && it.namespace !in made }
        AtomicFile.write(file(account), encode(SavedState(state.verifier, state.checkpoint, state.parts + earlier, listOf())))
    }

    private fun encode(s: SavedState): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeInt(1)
            d.writeInt(s.verifier.size); d.write(s.verifier)
            d.writeInt(s.checkpoint.size); d.write(s.checkpoint)
            d.writeInt(s.parts.size)
            for (p in s.parts) {
                val ns = p.namespace.toByteArray(Charsets.UTF_8)
                d.writeInt(ns.size); d.write(ns); d.writeInt(p.bytes.size); d.write(p.bytes)
            }
        }
        return out.toByteArray()
    }
    private fun decode(bytes: ByteArray): SavedState? {
        val d = DataInputStream(bytes.inputStream())
        if (d.readInt() != 1) return null
        fun field(): ByteArray { val n = d.readInt(); require(n in 0..bytes.size); return ByteArray(n).also { d.readFully(it) } }
        val verifier = field(); val checkpoint = field()
        val count = d.readInt(); require(count in 0..4096)
        val parts = (0 until count).map { SavedPart(field().toString(Charsets.UTF_8), field()) }
        return SavedState(verifier, checkpoint, parts, listOf())
    }
}

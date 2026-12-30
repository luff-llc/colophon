package com.luff.colophon.session

import com.luff.colophon.HostRead
import com.luff.colophon.HostSource
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.util.UUID

/** A path the medium holds and the provider's content-version token for it (null: no cheap version). */
data class MediumEntry(val path: String, val version: String?)

/** Exact bytes to store at a path. */
class MediumWrite(val path: String, val bytes: ByteArray)

sealed class StorageException(message: String) : IOException(message) {
    /** The medium cannot answer now. Never read as "empty". */
    class Unavailable(val reason: String) : StorageException(reason)
    class InvalidPath(val path: String) : StorageException("Invalid record path: $path")
    /** Immutable bytes already exist at the path and differ. */
    class Conflict(val path: String) : StorageException("Immutable record conflict: $path")
    class LimitExceeded : StorageException("Storage limit exceeded")
}

/** Records [RecordMedium.setAside] moved, as they lie there: reading them writes, completes and removes nothing. */
interface RecordsAside {
    /** What [RecordMedium.setAside] was given. */
    val label: String
    /** Every path there. One that can't be listed throws. */
    fun paths(): List<String>
    fun read(path: String): ByteArray
}

/**
 * Where an account's records live: the host's record store of docs/bindings-05.md. Every call is synchronous (the
 * engine's `HostSource` callbacks run on the engine's lane and need the bytes at once) and thread-safe. A medium must
 * not call into the engine.
 */
interface RecordMedium {
    /** Every path held, with versions, in one batch. A listing that cannot be completed throws: an error is never an empty store. */
    fun listing(): List<MediumEntry>
    /** The exact bytes at `path`. Missing or unreadable throws [StorageException.Unavailable]. */
    fun read(path: String): ByteArray
    /** Whether `path` is held. Like [listing], a medium that can't answer throws. */
    fun holds(path: String): Boolean = listing().any { it.path == path }
    /** A blob chunk's ciphertext; empty means "not held here" (the engine fetches it from a home). */
    fun readBlob(path: String): ByteArray
    /**
     * Stores every write, in order, or none. Exact duplicates are idempotent; different bytes at an existing path are
     * [StorageException.Conflict] except at a replaceable path (`state/`, `heads/`).
     */
    fun write(writes: List<MediumWrite>)
    /** Removes `path`, if it is held. Only this device's own request (`requests/<member ID>.json`) is ever removed: no other device needs it. */
    fun forget(path: String)
    /**
     * Moves everything held to a place beside it that no app opens, named with [label], and leaves nothing here. Nothing is
     * deleted. A medium that can't do that throws, and has changed nothing.
     */
    fun setAside(label: String) { throw StorageException.Unavailable("This storage can't set its records aside") }
    /** What [setAside] moved. */
    fun asides(): List<RecordsAside> = listOf()
    /** Wake-up hints when something changes (this process's own writes included). A hint carries nothing: list again. */
    fun changes(): Flow<Unit>
}

object RecordPaths {
    /** The largest stored object (docs/bindings-05.md §5: a request or entry blob is 40 MiB). */
    const val MAXIMUM_BYTES = 40 * 1024 * 1024

    /** A relative path of at most 512 bytes, in components that are neither empty nor hidden. */
    fun validate(path: String) {
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > 512 || bytes.contains(0) || bytes.contains(92) || bytes.first() == 47.toByte() || bytes.last() == 47.toByte()) {
            throw StorageException.InvalidPath(path)
        }
        for (part in path.split('/')) {
            if (part.isEmpty() || part.toByteArray(Charsets.UTF_8).size > 255 || part.startsWith(".")) throw StorageException.InvalidPath(path)
        }
    }
    /** Live slots and head marks are replaced by newer bytes; everything else is immutable. */
    fun isReplaceable(path: String) = path.startsWith("state/") || path.startsWith("heads/")
    fun isBlob(path: String) = path.startsWith("blobs/")

    /**
     * Whether [held] at [path] is a live value newer than [new]: a slot never goes back to a lower clock. Another
     * session on the same store may have saved a newer position since this one read it.
     */
    fun isNewer(path: String, held: ByteArray, new: ByteArray): Boolean {
        if (!path.startsWith("state/")) return false
        val a = liveClock(held) ?: return false
        val b = liveClock(new) ?: return false
        return a > b
    }

    private fun liveClock(bytes: ByteArray): Long? {
        val body = Json.obj(bytes.toString(Charsets.UTF_8))?.get("body") as? String ?: return null
        val text = try { java.util.Base64.getDecoder().decode(body) } catch (_: IllegalArgumentException) { return null }
        return (Json.obj(text.toString(Charsets.UTF_8))?.get("clock") as? Number)?.toLong()
    }
}

/** The record source the engine reads through: the medium, nothing else. It never calls the engine. */
class MediumSource(private val medium: RecordMedium) : HostSource {
    override fun read(path: String): ByteArray = medium.read(path)
    /** One answer per path, in order: a path that can't be read now answers with its error. */
    override fun readMany(paths: List<String>): List<HostRead> = paths.map { path ->
        try {
            HostRead(medium.read(path), null)
        } catch (e: StorageException) {
            HostRead(ByteArray(0), e.message ?: e.toString())
        }
    }
    override fun readBlob(path: String): ByteArray = medium.readBlob(path)
}

/** An in-memory medium for tests and previews, with the folder's all-or-none contract. */
class MemoryMedium(files: Map<String, ByteArray> = mapOf()) : RecordMedium {
    private val lock = Any()
    private val files = HashMap(files)
    private val versions = HashMap<String, Long>().also { v -> files.keys.forEach { v[it] = 0 } }
    private var generation = 0L
    private val hints = MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    fun snapshot(): Map<String, ByteArray> = synchronized(lock) { HashMap(files) }
    fun copy(): MemoryMedium = MemoryMedium(snapshot())
    /** Puts bytes without the immutability check (a test of an outside change). */
    fun put(path: String, bytes: ByteArray) {
        synchronized(lock) { files[path] = bytes; generation++; versions[path] = generation }
        hints.tryEmit(Unit)
    }

    override fun forget(path: String) { synchronized(lock) { files.remove(path); versions.remove(path); generation++ } }

    private val aside = LinkedHashMap<String, Map<String, ByteArray>>()
    override fun asides(): List<RecordsAside> = synchronized(lock) { aside.map { (label, files) -> object : RecordsAside {
        override val label = label
        override fun paths() = files.keys.sorted()
        override fun read(path: String) = files[path] ?: throw StorageException.Unavailable("Missing record: $path")
    } } }
    override fun setAside(label: String) {
        synchronized(lock) { aside[label] = HashMap(files); files.clear(); versions.clear(); generation++ }
        hints.tryEmit(Unit)
    }

    override fun listing(): List<MediumEntry> = synchronized(lock) { files.keys.sorted().map { MediumEntry(it, (versions[it] ?: 0).toString()) } }
    override fun read(path: String): ByteArray = synchronized(lock) { files[path] ?: throw StorageException.Unavailable("Missing record: $path") }
    override fun readBlob(path: String): ByteArray = synchronized(lock) { files[path] ?: ByteArray(0) }
    override fun write(writes: List<MediumWrite>) {
        synchronized(lock) {
            for (w in writes) {
                RecordPaths.validate(w.path)
                if (w.bytes.size > RecordPaths.MAXIMUM_BYTES) throw StorageException.LimitExceeded()
            }
            val undo = ArrayList<Pair<String, ByteArray?>>()
            try {
                for (w in writes) {
                    val old = files[w.path]
                    if (old != null && old.contentEquals(w.bytes)) continue
                    if (old != null && !RecordPaths.isReplaceable(w.path)) throw StorageException.Conflict(w.path)
                    if (old != null && RecordPaths.isNewer(w.path, old, w.bytes)) continue
                    undo.add(w.path to old)
                    files[w.path] = w.bytes
                }
            } catch (e: Exception) {
                for ((p, old) in undo.asReversed()) if (old == null) files.remove(p) else files[p] = old
                throw e
            }
            generation++
            for (w in writes) versions[w.path] = generation
        }
        hints.tryEmit(Unit)
    }
    override fun changes(): Flow<Unit> = hints.asSharedFlow()
}

/**
 * A folder of record files (an app's private directory on Android, a temporary directory in tests). Each [write] is
 * all or none, across a failure or a kill at any step, as the Swift `FolderMedium`'s journal is:
 *
 * 1. nothing is staged until no write conflicts;
 * 2. every file of the batch is written and synchronised in `.colophon/staging/<id>/`;
 * 3. a commit record naming each path, its staged file and its SHA-256 is written, synchronised and renamed to
 *    `.colophon/commit-<id>`: this is the commit point;
 * 4. each file moves into place;
 * 5. the record is removed, then the staging directory.
 *
 * A failure before the commit point removes what was staged and throws: nothing is published. A failure after it
 * throws and leaves the record and every staged file not yet moved: the batch rolls forward, and every later call of
 * this or any process (listing, read, write) completes it first, so a reader never sees half a batch (if it cannot be
 * completed, the call throws `Unavailable` instead). Staging without a record is removed at the first call. Paths
 * are validated, never followed through a symbolic link, and hidden files are not listed. Thread-safe within one
 * process; one process per folder (Android app-private storage).
 */
class FolderMedium(val root: File) : RecordMedium {
    /** Shared by every object on this folder, so that a save one of them left is completed before another writes. */
    private val lock = folders.computeIfAbsent(root.canonicalPath) { Folder() }
    init { lock.unsettled = true }
    private val control = File(root, ".colophon")
    private val staging = File(control, "staging")
    private val hints = MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    private class Folder {
        /** True while a committed batch may be waiting (at the first call, and after a failure past the commit point). */
        @Volatile var unsettled = true
    }
    private companion object {
        val folders = java.util.concurrent.ConcurrentHashMap<String, Folder>()
    }
    /** Test hook: called before each step (`stage:<path>`, `commit`, `move:<path>`); a throw is an injected failure. */
    internal var fault: ((String) -> Unit)? = null

    private fun file(path: String): File {
        RecordPaths.validate(path)
        val f = File(root, path)
        // No component may be a symbolic link (a link in an app's private folder is never ours).
        var p: File? = f
        while (p != null && p != root) {
            if (Files.isSymbolicLink(p.toPath())) throw StorageException.InvalidPath(path)
            p = p.parentFile
        }
        return f
    }

    /** Completes every committed batch and removes staging that never reached a record. Throws if a batch cannot be completed. */
    private fun settle() {
        if (!lock.unsettled) return
        synchronized(lock) {
            if (!lock.unsettled) return
            if (!root.isDirectory && !root.mkdirs()) throw StorageException.Unavailable("cannot create ${root.path}")
            try {
                val journal = control.listFiles() ?: if (Files.notExists(control.toPath())) emptyArray()
                    else throw StorageException.Unavailable("cannot list ${control.path}")
                journal.filter { it.name.startsWith("commit-") }.sortedBy { it.lastModified() }.forEach { applyCommit(it, late = true) }
                staging.listFiles()?.forEach { dir -> if (Files.notExists(File(control, "commit-${dir.name}").toPath())) dir.deleteRecursively() }
                journal.filter { it.name.startsWith(".commit-") }.forEach { it.delete() }
            } catch (e: StorageException) {
                throw e
            } catch (e: Exception) {
                throw StorageException.Unavailable("a recorded batch could not be completed: ${e.message}")
            }
            lock.unsettled = false
        }
    }

    private class Entry(val staged: String, val digest: String, val path: String)
    private fun entries(commit: File): List<Entry> = commit.readLines(Charsets.UTF_8).filter { it.isNotEmpty() }.map { line ->
        val parts = line.split(' ', limit = 3)
        if (parts.size != 3) throw StorageException.Unavailable("unreadable batch record ${commit.name}")
        Entry(parts[0], parts[1], parts[2])
    }

    /**
     * Moves a committed batch's staged files into place (idempotent: an entry whose staged file is gone must already be
     * in place with its bytes), then removes the record and the staging directory. A failure leaves both for the next call.
     * [late]: a batch an earlier call left, so another session may have saved a newer live value since: that one stays.
     */
    private fun applyCommit(commit: File, late: Boolean = false) {
        val id = commit.name.removePrefix("commit-")
        val dir = File(staging, id)
        for (e in entries(commit)) {
            val staged = File(dir, e.staged)
            val target = file(e.path)
            if (!staged.exists()) {
                val present = if (target.isFile) Files.readAllBytes(target.toPath()) else null
                if (present == null || sha256(present) != e.digest) throw StorageException.Unavailable("batch $id lost the staged file of ${e.path}")
                continue
            }
            fault?.invoke("move:${e.path}")
            if (late && target.isFile && RecordPaths.isNewer(e.path, Files.readAllBytes(target.toPath()), Files.readAllBytes(staged.toPath()))) continue
            target.parentFile?.mkdirs()
            if (RecordPaths.isReplaceable(e.path)) {
                // The staged bytes stay until the batch is done: were it left here, they are what a later value is compared with.
                val moving = File(dir, "${e.staged}.move")
                Files.copy(staged.toPath(), moving.toPath(), StandardCopyOption.REPLACE_EXISTING)
                FileOutputStream(moving, true).use { it.fd.sync() }
                move(moving, target)
            } else move(staged, target)
        }
        fsyncDir(root)
        commit.delete()
        fsyncDir(control)
        dir.deleteRecursively()
    }

    override fun forget(path: String) {
        settle()
        synchronized(lock) {
            val f = file(path)
            if (f.exists() && !f.delete()) throw StorageException.Unavailable("Cannot remove $path")
        }
    }

    override fun listing(): List<MediumEntry> {
        synchronized(lock) {
            settle()
            val out = ArrayList<MediumEntry>()
            fun walk(dir: File, prefix: String) {
                val children = dir.listFiles() ?: throw StorageException.Unavailable("cannot list ${dir.path}")
                for (c in children) {
                    if (c.name.startsWith(".")) continue
                    if (Files.isSymbolicLink(c.toPath())) continue
                    val rel = if (prefix.isEmpty()) c.name else "$prefix/${c.name}"
                    if (c.isDirectory) walk(c, rel)
                    else if (c.isFile) {
                        val attrs = Files.readAttributes(c.toPath(), java.nio.file.attribute.BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                        out.add(MediumEntry(rel, "${attrs.size()}-${attrs.lastModifiedTime().toMillis()}-${attrs.fileKey() ?: ""}"))
                    }
                }
            }
            walk(root, "")
            out.sortBy { it.path }
            return out
        }
    }

    override fun holds(path: String): Boolean = synchronized(lock) { settle(); file(path).isFile }

    override fun read(path: String): ByteArray = synchronized(lock) {
        settle()
        val f = file(path)
        try {
            if (Files.size(f.toPath()) > RecordPaths.MAXIMUM_BYTES) throw StorageException.LimitExceeded()
            return Files.readAllBytes(f.toPath())
        } catch (e: StorageException) {
            throw e
        } catch (e: java.nio.file.NoSuchFileException) {
            throw StorageException.Unavailable("Missing record: $path")
        } catch (e: IOException) {
            throw StorageException.Unavailable("Cannot read $path: ${e.message}")
        }
    }

    override fun readBlob(path: String): ByteArray = synchronized(lock) {
        settle()
        val f = file(path)
        if (!f.exists()) return ByteArray(0)
        return try { Files.readAllBytes(f.toPath()) } catch (e: IOException) { throw StorageException.Unavailable("Cannot read $path: ${e.message}") }
    }

    override fun write(writes: List<MediumWrite>) {
        if (writes.isEmpty()) return settle()
        synchronized(lock) {
            settle()
            for (w in writes) {
                file(w.path)
                if (w.bytes.size > RecordPaths.MAXIMUM_BYTES) throw StorageException.LimitExceeded()
            }
            // Decide what changes, refusing a conflict before anything is staged.
            val changes = LinkedHashMap<String, ByteArray>()
            for (w in writes) {
                val target = file(w.path)
                val existing = if (target.isFile) Files.readAllBytes(target.toPath()) else null
                if (existing != null && existing.contentEquals(w.bytes)) continue
                if (existing != null && !RecordPaths.isReplaceable(w.path)) throw StorageException.Conflict(w.path)
                val earlier = changes[w.path]
                if ((earlier ?: existing)?.let { RecordPaths.isNewer(w.path, it, w.bytes) } == true) continue
                if (earlier != null && !earlier.contentEquals(w.bytes) && !RecordPaths.isReplaceable(w.path)) throw StorageException.Conflict(w.path)
                changes[w.path] = w.bytes
            }
            if (changes.isEmpty()) return
            val id = UUID.randomUUID().toString()
            val dir = File(staging, id)
            val commit = File(control, "commit-$id")
            // Before the commit point: a failure removes what was staged and nothing is published.
            try {
                if (!dir.mkdirs()) throw StorageException.Unavailable("cannot stage a write in ${dir.path}")
                val lines = StringBuilder()
                changes.entries.forEachIndexed { n, (path, bytes) ->
                    fault?.invoke("stage:$path")
                    FileOutputStream(File(dir, n.toString())).use { out -> out.write(bytes); out.fd.sync() }
                    lines.append(n).append(' ').append(sha256(bytes)).append(' ').append(path).append('\n')
                }
                fsyncDir(dir)
                val pending = File(control, ".commit-$id")
                FileOutputStream(pending).use { out -> out.write(lines.toString().toByteArray(Charsets.UTF_8)); out.fd.sync() }
                fault?.invoke("commit")
                move(pending, commit)
                fsyncDir(control)
            } catch (e: Exception) {
                File(control, ".commit-$id").delete()
                dir.deleteRecursively()
                throw e as? StorageException ?: StorageException.Unavailable("Cannot write: ${e.message}")
            }
            // After it: the batch rolls forward. A failure keeps the record and the staged files for the next call.
            try {
                applyCommit(commit)
            } catch (e: Exception) {
                lock.unsettled = true
                throw StorageException.Unavailable("The batch is recorded and will be completed by the next call: ${e.message}")
            }
        }
        hints.tryEmit(Unit)
    }

    /** The folder goes to one beside it, with whatever a save left half done: that needn't be finished to be kept. */
    override fun setAside(label: String) {
        synchronized(lock) {
            lock.unsettled = true
            val target = File(root.absoluteFile.parentFile, "${root.name} $label")
            try { Files.move(root.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE) } catch (e: IOException) {
                throw StorageException.Unavailable("Cannot set the records aside: ${e.message}")
            }
            fsyncDir(target.parentFile)
        }
        hints.tryEmit(Unit)
    }

    /** The folders beside this one that [setAside] named. */
    override fun asides(): List<RecordsAside> {
        val before = "${root.name} "
        val folders = root.absoluteFile.parentFile?.listFiles { f -> f.name.startsWith(before) && f.isDirectory && !Files.isSymbolicLink(f.toPath()) }
        return folders.orEmpty().sortedBy { it.name }.map { folder -> object : RecordsAside {
            override val label = folder.name.removePrefix(before)
            override fun paths(): List<String> {
                val out = ArrayList<String>()
                fun walk(dir: File, prefix: String) {
                    for (c in dir.listFiles() ?: throw StorageException.Unavailable("cannot list ${dir.path}")) {
                        if (c.name.startsWith(".") || Files.isSymbolicLink(c.toPath())) continue
                        if (c.isDirectory) walk(c, "$prefix${c.name}/") else if (c.isFile) out.add(prefix + c.name)
                    }
                }
                walk(folder, "")
                return out.sorted()
            }
            override fun read(path: String): ByteArray {
                RecordPaths.validate(path)
                return try { AtomicFile.read(File(folder, path), RecordPaths.MAXIMUM_BYTES) } catch (e: IOException) {
                    throw StorageException.Unavailable("Cannot read $path: ${e.message}")
                } ?: throw StorageException.Unavailable("Missing record: $path")
            }
        } }
    }

    override fun changes(): Flow<Unit> = hints.asSharedFlow()

    private fun sha256(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun move(from: File, to: File) {
        try {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }
    private fun fsyncDir(dir: File) {
        // A directory fsync is not possible through every JVM; where it is not, the rename is still atomic.
        try { java.nio.channels.FileChannel.open(dir.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) } } catch (_: Exception) {}
    }
}

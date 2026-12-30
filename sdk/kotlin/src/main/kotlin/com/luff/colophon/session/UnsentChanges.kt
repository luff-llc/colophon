package com.luff.colophon.session

import com.luff.colophon.Store
import com.luff.colophon.Unsent
import com.luff.colophon.WrittenAgain
import java.io.File

/**
 * What this device wrote before its library removed it, and that never got there ([ColophonSession.unsentChanges]).
 * It stays on the device, also once the person kept it out of the library, until they write it again.
 */
data class UnsentChanges(
    /** Oldest first. */
    val changes: List<UnsentChange> = listOf(),
    /** How many more there are in each section that this device may not read now. */
    val unreadable: Map<String, Int> = mapOf(),
    /** How many more there are in each section that a home has though the removal didn't keep them, or that may still be taken. */
    val unsettled: Map<String, Int> = mapOf(),
    /**
     * How many changes no home has, by the ID of this device's earlier key that wrote them, while the library still lets
     * that key in. Whoever has the key may still send them, so they aren't listed. Removing that device here
     * ([DeviceLibraryFlow.removeDevice]) sends those that lie in the library's folder. What was set aside, or all of them
     * once another device removed it, is in [changes] then. Too high while a home wasn't asked in full.
     */
    val waiting: Map<String, Int> = mapOf(),
    /**
     * Those the person keeps out of the library ([ColophonSession.keepOut]), oldest first. They aren't in [changes], and can be
     * written again all the same. One in [changes] may need one of these.
     */
    val keptOut: List<UnsentChange> = listOf(),
    /** The person doesn't want to be told of [unreadable] and [unsettled] again ([ColophonSession.stopTelling]), and neither grew since. */
    val restIsKnown: Boolean = false,
)

/** One change this device never sent. */
data class UnsentChange(
    val id: String,
    /** Its section. */
    val namespace: String,
    val kind: String,
    /** What it says (JSON). */
    val payload: String,
    /** It was a suggestion, and will be one again. */
    val isSuggestion: Boolean,
    /** When it was first written (ISO 8601). Written again, it carries the date of that day. */
    val created: String,
    /** The IDs of the changes here that have to go with it. */
    val needs: List<String>,
    /** What it would go over. Show this before the person says yes. */
    val newer: Newer?,
    /** Why it can't be written again now. */
    val refusal: Refusal?,
    /** Something this device wrote since has no effect for others until this one is picked, or until enough was written there. Say so when asking. */
    val holdsBack: Boolean = false,
) {
    /** The paths of the file chunks that go with it, when it publishes a file. */
    internal val chunks: List<String> get() = if (kind != "colophon.blobPublish") listOf() else
        ((Json.obj(payload)?.get("manifest") as? Map<*, *>)?.get("chunks") as? List<*>).orEmpty().mapNotNull { (it as? Map<*, *>)?.get("path") as? String }

    /** What someone wrote to the same record since. */
    data class Newer(
        /** Its operation ID. */
        val operation: String,
        val author: String,
        /** The device's or app's own name for itself: clean and cut it before showing it. */
        val authorLabel: String,
        val created: String,
        /** The fields that would change, with what they say now (a JSON object). */
        val replaces: String,
        /** Names all of it, for [ColophonSession.writeUnsent]: the yes goes over what was shown and nothing else. */
        val mark: String,
    )
    enum class Reason(internal val code: String) {
        /** This device may not write it. */
        NOT_ALLOWED("notAllowed"),
        /** The record is another one now. */
        OUTDATED("outdated"),
        /** It breaks a rule of its kind. */
        RULE("rule"),
        /** A change it builds on can't be written. */
        NEEDS("needs"),
        /** Something newer was written than the person was shown. Show them [newer] and ask again. */
        NEWER("newer"),
        /** Its file isn't whole on this device. */
        FILE_MISSING("fileMissing"),
        /** An answer to a suggestion or an import: that is made anew. */
        LIBRARY_ACT("libraryAct"),
        /** The library takes no such record. */
        INVALID("invalid"),
    }
    data class Refusal(val reason: Reason, /** More, for whoever looks into it. */ val detail: String)

    companion object {
        internal fun list(json: String): UnsentChanges {
            val all = Json.rawObject(json)
            fun Map<String, RawJson>.part(name: String) = get(name)?.takeIf { it.text.trim() != "null" }?.fields()
            return UnsentChanges(Json.rawList(all.getValue("changes").text).map { raw ->
                val o = raw.fields()
                UnsentChange(o.text("id"), o.text("namespace"), o.text("kind"), o.getValue("payload").text,
                    Json.parse(o.getValue("suggestion").text) == true, o.text("created"),
                    (Json.parse(o.getValue("needs").text) as List<*>).filterIsInstance<String>(),
                    o.part("newer")?.let { Newer(it.text("operation"), it.text("author"), it.text("authorLabel"), it.text("created"), it.getValue("replaces").text, it.text("mark")) },
                    o.part("refused")?.refusal(), o["holdsBack"]?.let { Json.parse(it.text) == true } ?: false)
            }, all.counts("unreadable"), all.counts("unsettled"), if ("waiting" in all) all.counts("waiting") else mapOf())
        }

        /** Why each picked change was left, by its ID. */
        internal fun refusals(json: String): Map<String, Refusal> = Json.rawObject(json).mapValues { (_, why) -> why.fields().refusal() }

        private fun RawJson.fields() = Json.rawObject(text)
        private fun Map<String, RawJson>.text(name: String) = Json.parse(getValue(name).text) as String
        private fun Map<String, RawJson>.refusal() =
            Refusal(Reason.entries.firstOrNull { it.code == text("code") } ?: Reason.INVALID, text("detail"))
        private fun Map<String, RawJson>.counts(name: String) =
            Json.obj(getValue(name).text).orEmpty().mapValues { (_, n) -> (n as Number).toInt() }
    }
}

/** What was written again under which new ID, noted before each write is stored: a run that is cut short goes on where it was. */
internal class WrittenAgainFile(privateDirectory: File) {
    private val file = File(privateDirectory, "library-written-again.json")

    fun read(): List<WrittenAgain> = AtomicFile.read(file, 8 * 1024 * 1024)?.let { bytes ->
        val held = Json.obj(bytes.toString(Charsets.UTF_8)) ?: throw StorageException.Unavailable("what was written again can't be read")
        held.map { (old, new) -> WrittenAgain(old, new as? String ?: throw StorageException.Unavailable("what was written again can't be read")) }
    }.orEmpty()

    fun note(written: WrittenAgain) =
        AtomicFile.write(file, Json.write((read() + written).associate { it.old to it.new }).toByteArray())
}

/**
 * What earlier keys of this app left in the records [RecordMedium.setAside] moved. A copy there that can't be read, or a
 * record in it, is passed over: it was set aside because it was damaged, and the others are still to be found.
 */
internal class ApartRecords(medium: RecordMedium, private val earlier: List<String>) {
    private val files = java.util.TreeMap<String, RecordsAside>()
    private val records: List<Store>

    init {
        val found = java.util.TreeMap<String, ByteArray>()
        val asides = if (earlier.isEmpty()) listOf() else medium.asides()
        val held = if (asides.isEmpty()) setOf() else medium.listing().mapTo(HashSet()) { it.path }
        for (aside in asides) {
            for (path in try { aside.paths() } catch (_: StorageException) { continue }) {
                if (RecordPaths.isBlob(path)) files.putIfAbsent(path, aside)
                if (path in held || path in found || earlier.none { path.startsWith("ops/$it/") }) continue
                try { found[path] = aside.read(path) } catch (_: StorageException) {}
            }
        }
        records = found.map { (path, bytes) -> Store(path, bytes) }
    }

    fun unsent(again: List<WrittenAgain>) = Unsent(earlier, records, files.keys.toList(), again)

    /** The chunk at [path], when a copy here has it. */
    fun chunk(path: String): ByteArray? = files[path]?.read(path)
}

/**
 * What the person said no to: the IDs of the changes they keep out, and how many they don't want to be told of. A note that
 * can't be read counts for nothing, so everything is shown again.
 */
internal class KeptOutFile(privateDirectory: File, private val library: String) {
    private val file = File(privateDirectory, "library-kept-out.json")
    /** [library]: the one the counts are of; they say nothing of another. */
    private data class Note(val changes: Set<String> = setOf(), val library: String? = null,
                            val unreadable: Map<String, Int> = mapOf(), val unsettled: Map<String, Int> = mapOf())

    private fun read(): Note = try {
        val held = AtomicFile.read(file, 8 * 1024 * 1024)?.let { Json.obj(it.toString(Charsets.UTF_8)) }.orEmpty()
        fun counts(name: String) = (held[name] as Map<*, *>).entries.associate { (section, n) -> section as String to (n as Number).toInt() }
        if (held.isEmpty()) Note() else Note((held["changes"] as List<*>).map { it as String }.toSet(), held["library"] as String?, counts("unreadable"), counts("unsettled"))
    } catch (_: ClassCastException) { Note() } catch (_: NullPointerException) { Note() } catch (_: StorageException.LimitExceeded) { Note() }

    private fun write(note: Note) = AtomicFile.write(file, Json.write(mapOf(
        "changes" to note.changes.sorted(), "library" to note.library, "unreadable" to note.unreadable, "unsettled" to note.unsettled)).toByteArray())

    fun keepOut(changes: List<UnsentChange>) = read().let { write(it.copy(changes = it.changes + changes.map { c -> c.id })) }
    fun bringBack(changes: List<UnsentChange>) = read().let { write(it.copy(changes = it.changes - changes.map { c -> c.id }.toSet())) }
    fun stopTelling(shown: UnsentChanges) = write(Note(read().changes, library, shown.unreadable, shown.unsettled))

    /**
     * [all], with what the person said of it. Where there are fewer now than they knew of, the note goes down with them: more
     * after that are others, and are told.
     */
    fun sort(all: UnsentChanges): UnsentChanges {
        val held = try { read() } catch (_: java.io.IOException) { Note() }
        val note = if (held.library == library) held else held.copy(unreadable = mapOf(), unsettled = mapOf())
        fun lowered(then: Map<String, Int>, now: Map<String, Int>) = then.mapValues { (section, n) -> minOf(n, now[section] ?: 0) }.filterValues { it > 0 }
        val lower = note.copy(unreadable = lowered(note.unreadable, all.unreadable), unsettled = lowered(note.unsettled, all.unsettled))
        if (lower != note) try { write(lower) } catch (_: java.io.IOException) {}
        val (out, rest) = all.changes.partition { it.id in note.changes }
        fun known(now: Map<String, Int>, then: Map<String, Int>) = now.all { (section, n) -> n <= (then[section] ?: 0) }
        return all.copy(changes = rest, keptOut = out, restIsKnown = (all.unreadable.isNotEmpty() || all.unsettled.isNotEmpty())
            && known(all.unreadable, note.unreadable) && known(all.unsettled, note.unsettled))
    }
}

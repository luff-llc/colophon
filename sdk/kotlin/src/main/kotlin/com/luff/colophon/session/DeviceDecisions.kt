package com.luff.colophon.session

import com.luff.colophon.SignForm
import com.luff.colophon.deviceDecisions
import com.luff.colophon.devicePairWrite
import kotlinx.coroutines.CancellationException

/** One of the two libraries of a journey. */
enum class LibrarySide(internal val wire: String) {
    /** The library this app made and used here before: its records are on this device. */
    EARLIER("earlier"),
    /** The library the person chose to use. */
    KEPT("kept");
    internal companion object { fun of(wire: String?) = entries.firstOrNull { it.wire == wire } }
}

/**
 * What this app decided about a pair of libraries: the person's choice, which library it works on and how far a
 * bring-in went. Only ever a record this app signed in those libraries (`library.devices`, kind `pair`), in the core's
 * shape; what the kept library allowed comes from its history, never from here.
 */
internal data class PairDecisions(val choice: Choice? = null, val bringing: Boolean = false, val broughtIn: Boolean = false,
                                  val working: LibrarySide? = null, val closed: String? = null) {
    enum class Choice(val wire: String) { NOT_NOW("notNow"), SEPARATE("separate"), BRING_IN("bringIn") }

    /** The library a launch opens. */
    val side: LibrarySide get() = working ?: if (broughtIn || choice == Choice.SEPARATE) LibrarySide.KEPT else LibrarySide.EARLIER

    /** A stop after the last copy leaves nothing for the next pass: only a confirmed copy with records there finishes. */
    fun canFinish(plan: CombinePlan) = choice == Choice.BRING_IN && bringing && plan.alreadyIn > 0 && plan.everythingIn

    fun fields(): Map<String, Any?> = mapOf("choice" to choice?.wire, "bringing" to bringing, "broughtIn" to broughtIn,
        "working" to working?.wire, "closed" to closed)

    companion object {
        fun of(o: Map<String, Any?>): PairDecisions? = PairDecisions(Choice.entries.firstOrNull { it.wire == o.string("choice") },
            o["bringing"] == true, o["broughtIn"] == true, LibrarySide.of(o.string("working")), o.string("closed"))
            .takeIf { it.choice != null || it.bringing || it.broughtIn }
    }
}

/** How often this app showed the passkey nudge in a library, and when last (`library.devices`, kind `nudge`). */
data class DeviceNudge(val count: Long = 0, val lastMs: Long? = null)

/** The library declared the namespace and this app was let in with it. */
internal val ColophonSession.keepsDeviceRecords: Boolean
    get() = DeviceRecordsTerms.DEVICE_NAMESPACE in state.value.namespaceRevisions

/** This app's decisions for the pair, from records it signed itself. Null when this library holds none. */
internal suspend fun ColophonSession.pairDecisions(pair: LibraryPair): PairDecisions? {
    val member = memberId ?: return null
    val record = deviceRecord("pair", "pair:$member:${pair.source}:${pair.kept}") ?: return null
    return Json.obj(deviceDecisions(Json.write(mapOf("member" to member, "earlier" to pair.source, "kept" to pair.kept,
        "records" to listOf(record)))))?.let(PairDecisions::of)
}

/** Signs [decisions] into this library. False when it keeps no device records, or none for this app yet. */
internal suspend fun ColophonSession.keepPairDecisions(decisions: PairDecisions, pair: LibraryPair): Boolean {
    val member = memberId ?: return false
    return keepDeviceRecord(devicePairWrite(Json.write(mapOf("member" to member, "earlier" to pair.source, "kept" to pair.kept,
        "decisions" to decisions.fields()))))
}

internal suspend fun ColophonSession.deviceNudge(): DeviceNudge {
    val fields = deviceRecord("nudge", "nudge:${memberId ?: return DeviceNudge()}")?.obj("fields") ?: return DeviceNudge()
    return DeviceNudge(fields.long("count") ?: 0, fields.long("lastMs"))
}

internal suspend fun ColophonSession.keepDeviceNudge(nudge: DeviceNudge): Boolean {
    val member = memberId ?: return false
    return keepDeviceRecord(Json.write(mapOf("kind" to "nudge", "id" to "nudge:$member",
        "fields" to mapOf("count" to nudge.count, "lastMs" to nudge.lastMs).filterValues { it != null })))
}

/** One record in the core's `{id, author, fields}` shape. */
private suspend fun ColophonSession.deviceRecord(kind: String, id: String): Map<String, Any?>? {
    val answer = try { query(DeviceRecordsTerms.DEVICE_NAMESPACE, "get", Json.write(mapOf("kind" to kind, "id" to id))) }
        catch (e: CancellationException) { throw e } catch (_: com.luff.colophon.AccountException) { return null }
    val found = Json.obj(answer) ?: return null
    return mapOf("id" to id, "author" to (found.obj("updated")?.string("author") ?: return null), "fields" to (found.obj("value") ?: return null))
}

private suspend fun ColophonSession.keepDeviceRecord(json: String): Boolean {
    val write = Json.obj(json) ?: return false
    // A key of this library here declares the namespace first; any other device waits until one does.
    if (!keepsDeviceRecords && worker.configuration.ownerController.form == SignForm.RAW) { worker.addCatalog(); refresh() }
    if (!keepsDeviceRecords) return false
    val command = DomainCommand(DeviceRecordsTerms.DEVICE_NAMESPACE, write["kind"] as String,
        Json.write(write.obj("fields").orEmpty() + ("id" to write["id"])))
    // The app's other writes move the revision; this record is this app's alone.
    repeat(4) { try { perform(command, observedRevision); return true } catch (_: SessionError.StaleRevision) { refresh() } }
    return false
}

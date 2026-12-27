package com.luff.colophon.session

import com.luff.colophon.deviceLibrariesFound
import com.luff.colophon.deviceMergeOffer

/** A library this device has seen, by any way: the app's own records, the device's note, another app here, a copy set aside. */
data class LibrarySighting(
    val library: String,
    /** What the person calls it. */
    val name: String? = null,
    /** The apps on this device that use it, by name. */
    val apps: List<String> = emptyList(),
    /** The device itself is in it. */
    val device: Boolean = false,
    /** How many things it holds, where this device can read it. */
    val items: Long? = null,
    val changedMs: Long? = null,
    /** The version of its format. */
    val format: Int = 0,
    val standing: Standing = Standing.OPEN,
    /** The library that takes its place, by its own history. */
    val combinedInto: String? = null,
) {
    enum class Standing(internal val wire: String) { OPEN("open"), CLOSED("closed"), ENDED("ended"), TEST("test") }

    internal fun fields() = mapOf("library" to library, "name" to name, "apps" to apps, "device" to device, "items" to items,
        "changedMs" to changedMs, "format" to format, "standing" to standing.wire, "combinedInto" to combinedInto)
}

/** Two libraries to bring together. [LibraryPair.kept] stays, and every app here goes on with it; [because] says why that one. */
data class LibraryToMerge(val pair: LibraryPair, val because: Because) {
    enum class Because(internal val wire: String) {
        SUCCESSOR("successor"), NEWER("newer"), MORE_APPS("moreApps"), THIS_DEVICE("thisDevice"), HOLDS_MORE("holdsMore"), CHANGED_LAST("changedLast")
    }

    companion object {
        /** The pairs worth asking about, the library to keep already chosen. Empty when nobody needs to be asked. [notNow]: the pairs the person turned down. */
        fun find(sightings: List<LibrarySighting>, notNow: Set<LibraryPair> = emptySet()): List<LibraryToMerge> {
            val answer = deviceLibrariesFound(Json.write(mapOf(
                "sightings" to sightings.map { it.fields() },
                "decided" to notNow.map { mapOf("earlier" to it.source, "kept" to it.kept, "choice" to PairDecisions.Choice.NOT_NOW.wire) },
            )))
            return (Json.parse(answer) as List<*>).mapNotNull { row ->
                val pair = row as? Map<*, *> ?: return@mapNotNull null
                LibraryToMerge(LibraryPair(pair["earlier"] as String, pair["kept"] as String),
                    Because.entries.firstOrNull { it.wire == pair["because"] } ?: return@mapNotNull null)
            }
        }
    }
}

/** One of the two, as the person knows it. [holds]: what is in it, counted and worded by the app ("14 shows and 1,204 episodes"). */
data class NamedLibrary(val name: String, val holds: String? = null) {
    internal fun fields() = mapOf("name" to name, "holds" to holds)
}

/** The one screen that asks about a pair, with every word on it: the core has them, so each platform says the same. */
data class MergeOffer(
    val form: Form,
    val title: String,
    val line: String,
    val primary: String?,
    val secondary: String?,
    /** What holds in any case, one short sentence each. */
    val rules: List<String>,
    /** What that comes to here, for whoever opens the details. */
    val details: List<String>,
    /** In the details: goes on with two libraries for good. */
    val separate: String?,
    /** How many texts wait for the person to pick from, after. */
    val toPick: Int,
) {
    /** How much of the person it needs. [QUIET]: show nothing. */
    enum class Form(internal val wire: String) {
        QUIET("quiet"), ONE_TAP("oneTap"), ASK_DEVICE("askDevice"), WAITING("waiting"), WORKING("working"), DONE("done")
    }

    companion object {
        /** [keyDevices]: the devices that hold the kept library's keys, when this one doesn't. [until]: when a waiting one goes on, mid-sentence. */
        internal fun of(
            plan: CombinePlan, decisions: PairDecisions, because: LibraryToMerge.Because, earlier: NamedLibrary, kept: NamedLibrary,
            apps: List<String> = emptyList(), thisDeviceIsKey: Boolean = false, passkeyIsKey: Boolean = false, keyDevices: List<String> = emptyList(),
            nowMs: Long, asked: Boolean = false, until: String? = null,
        ): MergeOffer {
            val request = plan.importRequest
            val answer = Json.obj(deviceMergeOffer(Json.write(mapOf(
                "earlier" to earlier.fields(), "kept" to kept.fields(), "because" to because.wire, "apps" to apps, "plan" to plan.json,
                "needsCatalog" to plan.needsCatalog, "nowMs" to nowMs, "asked" to asked, "when" to until,
                "importRequest" to request?.let { mapOf("state" to it.state.wire, "dueMs" to it.dueMs) },
                "decisions" to mapOf("choice" to decisions.choice?.wire, "bringing" to decisions.bringing, "broughtIn" to decisions.broughtIn),
                "keys" to mapOf("thisDeviceIsKey" to thisDeviceIsKey, "passkeyIsKey" to passkeyIsKey, "keyDevices" to keyDevices),
            )))) ?: error("the core gave no offer")
            fun words(field: String) = answer.list(field).orEmpty().filterIsInstance<String>()
            return MergeOffer(Form.entries.first { it.wire == answer.string("form") }, answer.string("title").orEmpty(), answer.string("line").orEmpty(),
                answer.string("primary"), answer.string("secondary"), words("rules"), words("details"), answer.string("separate"),
                (answer.long("toPick") ?: 0).toInt())
        }
    }
}

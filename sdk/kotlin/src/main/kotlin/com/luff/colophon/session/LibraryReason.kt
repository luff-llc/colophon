package com.luff.colophon.session

import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.deviceHomeRefusal
import com.luff.colophon.deviceReasonInfo
import com.luff.colophon.deviceReasonWords

/**
 * A reason from the core's closed list (`colophon_core::device::Reason`), as the core writes it: `code` and its fields.
 * What still works and the way on come from the core too (`info`), so this SDK keeps no table of its own.
 */
class LibraryReason(val fields: Map<String, Any?>) {
    val code: String get() = fields["code"] as? String ?: "unexpected"

    /** What still works while the reason holds, and the way on. */
    val info: LibraryReasonInfo by lazy {
        try {
            LibraryReasonInfo.from(Json.obj(deviceReasonInfo(Json.write(fields))) ?: emptyMap())
        } catch (_: Exception) {
            LibraryReasonInfo("nothing", "tryAgain", null, quiet = false, bug = true)
        }
    }

    companion object {
        fun parse(text: String): LibraryReason = LibraryReason(Json.obj(text) ?: mapOf("code" to "unexpected", "typeName" to "Reason"))

        /**
         * The core's one table from a home's refusal code (`refused:historyQuota`, with or without the prefix) to the
         * refusal every platform shows: `full`, `accessEnded` or `needsAccess`; null when it isn't a refusal of the
         * device's changes. The reason is `homeRefusedChanges` with that refusal.
         */
        fun homeRefusal(code: String): String? = deviceHomeRefusal(code).trim().let { if (it == "null") null else it.trim('"') }
    }
}

/**
 * Whether the library's home answered, in the last exchange, that this device was removed: it refused the device's own
 * call, although the history here still lets it in. A removed device can't fetch the entry that removed it, so this is the
 * home's word, not proof: what is here stays readable, and nothing may be deleted because of it. The device comes back
 * only when it is let in again with a new key. ([SessionPhase.Denied] is a removal this device verified itself.)
 */
val SessionState.removedAtHome: Boolean
    get() {
        val main = (homes.firstOrNull { it.primary } ?: homes.firstOrNull())?.id ?: return false
        return homeIssues.any { it.home == main && (it.problem as? HomeProblem.RemoteCallRefused)?.code == "refused:revoked" } &&
            homeFaults.any { it.home == main && it.fault.kind == ExchangeFaultKind.UNAUTHORIZED }
    }

/**
 * Why this library's changes aren't reaching its homes, from what the last exchange met; null while nothing is in the
 * way (or it has no home). A home's refusal is named by the core's table, whichever way the home gave it.
 */
internal fun SessionState.sendingReason(nowMs: Long): LibraryReason? {
    if (syncState == HomeSyncState.Disabled) return null
    if (removedAtHome) return LibraryReason(mapOf("code" to "removed", "sinceMs" to null, "canStillRead" to true))
    homeRefusalCode()?.let { return LibraryReason(mapOf("code" to "homeRefusedChanges", "refusal" to it)) }
    for (issue in homeIssues) when (val problem = issue.problem) {
        is HomeProblem.HomeUnavailable -> return LibraryReason(mapOf("code" to "homeBusy",
            "retryAtMs" to problem.retryAfterSeconds?.let { nowMs + it * 1_000L }))
        HomeProblem.Offline -> return LibraryReason(mapOf("code" to "offline"))
        else -> {}
    }
    return when (syncState) {
        is HomeSyncState.Offline -> LibraryReason(mapOf("code" to "offline"))
        is HomeSyncState.Error, HomeSyncState.Unauthorized -> LibraryReason(mapOf("code" to "notSyncing"))
        else -> null
    }
}

/** The refusal of this device's changes a home answered with in the last exchange, in the core's words; null when none did. */
internal fun SessionState.homeRefusalCode(): String? =
    (homeIssues.mapNotNull { (it.problem as? HomeProblem.RemoteCallRefused)?.code } + homeFaults.mapNotNull { it.fault.code })
        .firstNotNullOfOrNull(LibraryReason::homeRefusal)

/** `stillWorks`: everything, readingOnDevice or nothing. `wayOn`: the core's way-on kind. */
class LibraryReasonInfo(val stillWorks: String, val wayOn: String, val retryAtMs: Long?, val quiet: Boolean, val bug: Boolean) {
    companion object {
        fun from(map: Map<String, Any?>): LibraryReasonInfo {
            @Suppress("UNCHECKED_CAST")
            val way = map["wayOn"] as? Map<String, Any?> ?: emptyMap()
            return LibraryReasonInfo(
                stillWorks = map["stillWorks"] as? String ?: "nothing",
                wayOn = way["kind"] as? String ?: "tryAgain",
                retryAtMs = (way["retryAtMs"] as? Number)?.toLong(),
                quiet = map["quiet"] == true,
                bug = map["bug"] == true,
            )
        }
    }
}

/** A reason's words: a title, a line saying what still works and what to do, and the way on's button (or none). */
class LibraryReasonWords(val title: String, val line: String, val action: String?)

/** The core's words for [reason] (`device_reason_words`), with its times written for this person. No platform keeps its own. */
fun LibraryFlowWords.reason(reason: LibraryReason, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords {
    val happened = (reason.fields["sinceMs"] ?: reason.fields["endedMs"]) as? Number
    val place = mapOf("app" to appName, "device" to device, "platform" to "android",
        "when" to reason.info.retryAtMs?.let { soon(it, nowMs) }, "day" to happened?.let { onDay(it.toLong(), nowMs) })
    fun words(fields: Map<String, Any?>) = Json.obj(deviceReasonWords(Json.write(mapOf("reason" to fields, "place" to place))))
    val said = try { words(reason.fields) } catch (_: com.luff.colophon.AccountException) {
        // The core refused a reason this SDK wrote: a bug, said as one.
        words(mapOf("code" to "unexpected", "typeName" to reason.code))
    }
    return LibraryReasonWords(said?.string("title") ?: "", said?.string("line") ?: "", said?.string("action"))
}

package com.luff.colophon.session

import com.luff.colophon.deviceHomeRefusal
import com.luff.colophon.deviceReasonInfo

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

/** Every reason has words here: `DeviceReasonsTest` checks each code in the core's vectors. */
fun LibraryFlowWords.reason(reason: LibraryReason, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords {
    val info = reason.info
    val thisDevice = "this $device"
    val still = when (info.stillWorks) {
        "everything" -> "Everything on $thisDevice still works."
        "readingOnDevice" -> "What is on $thisDevice can still be read; nothing new is saved or sent."
        else -> "Nothing here was changed."
    }
    val (way, action) = when (info.wayOn) {
        "waitsByItself" -> (info.retryAtMs?.let { "$appName tries again by itself ${day(it, nowMs)}." } ?: "$appName tries again by itself.") to null
        "update" -> "Update $appName from the Play Store." to "Update $appName"
        "unlockDevice" -> "Unlock $thisDevice, then try again." to "Try Again"
        "freeSpace" -> "Free up space in Settings > Storage, then try again." to "Try Again"
        "seeHome" -> "See your home in Settings > Library." to "See Home"
        "leaveLibrary" -> "Leave this library to start fresh: what is on $thisDevice is kept aside, not deleted." to "Leave This Library"
        "useExistingLibrary" -> "To open your other library, choose Use a Library You Already Have in Settings > Library." to "Use a Library You Already Have"
        "askKeyHolder" -> "Ask someone with a key to your library, such as the device that made it." to null
        "nothing" -> "" to null
        else -> "Try again." to "Try Again"
    }
    return LibraryReasonWords(title(reason, thisDevice), listOf(still, way).filter { it.isNotEmpty() }.joinToString(" "), action)
}

private fun LibraryFlowWords.title(reason: LibraryReason, thisDevice: String): String = when (reason.code) {
    "offline" -> "Can’t reach your library’s home"
    "homeBusy" -> "Your library’s home is busy"
    "notSyncing" -> "Not syncing"
    "homeRefusedChanges" -> when (reason.fields["refusal"]) {
        "full" -> "Your library’s home is full"
        "accessEnded" -> "Your home’s access ended"
        "needsAccess" -> "Your home needs access to keep this"
        else -> "Your library’s home didn’t take the latest changes"
    }
    "updateRequired" -> "Update $appName to open your library"
    "cannotFollow" -> "$appName can’t read the newest changes to your library"
    "appAccessEnded" -> if (reason.fields["removed"] == true) "$appName’s access to your library was removed" else "$appName’s access to your library has ended"
    "keysUnavailable" -> "$appName can’t use $thisDevice’s keys right now"
    "deviceFull" -> "${thisDevice.replaceFirstChar { it.uppercase() }} is full"
    "storageUnavailable" -> "$appName couldn’t read its storage"
    "homeGone" -> "Your library’s home no longer has it"
    "testLibraryEnded" -> "This test library has ended"
    "removed" -> "${thisDevice.replaceFirstChar { it.uppercase() }} was removed from your library"
    "libraryChanged" -> "Your library changed while this was open"
    "passkeyCancelledMadeLibrary" -> "No passkey was used, so $appName made a new library"
    "passkeyLibraryNotReached" -> "Your passkey’s library couldn’t be reached"
    "passkeyNotForLibrary" -> "That passkey doesn’t open a library"
    "passkeyForAnotherLibrary" -> "That passkey opens another library"
    "earlierHomeUnreachable" -> "Can’t reach the home of the library $thisDevice had"
    "keptHomeUnreachable" -> "Can’t reach the home of the library you’re bringing this into"
    "bringInStopped" -> "Bringing your library in stopped"
    "writeRefused" -> "Your library didn’t accept that change"
    "changedSinceSeen" -> "This changed since you looked at it"
    "forAnotherLibrary" -> "That change was for another library"
    "invalidChange" -> "$appName couldn’t save that change"
    "tooManyWaiting" -> "Too many changes are waiting to be sent"
    // `unexpected` and any code a newer core adds: plain words, the type name only in the log.
    else -> "That didn’t finish"
}

package com.luff.colophon.session

import java.text.NumberFormat
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.TextStyle
import java.util.Locale

/**
 * The journey an app leads a person through when they use a library they already have while this app holds records of
 * another one, the twin of Swift's `LibraryJourney`. Until the bring-in lands, the app keeps working on its own earlier
 * library. Every launch restores the journey from the two libraries: what was decided is a record this app signed
 * there, and what was allowed is the kept library's history.
 */
data class LibraryJourney(
    val pair: LibraryPair,
    /** The library this app opens on this device right now. */
    val working: LibrarySide,
    val step: Step,
    /** What to call each library: its own name when it has one, else the app that made it and the month. Never a key's label. */
    val earlierName: String,
    val keptName: String,
    /** The kept library has no name of its own yet. */
    val keptNeedsName: Boolean = false,
    /** Where each library is kept, as a person names the home; null while it lives on this device only. */
    val earlierHome: String? = null,
    val keptHome: String? = null,
    /** The last preview of both libraries, for the review and the done screen. */
    val plan: CombinePlan? = null,
    /** Changes per collection in this device's copy of the kept library. */
    val keptCounts: Map<String, Long> = mapOf(),
    /** How long the kept library's rules make a change wait, in ms; null before the first preview. */
    val keptDelayMs: Long? = null,
    /** Taking the records out again was confirmed and still has to finish ([DeviceLibraryFlow.takeOutAgain]). */
    val returnPending: Boolean = false,
    /** The earlier library is closed on this device and its home doesn't have that yet ([DeviceLibraryFlow.closeEarlier]). */
    val closePending: Boolean = false,
    /** Why the last step could not finish; null when it did. */
    val failure: LibraryJourneyFailure? = null,
) {
    /** The screens show one view per step. The core decides it (`deviceJourneyStep`). */
    sealed class Step {
        /** Both libraries are here and nothing was chosen yet ([LibraryFlowState.OtherLibrary]). */
        data object Found : Step()
        /** Not Now: the app stays on its earlier library. */
        data object NotNow : Step()
        /** Keep Them Separate: the app uses [LibraryJourney.working]; the other library stays on this device. */
        data object Separate : Step()
        /** The kept library must allow this device to add records. */
        data class Approval(val approval: LibraryApproval) : Step()
        /** Allowed: the kept library's safety period runs. The app keeps using its earlier library. */
        data class Waiting(val wait: LibraryWait) : Step()
        /** Records are being copied; goes on by itself after a relaunch. */
        data object Bringing : Step()
        /** The records are in the kept library and the app opens it. */
        data object BroughtIn : Step()
    }

    fun name(side: LibrarySide): String = if (side == LibrarySide.EARLIER) earlierName else keptName
}

/** What the kept library needs before this device may add records to it. */
data class LibraryApproval(
    val route: Route,
    /** The signed request, one line, for the device that holds the key; null when this device allows it itself. */
    val request: String?,
    /** The request ran out before it was used: asking again starts a new one. */
    val expired: Boolean = false,
    /** Allowed; the key's device still has to share the library's keys. */
    val finishing: Boolean = false,
    /** The kept library lacks a collection these records need: a device that holds its key adds it. */
    val catalogMissing: Boolean = false,
    /** The collections this device may then add records to. */
    val collections: List<String> = listOf(),
    /** When that access ends, allowed now. */
    val accessEndsMs: Long? = null,
    /** A key on this device can allow it, and the kept library's rules make nothing wait. */
    val atOnce: Boolean = false,
) {
    sealed class Route {
        /** This device is a key of the kept library. */
        data object ThisDevice : Route()
        /** The library's passkey confirms it here. */
        data object Passkey : Route()
        /** Another device holds the key. */
        data class AnotherDevice(val names: List<String>) : Route()
    }
    /** The one command to run on the device that holds the key. */
    val command: String? get() = request?.let { "colophon approve $it" }
}

/** The safety period after the kept library allowed this device in. [finishOn]: the devices that finish it; empty when this one does. */
data class LibraryWait(val dueMs: Long, val finishOn: List<String> = listOf())

/** Why a step could not finish, with what the person can do next. */
enum class LibraryJourneyFailure {
    /** The kept library's home did not answer. The earlier library still works. */
    KEPT_UNREACHABLE,
    /** The earlier library could not be opened on this device. */
    EARLIER_UNREADABLE,
    /** The earlier library's home did not answer. It still works here. */
    EARLIER_UNREACHABLE,
    /** A library changed while the person was looking: review again. */
    CHANGED,
    /** A key this step needs is on another device. */
    KEY_ELSEWHERE,
    COULD_NOT_FINISH,
}

/** Asking another device to let this app into a library beside the one it has: show [code] as [LibraryFlowState.Waiting] does. */
data class ExistingLibraryRequest(val address: LibraryAddress, val code: String, val askedAtMs: Long, val atHome: Boolean = false,
                                  val declinedAtMs: Long? = null, val answeredBy: String? = null,
                                  val wasLetIn: Boolean = false, val comparesCheck: Boolean = false,
                                  val cannotReachHome: Boolean = false, val checkedAtMs: Long? = null) {
    /** This app's request's check: the device that lets it in shows the same. */
    val check: String? get() = waiting().check
    val endsMs: Long get() = DeviceLibraryFlow.requestEnds(code, askedAtMs)
    /** Whether it ended unanswered at [nowMs]: show Ask Again ([DeviceLibraryFlow.askAgainForExistingLibrary]) and Stop Asking, as when it was declined. */
    fun hasEnded(nowMs: Long): Boolean = waiting().hasEnded(nowMs)
    /** The same as the waiting screen shows it: for [LibraryFlowWords.screen]. */
    fun waiting() = LibraryFlowState.Waiting(code, askedAtMs, address, cannotReachHome, atHome, declinedAtMs, answeredBy, wasLetIn, comparesCheck, checkedAtMs)
}

/** The words the journey's screens use: library, key, passkey, device, home. The twin of Swift's `LibraryJourneyWords`. */
object LibraryJourneyWords {
    const val unnamedKept = "your library"
    private const val unnamedComputer = "the computer that made your library"
    private val genericNames = setOf("", "owner", "device", "key", "library key", "colophon", "computer", "this computer")

    /** The word a person uses for a collection's records. */
    fun collection(namespace: String, count: Long? = null): String {
        val one = count == 1L
        return when (namespace) {
            "listening.podcasts" -> if (one) "podcast" else "podcasts"
            "notes" -> if (one) "note" else "notes"
            "reading.books" -> if (one) "book" else "books"
            "reading.saved" -> if (one) "saved article" else "saved articles"
            "library" -> "library settings"
            "library.devices" -> "device settings"
            "connections" -> "connections"
            "reading.projects" -> "reading projects"
            "journal" -> if (one) "journal record" else "journal records"
            "library.purchases" -> "purchases"
            else -> namespace
        }
    }

    /** "142 podcasts and 30 notes", in the order apps show them. */
    fun counts(counts: Map<String, Long>): String {
        val order = listOf("listening.podcasts", "reading.books", "reading.saved", "notes")
        val some = counts.filterValues { it > 0 }
        val parts = (order.filter { it in some } + (some.keys - order.toSet()).sorted()).map { "${some[it]} ${collection(it, some[it])}" }
        return if (parts.size < 2) parts.firstOrNull() ?: "nothing" else parts.dropLast(1).joinToString(", ") + " and " + parts.last()
    }

    /** "12 shows, 130 episodes", from [CombinePlan.items]; null when the collection names nothing a person counts. */
    fun things(namespace: String, categories: Map<String, Long>, locale: Locale = Locale.getDefault()): String? {
        val words = when (namespace) {
            "listening.podcasts" -> listOf(Triple("show", "show", "shows"), Triple("episode", "episode", "episodes"),
                Triple("playlist", "playlist", "playlists"), Triple("note", "note", "notes"))
            "reading.books" -> listOf(Triple("book", "book", "books"), Triple("note", "note", "notes"))
            "reading.saved" -> listOf(Triple("item", "saved article", "saved articles"), Triple("feed", "feed", "feeds"),
                Triple("annotation", "highlight", "highlights"))
            "notes" -> listOf(Triple("notebook", "notebook", "notebooks"), Triple("entry", "entry", "entries"), Triple("cell", "note", "notes"))
            else -> listOf()
        }
        return words.mapNotNull { (category, one, many) ->
            categories[category]?.takeIf { it > 0 }?.let { "${NumberFormat.getIntegerInstance(locale).format(it)} ${if (it == 1L) one else many}" }
        }.joinToString(", ").ifEmpty { null }
    }

    /**
     * What to call the two libraries: each one's own name; without one, the app that made the earlier library and the
     * month, and "your library" for the kept one. Never a home's name. Two names that match get short IDs beside them.
     */
    fun names(earlier: String?, kept: String?, pair: LibraryPair, app: String, madeMs: Long?): Pair<String, String> {
        fun own(name: String?) = name?.trim()?.takeIf { it.isNotEmpty() && !it.equals("Library", ignoreCase = true) }
        val e = own(earlier) ?: fallbackName(app, madeMs)
        val k = own(kept) ?: unnamedKept
        return if (e.equals(k, ignoreCase = true)) "$e (${pair.source.take(6)})" to "$k (${pair.kept.take(6)})" else e to k
    }

    /** "Taupe’s library from November". */
    fun fallbackName(app: String, madeMs: Long?): String = if (madeMs == null) "$app’s earlier library" else
        "$app’s library from ${Instant.ofEpochMilli(madeMs).atZone(ZoneOffset.UTC).month.getDisplayName(TextStyle.FULL, Locale.US)}"

    /** A device by its own name: "MacBook", never a tool's "MacBook's device". */
    fun deviceName(label: String?): String {
        var name = label.orEmpty().trim()
        listOf("’s device", "'s device", "’s computer", "'s computer", "’s", "'s").firstOrNull { name.lowercase().endsWith(it) }
            ?.let { name = name.dropLast(it.length).trim() }
        return if (name.lowercase() in genericNames) unnamedComputer else name
    }
}

package com.luff.colophon.session

// The values the Android library screens show, the twins of Swift's `LibraryFlow.swift`: plain values the flow builds
// from the open session, so a screen never reads the session's protocol types. Dates are epoch milliseconds; a screen
// formats them in the person's locale (`LibraryFlowWords.moment`/`day`).

/** A sentence for the person when something could not finish or is waiting. Never an SDK error's text. */
sealed class LibraryFlowNotice {
    /** The person closed the passkey or security key prompt. */
    data object PasskeyCancelled : LibraryFlowNotice()
    /** No passkey of the relying party is on this device. */
    data object PasskeyNotHere : LibraryFlowNotice()
    /** The library known on this device has no passkey yet: add one in the app that made it ([apps]), or ask another device. */
    data class NoPasskeyYet(val apps: List<String> = listOf()) : LibraryFlowNotice()
    /** The text is not a library address (`<library ID> <https home>`). */
    data object NotAnAddress : LibraryFlowNotice()
    /** Checked: the request is not let in yet. */
    data object NotLetInYet : LibraryFlowNotice()
    /** The home did not answer (offline, or a network failure). */
    data object HomeNotAnswering : LibraryFlowNotice()
    /** The home answered that it is busy; try again in a moment. */
    data object HomeBusy : LibraryFlowNotice()
    /** The change was made on this device but did not reach the home yet. */
    data object NotSyncing : LibraryFlowNotice()
    /** A new key ([name]) waits out the library's delay before it takes effect: until [untilMs], when known. */
    data class KeyWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** Removing a key ([name]) waits out the library's delay: until [untilMs], when known. */
    data class KeyRemovalWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** The library's own rules make this change wait: a computer with its key proposes it, for [untilMs]. */
    data class ChangeNeedsProposal(val untilMs: Long?) : LibraryFlowNotice()
    /** A change to the library's homes waits out its delay: it takes effect at [untilMs], when known. */
    data class ChangeWaiting(val untilMs: Long?) : LibraryFlowNotice()
    /** Removing the key [name] is part of a change that does more: the person sees all of it in Waiting Changes and finishes it there. */
    data class KeyRemovedWithMore(val name: String) : LibraryFlowNotice()
    /** Finishing the change would take back what someone wrote while it waited, or put out someone let in since: it stays waiting. */
    data object ChangeStaysWaiting : LibraryFlowNotice()
    /** The library moved on since the person read the change, which may do something else now. Nothing was done. */
    data object ChangeReadsDifferently : LibraryFlowNotice()
    /** The change took effect meanwhile, or was called off. */
    data object ChangeNoLongerWaits : LibraryFlowNotice()
    /** This device could not finish the change; another one that can change the library's keys may. */
    data object ChangeNotFinishedHere : LibraryFlowNotice()
    /** A wider access for [name] that the library's rules hold until [untilMs]. */
    data class AccessWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** [name] was let in, but the change has not reached the home yet: it gets in once this device syncs. */
    data class LetInNotSent(val name: String) : LibraryFlowNotice()
    /** Only a device that can change the library's keys lets another device in. */
    data object CannotLetIn : LibraryFlowNotice()
    /** The checks on the two devices haven't been compared yet ([DeviceLibraryFlow.confirmCheck]). */
    data class CompareCheckFirst(val name: String) : LibraryFlowNotice()
    /** The person said the two checks differ: the request was turned down. */
    data class ChecksDiffered(val name: String, val kind: DeviceAsking.Kind) : LibraryFlowNotice()
    /** A security key needs the library to have a home first (add a passkey, which gives it one). */
    data object NeedsHomeFirst : LibraryFlowNotice()
    /** This device can't make that kind of key (no security key support here). */
    data object NotAvailableYet : LibraryFlowNotice()
    /** A second home needs a second key that changes keys: with one key a lost home could never be removed. */
    data object HomeNeedsSecondKey : LibraryFlowNotice()
    /** The home's address isn't one this app can reach (it must be `https://`). */
    data object HomeAddressInvalid : LibraryFlowNotice()
    /** The home did not accept the setup code, or answered nothing usable. */
    data object HomeRefused : LibraryFlowNotice()
    /** The main home, or the only home, can't be removed; make another home the main one first. */
    data object HomeCannotRemove : LibraryFlowNotice()
    /** The last key that changes keys can't be removed. */
    data object LastKey : LibraryFlowNotice()
    /** The home [name] runs a version that can't read what this would write there: it has to be updated first. Nothing was changed. */
    data class HomeNeedsUpdate(val name: String) : LibraryFlowNotice()
    data object CouldNotFinish : LibraryFlowNotice()
}

/** How far a device, app or agent follows the library. */
sealed class LibraryFollowing {
    /** It read everything. */
    data object Current : LibraryFollowing()
    /** It hasn't been here since the last change; nothing wrong is known, so say when it was last seen and never warn. */
    data object Away : LibraryFollowing()
    /** It keeps calling and gets no further, since [sinceMs] when known. */
    data class Stopped(val sinceMs: Long?) : LibraryFollowing()
    /** What came after asks for a newer version, since [sinceMs] when known. */
    data class NeedsUpdate(val sinceMs: Long?) : LibraryFollowing()

    internal companion object {
        /** The worst row of member [id] (its app that follows least); null when no home has said. */
        fun worst(readers: List<LibraryReader>, id: String): LibraryReader? =
            readers.filter { !it.isKey && it.id == id }.maxByOrNull { when (it.follows) {
                LibraryReader.Follows.CURRENT -> 0
                LibraryReader.Follows.AWAY -> 1
                LibraryReader.Follows.STUCK -> 2
                LibraryReader.Follows.NEEDS_UPDATE -> 3
            } }
        fun of(row: LibraryReader): LibraryFollowing = when (row.follows) {
            LibraryReader.Follows.CURRENT -> Current
            LibraryReader.Follows.AWAY -> Away
            LibraryReader.Follows.STUCK -> Stopped(row.sinceMs)
            LibraryReader.Follows.NEEDS_UPDATE -> NeedsUpdate(row.sinceMs)
        }
        /** When key [id] last called a home, when one has said. */
        fun lastSeen(readers: List<LibraryReader>, id: String): Long? = readers.filter { it.id == id }.maxOfOrNull { it.lastMs }
    }
}

/** A change that waits for the person's word, because [who] couldn't follow the library after it. */
data class LibraryLeavingBehind(val who: List<LibraryLeftBehind>)

/**
 * This app may no longer use its own part of the library, though the device is still in it. [removed]: someone took the
 * access away; otherwise it ran out. [canGiveBack]: a key here can give it back ([DeviceLibraryFlow.giveOwnAccessBack]).
 */
data class LibraryOwnAccessEnded(val removed: Boolean, val sinceMs: Long?, val canGiveBack: Boolean)

/** One key that opens the library, as a person would name it. */
data class LibraryKey(
    val id: String,
    val kind: Kind,
    /** "This phone", "LUFF library, made in Taupe, December 2026", "Blue security key". */
    val name: String,
    val madeMs: Long?,
    /** It may change the library's keys (an owner key), not only open the library. */
    val changesKeys: Boolean,
    /** Removing it would leave no key that changes keys, so it can't be removed. */
    val isLastOwner: Boolean,
    /** Added by a change still waiting out the library's delay: not a key yet, until [waitingUntilMs]. */
    val isWaiting: Boolean = false,
    val waitingUntilMs: Long? = null,
    /** In the library, but it can't unlock it yet: `finishWaitingKey` gives it its own way in. */
    val isUnfinished: Boolean = false,
    /** A removal of this key waits; it stops being a key at [removingAtMs], when known. */
    val isBeingRemoved: Boolean = false,
    val removingAtMs: Long? = null,
    /** The change that removes it does more than that: it is finished from the list of waiting changes ([DeviceLibraryFlow.finishChange]), not by removing the key again. */
    val isRemovedWithMore: Boolean = false,
    /** When it was last used with a home, when one has said. */
    val lastUsedMs: Long? = null,
) {
    enum class Kind { THIS_DEVICE, OTHER_DEVICE, PASSKEY, SECURITY_KEY }
}

/** A device in the library, with what it may do. */
data class LibraryDevice(
    val id: String,
    val name: String,
    val isThisDevice: Boolean,
    val addedMs: Long?,
    /** The library key this device holds (it was made a key), removed with it. */
    val keyId: String? = null,
    val reads: List<String> = listOf(),
    val changes: List<String> = listOf(),
    val suggests: List<String> = listOf(),
    /** When its access ends, if it was let in for a while. */
    val endsMs: Long? = null,
    /** The worst of its apps, and that app's name when it said one; null when no home has said. */
    val following: LibraryFollowing? = null,
    val followingApp: String? = null,
    val lastSeenMs: Long? = null,
)

/** An app or agent that was given access. [hasEnded]: its end passed; it stays listed so it can be given access again. */
data class LibraryAccess(
    val id: String,
    val name: String,
    val reads: List<String>,
    val changes: List<String>,
    val suggests: List<String> = listOf(),
    val endsMs: Long? = null,
    val hasEnded: Boolean = false,
    val following: LibraryFollowing? = null,
    val followingApp: String? = null,
    val lastSeenMs: Long? = null,
)

/** A home the library names. [isMain]: it puts changes to keys and homes in order. */
data class LibraryHome(
    val id: String,
    /** "LUFF", or the host of a home the person runs. */
    val name: String,
    val address: String,
    val isDefault: Boolean,
    val isMain: Boolean = false,
    /** The last sync could not reach it. */
    val unreachable: Boolean = false,
)

/**
 * A change to the library that waits out its delay, with everything it is known to do. [LibraryFlowWords.waitingChange]
 * says it; [DeviceLibraryFlow.finishChange] takes the one the person read.
 */
data class LibraryWaitingChange(
    val id: String,
    /** Whose key signed it. */
    val madeBy: Party,
    val does: Effects,
    /** A home recorded it, which its wait counts from. Before that [dueMs] is the earliest it can take effect. */
    val isRecorded: Boolean,
    val dueMs: Long,
    val finish: Finish,
) {
    /** A key, device, app or agent. [name] is null when the library has none for it. */
    data class Party(val name: String?, val isThisDevice: Boolean = false)
    /** [changesRules]: it may change the library's keys and rules. Otherwise it only lets others in, [hasLimits]: within limits of its own. */
    data class NewKey(val key: Party, val changesRules: Boolean, val hasLimits: Boolean = false)
    data class Effects(
        val letsIn: List<Party> = listOf(),
        val putsOut: List<Party> = listOf(),
        val givesMore: List<Party> = listOf(),
        /** Someone can change less than now, as far as this device can tell. */
        val takesWriting: Boolean = false,
        val addsKeys: List<NewKey> = listOf(),
        val removesKeys: List<Party> = listOf(),
        /** It changes which homes keep the library, or which one is the main one. */
        val changesHomes: Boolean = false,
        /** The hosts of the homes it lets in. */
        val newHomes: List<String> = listOf(),
        val isRecovery: Boolean = false,
        /** Nothing here proves that this is all: it may change other rules of the library too. */
        val mayDoMore: Boolean = true,
    )
    enum class Finish {
        /** Its wait is over, and this device can finish it. */
        NOW,
        /** It still waits: for its date, or for a home to record it. */
        LATER,
        /** This device can't: its key may not change the library's keys, or is one the change removes. */
        ELSEWHERE,
    }
}

/**
 * Text that whoever signed a request chose, before it stands on a screen beside the check. The same rule as the
 * core's (`crates/colophon-core/src/v05/names.rs`), which pairing applies itself.
 */
internal object AskersWords {
    private fun draws(c: Char) = c.isISOControl() || c == '\u061c' || c == '\u200e' || c == '\u200f' ||
        c in '\u2028'..'\u202e' || c in '\u2066'..'\u2069'

    /** Whether every text in [value], names of fields included, is one plain line. */
    fun isPlain(value: Any?): Boolean = when (value) {
        is String -> value.none(::draws)
        is Map<*, *> -> value.all { (name, v) -> isPlain(name) && isPlain(v) }
        is Iterable<*> -> value.all(::isPlain)
        else -> true
    }

    /** A name as shown between quotes: one line, at most 60 characters, and no curly quote that would end it early. */
    fun name(label: String): String {
        val line = label.split(Regex("\\s+")).filter { it.isNotEmpty() }.joinToString(" ")
            .map { if (draws(it)) '\ufffd' else if (it == '“' || it == '”') '"' else it }.joinToString("")
        if (line.codePointCount(0, line.length) <= 60) return line
        return line.substring(0, line.offsetByCodePoints(0, 59)) + "…"
    }
}

/** A request another device showed, read and checked, for the person to allow or refuse. */
data class DeviceAsking(
    val id: String,
    /** What the asking device, app or agent calls itself: its own claim, on one line and at most 60 characters. */
    val name: String,
    val kind: Kind,
    val reads: List<String>,
    val changes: List<String>,
    val suggests: List<String>,
    /** The end the person chose (no later than [askedEndMs] when the request asked for one). Null: no end. */
    val endsMs: Long?,
    /** The end the request itself asked for. */
    val askedEndMs: Long? = endsMs,
    /** Twelve characters made from the request's key: the asking device shows the same. */
    val check: String? = null,
    /**
     * The request didn't come from this device's camera: the person compares [check] with the asking device's screen
     * ([DeviceLibraryFlow.confirmCheck], [DeviceLibraryFlow.checksDiffer]) before [DeviceLibraryFlow.allow].
     */
    val comparesCheck: Boolean = false,
    /** The digest of the signed request on the screen: an answer counts for this one, not another from the same key. */
    val request: String? = null,
    /** An older version of the app that asks couldn't open this library, and its request can't say which version it is. */
    val needsNewVersion: Boolean = false,
) {
    enum class Kind { DEVICE, APP, AGENT }
}

/** How a request reached this device ([DeviceLibraryFlow.read]). */
enum class RequestSource {
    /**
     * This app's own live camera just read it from the asking device's own screen. A saved picture, a screenshot, a file
     * or a link that another camera app opened is [RELAYED], as is a scanner that can't say where its code came from.
     */
    CAMERA,
    /** Any other way: a pasted line, a picture, a link, a message, a home's list, a short code, [LibraryDeviceRequest.code]. */
    RELAYED,
}

/** Why a code read in Let a Device In is not a request this device can allow. */
sealed class LetInProblem {
    data object NotARequest : LetInProblem()
    data object OtherLibrary : LetInProblem()
    data object ThisDevice : LetInProblem()
    /** Another request's check is still being compared; one is at most ten minutes. */
    data object AnotherBeingChecked : LetInProblem()
    /** Five requests were read within an hour and not confirmed. */
    data object TooManyRequests : LetInProblem()
    /** It asks for no records, only to sign for services, which a computer with the library's key gives. */
    data object OnlyServices : LetInProblem()
    /** Its name or terms hold characters that break lines, hide text or turn it round, so it could draw a false check. */
    data object HiddenCharacters : LetInProblem()
    /** It holds a term this version doesn't know, which may be a limit. */
    data object UnknownTerms : LetInProblem()
    /** A request to become a key, which the computer that made the library takes. */
    data object KeyRequest : LetInProblem()
    /** The request ended unanswered at [atMs]; the other device asks again. */
    data class Ended(val atMs: Long) : LetInProblem()
}

/** A device asking to open this library right now; its [code] goes to `read(code, RequestSource.RELAYED)`. */
data class LibraryDeviceRequest(val id: String, val name: String, val code: String)

/** How well the library survives the loss of this device. */
enum class LibraryProtection {
    /** Only this device can open it and change its keys. */
    THIS_DEVICE_ONLY,
    /** A passkey can open it elsewhere. */
    PASSKEY,
    /** Only security keys can change the library's keys. */
    SECURITY_KEYS_ONLY,
    /** Another device or a computer holds the key that changes keys. */
    KEY_HELD_ELSEWHERE,
}

/** Everything the Library page shows for the open library, built once per change of the session's state. */
data class LibraryPageFacts(
    val keys: List<LibraryKey>,
    val devices: List<LibraryDevice>,
    val access: List<LibraryAccess>,
    val homes: List<LibraryHome>,
    /** The changes that wait out the library's delay, each with all it does. */
    val waitingChanges: List<LibraryWaitingChange>,
    val protection: LibraryProtection,
    /** Whether a key on this device changes the library's keys: it lets devices in and adds keys and homes. */
    val canChangeKeys: Boolean,
    /** The line another device types to use this library (`<library ID> <home>`); null without a home. */
    val libraryAddress: String?,
    val devicesAsking: List<LibraryDeviceRequest>,
    /** The end of a test library, while it lasts. */
    val testLibraryEndsMs: Long?,
    /** Items on this device that have not reached a home (none has one): what leaving would lose. Null: none at risk. */
    val unsentItemsIfLeft: Int?,
    /** The parts this app can give access to. */
    val accessParts: List<String>,
    /** Since when this app can't read the newest changes, once that has lasted an hour: say so and offer the update. */
    val cannotFollowSinceMs: Long? = null,
    val ownAccessEnded: LibraryOwnAccessEnded? = null,
)

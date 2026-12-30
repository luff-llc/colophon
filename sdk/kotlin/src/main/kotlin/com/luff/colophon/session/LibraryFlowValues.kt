package com.luff.colophon.session

import com.luff.colophon.CameSecond

// The values the Android library screens show, the twins of Swift's `LibraryFlow.swift`: plain values the flow builds
// from the open session, so a screen never reads the session's protocol types. Dates are epoch milliseconds; a screen
// formats them in the person's locale (`LibraryFlowWords.moment`/`day`).

/** A sentence for the person when something could not finish or is waiting. Never an SDK error's text. */
sealed class LibraryFlowNotice {
    /** The person closed the passkey or security key prompt. */
    data object PasskeyCancelled : LibraryFlowNotice()
    /** No passkey of the relying party is on this device. */
    data object PasskeyNotHere : LibraryFlowNotice()
    /** This device can't keep a new key in secure hardware, so this app makes or joins no library here. */
    data object NoSecureHardware : LibraryFlowNotice()
    /** The library known on this device has no passkey yet: add one in the app that made it ([apps]), or ask another device. */
    data class NoPasskeyYet(val apps: List<String> = listOf()) : LibraryFlowNotice()
    /** The text is not a library address (`<library ID> <https home>`). */
    data object NotAnAddress : LibraryFlowNotice()
    /** Checked: the request is not let in yet. */
    data object NotLetInYet : LibraryFlowNotice()
    /** The home did not answer (offline, or a network failure). */
    data object HomeNotAnswering : LibraryFlowNotice()
    /** The home answered and refused this device's changes, for a reason waiting won't fix. Nothing was changed. */
    data class HomeRefusedChanges(val refusal: LibraryRefusal) : LibraryFlowNotice()
    /** This app holds two libraries, and was removed from one: it can ask again once the person left one of them. */
    data object LeaveOneLibraryFirst : LibraryFlowNotice()
    /** The home answered that it is busy; try again in a moment. */
    data object HomeBusy : LibraryFlowNotice()
    /** The change was made on this device but did not reach the home yet. */
    data object NotSyncing : LibraryFlowNotice()
    /** A new key ([name]) waits out the library's delay before it takes effect: until [untilMs], when known. */
    data class KeyWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** This app's own key is a key of the library now, and signs from here on. */
    data object BecameKey : LibraryFlowNotice()
    /** No passkey is held here and no computer has the library's key: only [device] has one, and it can't make this one a key yet. */
    data class KeyFromDeviceNotYet(val device: String) : LibraryFlowNotice()
    /** This device lets others in once its own key, which waits until [untilMs] when known, is one of the library's. */
    data class WaitsForKeyChange(val untilMs: Long?) : LibraryFlowNotice()
    /** The new key is in, and the one it replaces still opens the library: Replace Key on that one again finishes. */
    data object ReplacementUnfinished : LibraryFlowNotice()
    /** Another key is still being added here: finish it, or stop its change, before adding one more. */
    data object KeyPending : LibraryFlowNotice()
    /** Removing a key ([name]) waits out the library's delay: until [untilMs], when known. */
    data class KeyRemovalWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /**
     * This device became a key of the library to end someone's access, and there is [other] to say. [stillIn]: the one whose
     * access was to end still has it, because the rest failed.
     */
    data class BecameKeyAnd(val other: LibraryFlowNotice, val stillIn: String? = null) : LibraryFlowNotice()
    /** Device [name] was removed, but its key [key] is still one of the library's: the person removes it in Keys. [wasChosen]: it is the key the device may have held, which they chose to remove too. */
    data class RemovedDeviceKeyStays(val name: String, val key: String, /** No other key changes keys: another one is added first. */ val isLastOwner: Boolean = false, val wasChosen: Boolean = false) : LibraryFlowNotice()
    /** Device [name] was removed. An older key, called [key] in Keys, which may be its own, stays ([LibraryDevice.mayHoldKey]): the person looks there. */
    data class RemovedDeviceMayHoldKey(val name: String, val key: String = name) : LibraryFlowNotice()
    /** Device [name] was removed; its key goes too, but only once the library's delay is over: until [untilMs], when known. [chosenKey]: that key's name, where the device only may have held it and the person chose to remove it too. */
    data class RemovedDeviceKeyWaits(val name: String, val untilMs: Long?, val chosenKey: String? = null) : LibraryFlowNotice()
    /** Key [name] stays: another change took effect before its removal, or someone stopped it ([LibraryKey.removalEnded]). */
    data class KeyRemovalEnded(val name: String) : LibraryFlowNotice()
    /** The library's own rules make this change wait: a computer with its key proposes it, for [untilMs]. */
    data class ChangeNeedsProposal(val untilMs: Long?) : LibraryFlowNotice()
    /** The passkey let this device in, and the library's own rules make that wait: signing in again after [untilMs], when known, opens it. */
    data class WaitsToBeLetIn(val untilMs: Long?,
                              /** It waited before: that was stopped, or another change to the library came first. */
                              val again: Boolean = false) : LibraryFlowNotice()
    /**
     * This device was let in and has none of the library's keys yet: it opens once another device with a key of its own was
     * online. [exists]: the library has such a key. A passkey hands on none, so where there is no other it stays closed.
     */
    data class OpensWithAnotherDevice(val exists: Boolean = true) : LibraryFlowNotice()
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
    /** What waits is not what the person read, so nothing was stopped. */
    data object WaitingChanged : LibraryFlowNotice()
    /** This device could not finish the change; another one that can change the library's keys may. */
    data object ChangeNotFinishedHere : LibraryFlowNotice()
    /** A wider access for [name] that the library's rules hold until [untilMs]. */
    data class AccessWaiting(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** The passkey the person chose names no library. */
    data object PasskeyNotForLibrary : LibraryFlowNotice()
    /** On the first open, the library of the passkey the person chose can't be reached. Nothing was made. */
    data object PasskeyLibraryNotReached : LibraryFlowNotice()
    /** The library the passkey opens is the one open here. */
    data object AlreadyThisLibrary : LibraryFlowNotice()
    /** Joining a library beside the one here did not finish. The one here is as it was. */
    data class JoinFailed(val problem: JoinProblem) : LibraryFlowNotice()
    /** Stop Asking, for a library asked for beside the one here, which is as it was. */
    data object JoinStopped : LibraryFlowNotice()
    /**
     * The library is open from a fresh copy ([DeviceLibraryFlow.getFreshCopy]), and what this app had verified of its history
     * could not be read, so the copy was not checked against it. Said again until [DeviceLibraryFlow.dismissNotice].
     */
    data object FreshCopyUnchecked : LibraryFlowNotice()
    /** Find My Library found none. */
    data class HostedLibraryNotFound(val why: HomeLookupFailure) : LibraryFlowNotice()
    /** This device uses the library and can't change its keys, so it can't add one. */
    data object OwnerChangesKeys : LibraryFlowNotice()
    /** The access is not what the person read any more, or can't be given this way. Nothing was signed; read it again. */
    data object AccessChanged : LibraryFlowNotice()
    /** [name] was let in, but the change has not reached the home yet: it gets in once this device syncs. */
    data class LetInNotSent(val name: String) : LibraryFlowNotice()
    /** [name] was let in without everything it asked for. Not [sent]: the change has not reached the home yet. */
    data class LetInWithLess(val name: String, val sent: Boolean) : LibraryFlowNotice()
    /** The library's own rules make letting [name] in wait, until [untilMs]. Until then it can be stopped with the changes that wait. */
    data class LetInWaits(val name: String, val untilMs: Long?) : LibraryFlowNotice()
    /** Only a device that can change the library's keys lets another device in. */
    data object CannotLetIn : LibraryFlowNotice()
    /** The checks on the two devices haven't been compared yet ([DeviceLibraryFlow.confirmCheck]). */
    data class CompareCheckFirst(val name: String) : LibraryFlowNotice()
    /**
     * The person said that this phone, which asked by a short code, and the other device show different checks: it stopped
     * asking. [keptLibrary]: it has a library of its own, which is as it was.
     */
    data class JoiningCheckDiffered(val keptLibrary: Boolean) : LibraryFlowNotice()
    /** More than ten minutes passed since [name]'s request was read: it is read again before anyone is let in. */
    data class CheckTooLate(val name: String) : LibraryFlowNotice()
    /** [name]'s request was turned down on another device: only a new one from it can be allowed. */
    data class RequestTurnedDown(val name: String) : LibraryFlowNotice()
    /** [name] asked again since the list was read, so nothing was answered: the list shows the new request. */
    data class AskedAnew(val name: String) : LibraryFlowNotice()
    /** The person said the two checks differ: the request was turned down. */
    data class ChecksDiffered(val name: String, val kind: DeviceAsking.Kind) : LibraryFlowNotice()
    /** The answer to a suggestion was saved on this device; what the library decided couldn't be confirmed yet. */
    data object SuggestionUnconfirmed : LibraryFlowNotice()
    /** Another device had answered this suggestion the other way, and that stands: it is [accepted] now, or declined. */
    data class SuggestionChanged(val accepted: Boolean) : LibraryFlowNotice()
    /** An app's details and its place as the default were answered in opposite ways. */
    data class AppChoiceSplit(val detailsAccepted: Boolean) : LibraryFlowNotice()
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
    /**
     * Changes made here did not happen, or things written here wait since (`notices.cameSecond`). Shown by itself, until the person
     * dismisses it or has answered. [names]: what the person calls who is in still.
     */
    data class ChangesLost(val second: CameSecond, val names: Map<String, String>) : LibraryFlowNotice()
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
    /** Nothing holds it back any more: `finishWaitingKey` makes it a key now, with one more prompt. Offer Finish then. */
    val canFinish: Boolean = false,
    /** A removal of this key waits; it stops being a key at [removingAtMs], when known. */
    val isBeingRemoved: Boolean = false,
    val removingAtMs: Long? = null,
    /** The change that removes it does more than that: it is finished from the list of waiting changes ([DeviceLibraryFlow.finishChange]), not by removing the key again. */
    val isRemovedWithMore: Boolean = false,
    /** When it was last used with a home, when one has said. */
    val lastUsedMs: Long? = null,
    /** The device, app or agent that held it, which was removed: whoever has that device can still use this key ([LibraryPageFacts.removedDeviceKeys]). */
    val removedDevice: String? = null,
    /** [removedDevice] may have held it: it is an older key, which names no holder. It has the device's name, or the library was made with it and that was its first device. */
    val removedDeviceIsByName: Boolean = false,
    /** Another one with that name, or one let in since, is in the library: it may be the same one, back, that still uses the key. Only with [removedDeviceIsByName]. */
    val removedDeviceMayBeBack: Boolean = false,
    /**
     * Its removal, asked for on this device, waits no more and it is still a key: another change took effect first, which
     * ends all that wait, or someone stopped it. Offer Remove Key again (unless [isLastOwner]) and Keep Key.
     */
    val removalEnded: Boolean = false,
) {
    enum class Kind { THIS_DEVICE, OTHER_DEVICE, PASSKEY, SECURITY_KEY }
}

/** How this app's own key can become a key of the library ([DeviceLibraryFlow.makeThisDeviceAKey]). */
sealed class BecomeKey {
    /** With the library's passkey, which this app holds. */
    data object WithPasskey : BecomeKey()
    /** By one command on [computer], which has the library's key ("MacBook", or "the computer that made your library"). */
    data class AtComputer(val computer: String) : BecomeKey()
    /** Not from here: only [device], another device with an app, holds a key, and it can't make this one a key yet. */
    data class NotYet(val device: String) : BecomeKey()
}

/** The one moment a computer approves: this app's key becomes a key of the library. */
data class LibraryKeyApproval(
    /** What the computer is called, or "the computer that made your library". */
    val computer: String,
    /** The one command to run there, for a Copy button. */
    val command: String,
)

/** A device in the library, with what it may do. */
data class LibraryDevice(
    val id: String,
    val name: String,
    val isThisDevice: Boolean,
    val addedMs: Long?,
    /** The library key that names this device as its holder, removed with it. */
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
    /** The key [keyId] is the only one that changes keys: it stays when the device goes. */
    val keyIsLastOwner: Boolean = false,
    /**
     * An older key, one that doesn't say which device holds it, has this device's name, or the library was made with it and
     * this is its first device. That proves nothing, so the key stays when the device is removed: the person looks in Keys.
     */
    val mayHoldKey: Boolean = false,
    /** That key's name in Keys. */
    val mayHoldKeyName: String? = null,
    /**
     * That key, where it is the one the library was made with and can go with the device if the person says so: a choice of its
     * own beside the question, off until they turn it on ([DeviceLibraryFlow.removeDevice] with `alsoKey`). Null where the key is the last one that changes keys, is a
     * computer's, or may be one's that is still in.
     */
    val offeredKey: LibraryKey? = null,
    /** Removing it first makes this device a key of the library, for good: the question before the removal says so. */
    val makesThisDeviceAKey: Boolean = false,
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
    /** The services it may sign for; null when this device can't list them. Empty once its access ended. */
    val services: List<ServiceTerms>? = listOf(),
    /** An agent gets more only from a review of what it has ([DeviceLibraryFlow.renewalReview]). */
    val isAgent: Boolean = false,
    /** Ending it first makes this device a key of the library, for good: the question before that says so. */
    val makesThisDeviceAKey: Boolean = false,
    /** It made the library with this key, by its name in Keys, which doesn't say who holds it. Ending its access leaves the key: the person looks in Keys. */
    val mayHoldKeyName: String? = null,
    internal val account: String? = null,
    internal val since: ULong = 0uL,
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
        /** What it does to the library's rules beside that, each in words. */
        val rules: List<String> = listOf(),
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
    /** The services it asks to sign for. Let In never gives them here: the screen says so. */
    val services: List<ServiceTerms> = listOf(),
    /** It also asks for something else Let In never gives: starting sessions of its own, importing or serving the library. */
    val asksForMore: Boolean = false,
    /** An older version of the app that asks couldn't open this library, and its request can't say which version it is. */
    val needsNewVersion: Boolean = false,
    /** What it may do in each part it changes or suggests changes to, where its request says so, and always for an agent. */
    val operations: List<Operations> = listOf(),
    /** How many changes it may make in all; null: no limit. */
    val writes: Long? = null,
    /** Its request sets conditions on its own access. They only limit it. */
    val hasConditions: Boolean = false,
) {
    enum class Kind { DEVICE, APP, AGENT }
    /** The operations asked for in one part: those an agent usually gets, and any beside them. Both empty: no limit. */
    data class Operations(val namespace: String, val suggests: Boolean, val usual: List<String>, val extra: List<String>)
}

/** How a request reached this device ([DeviceLibraryFlow.read]). */
enum class RequestSource {
    /**
     * This app's own live camera just read it from the asking device's own screen. A saved picture, a screenshot, a file
     * or a link that another camera app opened is [RELAYED], as is a scanner that can't say where its code came from.
     */
    CAMERA,
    /** Any other way: a pasted line, a picture, a link, a message, a short code. A row of the home's list is read as this by itself. */
    RELAYED,
}

/** Why a code read in Let a Device In is not a request this device can allow. */
sealed class LetInProblem {
    data object NotARequest : LetInProblem()
    data object OtherLibrary : LetInProblem()
    data object ThisDevice : LetInProblem()
    /** A device of the library turned this request down: its device has to ask anew. */
    data object TurnedDown : LetInProblem()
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
    /** No device shows that short code now: mistyped, ended (codes last 10 minutes) or answered by another device. */
    data object CodeNotFound : LetInProblem()
    /** The home could not be asked about the short code. */
    data object CannotReachHome : LetInProblem()
}

/** A device asking to open this library right now; its [code] goes to `read(code, RequestSource.RELAYED)`. */
data class LibraryDeviceRequest(val id: String, val name: String, internal val code: String)

/** What [DeviceLibraryFlow.joinRequests] knows of the devices waiting at the library's home. */
enum class JoinRequestList {
    /** Not read yet, or there is no library or home to read. */
    NOT_READ,
    /** As the home gave it at the last read. */
    READ,
    /** The last read failed. The rows are the earlier ones: more devices may be waiting. */
    FAILED,
    /** The library's home keeps no such list: a device asks by its code only. */
    NO_LIST,
}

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
    /** The requests this device can answer: those waiting at the home ([DeviceLibraryFlow.joinRequests]) and those it holds, one a device. */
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
    /** How this app's own key can become a key of the library; null when it is one, or its change waits. */
    val becomeKey: BecomeKey? = null,
    /** How the sync stands: `words.rowStatus` and `words.syncLine` say it. */
    val sync: LibrarySyncStatus = LibrarySyncStatus.DeviceOnly,
    /** Those of [keys] whose device was removed and that are still keys, as the library says it: `words.removedDeviceKey` over the page, until they are gone. */
    val removedDeviceKeys: List<LibraryKey> = listOf(),
)

/** Why joining a library beside the one here did not finish. */
enum class JoinProblem {
    /** This device is not online. */
    OFFLINE,
    /** The library's home did not answer, or does not hold that library. */
    HOME_UNREACHABLE,
    HOME_BUSY,
    OTHER,
}

/** One way to a library the person already has ([DeviceLibraryFlow.waysIn]). */
enum class LibraryWayIn { PASSKEY, FIND_MY_LIBRARY, ANOTHER_DEVICE, ADDRESS }

/** What the library on this device holds, said before this app uses another one: saved changes by part. */
data class LibraryContents(val parts: Map<String, Int>) {
    val total: Int get() = parts.values.sum()
}

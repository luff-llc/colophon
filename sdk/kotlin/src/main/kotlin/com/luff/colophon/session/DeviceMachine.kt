package com.luff.colophon.session

import com.luff.colophon.deviceStep

/**
 * The core's device machine (`colophon_core::device`), stepped through `deviceStep`, as the Swift SDK's
 * `DeviceMachine` has it. What the device holds and what happened go in; what the app shows and what the host does
 * come out. Every platform runs the same decisions: this file only mirrors the JSON, and the machine itself stays
 * opaque (passed back exactly as the core wrote it).
 */
internal class DeviceMachine {
    private var machine: Any? = null

    /** One step. A step the core refuses (a malformed event) is an SDK bug and throws. */
    fun step(event: Map<String, Any?>, nowMs: Long): Step {
        val input = mutableMapOf<String, Any?>("event" to event, "nowMs" to nowMs)
        machine?.let { input["machine"] = it }
        @Suppress("UNCHECKED_CAST")
        val out = Json.parse(deviceStep(Json.write(input))) as Map<String, Any?>
        machine = out["machine"]
        @Suppress("UNCHECKED_CAST")
        return Step(
            state = State.from(out["state"] as Map<String, Any?>),
            notice = (out["notice"] as? Map<String, Any?>)?.let(::LibraryReason),
            effects = (out["effects"] as? List<Map<String, Any?>> ?: listOf()).map(Effect::from),
        )
    }

    /** Forgets the machine: the next step starts from Starting. */
    fun reset() { machine = null }
    /** No step was taken yet: it stands at Starting, where only a launch or its failure moves it. */
    val isNew: Boolean get() = machine == null

    class Step(val state: State, val notice: LibraryReason?, val effects: List<Effect>)

    // MARK: In

    /** What the host gathers before a launch: no network, no engine. */
    class Facts(
        val recordsPresent: Boolean,
        val recordsLibrary: String?,
        val note: Note?,
        val memberKey: String?,
        val hasOwnerKey: Boolean,
        val testLibrary: Boolean,
        val unfinishedLibrary: Boolean = false,
        /** The libraries other LUFF apps here are in, with their apps. */
        val inLibraries: List<Pair<String, List<String>>> = listOf(),
        /** Apps installed here that didn't answer. */
        val notAnswering: List<String> = listOf(),
        /** The device can offer the person's passkey quietly before it makes a library (Apple); Android can't. */
        val quietPasskeyCheck: Boolean = true,
        /** The records can be read, but their first one doesn't verify: they name no library. */
        val recordsDamaged: Boolean = false,
    ) {
        class Note(val library: String, val member: String?, val hasHome: Boolean, val joiningKeptFrom: String?, val ownerPasskey: Boolean)

        fun json(): Map<String, Any?> = mapOf(
            "records" to mapOf("present" to recordsPresent, "library" to recordsLibrary, "damaged" to recordsDamaged),
            "note" to note?.let {
                mapOf("library" to it.library, "member" to it.member, "hasHome" to it.hasHome,
                    "joiningKeptFrom" to it.joiningKeptFrom, "ownerPasskey" to it.ownerPasskey)
            },
            "memberKey" to memberKey,
            "hasOwnerKey" to hasOwnerKey,
            "testLibrary" to testLibrary,
            "unfinishedLibrary" to unfinishedLibrary,
            "otherApps" to mapOf(
                "inLibraries" to inLibraries.map { (library, apps) -> mapOf("library" to library, "apps" to apps) },
                "notAnswering" to notAnswering,
            ),
            "quietPasskeyCheck" to quietPasskeyCheck,
        )
    }

    /** How the launch's short sync went. */
    class SyncResult(val finished: Boolean = false, val behind: Boolean = false, val refused: String? = null, val unauthorized: Boolean = false,
                     val keysOwed: Boolean = false) {
        fun json(): Map<String, Any?> = mapOf("finished" to finished, "behind" to behind, "refused" to refused, "unauthorized" to unauthorized,
            "keysOwed" to keysOwed)
    }

    /** What the engine opened, as the host reports it. `phase`: ready, waitingForApproval, updateRequired, keysUnavailable, other. */
    class Opened(
        val library: String,
        val member: String?,
        val usable: Boolean,
        val phase: String,
        /** Null: not removed. Else when, when known. */
        val removed: Removal?,
        val combinedInto: Boolean,
        val testEndsMs: Long?,
        val sync: SyncResult,
        val otherApps: List<String>,
        val firstOpenHere: Boolean,
    ) {
        fun json(): Map<String, Any?> = buildMap {
            put("library", library); put("member", member); put("usable", usable); put("phase", phase)
            removed?.let { put("removed", it.json()) }
            put("combinedInto", combinedInto); put("testEndsMs", testEndsMs); put("sync", sync.json())
            put("otherApps", otherApps); put("firstOpenHere", firstOpenHere)
        }
    }

    class Removal(val sinceMs: Long?) {
        fun json(): Map<String, Any?> = mapOf("sinceMs" to sinceMs)
    }

    /** The host's classification of a platform error ([fault]). */
    sealed class Fault {
        data object Offline : Fault()
        class HomeBusy(val retryAtMs: Long?) : Fault()
        data object HomeShowsLess : Fault()
        data object HomeGone : Fault()
        data object NewerFormat : Fault()
        data object KeysUnavailable : Fault()
        data object DeviceFull : Fault()
        data object StorageUnavailable : Fault()
        class Removed(val sinceMs: Long?, val canStillRead: Boolean) : Fault()
        data object PasskeyCancelled : Fault()
        data object LibraryChanged : Fault()
        /** `full`, `accessEnded`, `needsAccess` or `unnamed`. */
        class HomeRefused(val refusal: String) : Fault()
        class Unexpected(val typeName: String) : Fault()

        fun json(): Map<String, Any?> = when (this) {
            Offline -> mapOf("kind" to "offline")
            is HomeBusy -> mapOf("kind" to "homeBusy", "retryAtMs" to retryAtMs)
            HomeShowsLess -> mapOf("kind" to "homeShowsLess")
            HomeGone -> mapOf("kind" to "homeGone")
            NewerFormat -> mapOf("kind" to "newerFormat")
            KeysUnavailable -> mapOf("kind" to "keysUnavailable")
            DeviceFull -> mapOf("kind" to "deviceFull")
            StorageUnavailable -> mapOf("kind" to "storageUnavailable")
            is Removed -> mapOf("kind" to "removed", "sinceMs" to sinceMs, "canStillRead" to canStillRead)
            PasskeyCancelled -> mapOf("kind" to "passkeyCancelled")
            LibraryChanged -> mapOf("kind" to "libraryChanged")
            is HomeRefused -> mapOf("kind" to "homeRefused", "refusal" to refusal)
            is Unexpected -> mapOf("kind" to "unexpected", "typeName" to typeName)
        }
    }

    object Events {
        fun launch(facts: Facts) = mapOf("kind" to "launch", "facts" to facts.json())
        /** `outcome`: opened, noPasskey, cancelled, notReached, notForLibrary, forAnotherLibrary. */
        fun passkeyDone(outcome: String) = mapOf("kind" to "passkeyDone", "outcome" to mapOf("kind" to outcome))
        fun created(library: String) = mapOf("kind" to "created", "library" to library)
        fun opened(opened: Opened) = mapOf("kind" to "opened", "opened" to opened.json())
        val waitingForApproval = mapOf("kind" to "waitingForApproval")
        fun failed(fault: Fault) = mapOf("kind" to "failed", "fault" to fault.json())
        fun launchSyncFinished(sync: SyncResult, removed: Removal?) = buildMap<String, Any?> {
            put("kind", "launchSyncFinished"); put("sync", sync.json()); removed?.let { put("removed", it.json()) }
        }
        val wake = mapOf("kind" to "wake")
        val foreground = mapOf("kind" to "foreground")
        fun choseLibrary(library: String) = mapOf("kind" to "choseLibrary", "library" to library)
        val startSeparate = mapOf("kind" to "startSeparate")
    }

    // MARK: Out

    sealed class Arrival {
        data object Returning : Arrival()
        data object Created : Arrival()
        data object WelcomedBack : Arrival()
        class SharedWithOtherApps(val apps: List<String>) : Arrival()

        companion object {
            @Suppress("UNCHECKED_CAST")
            fun from(o: Map<String, Any?>?): Arrival = when (o?.get("kind")) {
                "created" -> Created
                "welcomedBack" -> WelcomedBack
                "sharedWithOtherApps" -> SharedWithOtherApps(o["apps"] as? List<String> ?: listOf())
                else -> Returning
            }
        }
    }

    sealed class State {
        data object Starting : State()
        data object SigningIn : State()
        /** No library on the device and no quiet passkey check: the person chooses. */
        data object FirstOpen : State()
        class Open(val library: String, val arrival: Arrival) : State()
        data object FoundRecords : State()
        class OtherLibrary(val earlier: String, val kept: String) : State()
        class WaitingForDevice(val cannotReachHome: Boolean) : State()
        class Removed(val sinceMs: Long?, val canStillRead: Boolean) : State()
        class NeedsPasskey(val library: String, val apps: List<String>) : State()
        class ChooseLibrary(val choices: List<Pair<String, List<String>>>) : State()
        class AppsNotAnswering(val apps: List<String>) : State()
        class CannotOpen(val reason: LibraryReason) : State()

        companion object {
            @Suppress("UNCHECKED_CAST")
            fun from(o: Map<String, Any?>): State = when (o["kind"]) {
                "signingIn" -> SigningIn
                "firstOpen" -> FirstOpen
                "open" -> Open(o["library"] as String, Arrival.from(o["arrival"] as? Map<String, Any?>))
                "foundRecords" -> FoundRecords
                "otherLibrary" -> OtherLibrary(o["earlier"] as String, o["kept"] as String)
                "waitingForDevice" -> WaitingForDevice(o["cannotReachHome"] as? Boolean ?: false)
                "removed" -> Removed((o["sinceMs"] as? Number)?.toLong(), o["canStillRead"] as? Boolean ?: false)
                "needsPasskey" -> NeedsPasskey(o["library"] as String, o["apps"] as? List<String> ?: listOf())
                "chooseLibrary" -> ChooseLibrary((o["choices"] as? List<Map<String, Any?>> ?: listOf()).map {
                    (it["library"] as String) to (it["apps"] as? List<String> ?: listOf())
                })
                "appsNotAnswering" -> AppsNotAnswering(o["apps"] as? List<String> ?: listOf())
                "cannotOpen" -> CannotOpen(LibraryReason(o["reason"] as? Map<String, Any?> ?: mapOf("code" to "unexpected")))
                else -> Starting
            }
        }
    }

    sealed class Trigger {
        class AtOrNetwork(val atMs: Long) : Trigger()
        data object Foreground : Trigger()
        data object HomeEventOrForeground : Trigger()

        companion object {
            fun from(o: Map<String, Any?>?): Trigger = when (o?.get("kind")) {
                "atOrNetwork" -> AtOrNetwork((o["atMs"] as? Number)?.toLong() ?: 0)
                "homeEventOrForeground" -> HomeEventOrForeground
                else -> Foreground
            }
        }
    }

    sealed class Effect {
        data object TryQuietPasskey : Effect()
        class MakeLibrary(val withHome: Boolean) : Effect()
        /** `owner`: passkey, ownerKey or none. */
        class OpenLibrary(val library: String, val owner: String, val syncBrieflyMs: Long?, val syncFirstMs: Long?, val switchingFrom: String?) : Effect()
        class FinishNote(val library: String) : Effect()
        data object DiscardStaleNote : Effect()
        class ArriveAtPair(val earlier: String, val kept: String) : Effect()
        data object AskAtHome : Effect()
        class RegisterApp(val library: String) : Effect()
        data object AcceptHistory : Effect()
        data object DeclareCatalog : Effect()
        data object Lock : Effect()
        class Wake(val trigger: Trigger) : Effect()
        data object GatherFacts : Effect()
        class LogBug(val typeName: String) : Effect()
        /** An effect this SDK doesn't know: a newer core. Logged, never performed. */
        class Unknown(val kind: String) : Effect()

        companion object {
            @Suppress("UNCHECKED_CAST")
            fun from(o: Map<String, Any?>): Effect = when (val kind = o["kind"] as? String ?: "") {
                "tryQuietPasskey" -> TryQuietPasskey
                "makeLibrary" -> MakeLibrary(o["withHome"] as? Boolean ?: false)
                "openLibrary" -> OpenLibrary(o["library"] as String, o["owner"] as? String ?: "none",
                    (o["syncBrieflyMs"] as? Number)?.toLong(), (o["syncFirstMs"] as? Number)?.toLong(), o["switchingFrom"] as? String)
                "finishNote" -> FinishNote(o["library"] as String)
                "discardStaleNote" -> DiscardStaleNote
                "arriveAtPair" -> ArriveAtPair(o["earlier"] as String, o["kept"] as String)
                "askAtHome" -> AskAtHome
                "registerApp" -> RegisterApp(o["library"] as String)
                "acceptHistory" -> AcceptHistory
                "declareCatalog" -> DeclareCatalog
                "lock" -> Lock
                "wake" -> Wake(Trigger.from(o["trigger"] as? Map<String, Any?>))
                "gatherFacts" -> GatherFacts
                "logBug" -> LogBug(o["typeName"] as? String ?: "unknown")
                else -> Unknown(kind)
            }
        }
    }

    companion object {
        /**
         * The core's fault for a platform error. Every error this SDK knows maps to one; anything else is `unexpected`
         * with its type for the log, never a catch-all reason the person can't act on.
         */
        fun fault(error: Throwable): Fault = when (error) {
            is kotlin.coroutines.cancellation.CancellationException -> Fault.PasskeyCancelled
            is JoinError.Refused -> when {
                error.status == 429 || error.status == 503 -> Fault.HomeBusy(null)
                error.code == "newerFormat" -> Fault.NewerFormat
                // A fault of the home's own: it answers later.
                error.status >= 500 -> Fault.HomeBusy(null)
                error.status == 404 || error.status == 410 -> Fault.HomeGone
                else -> Fault.Unexpected("JoinError.Refused.${error.status}")
            }
            is JoinError.Rejected -> when (error.code) {
                "unavailable" -> Fault.Offline
                "newerFormat" -> Fault.NewerFormat
                "refused:rollback" -> Fault.HomeShowsLess
                else -> Fault.Unexpected("JoinError.Rejected.${error.code}")
            }
            is SessionKeyFailure, is KeyCustodyException, is java.security.GeneralSecurityException -> Fault.KeysUnavailable
            is com.luff.colophon.AccountException.NewerFormat -> Fault.NewerFormat
            // Storage errors are I/O errors too: named before the network's. A record that differs, isn't a file or is too
            // large says something of the records, not that the device can't be read.
            is StorageException.Conflict, is StorageException.InvalidPath, is StorageException.LimitExceeded ->
                Fault.Unexpected(error::class.qualifiedName ?: error::class.java.name)
            is StorageException, is java.nio.file.FileSystemException, is java.io.FileNotFoundException, is java.io.EOFException ->
                if (isFull(error)) Fault.DeviceFull else Fault.StorageUnavailable
            is java.io.IOException -> if (isFull(error)) Fault.DeviceFull else Fault.Offline
            is SessionError.DestinationChanged, is SessionError.StaleRevision, is SessionError.ChangeRefused -> Fault.LibraryChanged
            else -> Fault.Unexpected(error::class.qualifiedName ?: error::class.java.name)
        }

        /** The system's own words for a full disk (`ENOSPC`, `EDQUOT`): the JVM gives no type or number for them. */
        private fun isFull(error: Throwable): Boolean = generateSequence(error) { it.cause }.take(8).any {
            val text = it.message ?: ""
            "No space left" in text || "ENOSPC" in text || "quota exceeded" in text }
    }
}

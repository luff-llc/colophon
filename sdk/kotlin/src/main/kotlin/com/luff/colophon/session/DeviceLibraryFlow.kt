package com.luff.colophon.session

import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.ControllerRole
import com.luff.colophon.HomeStatus
import com.luff.colophon.SignForm
import com.luff.colophon.accountCheckLibraryExpiry
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.FileOutputStream
import java.net.URI
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/** What the library flow needs to know about the app and the suite. */
class LibraryFlowSettings(
    /** The app's name, as the person knows it ("Taupe"): in new passkeys' names. */
    val appName: String,
    /** The passkeys' relying party (`id.luff.works`). */
    val relyingParty: String,
    /** The home a library is given when its passkey is added: its endpoint for a library ID. */
    val homeFor: (account: String) -> String,
    val homeLabel: String,
    /** Asks the home service for its signed request to serve `account` at `home` (`POST /v1/provision`). */
    val homeRequest: suspend (account: String, home: String) -> ByteArray,
    val now: () -> Long = { System.currentTimeMillis() },
    /**
     * The relying party of security keys (a hardware key over USB or NFC), when this app can make them: a domain
     * associated with the app, other than [relyingParty]. Null: Add Security Key says it isn't available here.
     */
    val securityKeyRelyingParty: String? = null,
    /** How many of its items the app shows, for the nudge to add a passkey (due at 20 items, or after a week). */
    val itemCount: ((ColophonSession) -> Int)? = null,
) {
    @get:JvmSynthetic @set:JvmSynthetic
    internal var testLibraryExpiry: TestLibraryExpiry? = null

    /**
     * Staging and test builds only: each new library is a test library that ends [duration] after it is made, at the
     * loopback or HTTPS staging home [homeBase]. The Library page shows when it ends; after that the flow shows
     * [LibraryFlowState.TestLibraryEnded].
     */
    fun enableTestLibraryExpiry(duration: Duration, homeBase: String, stagingPrefix: String? = null) {
        testLibraryExpiry = TestLibraryExpiry(duration, homeBase, stagingPrefix)
    }
}

internal class TestLibraryExpiry(val duration: Duration, val homeBase: String, val stagingPrefix: String?) {
    fun checked(nowMs: Long): LibraryExpirySpec {
        val latest = DeviceLibraryFlow.NO_END_MS
        val lifetimeMs = duration.inWholeMilliseconds
        require(duration >= 1.minutes && nowMs in 0..latest && lifetimeMs <= latest - nowMs) {
            "Choose a library expiry of at least one minute within the supported date range."
        }
        return LibraryExpirySpec(homeBase, stagingPrefix, (nowMs + lifetimeMs).toULong()).also {
            accountCheckLibraryExpiry(it, nowMs)
        }
    }
}

internal fun LibraryExpirySpec.libraryEndpoint(account: String): String =
    URI.create(home).resolve("/v1/libraries/$account").toString()

/** A passkey just made by the platform, with the descriptor the core parsed from its registration. */
class RegisteredPasskey(val key: AsyncKeyProvider, val descriptor: ByteArray)

/** The platform's passkeys (Android: Credential Manager through `AndroidLibraryPasskeys`). */
interface LibraryPasskeys {
    /** Registers a passkey of the relying party whose user handle is the library ID's UTF-8 bytes. One system prompt. */
    suspend fun register(account: String, name: String): RegisteredPasskey
    /** Any passkey of the relying party, for an app that does not know the library's passkey yet. */
    fun authenticator(): PasskeyAuthenticator
    /** The owner controller for a descriptor this app stored after it was let in or added the passkey. */
    fun restore(descriptor: ByteArray): AsyncKeyProvider
    /** Whether `error` is the person closing the passkey prompt. */
    fun isCancellation(error: Throwable): Boolean
    /** Whether `error` says no passkey of the relying party is on this device. */
    fun isMissing(error: Throwable): Boolean = false
    /**
     * Registers a security key (a hardware key) for [relyingParty], named [name]. One system prompt. The default: this
     * device can't, and Add Security Key says so ([LibraryFlowNotice.NotAvailableYet]).
     */
    suspend fun registerSecurityKey(account: String, name: String, relyingParty: String): RegisteredPasskey =
        throw UnsupportedOperationException("security keys are not available here")
    /** The provider for a stored passkey or security key descriptor of any relying party (a co-signer, a key kept on rotation). */
    fun restoreAny(descriptor: ByteArray): AsyncKeyProvider = restore(descriptor)
}

sealed class LibraryFlowState {
    data object Starting : LibraryFlowState()
    /**
     * No LUFF app on this device is in a library. Nothing is made until the person chooses: a new library
     * ([DeviceLibraryFlow.startNewLibrary]), or the one they already have, by its address, with its passkey
     * ([DeviceLibraryFlow.signInWithPasskey]) or by asking a device that has it ([DeviceLibraryFlow.askAnotherDevice]).
     */
    data object FirstOpen : LibraryFlowState()
    /** The library is open in this app. [hasPasskey]: false until the person adds one (the nudge). */
    class Open(val session: ColophonSession, val hasPasskey: Boolean) : LibraryFlowState()
    /**
     * Another LUFF app on this device is in a library; this app joins it with the passkey ([DeviceLibraryFlow.letIn]).
     * [apps]: the apps on this device in it, by name (where to add a passkey when it has none).
     */
    class NeedsPasskey(val note: DeviceNote, val apps: List<String> = listOf()) : LibraryFlowState()
    /**
     * This app asked a device that has the library to let it in: show [code] (one base64url line) for Let a Device In
     * or `colophon approve`, with [askedAtMs]. [DeviceLibraryFlow.checkAgain] opens the library once it is let in;
     * [DeviceLibraryFlow.stopAsking] goes back to [FirstOpen]. [atHome]: the library's home holds the request, so the
     * library's devices list it. [declinedAtMs]: one of them chose Don't Allow; show Ask Again
     * ([DeviceLibraryFlow.askAgain]) and Start Over, and stop checking. [answeredBy]: the device that answered this
     * device's short code.
     */
    class Waiting(val code: String, val askedAtMs: Long, val address: LibraryAddress, val atHome: Boolean = false,
                  val declinedAtMs: Long? = null, val answeredBy: String? = null) : LibraryFlowState() {
        /** When the request stops being one a device can allow ([DeviceLibraryFlow.REQUEST_LIFETIME_MS] after it was made). */
        val endsMs: Long get() = askedAtMs + DeviceLibraryFlow.REQUEST_LIFETIME_MS
        /** Whether the request ended unanswered at [nowMs]: show Ask Again and Start Over, not the code. */
        fun hasEnded(nowMs: Long): Boolean = nowMs >= endsMs
    }
    /** Other LUFF apps on this device are in different libraries: the person picks one ([DeviceLibraryFlow.choose]). */
    class ChooseLibrary(val choices: List<LibraryChoice>) : LibraryFlowState()
    /**
     * A LUFF app installed here ([apps]; empty when not known which) did not answer, so it may already hold this
     * device's library. Nothing was made. [DeviceLibraryFlow.start] asks again;
     * [DeviceLibraryFlow.startNewLibrary] with `evenIfAppsSilent` makes a separate library anyway.
     */
    class AppsNotAnswering(val apps: List<String>) : LibraryFlowState()
    /**
     * This app was removed from the library by another device or the passkey. [session] still reads what this device
     * holds. Ways on: [DeviceLibraryFlow.askAgain] (the same library) or [DeviceLibraryFlow.leave] then a new one.
     */
    class Removed(val session: ColophonSession, val sinceMs: Long? = null, val unsentItems: Int? = null,
                  /** Only this app lost its access: the device's other apps are still in, or the access ran out. */
                  val ownAccessEnded: LibraryOwnAccessEnded? = null) : LibraryFlowState()
    /**
     * A test library whose end ([endedMs]; null when not known) has passed: it no longer syncs. What is on the device
     * stays. The way on is [DeviceLibraryFlow.leave], then a new library.
     */
    class TestLibraryEnded(val endedMs: Long?) : LibraryFlowState()
    /** The library's home did not answer before anything opened. Nothing here is lost; [DeviceLibraryFlow.start] tries again. */
    data object Unreachable : LibraryFlowState()
    /**
     * This app holds a library's records ([library], when they name one) and isn't in it on this device: the person signs
     * in with its passkey ([DeviceLibraryFlow.signInWithPasskey]).
     */
    class FoundRecords(val library: String?) : LibraryFlowState()
    /** The local records and the selected library are separate. Both stay in place. */
    class OtherLibrary(val sourceLibrary: String, val kept: DeviceNote) : LibraryFlowState()
    /** Nothing opened; [LibraryFlowNotice] says why. Starting again is safe. */
    data object Unavailable : LibraryFlowState()
}

/**
 * The one library flow for LUFF apps on Android (Colophon 0.6), shared so each app shows the same states and keeps no
 * join code of its own. With no library on the device the first app asks first ([LibraryFlowState.FirstOpen]): a new
 * library, made at once with this app's own key, or the one the person already has, by its address. Apple makes the
 * library at once after a quiet passkey check; Android has no quiet check, so it asks rather than risk a second
 * library. The person adds a passkey when the app suggests it, and that gives the library its home. Every later app
 * finds the library through the apps already installed and asks the passkey once; an app that does not answer is
 * never taken as "no library". Every launch decision is the core's device machine ([DeviceMachine], the same one
 * Apple steps); this flow gathers the facts, performs the machine's effects and shows where it rests.
 */
class DeviceLibraryFlow(
    internal val app: DeviceApp,
    internal val settings: LibraryFlowSettings,
    internal val passkeys: LibraryPasskeys,
    /** This app's own owner key (Android Keystore, never exported): the controller of a library this app makes. */
    @get:JvmSynthetic internal val deviceOwner: AsyncKeyProvider,
) {
    private val _state = MutableStateFlow<LibraryFlowState>(LibraryFlowState.Starting)
    val state: StateFlow<LibraryFlowState> = _state.asStateFlow()
    internal val _notice = MutableStateFlow<LibraryFlowNotice?>(null)
    val notice: StateFlow<LibraryFlowNotice?> = _notice.asStateFlow()
    private val lock = Mutex()
    internal val descriptorFile = File(app.privateDirectory, "library-passkey.json")
    /** The request this app is waiting on, while it asks another device ([LibraryFlowState.Waiting]). */
    private val asking = File(app.privateDirectory, "library-asking.json")
    /** The key this app is still adding (its ID, name and kind), while its change waits: Keys shows it as waiting. */
    internal val waitingKeyFile = File(app.privateDirectory, "library-key-waiting.json")
    /** This app's own owner key's ID in the library, once known. */
    internal var deviceOwnerId: String? = null
    internal val _keyApproval = MutableStateFlow<LibraryKeyApproval?>(null)
    /** The one command that makes this app's own key a key of the library, for a computer that has its key; null when none is asked. */
    val keyApproval: StateFlow<LibraryKeyApproval?> = _keyApproval.asStateFlow()
    /** When each entry of the library's history was signed, by seq: dates keys and devices. Refreshed after each change. */
    private val _entryDates = MutableStateFlow<Map<Long, Long>>(mapOf())
    val entryDates: StateFlow<Map<Long, Long>> = _entryDates.asStateFlow()
    /** The end of the open test library, while it lasts; null for a library that lasts. */
    private val _testLibraryEndsMs = MutableStateFlow<Long?>(null)
    val testLibraryEndsMs: StateFlow<Long?> = _testLibraryEndsMs.asStateFlow()
    /** Why the last code read in Let a Device In can't be allowed; null after a request was read. */
    private val _letInProblem = MutableStateFlow<LetInProblem?>(null)
    val letInProblem: StateFlow<LetInProblem?> = _letInProblem.asStateFlow()
    private var pendingApproval: Pair<DeviceAsking, ScannedRequest>? = null
    /** The core's device machine: every launch decision is its (`colophon_core::device`); this flow performs and shows. */
    private val machine = DeviceMachine()
    /** The libraries other apps here are in, from the last launch's facts: what Needs Passkey and Choose Library name. */
    private var launchChoices: List<LibraryChoice> = listOf()
    /** The session the machine's last open or make produced, shown once the machine says Open (or Removed). */
    private var candidate: ColophonSession? = null
    private val _reason = MutableStateFlow<LibraryReason?>(null)
    /**
     * Why the library can't open, or a reason over an open one (Not Syncing), from the core's closed list: words through
     * [LibraryFlowWords.reason]. [notice] keeps the words of the Library page's own actions.
     */
    val reason: StateFlow<LibraryReason?> = _reason.asStateFlow()
    private val _wake = MutableStateFlow<DeviceMachine.Trigger?>(null)
    /** When the flow wants [wake] called: a time or the network back, the next foreground, or a change at the home. */
    internal val wakeTrigger: StateFlow<DeviceMachine.Trigger?> = _wake.asStateFlow()

    private val requests = DeviceLibraryRequests(app, settings, this)
    /** The devices waiting at the library's home to be let in, as last read ([refreshRequests]). */
    val joinRequests: StateFlow<List<LibraryJoinRequest>> = requests.joinRequests.asStateFlow()
    /** The short code this device shows ([askAnotherDevice] with no address); null otherwise. */
    val anotherDevice: StateFlow<AnotherDeviceCode?> = requests.anotherDevice.asStateFlow()
    /** The device that showed the code [letInByShortCode] answered, while its request is awaited. */
    val awaitingCodeFrom: StateFlow<String?> = requests.awaitingCodeFrom.asStateFlow()

    val session: ColophonSession? get() = (state.value as? LibraryFlowState.Open)?.session
    val combinedInto: LibrarySuccessor? get() = session?.combinedInto

    private fun selectedLibrary(): ColophonSession {
        val kept = session ?: throw SessionError.NotReady()
        val id = kept.libraryId ?: throw SessionError.NotReady()
        if (app.notes.read()?.account != id) throw SessionError.DestinationChanged()
        return kept
    }

    suspend fun previewRemoveImported(source: ColophonSession): ImportRemovalReview = lock.withLock {
        val kept = selectedLibrary()
        kept.previewRemoveImported(source).also {
            if (selectedLibrary() !== kept) throw SessionError.DestinationChanged()
        }
    }

    suspend fun removeImported(source: ColophonSession, review: ImportRemovalReview): Unit = lock.withLock {
        val kept = selectedLibrary()
        kept.removeImported(source, review) {
            if (app.notes.read()?.account != review.keptLibrary) throw SessionError.DestinationChanged()
        }
    }

    fun dismissNotice() { _notice.value = null }

    /** The change that waits, as it was asked, beside what the person is asked about it. */
    private var heldChange: (suspend () -> Unit)? = null
    private val _leavingBehind = MutableStateFlow<LibraryLeavingBehind?>(null)
    /** A change that waits for the person: some devices couldn't follow the library after it. Nothing has changed yet. */
    val leavingBehind: StateFlow<LibraryLeavingBehind?> = _leavingBehind.asStateFlow()

    /** The person was shown [leavingBehind] and goes ahead: the same change runs again. */
    suspend fun continueLeavingBehind() {
        val who = _leavingBehind.value?.who ?: return
        val change = heldChange ?: return
        keepEveryone()
        act(change) { leavingBehind(who) { change() } }
    }

    /** The person keeps everyone: the change is dropped, and nothing changed. */
    fun keepEveryone() { heldChange = null; _leavingBehind.value = null }

    suspend fun start() = act { launch() }

    /** The app came to the foreground: a screen that waits on something outside the app checks again. */
    suspend fun foreground() = act { drive(DeviceMachine.Events.foreground) }

    /** The trigger [wakeTrigger] named fired. */
    suspend fun wake() = act { _wake.value = null; drive(DeviceMachine.Events.wake) }

    private suspend fun launch() = drive(DeviceMachine.Events.launch(gather()))

    private suspend fun gather(): DeviceMachine.Facts =
        ColophonDevice.launchFacts(app, testLibrary = settings.testLibraryExpiry != null,
            asking = app.notes.read()?.account?.takeIf { askedFor(it) != null }).also { launchChoices = it.choices }.facts

    /** Steps the machine with [first] and every event its effects answer, then shows where it rests. */
    private suspend fun drive(first: Map<String, Any?>) {
        val events = ArrayDeque(listOf(first))
        var step: DeviceMachine.Step? = null
        while (events.isNotEmpty()) {
            val next = machine.step(events.removeFirst(), settings.now())
            for (effect in next.effects) perform(effect)?.let(events::addLast)
            step = next
        }
        step?.let { show(it) }
    }

    /** Does one effect; the event it answers, if any. */
    private suspend fun perform(effect: DeviceMachine.Effect): Map<String, Any?>? = when (effect) {
        // Android has no quiet passkey check (the machine asks for none here); answered as no passkey offered.
        DeviceMachine.Effect.TryQuietPasskey -> DeviceMachine.Events.passkeyDone("noPasskey")
        is DeviceMachine.Effect.MakeLibrary -> attempt {
            val made = makeLibrary(evenIfAppsSilent = true)
            candidate = made
            DeviceMachine.Events.created(made.libraryId ?: throw SessionError.NotReady())
        }
        is DeviceMachine.Effect.OpenLibrary -> attempt {
            when (val opening = ColophonDevice.openOwn(app, owner())) {
                is OwnOpening.Opened -> {
                    candidate?.takeIf { it !== opening.session }?.shutdown()
                    candidate = opening.session
                    DeviceMachine.Events.opened(openedFacts(opening.session, effect.syncBrieflyMs))
                }
                OwnOpening.NotLetIn -> DeviceMachine.Events.waitingForApproval
            }
        }
        is DeviceMachine.Effect.FinishNote -> attempt {
            // A library this app made, stopped before its note: the note, then the library opens as made.
            app.notes.write(DeviceNote(effect.library, null, "", null))
            when (val opening = ColophonDevice.openOwn(app, owner())) {
                is OwnOpening.Opened -> { candidate = opening.session; DeviceMachine.Events.created(effect.library) }
                OwnOpening.NotLetIn -> DeviceMachine.Events.waitingForApproval
            }
        }
        DeviceMachine.Effect.DiscardStaleNote -> { app.notes.clear(); null }
        is DeviceMachine.Effect.ArriveAtPair -> { candidate?.shutdown(); candidate = null; null }
        is DeviceMachine.Effect.Wake -> { _wake.value = effect.trigger; null }
        DeviceMachine.Effect.GatherFacts -> DeviceMachine.Events.launch(gather())
        // The request goes to the home's inbox and its answer is read there, before the waiting screen shows.
        DeviceMachine.Effect.AskAtHome -> {
            app.notes.read()?.let { askedFor(it.account) }?.let { requests.askAtHome(it) }
            null
        }
        // Nothing is registered per app on Android, and the history is the session's own step. A removed app keeps its
        // session to read what it holds. The catalog waits for `opened`, which knows which key this app signs with.
        is DeviceMachine.Effect.RegisterApp, DeviceMachine.Effect.AcceptHistory,
        DeviceMachine.Effect.DeclareCatalog, DeviceMachine.Effect.Lock -> null
        is DeviceMachine.Effect.LogBug, is DeviceMachine.Effect.Unknown -> null
    }

    /** [body]'s event, or the machine's Failed with the fault of what it threw. */
    private suspend fun attempt(body: suspend () -> Map<String, Any?>): Map<String, Any?> =
        try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            DeviceMachine.Events.failed(if (passkeys.isCancellation(e)) DeviceMachine.Fault.PasskeyCancelled else DeviceMachine.fault(e))
        }

    /** What an open session reports to the machine; [syncBrieflyMs]: the launch's short sync allowance. */
    private suspend fun openedFacts(session: ColophonSession, syncBrieflyMs: Long?): DeviceMachine.Opened {
        val sync = if (syncBrieflyMs == null) DeviceMachine.SyncResult(finished = true) else {
            val synced = withTimeoutOrNull(syncBrieflyMs) { session.syncNow() }
            DeviceMachine.SyncResult(finished = synced == true, behind = synced == null)
        }
        val library = session.libraryId ?: app.notes.read()?.account ?: ""
        val phase = when (session.phase) {
            SessionPhase.Ready, SessionPhase.Refreshing -> "ready"
            SessionPhase.WaitingForApproval -> "waitingForApproval"
            SessionPhase.UpdateRequired -> "updateRequired"
            else -> "other"
        }
        val removed = if (session.phase == SessionPhase.Denied && session.combinedInto == null) {
            val seq = session.state.value.members.firstOrNull { it.id == session.memberId }?.revokedAt?.toLong()
            DeviceMachine.Removal(seq?.let { _entryDates.value[it] })
        } else null
        val others = launchChoices.firstOrNull { it.note.account == library }?.apps ?: listOf()
        return DeviceMachine.Opened(library, session.memberId, session.hasUsableContent, phase, removed,
            combinedInto = session.combinedInto != null, testEndsMs = session.testLibraryEndMs(), sync = sync,
            otherApps = others, firstOpenHere = false)
    }

    /** Shows where the machine rests. */
    private suspend fun show(step: DeviceMachine.Step) {
        _reason.value = step.notice
        when (val state = step.state) {
            DeviceMachine.State.Starting, DeviceMachine.State.SigningIn -> _state.value = LibraryFlowState.Starting
            DeviceMachine.State.FirstOpen -> {
                _state.value = LibraryFlowState.FirstOpen
            }
            is DeviceMachine.State.Open -> {
                val session = candidate?.takeIf { it.libraryId == state.library }
                if (session == null) { _state.value = LibraryFlowState.Unavailable; return }
                asking.delete()
                opened(session)
            }
            DeviceMachine.State.FoundRecords -> _state.value = LibraryFlowState.FoundRecords(
                runCatching { DeviceAuthority.localLibrary(app.medium, app.now()) }.getOrNull())
            is DeviceMachine.State.OtherLibrary -> {
                val kept = app.notes.read()
                _state.value = if (kept == null) LibraryFlowState.Unavailable else LibraryFlowState.OtherLibrary(state.earlier, kept)
            }
            is DeviceMachine.State.WaitingForDevice -> {
                val note = app.notes.read()
                _state.value = when {
                    note == null -> LibraryFlowState.Unavailable
                    else -> askedFor(note.account) ?: run { needsPasskey(note); return }
                }
            }
            is DeviceMachine.State.Removed -> {
                val session = candidate
                _state.value = if (session == null) LibraryFlowState.Unavailable else removed(session)
            }
            is DeviceMachine.State.NeedsPasskey -> {
                val note = app.notes.read()?.takeIf { it.account == state.library }
                    ?: launchChoices.firstOrNull { it.note.account == state.library }?.note
                if (note == null) _state.value = LibraryFlowState.Unavailable else needsPasskey(note, state.apps)
            }
            is DeviceMachine.State.ChooseLibrary -> _state.value = LibraryFlowState.ChooseLibrary(
                launchChoices.filter { c -> state.choices.any { it.first == c.note.account } })
            is DeviceMachine.State.AppsNotAnswering ->
                _state.value = LibraryFlowState.AppsNotAnswering(state.apps.filter { it != UNKNOWN_APP })
            is DeviceMachine.State.CannotOpen -> {
                _reason.value = state.reason
                val waiting = this.state.value as? LibraryFlowState.Waiting
                if (waiting != null && state.reason.code in setOf("offline", "homeBusy")) {
                    // Still waiting: the code, and an answer already read, stay on the screen.
                    _state.value = requests.shown(waiting)
                    _notice.value = if (state.reason.code == "homeBusy") LibraryFlowNotice.HomeBusy else LibraryFlowNotice.HomeNotAnswering
                    return
                }
                _state.value = when (state.reason.code) {
                    "testLibraryEnded" -> LibraryFlowState.TestLibraryEnded((state.reason.fields["endedMs"] as? Number)?.toLong())
                    "offline", "homeBusy" -> LibraryFlowState.Unreachable
                    else -> LibraryFlowState.Unavailable
                }
            }
        }
    }

    /** The person's passkey let this app in outside a launch: the machine hears it, as a passkey sign-in. */
    private suspend fun arrivedByPasskey(session: ColophonSession) {
        candidate = session
        drive(DeviceMachine.Events.passkeyDone("opened"))
        drive(DeviceMachine.Events.opened(openedFacts(session, syncBrieflyMs = null)))
    }

    private suspend fun makeLibrary(evenIfAppsSilent: Boolean): ColophonSession {
        val expiry = settings.testLibraryExpiry?.checked(app.now())
        val home = expiry?.let {
            HomeConfiguration(it.home, settings.homeLabel,
                request = { account -> settings.homeRequest(account, it.libraryEndpoint(account)) },
                transport = app.homeTransport)
        }
        return ColophonDevice.create(app, home, deviceOwner, expires = expiry, evenIfAppsSilent = evenIfAppsSilent)
    }

    /**
     * Makes a new library on this device, with this app's own key and no prompt. Refused while a LUFF app installed
     * here does not answer ([LibraryFlowState.AppsNotAnswering]) unless [evenIfAppsSilent]: the person chose a library
     * separate from the one that app may hold.
     */
    suspend fun startNewLibrary(evenIfAppsSilent: Boolean = false) = act {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering &&
            current !is LibraryFlowState.NeedsPasskey && current !is LibraryFlowState.ChooseLibrary) throw SessionError.DestinationChanged()
        // Never a second library behind an app that didn't answer, unless the person chose one knowing it.
        if (current is LibraryFlowState.AppsNotAnswering && !evenIfAppsSilent) throw AppsNotAnsweringException(current.apps)
        drive(DeviceMachine.Events.startSeparate)
    }

    /**
     * Opens the library at [address] (the line a Library page shows) with the person's passkey: one system prompt. The
     * passkey must be one of the library's; nothing is made when it is not.
     */
    suspend fun signInWithPasskey(address: String) = act {
        val target = choosable(address) ?: return@act
        val local = DeviceAuthority.localLibrary(app.medium, app.now())
        val previous = app.notes.read()
        val found = state.value as? LibraryFlowState.FoundRecords
        if (found != null && (local == null || local != found.library) ||
            local != null && local != target.libraryId ||
            previous != null && previous.account != target.libraryId) throw SessionError.DestinationChanged()
        val attempt = DeviceNote(target.libraryId, target.home, settings.homeLabel, previous?.passkey)
        app.notes.write(attempt)
        try { letInWithPasskey(attempt) }
        catch (e: Exception) {
            // Never clear a different selection, or a passkey already saved by a successful sign-in.
            if (app.notes.read() == attempt) {
                if (previous != null) app.notes.write(previous)
                else if (local != null) app.notes.clear()
                else if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) ColophonDevice.leave(app)
            }
            throw e
        }
    }

    /**
     * Asks a device that has the library at [address] to let this app in: [LibraryFlowState.Waiting] shows the
     * request for Let a Device In or `colophon approve`.
     */
    suspend fun askAnotherDevice(address: String) = act {
        val target = choosable(address) ?: return@act
        ask(target)
    }

    /** The library a short code's answer named: asked as a typed address is. */
    internal suspend fun askLibrary(target: LibraryAddress) = act {
        choosable(target.toString()) ?: return@act
        ask(target)
    }

    /** Runs to its end once started: the first screen goes away as soon as [LibraryFlowState.Waiting] shows. */
    private suspend fun ask(target: LibraryAddress) = withContext(NonCancellable) {
        requests.forgetAnswer()
        // The note this app already has of this library (it was removed, or asked before) is kept.
        val known = app.notes.read()?.takeIf { it.account == target.libraryId }
        val code = P256.base64url(ColophonDevice.askToJoin(app, target, known))
        val asked = app.now()
        asking.parentFile?.mkdirs()
        asking.writeText(Json.write(mapOf("code" to code, "asked" to asked, "account" to target.libraryId, "home" to target.home)))
        val waiting = LibraryFlowState.Waiting(code, asked, target)
        _state.value = requests.shown(waiting)
        requests.askAtHome(waiting)
        _state.value = requests.shown(waiting)
    }

    /**
     * While [LibraryFlowState.Waiting]: opens the library if this app was let in, else reads the home's answer
     * ([LibraryFlowState.Waiting.declinedAtMs]) or says it is not let in yet. A request past its end is not checked: the
     * screen offers Ask Again and Start Over.
     */
    suspend fun checkAgain() = act {
        val waiting = state.value as? LibraryFlowState.Waiting ?: throw SessionError.DestinationChanged()
        if (waiting.hasEnded(settings.now())) { _state.value = requests.shown(waiting); return@act }
        launch()
        val now = state.value as? LibraryFlowState.Waiting
        if (now != null && now.declinedAtMs == null && notice.value == null) _notice.value = LibraryFlowNotice.NotLetInYet
    }

    /**
     * The same check, made by the waiting screen itself every few seconds while it shows: it opens the library once this
     * app is let in and shows a refusal, and never says "not let in yet" or anything else the person didn't ask.
     */
    suspend fun checkQuietly(): Unit = lock.withLock {
        val waiting = state.value as? LibraryFlowState.Waiting ?: return@withLock
        if (waiting.declinedAtMs != null) return@withLock
        if (waiting.hasEnded(settings.now())) { _state.value = requests.shown(waiting); return@withLock }
        val said = _notice.value
        // It finishes even when the screen goes away, as it does the moment the library opens.
        withContext(NonCancellable) {
            try { launch() } catch (_: Exception) { _state.value = requests.shown(waiting) }
        }
        if (state.value is LibraryFlowState.Waiting) _notice.value = said
    }

    /** Stops asking: the request and the note are forgotten, and the first choice shows again. */
    suspend fun stopAsking() = act {
        if (state.value !is LibraryFlowState.Waiting) throw SessionError.DestinationChanged()
        requests.stopWaiting()
        OwnRequest.forget(app.medium, app.memberKeyId())
        ColophonDevice.leave(app)
        ColophonDevice.setAside(app)
        asking.delete()
        machine.reset()
        launch()
    }

    /** From [LibraryFlowState.ChooseLibrary]: this app opens [account], the library some apps on this device are in. */
    suspend fun choose(account: String) = act {
        (state.value as? LibraryFlowState.ChooseLibrary)?.choices?.firstOrNull { it.note.account == account }
            ?: throw SessionError.DestinationChanged()
        if (app.notes.read() != null) throw SessionError.DestinationChanged()
        drive(DeviceMachine.Events.choseLibrary(account))
    }

    /**
     * From [LibraryFlowState.Removed]: this app asks the same library to let it in again, with a new key (the removed one
     * stays removed). Everything it holds stays on the device. From [LibraryFlowState.Waiting] once the request was
     * declined or ended: a new request takes its place.
     */
    suspend fun askAgain() = act {
        (state.value as? LibraryFlowState.Waiting)?.let { waiting ->
            if (waiting.declinedAtMs == null && !waiting.hasEnded(settings.now())) throw SessionError.DestinationChanged()
            OwnRequest.forget(app.medium, app.memberKeyId())
            ask(waiting.address)
            return@act
        }
        val removed = state.value as? LibraryFlowState.Removed ?: throw SessionError.DestinationChanged()
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        val home = note.home ?: throw SessionError.NoHome()
        removed.session.shutdown()
        candidate = null
        // A key this app was adding named the removed member as its holder.
        waitingKeyFile.delete()
        _keyApproval.value = null
        pendingApproval = null
        requests.clear()
        ask(LibraryAddress(note.account, home))
    }

    /**
     * Call when the open session's phase turns [SessionPhase.Denied]: this app was removed from the library. The flow
     * shows [LibraryFlowState.Removed] (also at the next [start]).
     */
    fun noticeRemoved() {
        val open = state.value as? LibraryFlowState.Open ?: return
        if (open.session.phase == SessionPhase.Denied) _state.value = removed(open.session)
    }

    /** The removed state, dated by the entry that removed this app when the history dates it. */
    private fun removed(session: ColophonSession): LibraryFlowState.Removed {
        val seq = session.state.value.members.firstOrNull { it.id == session.memberId }?.revokedAt?.toLong()
        return LibraryFlowState.Removed(session, seq?.let { _entryDates.value[it] }, unsentItems(session), ownAccessEnded(session.state.value))
    }

    /**
     * Whether only this app's own access is gone. On Android each app is let in by itself, so a removed app says the
     * device is still in the library only when another app here is.
     */
    private fun ownAccessEnded(st: SessionState): LibraryOwnAccessEnded? {
        val own = st.members.firstOrNull { it.id == st.memberId } ?: return null
        val gone = own.revokedAt
        if (gone != null) return if (launchChoices.none { it.note.account == st.libraryId }) null
            else LibraryOwnAccessEnded(removed = true, sinceMs = _entryDates.value[gone.toLong()], canGiveBack = false)
        val ends = end(own.expiresMs)
        if (ends != null && ends < settings.now()) return LibraryOwnAccessEnded(removed = false, sinceMs = ends, canGiveBack = canChangeKeys(keys(st)))
        if (own.provisional || app.namespaces.isEmpty() || own.grant?.namespaces.orEmpty().any { it in app.namespaces }) return null
        return LibraryOwnAccessEnded(removed = true, sinceMs = null, canGiveBack = canChangeKeys(keys(st)))
    }

    /** Gives this app its access back with a key on this device ([LibraryOwnAccessEnded.canGiveBack]), then opens the library. */
    suspend fun giveOwnAccessBack() = act {
        val session = session ?: (state.value as? LibraryFlowState.Removed)?.session ?: throw SessionError.DestinationChanged()
        val ended = ownAccessEnded(session.state.value)?.takeIf { it.canGiveBack } ?: throw SessionError.InvalidCommand()
        val id = session.memberId ?: throw SessionError.NotReady()
        if (ended.removed) session.performAct("member.access", Json.write(mapOf("member" to id,
            "records" to app.namespaces.sorted().map { mapOf("namespace" to it, "access" to "write") })))
        else session.renewAccess(id, NO_END_MS)
        if (session.homes.isNotEmpty() && !session.syncNow()) _notice.value = LibraryFlowNotice.NotSyncing
        if (session.phase != SessionPhase.Denied) _state.value = LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
    }

    private fun choosable(address: String): LibraryAddress? {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering &&
            current !is LibraryFlowState.FoundRecords) throw SessionError.DestinationChanged()
        return LibraryAddress.parse(address) ?: run { _notice.value = LibraryFlowNotice.NotAnAddress; null }
    }

    /** The request this app is waiting on for [account], when it asked one. */
    private fun askedFor(account: String): LibraryFlowState.Waiting? {
        val o = runCatching { Json.obj(asking.readText()) }.getOrNull() ?: return null
        val code = o.string("code") ?: return null
        val home = o.string("home") ?: return null
        val asked = (o["asked"] as? Number)?.toLong() ?: return null
        if (o.string("account") != account) return null
        return requests.shown(LibraryFlowState.Waiting(code, asked, LibraryAddress(account, home)))
    }

    /** Lets this app into the device's library with the passkey: one system prompt. */
    suspend fun letIn() = act {
        val needs = state.value as? LibraryFlowState.NeedsPasskey
        val note = needs?.note ?: app.notes.read() ?: throw SessionError.DestinationChanged()
        // A library with a home is read with any of its passkeys; one without needs the passkey another app added.
        if (note.passkey == null && note.home == null) {
            _notice.value = LibraryFlowNotice.NoPasskeyYet(needs?.apps ?: listOf())
            return@act
        }
        // The other apps' library: this app takes their note (and, without a home, their verified history) first.
        if (app.notes.read() == null) ColophonDevice.adopt(app, LibraryChoice(note, needs?.apps ?: listOf()))
        try { letInWithPasskey(note) } catch (e: Exception) {
            if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) app.notes.clear()
            throw e
        }
    }

    private suspend fun letInWithPasskey(note: DeviceNote) {
        if (app.notes.read()?.account != note.account) throw SessionError.DestinationChanged()
        var descriptor: ByteArray? = null
        val session = ColophonDevice.letIn(app, passkeys.authenticator()) { found ->
            found.registrationDescriptor().also { descriptor = it }.let(passkeys::restore)
        }
        descriptor?.let(::storeDescriptor)
        asking.delete()
        arrivedByPasskey(session)
    }

    /**
     * Makes the person's passkey for this library (named "LUFF library, made in <app>, <Month yyyy>") and adds it; a
     * library without a home is given the default home in the same change.
     */
    suspend fun addPasskey() = act {
        val session = session ?: throw SessionError.NotReady()
        if (anotherKeyWaits(session, LibraryKey.Kind.PASSKEY)) return@act
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        val account = session.libraryId ?: throw SessionError.NotReady()
        val home = if (note.home != null) null else {
            val endpoint = settings.homeFor(account)
            val bytes = settings.homeRequest(account, endpoint)
            HomeConfiguration(endpoint, settings.homeLabel, request = { requested ->
                if (requested != account) throw SessionError.DestinationChanged()
                bytes
            }, transport = app.homeTransport)
        }
        // A passkey registered by an earlier try that did not finish is used again, so a retry never leaves a second
        // passkey for one library in the person's password manager.
        val pending = pendingRegistration(LibraryKey.Kind.PASSKEY, account)
        val name = waitingKey()?.takeIf { it.kind == LibraryKey.Kind.PASSKEY }?.name ?: passkeyName()
        val descriptor = registeredOnce(pending) { passkeys.register(account, name).descriptor }
        val key = passkeys.restore(descriptor)
        val added = addKey(session, key, name, LibraryKey.Kind.PASSKEY, pending, onDone = { storeDescriptor(descriptor) }) {
            ColophonDevice.addPasskey(app, session, key, name, home)
        }
        if (added) _state.value = LibraryFlowState.Open(session, hasPasskey = true)
    }

    /**
     * The descriptor of a key registered once: a retry uses the one an earlier try kept in [pending], so a key that
     * did not finish never leaves a second one in the person's password manager or on a second security key.
     */
    internal suspend fun registeredOnce(pending: File, register: suspend () -> ByteArray): ByteArray =
        pending.takeIf { it.isFile }?.readBytes() ?: register().also { store(pending, it) }

    /**
     * Adds [key] ([name], of [kind]) with [appoint]. Keys shows it as waiting until the change is done; once done
     * [onDone] runs before its [pending] registration is forgotten. A change that waits out the library's delay says
     * until when, and the registration is kept, so Finish uses it again. True when the key was added. [pending]: null for
     * this app's own key, which is registered nowhere.
     */
    internal suspend fun addKey(session: ColophonSession, key: AsyncKeyProvider, name: String, kind: LibraryKey.Kind, pending: File?,
                               onDone: () -> Unit = {}, appoint: suspend () -> HomesAppointment): Boolean {
        val id = KeyCustody.keyId(key)
        storeWaitingKey(WaitingKey(id, name, kind))
        val done = appoint() is HomesAppointment.Done
        if (done) {
            onDone()
            pending?.delete()
            waitingKeyFile.delete()
            if (session.homes.isNotEmpty() && !session.syncNow()) _notice.value = LibraryFlowNotice.NotSyncing
        } else _notice.value = LibraryFlowNotice.KeyWaiting(name, session.notices.waiting.addingAt(id))
        refreshDates(session)
        return done
    }

    /**
     * This app leaves the library on this device; other LUFF apps stay in. What it held moves aside on this device, never
     * deleted, and the first choice shows again.
     */
    suspend fun leave() = act {
        (state.value as? LibraryFlowState.Removed)?.session?.shutdown()
        session?.shutdown()
        ColophonDevice.leave(app)
        // Records left in place would open to nothing but "Your records are here": a new library could never be started.
        ColophonDevice.setAside(app)
        descriptorFile.delete()
        asking.delete()
        waitingKeyFile.delete()
        _keyApproval.value = null
        pendingApproval = null
        requests.clear()
        keepEveryone()
        _testLibraryEndsMs.value = null
        _entryDates.value = mapOf()
        candidate = null
        machine.reset()
        launch()
    }

    private suspend fun opened(session: ColophonSession) {
        // A test library past its end no longer syncs: say so, rather than "not syncing" for ever.
        val ends = session.testLibraryEndMs()
        if (ends != null && ends <= settings.now()) {
            session.shutdown()
            _testLibraryEndsMs.value = null
            _state.value = LibraryFlowState.TestLibraryEnded(ends)
            return
        }
        _testLibraryEndsMs.value = ends
        deviceOwnerId = try { KeyCustody.keyId(deviceOwner) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
        followPasskey(session)
        chooseSigner(session)
        refreshDates(session)
        // The shared catalog, once this app's own key is a key of this library: the first app to open a library that lacks
        // it adds it, behind the open screen. The machine asks for it only of an app with no passkey; one that added a
        // passkey after a failed try still owes it.
        if (session.phase != SessionPhase.Denied && usableOwner(session.state.value, deviceOwnerId) != null) session.ensureCatalogLater()
        _state.value = if (session.phase == SessionPhase.Denied) removed(session)
            else LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
    }

    private suspend fun needsPasskey(note: DeviceNote, known: List<String>? = null) {
        val apps = known ?: runCatching { app.siblings() }.getOrDefault(listOf())
            .filter { s -> runCatching { s.note()?.account }.getOrNull() == note.account }.map { it.label }
        _state.value = LibraryFlowState.NeedsPasskey(note, apps)
        if (note.passkey == null && note.home == null) _notice.value = LibraryFlowNotice.NoPasskeyYet(apps)
    }

    // MARK: The Library page: devices, keys, access and homes (the twins of Swift's DeviceLibraryFlow)

    /**
     * Everything the Library page shows, built from [sessionState] (collect `session.state` and pass its value). Build it
     * again when [joinRequests] changes too: the devices asking include those waiting at the home.
     */
    fun facts(sessionState: SessionState): LibraryPageFacts {
        val keys = keys(sessionState)
        val note = app.notes.read()
        val canChange = canChangeKeys(keys) || holdsPasskey(sessionState)
        return LibraryPageFacts(
            keys = keys,
            devices = devices(sessionState),
            access = access(sessionState),
            homes = homes(sessionState),
            protection = protection(keys),
            canChangeKeys = canChange,
            libraryAddress = sessionState.libraryId?.let { id -> note?.home?.let { LibraryAddress(id, it).toString() } },
            devicesAsking = if (!canChange) listOf() else (sessionState.requests.filter { it.kind == AccountMemberKind.DEVICE }
                .map { LibraryDeviceRequest(it.id, it.label, P256.base64url(it.record)) } +
                joinRequests.value.map { LibraryDeviceRequest(it.id, it.name, it.code) }).distinctBy { it.id },
            testLibraryEndsMs = _testLibraryEndsMs.value,
            unsentItemsIfLeft = session?.let(::unsentItems),
            accessParts = app.namespaces,
            becomeKey = becomeKey(sessionState),
            cannotFollowSinceMs = sessionState.cannotFollowSinceMs?.takeIf { settings.now() - it >= CANNOT_FOLLOW_MS },
            ownAccessEnded = ownAccessEnded(sessionState),
        )
    }

    private fun canChangeKeys(keys: List<LibraryKey>): Boolean =
        keys.any { it.kind == LibraryKey.Kind.THIS_DEVICE && it.changesKeys } || (app.notes.read()?.passkey != null && descriptorFile.isFile)

    private fun keys(st: SessionState): List<LibraryKey> {
        val waitingChanges = st.notices.waiting
        val dates = _entryDates.value
        val waiting = waitingKey()
        val rows = st.libraryKeys.filter { !it.provisional }.map { c ->
            val kind = when {
                c.form == SignForm.WEBAUTHN -> if (c.key.rp == settings.relyingParty) LibraryKey.Kind.PASSKEY else LibraryKey.Kind.SECURITY_KEY
                c.id == deviceOwnerId -> LibraryKey.Kind.THIS_DEVICE
                else -> LibraryKey.Kind.OTHER_DEVICE
            }
            val removal = waitingChanges.firstOrNull { c.id in it.dropsKeys }
            LibraryKey(c.id, kind, c.label, dates[c.addedSeq.toLong()],
                changesKeys = ControllerRole.CONTROL in c.roles && !c.suspended,
                isLastOwner = st.libraryOwnerSlots.none { c.id !in it },
                isBeingRemoved = removal != null, removingAtMs = removal?.dueMs,
                // In the library, but it can't open it alone until this app finishes adding it.
                isWaiting = waiting?.id == c.id && !c.hasSlot, lastUsedMs = LibraryFollowing.lastSeen(st.readers, c.id))
        }.toMutableList()
        // The key this app is still adding is not one yet: shown as waiting, with its date.
        if (waiting != null && rows.none { it.id == waiting.id }) {
            rows.add(LibraryKey(waiting.id, waiting.kind, waiting.name, null, changesKeys = false, isLastOwner = false,
                isWaiting = true, waitingUntilMs = waitingChanges.addingAt(waiting.id)))
        }
        // This app's own key, added on a computer by a change that waits.
        val own = deviceOwnerId
        val added = waitingChanges.firstNotNullOfOrNull { change -> change.addsKeys.firstOrNull { it.id == own } }
        if (added != null && rows.none { it.id == own }) {
            rows.add(LibraryKey(added.id, LibraryKey.Kind.THIS_DEVICE, added.label, null, changesKeys = false, isLastOwner = false,
                isWaiting = true, waitingUntilMs = waitingChanges.addingAt(added.id)))
        }
        return rows
    }

    private fun devices(st: SessionState): List<LibraryDevice> {
        val now = settings.now()
        val members = st.members.filter { it.kind == AccountMemberKind.DEVICE && it.revokedAt == null && !it.provisional &&
            (it.expiresMs?.let { e -> e >= now } ?: true) }
        val deviceKeys = st.libraryKeys.filter { it.form != SignForm.WEBAUTHN && !it.provisional }
        return members.map { m ->
            val keyId = if (m.id == st.memberId) deviceKeys.firstOrNull { it.id == deviceOwnerId }?.id
                else deviceKeys.firstOrNull { it.holder == m.id }?.id
                    ?: deviceKeys.filter { it.label == m.label && it.holder == null && it.id != deviceOwnerId }
                        .takeIf { it.size == 1 && members.count { o -> o.label == m.label } == 1 }?.first()?.id
            val row = LibraryFollowing.worst(st.readers, m.id)
            LibraryDevice(m.id, m.label, m.id == st.memberId, _entryDates.value[m.since.toLong()], keyId,
                m.grant?.readable ?: listOf(), m.grant?.writable ?: listOf(), m.grant?.proposalOnly ?: listOf(), end(m.expiresMs),
                row?.let(LibraryFollowing::of), row?.app?.ifEmpty { null }, LibraryFollowing.lastSeen(st.readers, m.id))
        }
    }

    private fun access(st: SessionState): List<LibraryAccess> {
        val now = settings.now()
        return st.members.filter { (it.kind == AccountMemberKind.APP || it.kind == AccountMemberKind.AGENT) && it.revokedAt == null && !it.provisional }
            .map { m ->
                val ends = end(m.expiresMs)
                val row = LibraryFollowing.worst(st.readers, m.id)
                LibraryAccess(m.id, m.label, m.grant?.readable ?: listOf(), m.grant?.writable ?: listOf(), m.grant?.proposalOnly ?: listOf(),
                    ends, hasEnded = ends?.let { it < now } ?: false,
                    row?.let(LibraryFollowing::of), row?.app?.ifEmpty { null }, LibraryFollowing.lastSeen(st.readers, m.id))
            }
    }

    private fun homes(st: SessionState): List<LibraryHome> {
        val unreachable = st.homeIssues.map { it.home }.toSet()
        val defaultBase = st.libraryId?.let { settings.homeFor(it).trimEnd('/') }
        return st.homes.filter { it.status != HomeStatus.UNKNOWN }.mapNotNull { h ->
            val first = h.endpoints.firstOrNull() ?: return@mapNotNull null
            val isDefault = defaultBase != null && first.trimEnd('/') == defaultBase
            val name = if (isDefault) settings.homeLabel else h.label.ifEmpty { runCatching { URI.create(first).host }.getOrNull() ?: first }
            LibraryHome(h.id, name, first, isDefault, h.primary, h.id in unreachable)
        }.sortedByDescending { it.isMain }
    }

    private fun protection(keys: List<LibraryKey>): LibraryProtection {
        val owners = keys.filter { it.changesKeys && !it.isWaiting }
        return when {
            owners.any { it.kind == LibraryKey.Kind.PASSKEY } -> LibraryProtection.PASSKEY
            owners.isNotEmpty() && owners.all { it.kind == LibraryKey.Kind.SECURITY_KEY } -> LibraryProtection.SECURITY_KEYS_ONLY
            owners.any { it.kind == LibraryKey.Kind.OTHER_DEVICE } || owners.none { it.kind == LibraryKey.Kind.THIS_DEVICE } -> LibraryProtection.KEY_HELD_ELSEWHERE
            else -> LibraryProtection.THIS_DEVICE_ONLY
        }
    }

    /** Items on this device that never reached a home (it has none): what leaving loses. Null when they are safe at a home. */
    private fun unsentItems(session: ColophonSession): Int? {
        val entries = try { app.medium.listing() } catch (_: StorageException) { return null }
        val count = entries.count { it.path.startsWith("ops/") || it.path.startsWith("state/") }
        return if (session.homes.isEmpty() || count == 0) count else null
    }

    /** Dates each history entry by its seq, from the verified ledger: one read per change, never from a screen. */
    internal suspend fun refreshDates(session: ColophonSession) {
        val lines = try { Json.parse(session.ledger()) as? List<*> } catch (e: CancellationException) { throw e } catch (_: Exception) { null } ?: return
        val dates = HashMap<Long, Long>()
        var seq = 0L
        for (line in lines) {
            @Suppress("UNCHECKED_CAST") val o = line as? Map<String, Any?> ?: continue
            if (o.string("event") in setOf("wrote", "held", "refused")) continue
            seq++
            o.string("at")?.let { at -> try { dates[seq] = Instant.parse(at).toEpochMilli() } catch (_: java.time.format.DateTimeParseException) {} }
        }
        _entryDates.value = dates
    }

    private fun end(ms: Long?): Long? = ms?.takeIf { it < NO_END_MS }

    /** When the waiting change that adds key [id] takes effect, when known. */
    internal fun List<WaitingChange>.addingAt(id: String): Long? = firstOrNull { change -> change.addsKeys.any { it.id == id } }?.dueMs

    /** [replacing]: the key it takes the place of, removed once this one is in. */
    internal class WaitingKey(val id: String, val name: String, val kind: LibraryKey.Kind, val replacing: String? = null)
    internal fun waitingKey(): WaitingKey? {
        val o = runCatching { Json.obj(waitingKeyFile.readText()) }.getOrNull() ?: return null
        val kind = runCatching { LibraryKey.Kind.valueOf(o.string("kind") ?: "") }.getOrNull() ?: return null
        return WaitingKey(o.string("id") ?: return null, o.string("name") ?: return null, kind, o.string("replacing"))
    }
    internal fun storeWaitingKey(key: WaitingKey) = store(waitingKeyFile,
        Json.write(mapOf("id" to key.id, "name" to key.name, "kind" to key.kind.name, "replacing" to key.replacing)).toByteArray())

    /** The library's passkeys and security keys other than [excluded], for a change that must keep their slots. */
    @JvmSynthetic internal fun ownerKeys(session: ColophonSession, excluded: Set<String>): List<AsyncKeyProvider> =
        session.libraryKeys.filter { it.id !in excluded && it.form == SignForm.WEBAUTHN && it.hasSlot }
            .mapNotNull { OwnerPasskey.of(it.key)?.registrationDescriptor()?.let(passkeys::restoreAny) }

    internal fun openSession(): ColophonSession =
        (state.value as? LibraryFlowState.Open)?.session ?: throw SessionError.DestinationChanged()

    // Let a Device In

    /**
     * Reads a code another device showed (one base64url line, or the request's JSON). A request this device can allow
     * comes back for the person to check; otherwise [letInProblem] says why, and null comes back.
     */
    suspend fun read(code: String): DeviceAsking? = lock.withLock {
        val session = session ?: return@withLock null
        pendingApproval?.let { runCatching { session.abandonApproval(it.second.pairing) } }
        pendingApproval = null
        _letInProblem.value = LetInProblem.NotARequest
        val envelope = requestEnvelope(code) ?: return@withLock null
        val obj = Json.obj(envelope.toString(Charsets.UTF_8))
        if (obj?.containsKey("keyRequest") == true) { _letInProblem.value = LetInProblem.KeyRequest; return@withLock null }
        val named = OwnRequest.account(envelope)
        if (named != null && named != session.libraryId) { _letInProblem.value = LetInProblem.OtherLibrary; return@withLock null }
        requestEnd(envelope)?.let { if (it <= settings.now()) { _letInProblem.value = LetInProblem.Ended(it); return@withLock null } }
        val scanned = try { session.scanRequest(envelope) } catch (e: CancellationException) { throw e } catch (_: Exception) { return@withLock null }
        val r = scanned.request
        val kind = when (r.kind) {
            AccountMemberKind.DEVICE -> DeviceAsking.Kind.DEVICE
            AccountMemberKind.APP -> DeviceAsking.Kind.APP
            AccountMemberKind.AGENT -> DeviceAsking.Kind.AGENT
            else -> null
        }
        if (kind == null || r.id == session.memberId) {
            if (r.id == session.memberId) _letInProblem.value = LetInProblem.ThisDevice
            runCatching { session.abandonApproval(scanned.pairing) }
            return@withLock null
        }
        _letInProblem.value = null
        val asking = DeviceAsking(r.id, r.label, kind, r.namespaces, r.writeNamespaces, r.proposeNamespaces, r.requestedEndMs)
        pendingApproval = asking to scanned
        asking
    }

    /**
     * Allows the request [read] returned. [asking].endsMs may be earlier than the end the request asked for, never later
     * and never removed when it asked for one; the access then ends at that time.
     */
    suspend fun allow(asking: DeviceAsking) = act {
        val session = openSession()
        if (!facts(session.state.value).canChangeKeys) { _notice.value = LibraryFlowNotice.CannotLetIn; return@act }
        val approval = pendingApproval?.takeIf { it.first.id == asking.id } ?: throw SessionError.DestinationChanged()
        val asked = approval.first.askedEndMs
        if (asked != null && (asking.endsMs == null || asking.endsMs > asked)) throw SessionError.InvalidCommand()
        pendingApproval = null
        val terms = shownTerms(approval.second.request.termsJson)
        asking.endsMs?.let { terms["expires"] = com.luff.colophon.accountFormatDate(it) }
        try {
            session.approve(approval.second.request, approval.second.pairing, Json.write(terms))
        } catch (e: SessionError.LeavesBehind) {
            // The pairing is spent. The same scanned request pairs again, for when the person goes ahead.
            pendingApproval = approval.first to session.scanRequest(approval.second.request.record)
            throw e
        }
        requests.answeredHere(asking.id)
        // The other device reads its admission from the home: until the change is there, it keeps waiting.
        if (session.homes.isNotEmpty() && !session.syncNow()) _notice.value = LibraryFlowNotice.LetInNotSent(asking.name)
        refreshDates(session)
    }

    /** What Let In gives of the terms a request asks for: its records and what limits them, nothing the screen doesn't list. */
    internal fun shownTerms(requestTerms: String): MutableMap<String, Any?> =
        (Json.obj(requestTerms) ?: throw SessionError.InvalidCommand()).filterKeys { it in setOf("records", "expires", "writes", "conditions") }.toMutableMap()

    /**
     * Turns down the request [read] returned; nothing is signed in the library. One that also waits at the home is
     * declined there, so the asking device hears the answer.
     */
    suspend fun refuse(asking: DeviceAsking) = act {
        val session = openSession()
        val approval = pendingApproval?.takeIf { it.first.id == asking.id } ?: throw SessionError.DestinationChanged()
        pendingApproval = null
        session.abandonApproval(approval.second.pairing)
        if (joinRequests.value.any { it.id == asking.id })
            try { requests.declineAtHome(asking.id, session) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    // Devices waiting at the home, and short codes (DeviceLibraryFlowRequests.kt)

    /** Reads the devices waiting at the library's home into [joinRequests]. Offline, the last list stays. */
    suspend fun refreshRequests() = requests.refresh()

    /** [refreshRequests] now and every [everyMs], until the caller is cancelled. */
    suspend fun watchRequests(everyMs: Long) = requests.watch(everyMs)

    /** Don't Allow: the home records it, and the asking device shows it with Ask Again. */
    suspend fun dontAllow(request: LibraryJoinRequest) = act {
        val session = openSession()
        if (!facts(session.state.value).canChangeKeys) { _notice.value = LibraryFlowNotice.CannotLetIn; return@act }
        pendingApproval?.takeIf { it.first.id == request.id }?.let {
            pendingApproval = null
            runCatching { session.abandonApproval(it.second.pairing) }
        }
        requests.declineAtHome(request.id, session)
    }

    /**
     * From Another Device, for a device with no library address: shows a short code ([anotherDevice]) that a device of the
     * library types in Let a Device In. Keep [watchAnotherDevice] running while it shows.
     */
    suspend fun askAnotherDevice() = act {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering) throw SessionError.DestinationChanged()
        requests.ask()
    }

    /** Waits for the code's answer, checking every [everyMs]: then this device asks that library ([LibraryFlowState.Waiting]). */
    suspend fun watchAnotherDevice(everyMs: Long) = requests.watchCode(everyMs)

    /** Cancel: the code is closed. */
    suspend fun stopAskingAnotherDevice() = requests.stopAsking()

    /**
     * Let a Device In by the short code another device shows: that device hears which library this is, and its request
     * comes back for the person to check, as from [read]. Null when none came; [letInProblem] says why.
     */
    suspend fun letInByShortCode(shortCode: String): DeviceAsking? = requests.letIn(shortCode)

    private val nudge = DeviceLibraryNudge(app.privateDirectory, settings)

    /**
     * Whether to show "Your library lives on this phone only" now ([LibraryFlowWords.nudgeTitle]), over [facts] of the
     * open library. A screen that shows it calls [passkeyNudgeShown], and keeps it until the person hides it or adds a passkey.
     */
    fun passkeyNudgeDue(facts: LibraryPageFacts): Boolean =
        session?.let { nudge.isDue(it, facts, _entryDates.value.minByOrNull { entry -> entry.key }?.value) } ?: false

    fun passkeyNudgeShown() { session?.libraryId?.let(nudge::wasShown) }

    internal fun say(notice: LibraryFlowNotice) { _notice.value = notice }
    internal fun letInProblemIs(problem: LetInProblem?) { _letInProblem.value = problem }

    // Devices and access

    /** Removes another device, and the library key it holds, so a lost phone can't change keys or homes. */
    suspend fun removeDevice(id: String) = act {
        val session = openSession()
        val facts = facts(session.state.value)
        val device = facts.devices.firstOrNull { it.id == id && !it.isThisDevice } ?: throw SessionError.InvalidCommand()
        val key = device.keyId?.let { k -> facts.keys.firstOrNull { it.id == k && !it.isLastOwner } }
        if (!revokeOrSayWhen(session, id)) return@act
        if (key != null) removeKeyNow(session, key)
        refreshDates(session)
    }

    /** Ends an app's or agent's access. */
    suspend fun removeAccess(id: String) = act {
        val session = openSession()
        if (access(session.state.value).none { it.id == id }) throw SessionError.InvalidCommand()
        revokeOrSayWhen(session, id)
    }

    private suspend fun revokeOrSayWhen(session: ColophonSession, id: String): Boolean =
        orProposed(session) { session.revoke(id) }

    /**
     * Runs [change]; when the library's own rules refuse it because changes must wait, says that it has to be
     * proposed and until when, and returns false. Any other refusal is thrown.
     */
    internal suspend fun orProposed(session: ColophonSession, change: suspend () -> Unit): Boolean {
        try { change() } catch (e: SessionError.InvalidCommand) {
            val end = delayEnd(session) ?: throw e
            _notice.value = LibraryFlowNotice.ChangeNeedsProposal(end)
            return false
        }
        return true
    }

    /** When a change made now takes effect under the library's waiting time; null when changes take effect at once. */
    private suspend fun delayEnd(session: ColophonSession): Long? =
        session.changeDelaySeconds().takeIf { it > 0 }?.let { settings.now() + (it * 1000).toLong() }

    /**
     * Changes what device or app [id] may do: [reads], [suggests] and [changes] only widen it here (each part at the
     * highest level asked). [endsMs]: the new end (null: no end); access that ended starts again until then.
     */
    suspend fun changeAccess(id: String, reads: List<String>, suggests: List<String>, changes: List<String>, endsMs: Long?) = act {
        val session = openSession()
        val member = session.state.value.members.firstOrNull { it.id == id && it.revokedAt == null && !it.provisional && !it.home }
        if (member == null || id == session.memberId) throw SessionError.InvalidCommand()
        val writes = member.grant?.writable.orEmpty().toSet()
        val proposes = member.grant?.proposalOnly.orEmpty().toSet()
        val readsNow = member.grant?.readable.orEmpty().toSet()
        val records = ArrayList<Map<String, String>>()
        for (p in changes.toSet()) if (p !in writes) records.add(mapOf("namespace" to p, "access" to "write"))
        for (p in suggests.toSet()) if (p !in changes && p !in writes && p !in proposes) records.add(mapOf("namespace" to p, "access" to "propose"))
        for (p in reads.toSet()) if (p !in changes && p !in suggests && p !in writes && p !in proposes && p !in readsNow)
            records.add(mapOf("namespace" to p, "access" to "read"))
        records.sortBy { it["namespace"] }
        val had = end(member.expiresMs)
        val now = settings.now()
        val renew = when {
            endsMs == null && had == null -> null
            endsMs == null -> NO_END_MS
            had == null -> endsMs
            endsMs != had || had < now -> endsMs
            else -> null
        }
        if (renew != null) session.renewAccess(id, renew)
        if (records.isNotEmpty()) {
            val waitsUntil = delayEnd(session)
            session.performAct("member.access", Json.write(mapOf("member" to id, "records" to records)))
            if (waitsUntil != null) _notice.value = LibraryFlowNotice.AccessWaiting(member.label, waitsUntil)
        }
        if (session.homes.isNotEmpty()) session.syncNow()
    }

    // Keys

    /** Adds a security key named [name]; the library needs a home first. Waiting changes say until when. */
    suspend fun addSecurityKey(name: String) = act {
        val session = openSession()
        if (anotherKeyWaits(session, LibraryKey.Kind.SECURITY_KEY)) return@act
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        if (note.home == null) { _notice.value = LibraryFlowNotice.NeedsHomeFirst; return@act }
        val rp = settings.securityKeyRelyingParty?.takeIf { it.isNotEmpty() && !it.equals(settings.relyingParty, ignoreCase = true) }
        if (rp == null) { _notice.value = LibraryFlowNotice.NotAvailableYet; return@act }
        if (name.toByteArray().size !in 1..200) throw SessionError.InvalidCommand()
        val account = session.libraryId ?: throw SessionError.NotReady()
        val pending = pendingRegistration(LibraryKey.Kind.SECURITY_KEY, account)
        val descriptor = try { registeredOnce(pending) { passkeys.registerSecurityKey(account, name, rp).descriptor } }
            catch (_: UnsupportedOperationException) { _notice.value = LibraryFlowNotice.NotAvailableYet; return@act }
        val key = passkeys.restoreAny(descriptor)
        addKey(session, key, name, LibraryKey.Kind.SECURITY_KEY, pending) {
            session.appointHomes(listOf(), AdditionalController(key, name, ColophonDevice.OWNER_ROLES))
        }
    }

    /** Finishes the key this app is still adding, once its waiting time has passed (Keys shows it with its date). */
    suspend fun finishWaitingKey() {
        // A key a computer adds is finished there: read the library again.
        val waiting = waitingKey() ?: return checkKeys()
        val replacing = waiting.replacing
        if (replacing != null && session?.libraryKeys?.any { it.id == replacing } == true) return replaceKey(replacing)
        when (waiting.kind) {
            LibraryKey.Kind.THIS_DEVICE -> act { addOwnKey(openSession()) }
            LibraryKey.Kind.PASSKEY -> addPasskey()
            LibraryKey.Kind.SECURITY_KEY -> addSecurityKey(waiting.name)
            else -> {}
        }
    }

    /**
     * Makes this app's own key a key of the library ([LibraryPageFacts.becomeKey] says how): with the passkey this app
     * holds, or by a command for the computer that has the library's key ([keyApproval], then [checkKeys]).
     */
    suspend fun makeThisDeviceAKey() = act { becomeKeyNow() }

    /** After the computer ran [keyApproval]'s command: syncs, and once this app's key is in, signs with it from now on. */
    suspend fun checkKeys() = act { checkKeysNow() }

    fun dismissKeyApproval() { _keyApproval.value = null }

    /**
     * Replaces passkey or security key [id]: makes the new one, adds it, then removes the old one, so the library never
     * lacks a key. Stopped at any step, the same call goes on with the key already made.
     */
    suspend fun replaceKey(id: String) = act { replaceKeyNow(id) }

    /** Removes key [id]; never the last key that changes keys. A removal that waits says until when. */
    suspend fun removeKey(id: String) = act {
        val session = openSession()
        val key = keys(session.state.value).firstOrNull { it.id == id && !it.isWaiting } ?: throw SessionError.InvalidCommand()
        if (key.isLastOwner) { _notice.value = LibraryFlowNotice.LastKey; return@act }
        removeKeyNow(session, key)
        refreshDates(session)
    }

    private suspend fun removeKeyNow(session: ColophonSession, key: LibraryKey) {
        // This app's own key can't sign the rotation that shuts it out: the passkey does.
        val passkey = if (key.id == deviceOwnerId) heldPasskey(session.state.value) else null
        passkey?.let { session.worker.useLibraryOwner(it) }
        try {
            if (!orProposed(session) { session.removeLibraryKey(key.id, ownerKeys(session, setOf(key.id))) }) return
        } finally { if (passkey != null) chooseSigner(session) }
        if (session.homes.isNotEmpty()) session.syncNow()
        if (session.libraryKeys.any { it.id == key.id })
            _notice.value = LibraryFlowNotice.KeyRemovalWaiting(key.name, session.notices.waiting.firstOrNull { key.id in it.dropsKeys }?.dueMs)
    }

    // Homes

    /** Adds the home at [address] (`https://` origin), asking it for a place with [setupCode] when it needs one. */
    suspend fun addHome(address: String, setupCode: String?) = act {
        val session = openSession()
        val account = session.libraryId ?: throw SessionError.NotReady()
        val uri = runCatching { URI.create(address.trim()) }.getOrNull()
        if (uri == null || !uri.scheme.equals("https", ignoreCase = true) || uri.host.isNullOrEmpty()) {
            _notice.value = LibraryFlowNotice.HomeAddressInvalid; return@act
        }
        // With one key a lost home could never be removed.
        if (keys(session.state.value).count { it.changesKeys && !it.isWaiting } < 2) { _notice.value = LibraryFlowNotice.HomeNeedsSecondKey; return@act }
        val origin = "https://${uri.host}${if (uri.port > 0) ":${uri.port}" else ""}"
        val endpoint = "$origin/v1/libraries/$account"
        if (homes(session.state.value).any { it.address.trimEnd('/') == endpoint }) return@act
        val transport = app.homeTransport ?: HttpHomeTransport()
        val configuration = HomeConfiguration(endpoint, uri.host, request = { requested ->
            if (requested != account) throw SessionError.DestinationChanged()
            provision(transport, origin, setupCode, account, endpoint)
        }, transport = app.homeTransport)
        if (!configuration.isAllowed) { _notice.value = LibraryFlowNotice.HomeAddressInvalid; return@act }
        val outcome = try { session.appointHomes(listOf(configuration)) } catch (_: ProvisionRefusal) {
            _notice.value = LibraryFlowNotice.HomeRefused; return@act
        }
        val synced = session.syncNow()
        if (outcome !is HomesAppointment.Done && homes(session.state.value).none { it.address.trimEnd('/') == endpoint }) {
            _notice.value = LibraryFlowNotice.ChangeWaiting(session.notices.waiting.filter { it.homes }.maxOfOrNull { it.dueMs })
            return@act
        }
        if (!synced) _notice.value = LibraryFlowNotice.NotSyncing
    }

    /** `POST <origin>/v1/provision`: the home's signed request to keep this library (a reference home's own API). */
    private suspend fun provision(transport: HomeTransport, origin: String, setupCode: String?, account: String, base: String): ByteArray {
        val body = Json.write(mapOf("account" to account, "base" to base, "slot" to account)).toByteArray()
        val headers = listOfNotNull(com.luff.colophon.Header("content-type", "application/json"),
            setupCode?.trim()?.takeIf { it.isNotEmpty() }?.let { com.luff.colophon.Header("authorization", "Bearer $it") })
        val answer = transport.send(com.luff.colophon.HttpRequest(0uL, "", com.luff.colophon.HttpMethod.POST, "$origin/v1/provision", headers, body))
        if (answer.status.toInt() == 200) return answer.body
        throw ProvisionRefusal(answer.status.toInt(), null, null)
    }

    /** Makes home [id] the main one. The change may wait out the library's delay; the notice says until when. */
    suspend fun makeMainHome(id: String) = act {
        val session = openSession()
        if (homes(session.state.value).none { it.id == id && !it.isMain }) return@act
        changeHome(session, "home.main", id)
    }

    /** Removes home [id]; never the main or only home. */
    suspend fun removeHome(id: String) = act {
        val session = openSession()
        val current = homes(session.state.value)
        if (current.size < 2 || current.none { it.id == id && !it.isMain }) { _notice.value = LibraryFlowNotice.HomeCannotRemove; return@act }
        changeHome(session, "home.remove", id)
    }

    private suspend fun changeHome(session: ColophonSession, act: String, id: String) {
        session.performAct(act, Json.write(mapOf("home" to id)))
        session.syncNow()
        session.notices.waiting.filter { it.homes }.maxOfOrNull { it.dueMs }?.let { _notice.value = LibraryFlowNotice.ChangeWaiting(it) }
    }

    private fun owner(): AsyncKeyProvider =
        descriptorFile.takeIf { it.isFile }?.readBytes()?.let { passkeys.restore(it) } ?: deviceOwner

    internal fun storeDescriptor(descriptor: ByteArray) = store(descriptorFile, descriptor)

    private fun store(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
        if (!tmp.renameTo(file)) throw StorageException.Unavailable("cannot store the passkey")
    }

    internal fun passkeyName(): String =
        "LUFF library, made in ${settings.appName}, " +
            DateTimeFormatter.ofPattern("MMMM yyyy", Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(settings.now()))

    companion object {
        /**
         * How long a device's request to join can be allowed after it was made: the rule Swift and the `colophon` CLI
         * keep (`JOIN_REQUEST_LIFETIME_MS`). The waiting screen shows when its request ends.
         */
        const val REQUEST_LIFETIME_MS: Long = 7 * 86_400_000L
        /** How long this app may get no further before a person is told (the core's `STUCK_MS`): a home between two steps passes. */
        const val CANNOT_FOLLOW_MS: Long = 3_600_000L
        /** The protocol's last date (9999-12-31T23:59:59Z): an end there is no end. */
        const val NO_END_MS: Long = 253_402_300_799_000L

        /** The signed request a code carries: JSON as a QR code shows it, or the same bytes as one base64url line. */
        fun requestEnvelope(code: String): ByteArray? {
            val text = code.trim()
            if (text.isEmpty() || text.length > (1 shl 17)) return null
            if (text.startsWith("{")) return text.toByteArray().takeIf { it.size <= (1 shl 16) }
            if (!text.all { it.isLetterOrDigit() && it.code < 128 || it == '-' || it == '_' }) return null
            val bytes = try { java.util.Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { return null }
            return bytes.takeIf { it.size <= (1 shl 16) && it.firstOrNull() == '{'.code.toByte() }
        }

        /** When a device's request (an envelope) stops being one a device allows: its `created` plus the lifetime. */
        fun requestEnd(raw: ByteArray): Long? = try {
            val body = Json.obj(raw.toString(Charsets.UTF_8))?.string("body")
            val value = body?.let { Json.obj(java.util.Base64.getDecoder().decode(it).toString(Charsets.UTF_8)) }
            if (value?.string("kind") != "device") null
            else value.string("created")?.let { Instant.parse(it).toEpochMilli() + REQUEST_LIFETIME_MS }
        } catch (_: IllegalArgumentException) { null } catch (_: java.time.format.DateTimeParseException) { null }
    }

    /**
     * Runs one step. A failure leaves the person on the screen they were on, with a notice that says why; only a
     * failure before anything showed becomes a screen of its own ([LibraryFlowState.Unreachable] when the home did not
     * answer, else [LibraryFlowState.Unavailable]), and both have Try Again.
     */
    private suspend fun act(body: suspend () -> Unit) = act(body, body)
    /** [held]: what to run again when the person chooses to leave someone behind. */
    private suspend fun act(held: suspend () -> Unit, body: suspend () -> Unit) = lock.withLock {
        _notice.value = null
        val before = state.value
        try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            val chain = generateSequence<Throwable>(e) { it.cause }.toList()
            chain.firstNotNullOfOrNull { it as? SessionError.LeavesBehind }?.let {
                _state.value = before
                heldChange = held
                _leavingBehind.value = LibraryLeavingBehind(it.who)
                return@withLock
            }
            val silent = chain.firstNotNullOfOrNull { it as? AppsNotAnsweringException }
            val busy = chain.any { it is JoinError.Refused && (it.status == 429 || it.status == 503) }
            val offline = chain.any { it is HomeTransportException }
            val kind: LibraryFlowNotice = when {
                chain.any(passkeys::isCancellation) -> LibraryFlowNotice.PasskeyCancelled
                chain.any(passkeys::isMissing) -> LibraryFlowNotice.PasskeyNotHere
                busy -> LibraryFlowNotice.HomeBusy
                offline -> LibraryFlowNotice.HomeNotAnswering
                else -> LibraryFlowNotice.CouldNotFinish
            }
            when {
                silent != null -> _state.value = LibraryFlowState.AppsNotAnswering(silent.apps)
                before !is LibraryFlowState.Starting && before !is LibraryFlowState.Unavailable && before !is LibraryFlowState.Unreachable -> {
                    _state.value = before; _notice.value = kind
                }
                busy || offline -> { _state.value = LibraryFlowState.Unreachable; _notice.value = kind }
                kind == LibraryFlowNotice.PasskeyCancelled || kind == LibraryFlowNotice.PasskeyNotHere -> { _state.value = before; _notice.value = kind }
                else -> { _state.value = LibraryFlowState.Unavailable; _notice.value = kind }
            }
        }
    }

}

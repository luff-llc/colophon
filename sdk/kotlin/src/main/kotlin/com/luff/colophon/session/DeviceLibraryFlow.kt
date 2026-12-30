package com.luff.colophon.session

import com.luff.colophon.CameSecond
import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.AccountException
import com.luff.colophon.AccountMember
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountPairing
import com.luff.colophon.Controller
import com.luff.colophon.ControllerRole
import com.luff.colophon.HomeStatus
import com.luff.colophon.PairingStage
import com.luff.colophon.SignForm
import com.luff.colophon.accountAgentDefaultKinds
import com.luff.colophon.accountCheckLibraryExpiry
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountRequestCheck
import com.luff.colophon.accountRequestInfo
import com.luff.colophon.accountRequestIsPlain
import com.luff.colophon.accountShownName
import com.luff.colophon.accountTypedAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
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
    /** Where the app's service keeps a library it hosts ([HomeLocator.locate]): asked for the library a passkey names. */
    val locate: (suspend (account: String) -> String?)? = null,
    /** Finds the library the person's purchase or a setup code pays for ([HomeLocator.find]). Null: Find My Library isn't offered. */
    val findHosted: (suspend (setupCode: String?) -> HostedLookup)? = null,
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
     * [DeviceLibraryFlow.stopAsking] goes back to [FirstOpen]. [cannotReachHome]: the last check didn't reach the
     * library's home; the code stays up and checking goes on. [atHome]: the home holds the request, so the library's devices
     * list it. [checkedAtMs]: when the home last answered a check. [declinedAtMs]: one of them chose Don't Allow; show Ask Again ([DeviceLibraryFlow.askAgain]) and Start Over
     * ([DeviceLibraryFlow.stopAsking]). [answeredBy]: the device that answered this one's short code.
     *
     * [comparesCheck]: this app asked by a short code, so a home named the library. Ask whether the other device shows
     * the same [check] ([DeviceLibraryFlow.joiningCheckMatches], [DeviceLibraryFlow.joiningCheckDiffers]); until then
     * nothing of that library is stored or opens here. [wasLetIn]: its home says it let this app in, and only that
     * answer is missing.
     */
    class Waiting(val code: String, val askedAtMs: Long, val address: LibraryAddress, val cannotReachHome: Boolean = false,
                  val atHome: Boolean = false, val declinedAtMs: Long? = null, val answeredBy: String? = null,
                  val wasLetIn: Boolean = false, val comparesCheck: Boolean = false, val checkedAtMs: Long? = null) : LibraryFlowState() {
        /** This app's request's check: the device that lets it in shows the same. */
        val check: String? = runCatching { accountRequestCheck(java.util.Base64.getUrlDecoder().decode(code)) }.getOrNull()
        /** When the request stops being one a device can allow ([DeviceLibraryFlow.REQUEST_LIFETIME_MS] after it was made). */
        val endsMs: Long = DeviceLibraryFlow.requestEnds(code, askedAtMs)
        /** Whether the request ended unanswered at [nowMs]: show Ask Again ([DeviceLibraryFlow.askAgain]) and Stop Asking, not the code. */
        fun hasEnded(nowMs: Long): Boolean = !wasLetIn && nowMs >= endsMs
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
     * holds. Ways on: [DeviceLibraryFlow.askToBeLetInAgain] (the same library) or [DeviceLibraryFlow.leave] then a new one.
     */
    class Removed(val session: ColophonSession, val sinceMs: Long? = null, val unsentItems: Int? = null,
                  /** Only this app lost its access: the device's other apps are still in. */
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
    /**
     * This app holds records of one library and was let in to another. Both stay in place; [DeviceLibraryFlow.journey]
     * has their names and what would come in. The person answers with [DeviceLibraryFlow.bringIn],
     * [DeviceLibraryFlow.continueWithoutCombining] or [DeviceLibraryFlow.keepSeparate].
     */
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
    /** The app and its own records. While it works on a second library ([journey]), [app] is that one. */
    private val original: DeviceApp,
    internal val settings: LibraryFlowSettings,
    internal val passkeys: LibraryPasskeys,
    /** This app's own owner key (Android Keystore, never exported): the controller of a library this app makes. */
    @get:JvmSynthetic internal val deviceOwner: AsyncKeyProvider,
) {
    internal var app: DeviceApp = original
        private set
    private val _state = MutableStateFlow<LibraryFlowState>(LibraryFlowState.Starting)
    val state: StateFlow<LibraryFlowState> = _state.asStateFlow()
    private val _notice = MutableStateFlow<LibraryFlowNotice?>(null)
    val notice: StateFlow<LibraryFlowNotice?> = _notice.asStateFlow()
    private val lock = Mutex()
    internal val descriptorFile get() = File(app.privateDirectory, ColophonDevice.PASSKEY_FILE)
    /** Holds the noted passkey's ID while it was taken from several and this device may have another of them. */
    internal val unsurePasskeyFile get() = File(app.privateDirectory, ColophonDevice.UNSURE_PASSKEY_FILE)
    /** The key this app is still adding (its ID, name and kind), while its change waits: Keys shows it as waiting. */
    internal val waitingKeyFile get() = File(app.privateDirectory, ColophonDevice.WAITING_KEY_FILE)
    /** Whose access was being ended while this app's own key became a key of the library ([EndingAccess]). */
    internal val endingAccessFile get() = File(app.privateDirectory, ColophonDevice.ENDING_ACCESS_FILE)
    /** What [endingAccessFile] said when the library opened: the app was stopped in that step. */
    @Volatile internal var cutShort: EndingAccess? = null
    /** Whether the library's changes wait, as of the last look ([refreshDates]). */
    @Volatile internal var changesWait = false
    /** The keys whose removal the person asked for here and that waited ([askedRemovals]). */
    private val askedRemovalsFile get() = File(app.privateDirectory, "library-key-removals.json")
    internal val earlierMembers: List<String> get() = ColophonDevice.earlierMembers(original).orEmpty()
    /** This app's own owner key's ID in the library, once known. */
    internal var deviceOwnerId: String? = null
        private set
    /** Whether this app's own key was a key of the open library when last looked; null until its keys are known. */
    internal var ownKeyIsKey: Boolean? = null
    /** Whether the person made this app's own key a key of the library since it was opened. */
    internal var ownKeyAsked = false
    /** Whether an app that came in with the passkey signs with its own key since, until the library is opened again. */
    internal var ownKeySigns = false
    internal val approvalAsked = MutableStateFlow<LibraryKeyApproval?>(null)
    /** The one command that makes this app's own key a key of the library, for a computer that has its key ([makeThisDeviceAKey]). */
    val keyApproval: StateFlow<LibraryKeyApproval?> = approvalAsked.asStateFlow()
    private var keyWatch: Job? = null
    /** The key the open session signs changes of the library with: this app's own, or the passkey. */
    internal var signingKeyId: String? = null
    /** When each entry of the library's history was signed, by seq: dates keys and devices. Refreshed after each change. */
    private val _entryDates = MutableStateFlow<Map<Long, Long>>(mapOf())
    val entryDates: StateFlow<Map<Long, Long>> = _entryDates.asStateFlow()
    /** The end of the open test library, while it lasts; null for a library that lasts. */
    private val _testLibraryEndsMs = MutableStateFlow<Long?>(null)
    val testLibraryEndsMs: StateFlow<Long?> = _testLibraryEndsMs.asStateFlow()
    /** Why the last code read in Let a Device In can't be allowed; null after a request was read. */
    private val _letInProblem = MutableStateFlow<LetInProblem?>(null)
    val letInProblem: StateFlow<LetInProblem?> = _letInProblem.asStateFlow()
    @Volatile private var pendingApproval: PendingApproval? = null
    /** One request under review, read at [readAtMs]. */
    private class PendingApproval(val asking: DeviceAsking, val request: AccessRequest, @Volatile var pairing: AccountPairing, val readAtMs: Long) {
        /** The person said no: nothing lets it in from now on, also while a confirmation is under way. */
        @Volatile var turnedAway = false
    }
    private val requests = DeviceLibraryRequests(this, { app }, settings)
    /** The devices waiting at the library's home to be let in, as last read ([refreshRequests]). */
    val joinRequests: StateFlow<List<LibraryJoinRequest>> = requests.joinRequests.asStateFlow()
    /** Whether [joinRequests] is what the home has now. An empty list says "nobody asks" only when it is [JoinRequestList.READ]. */
    val joinRequestList: StateFlow<JoinRequestList> = requests.list.asStateFlow()
    /** The short code this device shows ([askAnotherDevice] with no address); null otherwise. */
    val anotherDevice: StateFlow<AnotherDeviceCode?> = requests.codes.anotherDevice.asStateFlow()
    /** The device that showed the code [letInByShortCode] answered, while its request is awaited. */
    val awaitingCodeFrom: StateFlow<String?> = requests.codes.awaitingCodeFrom.asStateFlow()
    /** The core's device machine: every launch decision is its (`colophon_core::device`); this flow performs and shows. */
    private val machine = DeviceMachine()
    /** The libraries other apps here are in, from the last launch's facts: what Needs Passkey and Choose Library name. */
    private var launchChoices: List<LibraryChoice> = listOf()
    /** The session the machine's last open or make produced, shown once the machine says Open (or Removed). */
    private var candidate: ColophonSession? = null
    private val _reason = MutableStateFlow<LibraryReason?>(null)
    /**
     * Why the library can't open, or a reason over an open one (Not Syncing), from the core's closed list: words through
     * [LibraryFlowWords.reason]. [notice] keeps the words of the Library page's own actions. Over found records it is what
     * is wrong with this device, for whoever came back to the app: show it there too.
     */
    val reason: StateFlow<LibraryReason?> = _reason.asStateFlow()
    private val _wake = MutableStateFlow<DeviceMachine.Trigger?>(null)
    /** When the flow wants [wake] called: a time or the network back, the next foreground, or a change at the home. */
    internal val wakeTrigger: StateFlow<DeviceMachine.Trigger?> = _wake.asStateFlow()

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

    fun dismissNotice() {
        (_notice.value as? LibraryFlowNotice.ChangesLost)?.let { lostSeen = lostOf(it.second) }
        if (_notice.value == LibraryFlowNotice.FreshCopyUnchecked) ColophonDevice.forgetUnchecked(app)
        _notice.value = null
        session?.let { tellOfLost(it.state.value) }
    }
    /** What [LibraryFlowNotice.ChangesLost] said when the person dismissed it. */
    @Volatile private var lostSeen: Any? = null
    /** What makes one telling another than the last: which changes, who is in still, and whether something waits. */
    private fun lostOf(second: CameSecond) = Triple(second.changes.map { it.id }, second.stillIn, second.waiting > 0uL)
    /** Changes made here that did not happen are told without being asked for, once nothing else is being said. */
    private fun tellOfLost(st: SessionState) {
        val shown = _notice.value
        if (shown != null && shown !is LibraryFlowNotice.ChangesLost) return
        val second = st.notices.notices.cameSecond?.takeIf { lostOf(it) != lostSeen }
        val next = second?.let { LibraryFlowNotice.ChangesLost(it, st.members.filter { m -> m.id in it.stillIn }.associate { m -> m.id to m.label }) }
        // Unless something else was said meanwhile.
        _notice.compareAndSet(shown, next)
    }

    // A library the person already has, beside the one here (catalog entry `library.journey`)

    /** A session [open] was handed, taken by the machine's next open instead of opening the library again. */
    private var held: ColophonSession? = null
    private val journeys = LibraryJourneyFlow(original, settings, passkeys, deviceOwner, object : LibraryJourneyFlow.Host {
        override val session: ColophonSession? get() = this@DeviceLibraryFlow.session
        override suspend fun open(app: DeviceApp, library: String, held: ColophonSession?) = switchTo(app, library, held)
        override fun ask(pair: LibraryPair) {
            original.notes.read()?.let { _state.value = LibraryFlowState.OtherLibrary(pair.source, it) }
        }
    })
    /** The two libraries on this device and the step the person is on; null while there is one, and once the earlier one is closed. */
    val journey: StateFlow<LibraryJourney?> get() = journeys.journey
    /** The request to let this app into a second library, while another device hasn't answered it. */
    val existingLibraryRequest: StateFlow<ExistingLibraryRequest?> get() = journeys.asked
    internal val holdsTwoLibraries: Boolean get() = journeys.hasPair
    internal fun broughtInFrom(session: ColophonSession): String? = journeys.broughtInFrom(session)

    /** Opens [library] of [next] as the one the app works on. When it can't, the app stays where it was. */
    private suspend fun switchTo(next: DeviceApp, library: String, open: ColophonSession?) {
        val before = app
        val old = candidate
        val shown = _state.value
        suspend fun launchIn(target: DeviceApp, with: ColophonSession?) {
            app = target; candidate = null; held = with
            machine.reset()
            try { driveLaunch() } finally { held?.takeIf { it !== old }?.shutdown(); held = null }
        }
        try {
            launchIn(next, open)
            if (candidate?.libraryId != library || state.value is LibraryFlowState.Unavailable || state.value is LibraryFlowState.Unreachable)
                throw SessionError.NotReady()
        } catch (e: Exception) {
            withContext(NonCancellable) {
                candidate?.takeIf { it !== old }?.shutdown()
                app = before; candidate = null
                if (old != null) launchIn(before, old) else { machine.reset(); _state.value = shown }
                if (candidate !== old) old?.shutdown()
            }
            throw e
        }
        if (candidate !== old) old?.shutdown()
    }

    /** This app was let in to a second library: the next launch finds both. */
    private suspend fun beginJourney() {
        session?.let(journeys::hold)
        candidate = null
        app = original
        machine.reset()
        _state.value = LibraryFlowState.Starting
        launch()
    }

    /**
     * Opens the library the person already has, at [address], beside the one here, with its passkey: one system prompt.
     * [journey] then asks what to do with what is already on this device, when there is something to bring.
     */
    suspend fun useExistingLibrary(address: String) = act {
        val target = secondLibrary(address) ?: return@act
        beside { journeys.joinWithPasskey(target); beginJourney() }
    }

    /**
     * Finds the library the person's purchase or [setupCode] pays for and asks to join it, as by its address. Nothing
     * changes when none is found: the notice says why. Cancelling the caller stops the lookup.
     *
     * Trust: this join asks for no comparison of the check, as on Apple (`findHostedLibrary` there passes the address on as
     * one the person gave). The person's own purchase proof or setup code picks the library, and the answer comes over https
     * from the origin the app is configured with, so that service is trusted to name the right library. A home's meeting
     * place, which anybody can answer at, is not: a library it names is compared first.
     */
    suspend fun findHostedLibrary(setupCode: String? = null) = act {
        val find = settings.findHosted ?: throw SessionError.InvalidCommand()
        if (!canUseAnotherLibrary) throw SessionError.DestinationChanged()
        when (val found = find(setupCode?.trim()?.takeIf { it.isNotEmpty() })) {
            is HostedLookup.Failed -> _notice.value = LibraryFlowNotice.HostedLibraryNotFound(found.why)
            is HostedLookup.Found -> { requests.codes.drop(); askFound(found.address) }
        }
    }
    /** Asks the library at [target]: as this app's first, or beside the one it has. [comparesCheck]: a home's meeting place named it, not the person's purchase. */
    private suspend fun askFound(target: LibraryAddress, comparesCheck: Boolean = false) = when (val current = state.value) {
        is LibraryFlowState.FirstOpen, is LibraryFlowState.AppsNotAnswering -> ask(target, comparesCheck)
        // The library that the records found here are of: it is this app's own, not one beside it.
        is LibraryFlowState.FoundRecords -> if (current.library == target.libraryId && !journeys.hasPair) ask(target, comparesCheck) else besideOwn(target, comparesCheck)
        else -> besideOwn(target, comparesCheck)
    }
    private suspend fun besideOwn(target: LibraryAddress, comparesCheck: Boolean) =
        askBeside(secondLibrary(target.toString()) ?: throw SessionError.DestinationChanged(), comparesCheck)

    /** As [useExistingLibrary], by asking a device that has the library: [existingLibraryRequest] is what to show it. */
    suspend fun askForExistingLibrary(address: String) = act { secondLibrary(address)?.let { askBeside(it) } }
    private suspend fun askBeside(target: LibraryAddress, comparesCheck: Boolean = false) {
        beside {
            journeys.ask(target, comparesCheck)
            existingAtHome()
            // A home that let this app in already opens the library, once the check was compared where it has to be. One that
            // neither kept the request nor knows the library is not waited for.
            val pair = try { journeys.checkAsked(::wasLetIn) } catch (e: Exception) {
                if (e !is CancellationException && existingLibraryRequest.value?.atHome == true) null
                else { withContext(NonCancellable) { journeys.stopAsking() }; throw e }
            }
            if (pair != null) beginJourney() else existingSays()
        }
    }
    private suspend fun existingAtHome() {
        val asked = existingLibraryRequest.value ?: return
        requests.askAtHome(asked.code, asked.address)
        existingSays()
    }
    private fun existingSays() {
        val asked = existingLibraryRequest.value ?: return
        journeys.homeSaid(asked.code, requests.said(asked.code), requests.codes.answeredBy(asked.address.libraryId),
            letIn = requests.letInCode == asked.code)
    }

    /** Opens the library [askForExistingLibrary] asked for if this app was let in, else says it is not yet. */
    suspend fun checkExistingLibrary() = act {
        // Past its end no device allows the request: the screen offers Ask Again and Stop Asking instead.
        if (existingLibraryRequest.value?.hasEnded(settings.now()) == true) return@act
        if (openExisting()) return@act
        if (existingLibraryRequest.value?.let { it.declinedAtMs == null && !it.wasLetIn } == true) _notice.value = LibraryFlowNotice.NotLetInYet
    }

    /** Starts the journey once this app was let in and may open the library; else shows what its home says. */
    private suspend fun openExisting(): Boolean {
        if (journeys.checkAsked(::wasLetIn) != null) { beginJourney(); return true }
        existingAtHome()
        return false
    }
    private fun wasLetIn(code: String, yes: Boolean) {
        if (yes) requests.letInCode = code else if (requests.letInCode == code) requests.letInCode = null
    }

    /** [joiningCheckMatches] for a library asked for beside the one here. */
    suspend fun joiningCheckMatches(shown: ExistingLibraryRequest) = act {
        val asked = existingLibraryRequest.value?.takeIf { it.code == shown.code && it.comparesCheck } ?: return@act
        if (journeys.checkMatches(asked)) openExisting()
    }

    /** [joiningCheckDiffers] for a library asked for beside the one here. */
    suspend fun joiningCheckDiffers(shown: ExistingLibraryRequest) = act {
        if (existingLibraryRequest.value?.takeIf { it.code == shown.code && it.comparesCheck } == null) return@act
        journeys.stopAsking()
        _notice.value = LibraryFlowNotice.JoiningCheckDiffered(keptLibrary = true)
        requests.codes.stopWaiting()
    }

    /**
     * What a waiting screen runs while it is in front: asks every [everyMs] whether this app was let in, for
     * [LibraryFlowState.Waiting] and [existingLibraryRequest]. The code stays, with when the home last answered
     * (`checkedAtMs`) or that it couldn't be asked (`cannotReachHome`), and no notice. Ends when the caller is cancelled.
     */
    suspend fun watchWaiting(everyMs: Long = 4_000) {
        while (true) { checkWaiting(); delay(everyMs) }
    }
    internal suspend fun checkWaiting() = lock.withLock {
        val waiting = state.value as? LibraryFlowState.Waiting
        val beside = existingLibraryRequest.value
        if (waiting != null) { if (!waiting.hasEnded(settings.now())) launch() }
        else if (beside != null && !beside.hasEnded(settings.now())) {
            val pair = try { journeys.checkAsked(::wasLetIn).also { if (it == null) journeys.checked(settings.now()) } }
                catch (e: CancellationException) { throw e } catch (_: Exception) { journeys.checked(null); return@withLock }
            if (pair != null) beginJourney() else existingAtHome()
        }
    }

    /** Asks for the same second library again once the last request ended or was declined: a new request takes its place. */
    suspend fun askAgainForExistingLibrary() = act {
        val asked = existingLibraryRequest.value?.takeIf { it.declinedAtMs != null || it.hasEnded(settings.now()) }
            ?: throw SessionError.DestinationChanged()
        journeys.askAgain(asked)
        existingAtHome()
    }

    /** Gives up on the second library: the one here is as it was, and the notice says so. */
    suspend fun stopAskingForExistingLibrary() = act {
        val asked = existingLibraryRequest.value != null
        journeys.stopAsking()
        requests.codes.stopWaiting()
        if (asked) _notice.value = LibraryFlowNotice.JoinStopped
    }

    private fun secondLibrary(address: String): LibraryAddress? {
        // One second library at a time: what is decided about it is decided first.
        if (journeys.hasPair || state.value !is LibraryFlowState.Open && state.value !is LibraryFlowState.FoundRecords) throw SessionError.DestinationChanged()
        return LibraryAddress.parse(address) ?: run { _notice.value = LibraryFlowNotice.NotAnAddress; null }
    }

    /** Reads both libraries for the review: [LibraryJourney.plan] says what would come in, or [LibraryJourney.failure] why it can't be told. */
    suspend fun reviewBringIn(): CombinePlan? = journeyStep { journeys.review() }
    /** Bring Them In, from the plan on screen: brings the records in, or first asks the kept library to allow it. */
    suspend fun bringIn() = journeyStep { journeys.bringIn(atTheQuestion = state.value is LibraryFlowState.OtherLibrary) }
    /** Not Now, or Stop on This Device while a permission waits: the app keeps its earlier library and doesn't ask again on launch. */
    suspend fun continueWithoutCombining() = journeyStep { journeys.choose(PairDecisions.Choice.NOT_NOW, LibrarySide.EARLIER) }
    /** Keep Them Separate: the app opens [side]; the other library stays on this device, to bring in later. */
    suspend fun keepSeparate(side: LibrarySide) = journeyStep { journeys.choose(PairDecisions.Choice.SEPARATE, side) }
    /** Looks again now. The app does so by itself while something waits. */
    suspend fun refreshJourney() = journeyStep { journeys.refresh(mayAsk = true) }
    /** Adds the shared collections the records need to the kept library, when this device holds a key of it. */
    suspend fun prepareCatalog() = journeyStep { journeys.prepareCatalog() }
    /** What Take Them Out Again would remove, per collection. */
    suspend fun reviewTakeOut(): Map<String, Long>? = journeyStep { journeys.reviewTakingOut() }
    /** Take Them Out Again, as [reviewTakeOut] showed it: the kept library keeps its own records and the app returns to its earlier one. */
    suspend fun takeOutAgain() = journeyStep { journeys.takeOut() }
    /** Closes the earlier library into the kept one, after a [reviewBringIn] that allows it; or sends a close that is already signed. */
    suspend fun closeEarlier() = journeyStep { journeys.closeEarlier() }

    @Volatile private var journeyWork: Job? = null
    /** One step the person asked for. A read running for the question gives way: they answered it. */
    private suspend fun <T> journeyStep(body: suspend () -> T): T? {
        if (journey.value?.step == LibraryJourney.Step.Found) journeyWork?.cancelAndJoin()
        var result: T? = null
        act { result = body(); followJourney() }
        return result
    }

    private suspend fun followJourney() { if (journeys.isUnderWay) app.scheduler.wake(journeyJob, 100, inBackground = true) }

    /** The journey's check while something outside this device, or a copy, is waited for. */
    private suspend fun journeyPass(trigger: JobTrigger): JobNext {
        if (!journeys.isUnderWay) return JobNext.Idle
        if (!lock.tryLock()) return JobNext.After(1_000, inBackground = true)
        try {
            coroutineScope {
                journeyWork = launch { journeys.refresh(mayAsk = app.scheduler.mode == LibraryMode.FOREGROUND) }
            }
        } finally { journeyWork = null; lock.unlock() }
        return when (val step = journey.value?.step) {
            is LibraryJourney.Step.Waiting -> JobNext.After(maxOf(1_000, step.wait.dueMs - settings.now() + 50), inBackground = true)
            // The kept library's home isn't on a live stream while the app works on the earlier one.
            else -> if (journeys.isUnderWay) JobNext.After(JOURNEY_CHECK_MS) else JobNext.Idle
        }
    }

    // The passkey nudge

    /**
     * Whether to suggest a passkey now: the library lives on this device only and this app can add one. At most three
     * times, a month apart, counted in the library itself.
     */
    suspend fun passkeyNudgeDue(): Boolean {
        val session = session?.takeIf { it.hasUsableContent } ?: return false
        val facts = facts(session.state.value)
        if (facts.protection != LibraryProtection.THIS_DEVICE_ONLY || facts.homes.isNotEmpty() || !facts.canChangeKeys) return false
        val nudge = session.deviceNudge()
        val last = nudge.lastMs ?: return nudge.count < 3
        return nudge.count < 3 && settings.now() >= Instant.ofEpochMilli(last).atZone(ZoneOffset.UTC).plusMonths(1).toInstant().toEpochMilli()
    }
    /** The suggestion was shown: signed into the library before this returns. */
    suspend fun passkeyNudgeShown() {
        val session = session?.takeIf { it.hasUsableContent } ?: return
        session.keepDeviceNudge(DeviceNudge(session.deviceNudge().count + 1, settings.now()))
    }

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

    /** The question in what a step threw: who its change would leave behind. */
    private fun asksIn(error: Exception): SessionError.LeavesBehind? =
        generateSequence<Throwable>(error) { it.cause }.firstNotNullOfOrNull { it as? SessionError.LeavesBehind }?.takeIf { it.who.isNotEmpty() }
    /** Asks the person about [who]; [change] runs again when they go ahead. */
    private fun askAbout(who: List<LibraryLeftBehind>, change: suspend () -> Unit) {
        heldChange = change
        _leavingBehind.value = LibraryLeavingBehind(who)
    }

    /** The person keeps everyone: the change is dropped, and nothing changed. */
    fun keepEveryone() { heldChange = null; _leavingBehind.value = null }

    suspend fun start() = act { launch() }

    /**
     * [start] for an entry point that only needs the library open: one already open is left as it is, a locked one is
     * unlocked. It waits for a step under way: a bring-in locks the earlier library while it makes its last copy.
     */
    internal suspend fun startUnlessOpen() = act {
        session?.takeIf { it.phase == SessionPhase.Locked }?.unlock()
        if (session?.hasUsableContent != true) launch()
    }

    /**
     * Opening again where something outside the app may have changed: on a return to the foreground, when the network
     * comes back, and after the wait a busy home asked for. The machine decides whether that tries again.
     */
    private val launchJob = JobId("launch.retry")
    private val journeyJob = JobId("journey")
    private val background = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    init {
        background.launch {
            app.scheduler.register(launchJob, setOf(JobTrigger.FOREGROUND, JobTrigger.NETWORK_CHANGE), run = ::launchPass)
            app.scheduler.register(journeyJob, setOf(JobTrigger.FOREGROUND, JobTrigger.HOME_EVENT, JobTrigger.NETWORK_CHANGE), run = ::journeyPass)
        }
    }
    private suspend fun launchPass(trigger: JobTrigger): JobNext {
        // A step a screen started is under way, or nothing waits: an open library has nothing to open again.
        if (state.value is LibraryFlowState.Open && _wake.value == null) return JobNext.Idle
        // The machine's own time came while something else runs: later, or nothing would try again.
        // Any other reason took that time's place, so it stands for it too.
        if (lock.isLocked) return if (trigger == JobTrigger.TIME || _wake.value is DeviceMachine.Trigger.AtOrNetwork) JobNext.After(30_000) else JobNext.Idle
        if (state.value is LibraryFlowState.Starting || state.value is LibraryFlowState.OtherLibrary) return JobNext.Idle
        // A request past its end stops being checked.
        if ((state.value as? LibraryFlowState.Waiting)?.hasEnded(settings.now()) == true) return JobNext.Idle
        if (trigger == JobTrigger.FOREGROUND) foreground() else wake()
        return JobNext.Idle
    }

    /** The app came to the foreground: a screen that waits on something outside the app checks again. */
    suspend fun foreground() = act { drive(DeviceMachine.Events.foreground) }

    /** The trigger [wakeTrigger] named fired. */
    suspend fun wake() = act { _wake.value = null; drive(DeviceMachine.Events.wake) }

    private suspend fun launch() {
        // Before anything can say that what only the damaged copy had was sent.
        onSetAside?.let { hears -> try { ColophonDevice.tellSetAside(app, hears) } catch (_: StorageException) {} catch (_: java.io.IOException) {} }
        driveLaunch()
        followJourney()
    }

    /** One launch of the machine. A new machine hears also that this device can't be read: a return to the app then tries again. */
    private suspend fun driveLaunch() {
        val facts = try { gather() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            if (machine.isNew) drive(DeviceMachine.Events.failed(DeviceMachine.fault(e)))
            throw e
        }
        drive(DeviceMachine.Events.launch(facts))
    }

    private suspend fun gather(): DeviceMachine.Facts =
        ColophonDevice.launchFacts(app, testLibrary = settings.testLibraryExpiry != null).also { launchChoices = it.choices }.facts

    /** Steps the machine with [first] and every event its effects answer, then shows where it rests. */
    private suspend fun drive(first: Map<String, Any?>) {
        val events = ArrayDeque(listOf(first))
        var step: DeviceMachine.Step? = null
        while (events.isNotEmpty()) {
            val next = machine.step(events.removeFirst(), settings.now())
            for (effect in next.effects) perform(effect, next.state)?.let(events::addLast)
            step = next
        }
        step?.let { show(it); sayWhatItWaitsFor() }
    }

    /** What an app that the passkey let in still waits for, when nothing else is said: the library's own delay, or its keys. */
    private suspend fun sayWhatItWaitsFor() {
        if (_notice.value != null) return
        try {
            when (state.value) {
                is LibraryFlowState.FoundRecords -> ColophonDevice.waitingAdmission(app)?.let { _notice.value = LibraryFlowNotice.WaitsToBeLetIn(it.knownEnd(settings.now())) }
                // After a wait nobody handed it the library's keys yet: a passkey doesn't, a device with a key of its own does.
                is LibraryFlowState.Unavailable -> candidate?.takeIf { it.worker.isOwedKeys() }?.let { session ->
                    val own = KeyCustody.keyId(deviceOwner)
                    fun another() = session.state.value.libraryKeys.any { it.id != own && it.handsOnKeys() }
                    // The history kept here can be older than such a key: that there is none is said only after a whole sync.
                    val exists = another() || withTimeoutOrNull(LOOK_FOR_KEYS_MS) { session.syncWhole() } != true || another()
                    _notice.value = LibraryFlowNotice.OpensWithAnotherDevice(exists)
                }
                else -> {}
            }
        } catch (e: CancellationException) { throw e } catch (_: Exception) {
            // Only words: the state stands, and what it waits for too, where that was read before.
            if (state.value is LibraryFlowState.FoundRecords) stillWaits()
        }
    }

    /** What this app was said to wait for stands until it can be read again. */
    private fun stillWaits() { (saidBefore as? LibraryFlowNotice.WaitsToBeLetIn)?.let { _notice.value = it } }

    /** Does one effect; the event it answers, if any. [over]: where the machine stands meanwhile. */
    private suspend fun perform(effect: DeviceMachine.Effect, over: DeviceMachine.State): Map<String, Any?>? = when (effect) {
        // Android has no quiet passkey check (the machine asks for none here); answered as no passkey offered.
        DeviceMachine.Effect.TryQuietPasskey -> DeviceMachine.Events.passkeyDone("noPasskey")
        is DeviceMachine.Effect.MakeLibrary -> attempt {
            val made = makeLibrary(evenIfAppsSilent = true)
            candidate = made
            DeviceMachine.Events.created(made.libraryId ?: throw SessionError.NotReady())
        }
        is DeviceMachine.Effect.OpenLibrary -> attempt {
            val open = held?.takeIf { it.libraryId == effect.library && it.hasUsableContent }
            if (open != null) {
                held = null
                candidate = open
                open.resumeSync()
                return@attempt DeviceMachine.Events.opened(openedFacts(open, effect.syncBrieflyMs, effect.syncFirstMs))
            }
            when (val opening = ColophonDevice.openOwn(app, owner())) {
                is OwnOpening.Opened -> {
                    candidate?.takeIf { it !== opening.session }?.shutdown()
                    candidate = opening.session
                    try { DeviceMachine.Events.opened(openedFacts(opening.session, effect.syncBrieflyMs, effect.syncFirstMs)) } catch (e: Exception) {
                        // Behind found records nobody sees it, and the next try opens another.
                        if (state.value is LibraryFlowState.FoundRecords || state.value is LibraryFlowState.Waiting) {
                            candidate = null
                            withContext(NonCancellable) { opening.session.shutdown() }
                        }
                        throw e
                    }
                }
                is OwnOpening.NotLetIn -> {
                    app.notes.read()?.asked?.let { wasLetIn(it.code, opening.letIn) }
                    DeviceMachine.Events.waitingForApproval
                }
            }
        }
        is DeviceMachine.Effect.FinishNote -> attempt {
            // A library this app made, stopped before its note: its set-up is finished, then its note, as when it is made.
            val made = makeLibrary(evenIfAppsSilent = true)
            candidate = made
            DeviceMachine.Events.created(made.libraryId ?: throw SessionError.NotReady())
        }
        DeviceMachine.Effect.DiscardStaleNote -> { app.notes.clear(); null }
        is DeviceMachine.Effect.ArriveAtPair -> { candidate?.shutdown(); candidate = null; null }
        is DeviceMachine.Effect.Wake -> {
            _wake.value = effect.trigger
            (effect.trigger as? DeviceMachine.Trigger.AtOrNetwork)?.let {
                app.scheduler.wake(launchJob, maxOf(0, it.atMs - settings.now()))
            }
            null
        }
        // Behind found records nobody asked for this try: the machine hears that it failed, and tries again. It reads only
        // this device, so a fault with no name of its own is the device's too.
        DeviceMachine.Effect.GatherFacts -> try { DeviceMachine.Events.launch(gather()) } catch (e: CancellationException) { throw e } catch (e: Exception) {
            if (over != DeviceMachine.State.FoundRecords) throw e
            // One that names the library or its records is said. The engine's passing ones, which a session tries again, aren't.
            val passes = e is com.luff.colophon.AccountException.Host || e is com.luff.colophon.AccountException.Unavailable ||
                e is com.luff.colophon.AccountException.Reentered
            val named = !passes && (e is com.luff.colophon.AccountException || e is SessionError || e is StorageException)
            DeviceMachine.Events.failed(DeviceMachine.fault(e).takeIf { named || it !is DeviceMachine.Fault.Unexpected } ?: DeviceMachine.Fault.StorageUnavailable)
        }
        // The request goes to the home's inbox and its answer is read there, before the waiting screen shows.
        DeviceMachine.Effect.AskAtHome -> {
            app.notes.read()?.let { askedFor(it.account) }?.let { requests.askAtHome(it.code, it.address) }
            null
        }
        // Nothing is registered per app on Android; the history is the session's own step here. A removed app keeps
        // its session to read what it holds.
        is DeviceMachine.Effect.RegisterApp, DeviceMachine.Effect.AcceptHistory,
        DeviceMachine.Effect.Lock -> null
        DeviceMachine.Effect.DeclareCatalog -> { candidate?.ensureCatalogSoon(); null }
        is DeviceMachine.Effect.LogBug, is DeviceMachine.Effect.Unknown -> null
    }

    /** [body]'s event, or the machine's Failed with the fault of what it threw. */
    private suspend fun attempt(body: suspend () -> Map<String, Any?>): Map<String, Any?> =
        try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            if (e is SessionError.HomeNeedsUpdate) _notice.value = LibraryFlowNotice.HomeNeedsUpdate(e.home)
            DeviceMachine.Events.failed(if (passkeys.isCancellation(e)) DeviceMachine.Fault.PasskeyCancelled else DeviceMachine.fault(e))
        }

    /** What an open session reports to the machine; [syncBrieflyMs]: the launch's short sync allowance, [syncFirstMs]: that where the app lacks the library's keys. */
    private suspend fun openedFacts(session: ColophonSession, syncBrieflyMs: Long?, syncFirstMs: Long? = null): DeviceMachine.Opened {
        val sync = if (syncBrieflyMs == null) DeviceMachine.SyncResult(finished = true) else {
            // One that lacks its keys opens nothing before its home was heard; one that was removed knows that here.
            suspend fun isOwedKeys() = !session.hasUsableContent &&
                try { session.worker.isOwedKeys() } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
            val lacksKeys = !session.hasUsableContent && session.phase == SessionPhase.WaitingForApproval || isOwedKeys()
            val synced = withTimeoutOrNull(if (lacksKeys) syncFirstMs ?: syncBrieflyMs else syncBrieflyMs) { session.syncNow() }
            val after = session.state.value
            DeviceMachine.SyncResult(finished = synced == true, behind = synced == null, refused = after.homeRefusalCode(),
                unauthorized = after.syncState == HomeSyncState.Unauthorized, keysOwed = synced != null && isOwedKeys())
        }
        val library = session.libraryId ?: app.notes.read()?.account ?: ""
        val phase = when (session.phase) {
            SessionPhase.Ready, SessionPhase.Refreshing -> "ready"
            SessionPhase.WaitingForApproval -> "waitingForApproval"
            SessionPhase.UpdateRequired -> "updateRequired"
            else -> "other"
        }
        val removed = if (session.readItsRemoval) {
            val seq = session.state.value.members.firstOrNull { it.id == session.memberId }?.revokedAt?.toLong()
            DeviceMachine.Removal(seq?.let { _entryDates.value[it] })
        } else null
        // It opens nothing because the device couldn't be read: that is why, and not anything about the library.
        if (removed == null && session.combinedInto == null && !session.hasUsableContent && phase == "other") session.deviceFault?.let { throw it }
        val others = launchChoices.firstOrNull { it.note.account == library }?.apps ?: listOf()
        return DeviceMachine.Opened(library, session.memberId, session.hasUsableContent, phase, removed,
            combinedInto = session.combinedInto != null, testEndsMs = session.testLibraryEndMs(), sync = sync,
            otherApps = others, firstOpenHere = false)
    }

    /** Shows where the machine rests. */
    private suspend fun show(step: DeviceMachine.Step) {
        _reason.value = step.notice
        // Nothing is left to try, and the machine names no time from here.
        if (step.state is DeviceMachine.State.Open || step.state is DeviceMachine.State.Removed) _wake.value = null
        when (val state = step.state) {
            DeviceMachine.State.Starting, DeviceMachine.State.SigningIn -> _state.value = LibraryFlowState.Starting
            DeviceMachine.State.FirstOpen -> {
                _state.value = LibraryFlowState.FirstOpen
            }
            is DeviceMachine.State.Open -> {
                val session = candidate?.takeIf { it.libraryId == state.library }
                if (session == null) { _state.value = LibraryFlowState.Unavailable; return }
                opened(session)
            }
            // Records of the library this app asks for are the ones it kept when it left: it goes on waiting.
            DeviceMachine.State.FoundRecords -> {
                val shown = _state.value
                _state.value = try {
                    app.notes.read()?.let { askedFor(it.account) }
                        ?: LibraryFlowState.FoundRecords(runCatching { DeviceAuthority.localLibrary(app.medium, app.now()) }.getOrNull()
                            ?: (shown as? LibraryFlowState.FoundRecords)?.library)
                } catch (e: java.io.IOException) {
                    // What is on the screen, with the words over it, was read when it could be.
                    if (shown !is LibraryFlowState.FoundRecords && shown !is LibraryFlowState.Waiting) throw e
                    stillWaits()
                    shown
                }
            }
            is DeviceMachine.State.OtherLibrary -> {
                if (app.notes.read()?.account != state.kept) _state.value = LibraryFlowState.Unavailable
                else journeys.arrive(LibraryPair(state.earlier, state.kept))
            }
            is DeviceMachine.State.WaitingForDevice -> {
                val note = app.notes.read()
                _state.value = when {
                    note == null -> LibraryFlowState.Unavailable
                    else -> askedFor(note.account, state.cannotReachHome, checked = !state.cannotReachHome) ?: run { needsPasskey(note); return }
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
                val offline = state.reason.code in setOf("offline", "homeBusy", "homeShowsLess")
                // Started again without the home: this app still waits, so its code stays up. So does the question about a
                // library a home named, whatever is wrong with that home.
                val waiting = app.notes.read()?.takeIf { offline || it.asked?.mustCompare == true }?.let { askedFor(it.account, cannotReachHome = true) }
                _state.value = waiting ?: when (state.reason.code) {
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
        drive(attempt { DeviceMachine.Events.opened(openedFacts(session, syncBrieflyMs = null)) })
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
        // A device that can't keep its keys is told so here, with nothing started.
        app.memberKeyId(); KeyCustody.keyId(deviceOwner)
        drive(DeviceMachine.Events.startSeparate)
    }

    /**
     * Opens the library at [address] (the line a Library page shows) with the person's passkey: one system prompt. The
     * passkey must be one of the library's; nothing is made when it is not.
     */
    suspend fun signInWithPasskey(address: String) {
        var asks = false
        act { choosable(address)?.let { reaching { asks = signIn(it, passkeys.authenticator()) } } }
        if (asks) asksWithNewKey(withPasskey = true)
    }

    /**
     * Opens the person's library with its passkey alone: the passkey names the library, and [LibraryFlowSettings.locate]
     * says where it lives, else it is asked for at the app's own home. One system prompt picks the passkey. Beside the
     * library this app has, when there is one, as [useExistingLibrary].
     */
    suspend fun signInWithPasskey() {
        var asks = false
        act { asks = signInToItsLibrary() }
        if (asks) asksWithNewKey(withPasskey = true)
    }
    /** As [signIn]. */
    private suspend fun signInToItsLibrary(): Boolean {
        if (!canUseAnotherLibrary) throw SessionError.DestinationChanged()
        val (target, passkey) = libraryOfPasskey() ?: run { _notice.value = LibraryFlowNotice.PasskeyNotForLibrary; return false }
        if (state.value !is LibraryFlowState.Open) {
            var asks = false
            reaching { asks = signIn(target, passkey) }
            return asks
        }
        if (target.libraryId == session?.libraryId) { _notice.value = LibraryFlowNotice.AlreadyThisLibrary; return false }
        beside { journeys.joinWithPasskey(target, passkey); beginJourney() }
        return false
    }

    /** Nothing opened yet and the passkey's library can't be reached: the person tries again, or starts one here. */
    private suspend fun reaching(signIn: suspend () -> Unit) {
        val first = state.value is LibraryFlowState.FirstOpen
        try { signIn() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            if (!first || joinProblem(e) !in setOf(JoinProblem.OFFLINE, JoinProblem.HOME_UNREACHABLE)) throw e
            _notice.value = LibraryFlowNotice.PasskeyLibraryNotReached
        }
    }

    /** True when this app was removed after it left: it owes itself a new key, and asks with that ([asksWithNewKey]). */
    private suspend fun signIn(target: LibraryAddress, passkey: PasskeyAuthenticator): Boolean {
        val local = DeviceAuthority.localLibrary(app.medium, app.now())
        val previous = app.notes.read()
        val found = state.value as? LibraryFlowState.FoundRecords
        // Another library than these records': it opens beside them, and the journey asks what to do with them.
        if (local != null && local == found?.library && local != target.libraryId && (previous == null || previous.account == local)) {
            journeys.joinWithPasskey(target, passkey)
            beginJourney()
            return false
        }
        if (found != null && (local == null || local != found.library) ||
            local != null && local != target.libraryId ||
            previous != null && previous.account != target.libraryId) throw SessionError.DestinationChanged()
        // A device that can't keep its keys is told so with nothing written.
        app.memberKeyId()
        val attempt = DeviceNote(target.libraryId, target.home, settings.homeLabel, previous?.passkey)
        app.notes.write(attempt)
        try {
            try { letInOrOpen(attempt, passkey) }
            catch (e: JoinError.Rejected) {
                if (!e.isOwnKeyRemoved || app !== original || journeys.hasPair || !app.canReplaceMemberKey) throw e
                app.checkReplaceMemberKey()
                ColophonDevice.owe(app, target.libraryId, target)
                candidate = null
                machine.reset()
                _state.value = LibraryFlowState.Starting
                return true
            }
        }
        catch (e: LetInHere) { throw e.why }
        catch (e: Exception) {
            // Never clear a different selection, or a passkey already saved by a successful sign-in.
            if (app.notes.read() == attempt) {
                if (previous != null) app.notes.write(previous)
                else if (local != null) app.notes.clear()
                else if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) ColophonDevice.leave(app)
            }
            throw e
        }
        return false
    }

    /**
     * Asks a device that has the library at [address] to let this app in: [LibraryFlowState.Waiting] shows the
     * request for Let a Device In or `colophon approve`.
     */
    suspend fun askAnotherDevice(address: String) = act {
        val target = choosable(address) ?: return@act
        requests.codes.drop()
        ask(target)
    }

    /**
     * From Another Device, when the library's address isn't at hand: shows a short code ([anotherDevice]) that a device of
     * the library types in Let a Device In. Keep [watchAnotherDevice] running while it shows.
     */
    suspend fun askAnotherDevice() = act {
        when (state.value) {
            is LibraryFlowState.FirstOpen, is LibraryFlowState.AppsNotAnswering -> {}
            is LibraryFlowState.Open, is LibraryFlowState.FoundRecords -> if (journeys.hasPair) throw SessionError.DestinationChanged()
            else -> throw SessionError.DestinationChanged()
        }
        requests.codes.show()
    }

    /**
     * Waits for the code's answer, checking every [everyMs]: then this app asks that library ([LibraryFlowState.Waiting],
     * or [existingLibraryRequest] when it has a library already). That goes on when the caller is cancelled.
     */
    suspend fun watchAnotherDevice(everyMs: Long) = requests.codes.watch(everyMs)

    /** Cancel: the code no longer finds this device. One that was answered while it still showed asks for nothing any more. */
    suspend fun stopAskingAnotherDevice() = requests.codes.stop()

    /** Runs [body] for this flow, whoever waits for it. */
    internal fun begin(body: suspend () -> Unit): Job = background.launch(start = CoroutineStart.LAZY) { body() }

    /** Cancel came while the library [library] was being asked: nothing asks for it any more. */
    internal suspend fun stopAsking(library: String) = act {
        val waiting = (state.value as? LibraryFlowState.Waiting)?.takeIf { it.address.libraryId == library }
        // The note is written before anything shows.
        val code = waiting?.code ?: app.notes.read()?.takeIf { it.account == library }?.asked?.code
        if (code != null) stopAskingFor(code) else if (existingLibraryRequest.value?.address?.libraryId == library) journeys.stopAsking()
    }

    /** Asks the library a short code's answer named, as a typed address is; the person then compares the check. True when it was asked. */
    internal suspend fun askAnswered(target: LibraryAddress): Boolean {
        var asked = false
        act {
            askFound(target, comparesCheck = true)
            asked = state.value is LibraryFlowState.Waiting || existingLibraryRequest.value != null
        }
        return asked
    }

    private suspend fun ask(target: LibraryAddress, comparesCheck: Boolean = false) {
        ColophonDevice.askToJoin(app, target, comparesCheck)
        waitForAnswer()
    }

    /** The request in this app's note is on its way: shows it, puts it at the home and shows what the home says. */
    private suspend fun waitForAnswer() {
        val library = app.notes.read()?.account ?: throw SessionError.DestinationChanged()
        val waiting = askedFor(library) ?: throw SessionError.DestinationChanged()
        _state.value = waiting
        requests.askAtHome(waiting.code, waiting.address)
        _state.value = requests.shown(waiting)
    }

    /**
     * While [LibraryFlowState.Waiting]: opens the library if this app was let in, else reads the home's answer
     * ([LibraryFlowState.Waiting.declinedAtMs]) or says it is not let in yet. A request past its end is not checked ([LibraryFlowState.Waiting.hasEnded]): the screen offers Ask Again and Stop Asking instead.
     */
    suspend fun checkAgain() = act {
        val waiting = state.value as? LibraryFlowState.Waiting ?: throw SessionError.DestinationChanged()
        if (waiting.hasEnded(settings.now())) return@act
        launch()
        // Not online, turned down, or let in and to be compared: the screen says so itself.
        if ((state.value as? LibraryFlowState.Waiting)?.let { !it.cannotReachHome && it.declinedAtMs == null && !it.wasLetIn } == true)
            _notice.value = LibraryFlowNotice.NotLetInYet
    }

    /** Stops asking: the request and the note are forgotten, and the first choice shows again. */
    suspend fun stopAsking() = act {
        val waiting = state.value as? LibraryFlowState.Waiting ?: throw SessionError.DestinationChanged()
        stopAskingFor(waiting.code)
        requests.codes.stopWaiting()
    }
    private suspend fun stopAskingFor(code: String) {
        // Not the one waited on any more: the launch shows what this app has.
        ColophonDevice.stopAsking(app, code)
        machine.reset()
        launch()
    }

    /**
     * They Match, on the phone that asked by a short code: the person says the other device shows the check of [shown]. The
     * library opens now if this app was let in, else once it is. An answer to a screen that is gone changes nothing.
     */
    suspend fun joiningCheckMatches(shown: LibraryFlowState.Waiting) = act {
        val waiting = (state.value as? LibraryFlowState.Waiting)?.takeIf { it.code == shown.code && it.comparesCheck } ?: return@act
        ColophonDevice.checkMatches(app, waiting.code)
        launch()
    }

    /** They Don't Match: this app stops asking and forgets the request; nothing of that library was kept. */
    suspend fun joiningCheckDiffers(shown: LibraryFlowState.Waiting) = act {
        val waiting = (state.value as? LibraryFlowState.Waiting)?.takeIf { it.code == shown.code && it.comparesCheck } ?: return@act
        stopAskingFor(waiting.code)
        _notice.value = LibraryFlowNotice.JoiningCheckDiffered(keptLibrary = false)
        requests.codes.stopWaiting()
    }

    /** From [LibraryFlowState.ChooseLibrary]: this app opens [account], the library some apps on this device are in. */
    suspend fun choose(account: String) = act {
        (state.value as? LibraryFlowState.ChooseLibrary)?.choices?.firstOrNull { it.note.account == account }
            ?: throw SessionError.DestinationChanged()
        if (app.notes.read() != null) throw SessionError.DestinationChanged()
        drive(DeviceMachine.Events.choseLibrary(account))
    }

    /**
     * From [LibraryFlowState.Waiting] once the request ended unanswered or was declined: a new one takes its place. From
     * [LibraryFlowState.Removed]: [askToBeLetInAgain].
     */
    suspend fun askAgain() {
        if (state.value !is LibraryFlowState.Waiting) return askToBeLetInAgain()
        act {
            val waiting = state.value as? LibraryFlowState.Waiting ?: throw SessionError.DestinationChanged()
            if (waiting.declinedAtMs == null && !waiting.hasEnded(settings.now())) throw SessionError.DestinationChanged()
            if (ColophonDevice.askAgain(app, waiting.code)) waitForAnswer() else launch()
        }
    }

    /**
     * This app was removed, and asks the same library to let it in again, with a new key: from [LibraryFlowState.Removed],
     * or from the open library once its home says so (`SessionState.removedAtHome`). It ends in [LibraryFlowState.Waiting],
     * or with the library open when [withPasskey] and the person's passkey lets it in at once. If the passkey doesn't,
     * the app waits. Nothing written here is deleted. While this device holds two libraries of this app it is refused:
     * the other one opens only with the key this app has, so the person leaves one of them first.
     */
    suspend fun askToBeLetInAgain(withPasskey: Boolean = false) {
        var asks = false
        act { asks = askAfterRemoval() }
        if (asks) asksWithNewKey(withPasskey)
    }
    /** What this app owes itself is noted: it takes its new key and asks, and with [withPasskey] the person's passkey answers. */
    private suspend fun asksWithNewKey(withPasskey: Boolean) {
        // From here a failure doesn't lead back to the library: it is closed, and Try Again goes on asking.
        act {
            ColophonDevice.settleRemoval(original)
            waitForAnswer()
        }
        // Asked first: a passkey that isn't used leaves the app waiting, not without a library.
        if (withPasskey && state.value is LibraryFlowState.Waiting)
            act { letInWithPasskey(app.notes.read() ?: throw SessionError.DestinationChanged(), passkeys.authenticator()) }
    }
    private suspend fun askAfterRemoval(): Boolean {
        val removed = when (val current = state.value) {
            is LibraryFlowState.Removed -> current.session
            is LibraryFlowState.Open -> current.session.takeIf { it.state.value.removedAtHome }
            else -> null
        } ?: throw SessionError.DestinationChanged()
        if (app !== original || journeys.hasPair) { _notice.value = LibraryFlowNotice.LeaveOneLibraryFirst; return false }
        if (!app.canReplaceMemberKey) throw KeyCustodyException.Unsupported()
        val note = app.notes.read()?.takeIf { it.account == removed.libraryId } ?: throw SessionError.DestinationChanged()
        val home = note.home ?: throw SessionError.NoHome()
        if (!removed.readItsRemoval) {
            // Only the home's word so far: it must say so again now. After an exchange that broke off, the state still
            // holds the refusal of the one before. The last one that ended counts: a sync of its own can start meanwhile.
            removed.syncNow()
            val now = removed.state.value
            (now.settledSyncState as? HomeSyncState.Offline)?.let { throw HomeTransportException.Offline(it.reason) }
            if (!removed.readItsRemoval && (now.settledSyncState != HomeSyncState.Unauthorized || !now.removedAtHome))
                throw SessionError.DestinationChanged()
        }
        // A device that can't make the new key would lose the library here for nothing: it stays as it is.
        app.checkReplaceMemberKey()
        ColophonDevice.owe(app, note.account, LibraryAddress(note.account, home))
        removed.shutdown()
        keyWatch?.cancel()
        approvalAsked.value = null
        pendingApproval = null
        requests.clear()
        candidate = null
        _entryDates.value = mapOf()
        machine.reset()
        _state.value = LibraryFlowState.Starting
        return true
    }

    /**
     * Call when the open session's phase turns [SessionPhase.Denied]: if this app was removed from the library, the flow
     * shows [LibraryFlowState.Removed] (also at the next [start]). An app whose time only ran out was not removed: it
     * keeps its key, stays open and says so ([LibraryPageFacts.ownAccessEnded]), and works again once its access is renewed.
     */
    fun noticeRemoved() {
        val open = state.value as? LibraryFlowState.Open ?: return
        if (open.session.readItsRemoval) _state.value = removed(open.session)
    }

    /** The library's own history says that this app was removed. */
    private val ColophonSession.readItsRemoval: Boolean
        get() = phase == SessionPhase.Denied && combinedInto == null &&
            state.value.members.any { it.id == memberId && it.revokedAt != null }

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
        else {
            // An access that ended starts again only as it reads now.
            val review = session.worker.renewalReview(id) ?: throw SessionError.InvalidCommand()
            session.renewAccess(id, minOf(NO_END_MS, review.latestEndMs ?: NO_END_MS), review)
        }
        if (session.homes.isNotEmpty() && !session.syncWhole()) _notice.value = LibraryFlowNotice.NotSyncing
        if (session.phase != SessionPhase.Denied) _state.value = LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
    }

    private fun choosable(address: String): LibraryAddress? {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering &&
            current !is LibraryFlowState.FoundRecords) throw SessionError.DestinationChanged()
        return LibraryAddress.parse(address) ?: run { _notice.value = LibraryFlowNotice.NotAnAddress; null }
    }

    /** The request this app is waiting on for [account], when it asked one. */
    private fun askedFor(account: String, cannotReachHome: Boolean = false, checked: Boolean = false): LibraryFlowState.Waiting? {
        val note = app.notes.read()?.takeIf { it.account == account } ?: return null
        val asked = note.asked ?: return null
        val home = note.home ?: return null
        if (checked) requests.checked(asked.code)
        return requests.shown(LibraryFlowState.Waiting(asked.code, asked.askedAtMs, LibraryAddress(account, home), cannotReachHome,
            comparesCheck = asked.mustCompare))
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
        val before = app.notes.read()
        if (before == null) ColophonDevice.adopt(app, LibraryChoice(note, needs?.apps ?: listOf()))
        try { letInWithPasskey(note, passkeys.authenticator()) } catch (e: Exception) {
            // A request this app waits on stays asked.
            if (before?.asked == null && DeviceAuthority.localLibrary(app.medium, app.now()) == null) app.notes.clear()
            throw e
        }
    }

    private suspend fun letInWithPasskey(note: DeviceNote, passkey: PasskeyAuthenticator) =
        try { letInOrOpen(note, passkey) } catch (e: LetInHere) { throw e.why }
    /** [LetInHere] when the passkey let this app in, its home doesn't know yet, and the library can't be opened now: its note stays. */
    private suspend fun letInOrOpen(note: DeviceNote, passkey: PasskeyAuthenticator) {
        if (app.notes.read()?.account != note.account) throw SessionError.DestinationChanged()
        app.memberKeyId()
        var descriptor: ByteArray? = null
        val session = try {
            ColophonDevice.letInOrKeep(app, passkey) { found -> found.registrationDescriptor().also { descriptor = it }.let(passkeys::restore) }
        } catch (e: LetInHere) {
            descriptor?.let(::storeDescriptor)
            if (e.why is CancellationException) throw e
            // It opens as at the next start, and its sync tells the home.
            machine.reset(); launch()
            ColophonDevice.keepsItsOwnSigner(app, (state.value as? LibraryFlowState.Open)?.session ?: throw e, deviceOwner)
            return
        }
        descriptor?.let(::storeDescriptor)
        ColophonDevice.keepsItsOwnSigner(app, session, deviceOwner)
        arrivedByPasskey(session)
    }

    /**
     * Makes the person's passkey for this library (named "LUFF library, made in <app>, <Month yyyy>") and adds it; a
     * library without a home is given the default home in the same change.
     */
    suspend fun addPasskey() = act {
        val session = session ?: throw SessionError.NotReady()
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        val account = session.libraryId ?: throw SessionError.NotReady()
        // Before a passkey is made: a device that only uses the library can't add one.
        if (!canChangeKeys(session.state.value)) { _notice.value = LibraryFlowNotice.OwnerChangesKeys; return@act }
        if (addsAnother(session, LibraryKey.Kind.PASSKEY)) { _notice.value = LibraryFlowNotice.KeyPending; return@act }
        val home = if (note.home != null) null else {
            val endpoint = settings.homeFor(account)
            session.checkNewHome(HomeConfiguration(endpoint, settings.homeLabel, transport = app.homeTransport))
            val bytes = settings.homeRequest(account, endpoint)
            HomeConfiguration(endpoint, settings.homeLabel, request = { requested ->
                if (requested != account) throw SessionError.DestinationChanged()
                bytes
            }, transport = app.homeTransport)
        }
        // A passkey registered by an earlier try that did not finish is used again, so a retry never leaves a second
        // passkey for one library in the person's password manager.
        val pending = File(app.privateDirectory, "library-passkey-$account.pending")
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
     * until when, and the registration is kept, so Finish uses it again. True when the key was added.
     */
    private suspend fun addKey(session: ColophonSession, key: AsyncKeyProvider, name: String, kind: LibraryKey.Kind, pending: File,
                               onDone: () -> Unit = {}, appoint: suspend () -> HomesAppointment): Boolean {
        val id = KeyCustody.keyId(key)
        val isNew = waitingKey()?.id != id
        storeWaitingKey(WaitingKey(id, name, kind))
        val done = try { appoint() is HomesAppointment.Done } catch (e: Exception) {
            // Cancelled before anything was signed: no key is being added. Its registration is kept for the next try.
            if (isNew && generateSequence<Throwable>(e) { it.cause }.any(passkeys::isCancellation) && runCatching { session.refresh() }.isSuccess &&
                session.libraryKeys.none { it.id == id } && !session.notices.addsKey(id)) waitingKeyFile.delete()
            throw e
        }
        if (done) {
            onDone()
            pending.delete()
            waitingKeyFile.delete()
            if (!session.syncWhole()) _notice.value = LibraryFlowNotice.NotSyncing
        } else _notice.value = LibraryFlowNotice.KeyWaiting(name, session.notices.addsKeyDue(id))
        refreshDates(session)
        return done
    }

    /** Whether a key of another kind than [kind] is still being added here: one at a time, or its step would be lost. */
    internal fun addsAnother(session: ColophonSession, kind: LibraryKey.Kind): Boolean =
        waitingKey()?.let { it.kind != kind && setOf(it.id) !in session.libraryOwnerSlots } ?: false

    /** Hears which library this app left on this device ([Library] forgets what waits for it). */
    @Volatile internal var onLeft: suspend (String) -> Unit = {}

    /**
     * Hears which library's damaged copy this app set aside, and when, until it answers true ([Library] tells what became of
     * changes only that had).
     */
    @Volatile internal var onSetAside: (suspend (String, Long) -> Boolean)? = null

    /**
     * From [LibraryFlowState.Unavailable] with the reason `copyDamaged`, where [LibraryFlowWords.cannotOpenWays] offers it:
     * sets this app's copy of the library aside, deleting nothing, and gets the library from its home again. What wasn't sent
     * from here stays in the copy set aside ([LibraryFlowWords.confirmFreshCopy] says so first). Where the fresh copy can't be
     * checked against what this app knew, [LibraryFlowNotice.FreshCopyUnchecked] says so.
     */
    suspend fun getFreshCopy() = act {
        if (state.value !is LibraryFlowState.Unavailable || _reason.value?.info?.wayOn != "getFreshCopy") throw SessionError.DestinationChanged()
        val note = app.notes.read()?.takeIf { it.home != null } ?: throw SessionError.DestinationChanged()
        candidate?.shutdown(); candidate = null
        ColophonDevice.noteUnlessCheckable(app, note.account)
        ColophonDevice.setAsideDamaged(app)
        machine.reset()
        launch()
    }

    /** This app leaves the library on this device; other LUFF apps stay in. The first choice shows again. */
    suspend fun leave() = act {
        val leaving = session?.libraryId ?: app.notes.read()?.account
        leaveNow()
        if (leaving != null && session?.libraryId != leaving) onLeft(leaving)
    }
    private suspend fun leaveNow() {
        (state.value as? LibraryFlowState.Removed)?.session?.shutdown()
        if (app !== original && app.medium === original.medium) {
            // The earlier of two libraries: this app uses the other from now on; the records stay to bring in later.
            journeys.choose(PairDecisions.Choice.SEPARATE, LibrarySide.KEPT)
            return
        }
        val open = session
        val removed = state.value is LibraryFlowState.Removed || open?.state?.value?.removedAtHome == true
        if (!removed) open?.endPush() // a home keeps no address of a removed device
        val endsPushes = open == null && !removed
        open?.shutdown()
        keyWatch?.cancel()
        waitingKeyFile.delete()
        endingAccessFile.delete()
        cutShort = null
        approvalAsked.value = null
        if (app !== original || state.value is LibraryFlowState.OtherLibrary) { journeys.leaveKept(endsPushes); app = original }
        else {
            // A library never lets a removed key in again, so the launch below makes a new one. Not while a second library is
            // here, which needs the key this app has (a launch that broke off right after it was joined leaves this one open).
            if (removed && app.canReplaceMemberKey && !journeys.hasPair) ColophonDevice.owe(app, app.notes.read()?.account, null)
            ColophonDevice.leave(app, endsPushes)
            descriptorFile.delete()
            unsurePasskeyFile.delete()
        }
        pendingApproval = null
        keepEveryone()
        requests.clear()
        _testLibraryEndsMs.value = null
        _entryDates.value = mapOf()
        candidate = null
        machine.reset()
        // Leaving is done either way: a launch that fails now doesn't lead back to the library. The person hears why, also
        // that this device can't make the key it would go on with.
        try { launch() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            _state.value = LibraryFlowState.Unavailable; _notice.value = failed(e)
        }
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
        ownKeyIsKey = null
        ownKeyAsked = false
        ownKeySigns = false
        approvalAsked.value = null
        cutShort = EndingAccess.read(endingAccessFile, session.libraryId)
        followPasskey(session)
        chooseSigner(session)
        refreshDates(session)
        tellCutShort(session)
        _state.value = if (session.readItsRemoval) removed(session)
            else LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
        keyWatch?.cancel()
        keyWatch = background.launch { session.state.collect { if (!lock.isLocked) tellOfLost(it); watchKeys(session, it) } }
    }

    /**
     * Which key signs owner steps in [session], as on Apple. An app that came in with the passkey signs with it, at each
     * open; once the person makes its own key a key of the library, with that until the next. Any other signs with its own key while that is a key of the library that opens it alone: it asks nobody, and a
     * change it signed is finished with it after a relaunch too.
     */
    internal suspend fun chooseSigner(session: ColophonSession) {
        val st = session.state.value
        if (st.opensAlone(deviceOwnerId) && (ownKeySigns || app.notes.read()?.signsWithPasskey != true)) session.worker.useLibraryOwner(deviceOwner)
        if (st.libraryKeys.isNotEmpty()) ownKeyIsKey = st.opensAlone(deviceOwnerId)
        signingKeyId = session.worker.signingKeyId()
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
        val canChange = canChangeKeys(sessionState)
        return LibraryPageFacts(
            keys = keys,
            devices = devices(sessionState),
            access = access(sessionState),
            homes = homes(sessionState),
            waitingChanges = waitingChanges(sessionState, canChange),
            protection = protection(keys, sessionState),
            canChangeKeys = canChange,
            libraryAddress = sessionState.libraryId?.let { id -> note?.home?.let { LibraryAddress(id, it).toString() } },
            // The home has a device's latest request; this device may hold an earlier one.
            devicesAsking = if (!canChange) listOf() else (joinRequests.value.map { LibraryDeviceRequest(it.id, it.name, it.code) } +
                sessionState.requests.filter { it.kind == AccountMemberKind.DEVICE }
                    .map { LibraryDeviceRequest(it.id, accountShownName(it.label), P256.base64url(it.record)) }).distinctBy { it.id },
            testLibraryEndsMs = _testLibraryEndsMs.value,
            unsentItemsIfLeft = session?.let(::unsentItems),
            accessParts = app.namespaces,
            cannotFollowSinceMs = sessionState.cannotFollowSinceMs?.takeIf { settings.now() - it >= CANNOT_FOLLOW_MS },
            ownAccessEnded = ownAccessEnded(sessionState),
            becomeKey = becomeKey(sessionState),
            sync = sessionState.syncStatus,
            removedDeviceKeys = keys.filter { it.removedDevice != null },
        )
    }

    private fun canChangeKeys(keys: List<LibraryKey>): Boolean =
        keys.any { it.kind == LibraryKey.Kind.THIS_DEVICE && it.changesKeys } || (app.notes.read()?.passkey != null && descriptorFile.isFile)

    private fun keys(st: SessionState): List<LibraryKey> {
        val waitingChanges = st.notices.waiting
        val removed = st.members.filter { it.kind == AccountMemberKind.DEVICE && it.revokedAt != null }
        val here = st.members.filter { it.kind == AccountMemberKind.DEVICE && it.revokedAt == null }.map { it.label }.toSet()
        fun removedByName(c: Controller): AccountMember? = if (c.label in here || toolsDeviceOf(c, st.members) != null) null
            else removed.lastOrNull { it.label == c.label && c.addedSeq < (it.revokedAt ?: 0uL) }
        /** The device that held key [c] and was removed, or, for a key that names no holder, may have. */
        fun removedHolder(c: Controller): AccountMember? = when {
            c.form == SignForm.WEBAUTHN || c.id == deviceOwnerId -> null
            // One that was let in again under the same ID holds it, removed or not before.
            c.holder != null -> if (st.members.any { it.id == c.holder && it.revokedAt == null }) null else st.members.lastOrNull { it.id == c.holder }
            else -> { val maker = makerOf(c, st); if (maker != null) maker.takeIf { it.revokedAt != null } else removedByName(c) }
        }
        val askedRemovals = askedRemovals(st.libraryId)
        val dates = _entryDates.value
        val waiting = waitingKey()
        val rows = st.libraryKeys.filter { !it.provisional }.map { c ->
            val kind = when {
                c.form == SignForm.WEBAUTHN -> if (c.key.rp == settings.relyingParty) LibraryKey.Kind.PASSKEY else LibraryKey.Kind.SECURITY_KEY
                c.id == deviceOwnerId -> LibraryKey.Kind.THIS_DEVICE
                else -> LibraryKey.Kind.OTHER_DEVICE
            }
            val removal = st.notices.waiting.firstOrNull { c.id in it.dropsKeys }
            val earlier = if (removal == null) st.notices.earlierRemoval(c.id) else null
            // In the library but without its own way to unlock it: not finished until Finish gives it one.
            val unfinished = c.id == waiting?.id && setOf(c.id) !in st.libraryOwnerSlots
            LibraryKey(c.id, kind, c.label, dates[c.addedSeq.toLong()],
                changesKeys = ControllerRole.CONTROL in c.roles && !c.suspended && !unfinished, isWaiting = unfinished, isUnfinished = unfinished, canFinish = unfinished,
                isLastOwner = st.isLastOwner(c.id),
                isBeingRemoved = removal != null || earlier != null,
                removedDevice = removedHolder(c)?.label,
                removedDeviceIsByName = c.holder == null && removedHolder(c) != null,
                removedDeviceMayBeBack = c.holder == null && removedHolder(c)?.let { mayBeBack(it, st) } == true,
                removalEnded = removal == null && earlier == null && c.id in askedRemovals,
                // Until a home recorded it, it can't be finished, whatever the clock says.
                removingAtMs = if (removal != null) removal.dueMs.takeIf { removal.recorded || it > settings.now() } else earlier?.dueMs,
                isRemovedWithMore = removal != null && !removal.removesKeyOnly,
                lastUsedMs = LibraryFollowing.lastSeen(st.readers, c.id))
        }.toMutableList()
        // The key this app is still adding is not one yet: shown as waiting, with its date.
        if (waiting != null && rows.none { it.id == waiting.id }) {
            val change = waitingChanges.firstOrNull { change -> change.addsKeys.any { it.id == waiting.id } }
            val earlier = if (change == null) st.notices.earlierAddition(waiting.id) else null
            val isDue = change == null || change.dueMs <= settings.now()
            // Until a home recorded its change, it can't be finished, whatever the clock says.
            rows.add(LibraryKey(waiting.id, waiting.kind, waiting.name, null, changesKeys = false, isLastOwner = false,
                isWaiting = true, waitingUntilMs = if (change != null) change.dueMs.takeIf { change.recorded || !isDue } else earlier?.dueMs,
                canFinish = isDue && change?.recorded != false && earlier?.stillWaits(settings.now()) != true))
        }
        // This app's own key, which another key's change adds: nothing here can finish it.
        val own = waitingChanges.firstOrNull { c -> c.addsKeys.any { it.id == deviceOwnerId } }
        if (own != null && rows.none { it.id == deviceOwnerId }) {
            rows.add(LibraryKey(deviceOwnerId!!, LibraryKey.Kind.THIS_DEVICE, own.addsKeys.first { it.id == deviceOwnerId }.label, null,
                changesKeys = false, isLastOwner = false, isWaiting = true, waitingUntilMs = own.knownEnd(settings.now())))
        }
        return rows
    }

    /** Whether one called [label] is in the library, other than [but]. */
    private fun isIn(label: String, st: SessionState, but: String? = null): Boolean =
        st.members.any { it.id != but && it.revokedAt == null && !it.provisional && it.label == label }

    /** Whether [gone] may be back: another one with its name is in the library, or one that was let in since, under any name. */
    private fun mayBeBack(gone: AccountMember, st: SessionState): Boolean = isIn(gone.label, st, but = st.memberId) || st.members.any {
        it.id != st.memberId && it.revokedAt == null && !it.provisional && (it.kind == AccountMemberKind.DEVICE || it.kind == AccountMemberKind.APP) &&
            it.since > (gone.revokedAt ?: ULong.MAX_VALUE) }

    private fun devices(st: SessionState): List<LibraryDevice> {
        val now = settings.now()
        val members = st.members.filter { it.kind == AccountMemberKind.DEVICE && it.revokedAt == null && !it.provisional &&
            (it.expiresMs?.let { e -> e >= now } ?: true) }
        val deviceKeys = st.libraryKeys.filter { it.form != SignForm.WEBAUTHN && !it.provisional }
        val becomesKey = becomesKeyToEndAccess(st)
        val keyRows by lazy(LazyThreadSafetyMode.NONE) { keys(st) }
        return members.map { m ->
            val keyId = if (m.id == st.memberId) deviceKeys.firstOrNull { it.id == deviceOwnerId }?.id
                else deviceKeys.firstOrNull { it.holder == m.id }?.id
            // A name proves nothing: another device can have had it.
            val unnamed = if (m.id == st.memberId) listOf() else deviceKeys.filter { it.holder == null && it.id != deviceOwnerId && it.id != keyId }
            val made = unnamed.firstOrNull { makerOf(it, st)?.id == m.id }
            val mayHold = made ?: unnamed.firstOrNull { keyId == null && it.label == m.label && toolsDeviceOf(it, st.members) == null }
            // Only the key the library was made with. The computer that made it works with that key, and one with this device's
            // name may be who uses it.
            val offered = made?.takeIf { !isToolsDevice(m.label) && !isIn(m.label, st, but = m.id) }
                ?.let { k -> keyRows.firstOrNull { it.id == k.id && !it.isLastOwner && !it.isBeingRemoved } }
            val row = LibraryFollowing.worst(st.readers, m.id)
            LibraryDevice(m.id, m.label, m.id == st.memberId, _entryDates.value[m.since.toLong()], keyId,
                m.grant?.readable ?: listOf(), m.grant?.writable ?: listOf(), m.grant?.proposalOnly ?: listOf(), end(m.expiresMs),
                row?.let(LibraryFollowing::of), row?.app?.ifEmpty { null }, LibraryFollowing.lastSeen(st.readers, m.id),
                keyIsLastOwner = keyId != null && st.isLastOwner(keyId), mayHoldKey = mayHold != null, mayHoldKeyName = mayHold?.label, offeredKey = offered,
                makesThisDeviceAKey = m.id != st.memberId && becomesKey)
        }
    }

    private fun access(st: SessionState): List<LibraryAccess> {
        val now = settings.now()
        return st.members.filter { (it.kind == AccountMemberKind.APP || it.kind == AccountMemberKind.AGENT) && it.revokedAt == null && !it.provisional }
            .map { m ->
                val ends = end(m.expiresMs)
                val row = LibraryFollowing.worst(st.readers, m.id)
                val hasEnded = ends?.let { it < now } ?: false
                LibraryAccess(m.id, m.label, m.grant?.readable ?: listOf(), m.grant?.writable ?: listOf(), m.grant?.proposalOnly ?: listOf(),
                    // They are read from what a renewal would give back: none holds once the access ended.
                    ends, hasEnded, services = if (hasEnded || m.grant?.import == true) listOf() else st.memberServices[m.id],
                    isAgent = m.kind == AccountMemberKind.AGENT, account = st.libraryId, since = m.since,
                    following = row?.let(LibraryFollowing::of), followingApp = row?.app?.ifEmpty { null }, lastSeenMs = LibraryFollowing.lastSeen(st.readers, m.id), makesThisDeviceAKey = becomesKeyToEndAccess(st),
                    mayHoldKeyName = st.libraryKeys.firstOrNull { it.id != deviceOwnerId && makerOf(it, st)?.id == m.id }?.label)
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

    private fun waitingChanges(st: SessionState, canChange: Boolean): List<LibraryWaitingChange> {
        val own = setOfNotNull(st.memberId, deviceOwnerId)
        val names = (st.members.map { it.id to it.label } + st.libraryKeys.map { it.id to it.label }).filter { it.second.isNotEmpty() }.toMap()
        fun party(id: String, label: String? = null) = LibraryWaitingChange.Party(label?.takeIf { it.isNotEmpty() } ?: names[id], id in own)
        return st.notices.waiting.map { change ->
            LibraryWaitingChange(change.id, party(change.by), LibraryWaitingChange.Effects(
                letsIn = change.admits.map { party(it.id, it.label) },
                putsOut = change.removes.map { party(it) },
                givesMore = change.widens.map { party(it) },
                takesWriting = change.endsWriting,
                addsKeys = change.addsKeys.map { LibraryWaitingChange.NewKey(party(it.id, it.label), it.id in change.addsOwners, it.id in change.addsLimited) },
                removesKeys = change.dropsKeys.map { party(it) },
                changesHomes = change.homes,
                newHomes = change.homeEndpoints.map { e -> runCatching { URI.create(e).host }.getOrNull() ?: e }.distinct(),
                rules = change.rules,
                isRecovery = change.recovery,
                // The one proof the core gives that a change does nothing beside what its fields name.
                mayDoMore = !change.removesKeyOnly,
            ), change.recorded, change.dueMs, finish = when {
                !canChange || signingKeyId == null || signingKeyId in change.dropsKeys -> LibraryWaitingChange.Finish.ELSEWHERE
                !change.recorded || change.dueMs > settings.now() -> LibraryWaitingChange.Finish.LATER
                else -> LibraryWaitingChange.Finish.NOW
            })
        }
    }

    private fun protection(keys: List<LibraryKey>, st: SessionState): LibraryProtection {
        // A passkey or security key brings the library back only once it can unlock it alone.
        val unlocks = st.libraryKeys.map { it.id }.filter { setOf(it) in st.libraryOwnerSlots }.toSet()
        val owners = keys.filter { it.changesKeys && !it.isWaiting && it.id in unlocks }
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
        changesWait = try { delayEnd(session) != null } catch (e: CancellationException) { throw e } catch (_: Exception) { changesWait }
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

    internal fun end(ms: Long?): Long? = ms?.takeIf { it < NO_END_MS }

    private val PENDING_KINDS = listOf("passkey", "securitykey")
    /** [replacing]: the key it takes the place of, removed once this one is in. */
    internal class WaitingKey(val id: String, val name: String, val kind: LibraryKey.Kind, val replacing: String? = null)
    internal fun waitingKey(): WaitingKey? {
        val o = runCatching { Json.obj(waitingKeyFile.readText()) }.getOrNull() ?: return null
        val kind = runCatching { LibraryKey.Kind.valueOf(o.string("kind") ?: "") }.getOrNull() ?: return null
        return WaitingKey(o.string("id") ?: return null, o.string("name") ?: return null, kind, o.string("replacing"))
    }
    internal fun storeWaitingKey(key: WaitingKey) = store(waitingKeyFile, Json.write(buildMap {
        put("id", key.id); put("name", key.name); put("kind", key.kind.name); key.replacing?.let { put("replacing", it) }
    }).toByteArray())

    /**
     * The keys whose removal was asked for here and had to wait. A change of the library that takes effect ends every other
     * one that waits, so one of them can still be a key with nothing waiting: [LibraryKey.removalEnded] says so until the
     * person removes it again or keeps it.
     */
    private fun askedRemovals(library: String?): Set<String> {
        val o = runCatching { Json.obj(askedRemovalsFile.readText()) }.getOrNull()?.takeIf { library != null && it.string("account") == library }
        return (o?.get("keys") as? List<*>).orEmpty().filterIsInstance<String>().toSet()
    }
    private fun storeAskedRemovals(library: String, keys: Set<String>) {
        if (keys.isEmpty()) askedRemovalsFile.delete()
        else store(askedRemovalsFile, Json.write(mapOf("account" to library, "keys" to keys.sorted())).toByteArray())
    }
    private fun removalsEnded(): List<LibraryKey> =
        (state.value as? LibraryFlowState.Open)?.session?.state?.value?.let(::keys).orEmpty().filter { it.removalEnded }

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
     *
     * [from]: how it got here. Unless this app's camera just read it from the other device's screen, whoever carried it
     * could have put another request in its place: [allow] is then refused until the person says the other device shows
     * the same [DeviceAsking.check] ([confirmCheck], or [checksDiffer]).
     */
    suspend fun read(code: String, from: RequestSource): DeviceAsking? = lock.withLock {
        val session = session ?: return@withLock null
        dropApproval()
        _letInProblem.value = LetInProblem.NotARequest
        val envelope = requestEnvelope(code) ?: return@withLock null
        val obj = Json.obj(envelope.toString(Charsets.UTF_8))
        if (obj?.containsKey("keyRequest") == true) { _letInProblem.value = LetInProblem.KeyRequest; return@withLock null }
        val named = OwnRequest.account(envelope)
        if (named != null && named != session.libraryId) { _letInProblem.value = LetInProblem.OtherLibrary; return@withLock null }
        requestEnd(envelope)?.let { if (it <= settings.now()) { _letInProblem.value = LetInProblem.Ended(it); return@withLock null } }
        // Everything that would be refused later is refused here, before the person compares anything: reviewing one
        // counts toward five an hour.
        val info = try { accountRequestInfo(envelope) } catch (_: AccountException) { return@withLock null }
        if (info.member == session.memberId) { _letInProblem.value = LetInProblem.ThisDevice; return@withLock null }
        val kind = when (info.kind) {
            AccountMemberKind.DEVICE -> DeviceAsking.Kind.DEVICE
            AccountMemberKind.APP -> DeviceAsking.Kind.APP
            AccountMemberKind.AGENT -> DeviceAsking.Kind.AGENT
            else -> return@withLock null
        }
        val terms = Json.obj(info.termsJson) ?: return@withLock null
        if (!accountRequestIsPlain(envelope)) {
            // One that isn't written the one way a request is has no check either: it stays "not a request".
            if (runCatching { accountRequestCheck(envelope) }.isSuccess) _letInProblem.value = LetInProblem.HiddenCharacters
            return@withLock null
        }
        if (!knowsTerms(terms)) { _letInProblem.value = LetInProblem.UnknownTerms; return@withLock null }
        // Let In gives records only, so a request for nothing but services has nothing to allow here.
        if ((terms["records"] as? List<*>).isNullOrEmpty()) { _letInProblem.value = LetInProblem.OnlyServices; return@withLock null }
        val operations = try { operations(terms, kind) } catch (_: AccountException) { return@withLock null }
        val needsNewVersion = session.needsNewVersion()
        // Also one read by this camera: the no was about this request, whoever shows it.
        if (info.kind == AccountMemberKind.DEVICE && requests.wasTurnedDown(info.member, envelope, session)) {
            _letInProblem.value = LetInProblem.TurnedDown
            return@withLock null
        }
        val r: AccessRequest
        val pairing: AccountPairing
        val check: String
        val began = settings.now()
        try {
            if (from == RequestSource.CAMERA) session.scanRequest(envelope).let { r = it.request; pairing = it.pairing; check = accountRequestCheck(envelope) }
            else session.relayedRequest(envelope).let { r = it.request; pairing = it.pairing; check = it.check }
        } catch (e: CancellationException) { throw e } catch (e: Exception) {
            when ((e as? AccountException.Refused)?.code) {
                "pairing:busy" -> _letInProblem.value = LetInProblem.AnotherBeingChecked
                "pairing:limit" -> _letInProblem.value = LetInProblem.TooManyRequests
            }
            return@withLock null
        }
        _letInProblem.value = null
        val asking = DeviceAsking(r.id, accountShownName(r.label), kind, r.namespaces, r.writeNamespaces, r.proposeNamespaces, r.requestedEndMs, check = check, comparesCheck = from != RequestSource.CAMERA,
            request = P256.base64url(java.security.MessageDigest.getInstance("SHA-256").digest(envelope)),
            services = r.services, asksForMore = asksForMore(r.termsJson, r.services), needsNewVersion = needsNewVersion,
            operations = operations, writes = (terms["writes"] as? Number)?.toLong(), hasConditions = terms["conditions"] != null)
        pendingApproval = PendingApproval(asking, r, pairing, began)
        asking
    }

    /** Reads a request waiting at the library's home ([joinRequests]). The home carried it, so its check is compared before [allow]. */
    suspend fun read(request: LibraryJoinRequest): DeviceAsking? = read(request.code, RequestSource.RELAYED)

    /** Reads a request from the Library page ([LibraryPageFacts.devicesAsking]). This phone's camera didn't, so its check is compared before [allow]. */
    suspend fun read(request: LibraryDeviceRequest): DeviceAsking? = read(request.code, RequestSource.RELAYED)

    /**
     * They Match: the person says the asking device shows the same [DeviceAsking.check], and [allow] may let it in.
     * True when the answer was taken; false when this request is no longer the one being asked about, was read more than
     * ten minutes ago ([notice] says so), or was turned down meanwhile.
     */
    suspend fun confirmCheck(asking: DeviceAsking): Boolean {
        var taken = false
        act {
            val approval = pendingApproval?.takeIf { it.asking.request == asking.request } ?: throw SessionError.DestinationChanged()
            if (approval.turnedAway || !isInTime(approval)) return@act
            if (approval.pairing.stage() == PairingStage.CODE) openSession().confirmPairing(approval.pairing)
            taken = !approval.turnedAway
        }
        return taken
    }

    /** They Don't Match: the request is turned down and counts toward the five an hour; nothing is signed. */
    suspend fun checksDiffer(asking: DeviceAsking) {
        turnAway(asking)
        act {
            turnDown(asking)
            _notice.value = LibraryFlowNotice.ChecksDiffered(asking.name, asking.kind)
        }
    }

    /** Counts from now on, also while its check is being confirmed. An older review changes nothing for the one in its place. */
    private fun turnAway(asking: DeviceAsking) {
        pendingApproval?.takeIf { it.asking.request == asking.request }?.turnedAway = true
    }

    /**
     * Whether the review can still end in an approval: the core takes one for ten minutes after the request was read. It is
     * counted from then here too, when the request was paired again after a question ([pairAgain]).
     * Later it is given up, and the notice says to read the request again.
     */
    private suspend fun isInTime(approval: PendingApproval): Boolean {
        if (settings.now() - approval.readAtMs < REVIEW_LASTS_MS) return true
        dropApproval()
        _notice.value = LibraryFlowNotice.CheckTooLate(approval.asking.name)
        return false
    }

    /** Gives up the review under way: a comparison nobody can finish would keep the next one waiting for ten minutes. */
    private suspend fun dropApproval() {
        val approval = pendingApproval ?: return
        pendingApproval = null
        try { session?.abandonApproval(approval.pairing) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    /**
     * Allows the request [read] returned. [asking].endsMs may be earlier than the end the request asked for, never later
     * and never removed when it asked for one; the access then ends at that time.
     */
    suspend fun allow(asking: DeviceAsking) = act {
        val session = openSession()
        whyCannotLetIn(session.state.value)?.let { _notice.value = it; return@act }
        val approval = pendingApproval?.takeIf { it.asking.request == asking.request } ?: throw SessionError.DestinationChanged()
        if (approval.turnedAway || !isInTime(approval)) return@act
        if (approval.pairing.stage() == PairingStage.CODE) { _notice.value = LibraryFlowNotice.CompareCheckFirst(asking.name); return@act }
        val asked = approval.asking.askedEndMs
        if (asked != null && (asking.endsMs == null || asking.endsMs > asked)) throw SessionError.InvalidCommand()
        val terms = shownTerms(approval.request.termsJson)
        asking.endsMs?.let { terms["expires"] = com.luff.colophon.accountFormatDate(it) }
        if (approval.asking.kind == DeviceAsking.Kind.DEVICE && requests.wasTurnedDown(asking.id, approval.request.record, session)) {
            dropApproval()
            _notice.value = LibraryFlowNotice.RequestTurnedDown(asking.name)
            return@act
        }
        try { session.approve(approval.request, approval.pairing, Json.write(terms)) { approval.turnedAway } }
        // The no that stopped it is next, and says so.
        catch (_: ApprovalStopped) { return@act }
        catch (e: SessionError.LeavesBehind) {
            // The pairing is spent. The very same request pairs again, for when the person goes ahead: they compared it already.
            // A no meanwhile stands: the review keeps it.
            try { approval.pairing = pairAgain(session, approval) } catch (c: CancellationException) { throw c } catch (_: Exception) { pendingApproval = null }
            throw e
        }
        catch (e: Exception) { withContext(NonCancellable) { dropApproval() }; throw e }
        pendingApproval = null
        requests.answered(asking.id)
        // The other device reads its admission from the home: until the change is there, it keeps waiting.
        val sent = session.homes.isEmpty() || session.syncNow()
        // Rules that make changes wait: nothing is let in yet, whatever else there is to say.
        val waits = session.state.value.notices.waiting.filter { w -> w.admits.any { it.id == asking.id } }.minByOrNull { it.dueMs }
        if (waits != null) _notice.value = LibraryFlowNotice.LetInWaits(asking.name, waits.knownEnd(settings.now()))
        else if (approval.asking.services.isNotEmpty() || approval.asking.asksForMore) _notice.value = LibraryFlowNotice.LetInWithLess(asking.name, sent)
        else if (!sent) _notice.value = LibraryFlowNotice.LetInNotSent(asking.name)
        refreshDates(session)
    }

    /** A new pairing for the bytes this flow kept, in the way they came: read by the camera, or with the check the person confirmed. */
    private suspend fun pairAgain(session: ColophonSession, approval: PendingApproval): AccountPairing {
        if (!approval.asking.comparesCheck) return session.scanRequest(approval.request.record).pairing
        val again = session.relayedRequest(approval.request.record)
        if (again.check != approval.asking.check) { session.abandonApproval(again.pairing); throw SessionError.DestinationChanged() }
        session.confirmPairing(again.pairing)
        return again.pairing
    }

    /**
     * What Let In gives of the terms a request asks for: its records and what limits them, nothing the screen doesn't list.
     * A term this version doesn't know may be a limit, so a request with one is refused rather than given without it.
     */
    internal fun shownTerms(requestTerms: String): MutableMap<String, Any?> {
        val terms = Json.obj(requestTerms) ?: throw SessionError.InvalidCommand()
        if (!knowsTerms(terms)) throw SessionError.InvalidCommand()
        return terms.filterKeys { it in givenTerms }.toMutableMap()
    }

    /** What a request asks to do in each part, for the person to read before [allow]. */
    private fun operations(terms: Map<String, Any?>, kind: DeviceAsking.Kind): List<DeviceAsking.Operations> =
        (terms["records"] as? List<*>).orEmpty().mapNotNull { entry ->
            val record = entry as? Map<*, *> ?: return@mapNotNull null
            val namespace = record["namespace"] as? String ?: return@mapNotNull null
            val access = (record["access"] as? String)?.takeIf { it == "write" || it == "propose" } ?: return@mapNotNull null
            val kinds = (record["kinds"] as? List<*>).orEmpty().filterIsInstance<String>()
            val agent = kind == DeviceAsking.Kind.AGENT
            if (kinds.isEmpty() && !agent) return@mapNotNull null
            val usual = if (agent) accountAgentDefaultKinds(namespace, access) else kinds
            DeviceAsking.Operations(namespace, access == "propose", kinds.filter { it in usual }, kinds.filter { it !in usual })
        }

    private fun knowsTerms(terms: Map<String, Any?>) = terms.keys.all { it in givenTerms || it in withheldTerms }

    /**
     * Turns down the request [read] returned; nothing is signed in the library. One that also waits at the home is
     * declined there, so the asking device hears the answer.
     */
    suspend fun refuse(asking: DeviceAsking) {
        turnAway(asking)
        act { turnDown(asking) }
    }

    private suspend fun turnDown(asking: DeviceAsking) {
        val session = openSession()
        val approval = pendingApproval?.takeIf { it.asking.request == asking.request } ?: throw SessionError.DestinationChanged()
        pendingApproval = null
        // The answer stands even when it can't be written down: nothing approves this request any more.
        try { session.rejectPairing(approval.pairing) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
        if (approval.asking.kind == DeviceAsking.Kind.DEVICE) requests.turnedDown(asking.id, approval.request.record, session)
    }

    /**
     * Let a Device In by the short code another device shows: that device hears which library this is, and its request
     * comes back for the person to check, as from [read]: the home carried it, so its check is compared before [allow]. Null
     * when none came; [letInProblem] says why. Cancelling the caller stops the wait.
     */
    suspend fun letInByShortCode(shortCode: String): DeviceAsking? = requests.codes.letIn(shortCode)

    internal fun say(notice: LibraryFlowNotice?) { _notice.value = notice }
    internal fun letInProblemIs(problem: LetInProblem?) { _letInProblem.value = problem }

    // Devices waiting at the home (DeviceLibraryFlowRequests.kt)

    /** Reads the devices waiting at the library's home into [joinRequests]. When that fails the last list stays, and [joinRequestList] says so. */
    suspend fun refreshRequests() = requests.refresh()

    /** [refreshRequests] now and every [everyMs], until the caller is cancelled. */
    suspend fun watchRequests(everyMs: Long) = requests.watch(everyMs)

    /** Don't Allow on a waiting request: the home keeps the answer, and the asking device shows it with Ask Again. */
    suspend fun dontAllow(request: LibraryJoinRequest) {
        // Counts from now on, also while its check is being confirmed.
        pendingApproval?.takeIf { it.asking.id == request.id }?.turnedAway = true
        val listed = joinRequests.value.any { it.id == request.id }
        act {
            val session = openSession()
            if (!facts(session.state.value).canChangeKeys) { _notice.value = LibraryFlowNotice.CannotLetIn; return@act }
            if (pendingApproval?.asking?.id == request.id) dropApproval()
            // Allowed or turned down while this waited: that answer stands.
            if (listed && joinRequests.value.none { it.id == request.id }) return@act
            if (!requests.decline(request, session)) _notice.value = LibraryFlowNotice.AskedAnew(request.name)
        }
    }

    // Devices and access

    /**
     * Removes another device, and the library key it holds, so a lost phone can't change keys or homes. A key it only may hold
     * ([LibraryDevice.mayHoldKey]) stays, and the notice says to look in Keys, unless the person chose to remove it too: [alsoKey],
     * offered only while the row has an [LibraryDevice.offeredKey]. [shown] is its row as the person saw it when they
     * were asked: when it reads differently by now, nothing is removed and the notice is [LibraryFlowNotice.AccessChanged].
     */
    suspend fun removeDevice(shown: LibraryDevice, alsoKey: Boolean = false) {
        val id = shown.id
        // Two changes. When the second one asks about someone it leaves behind, going ahead does only that one.
        var out: LibraryDevice? = null
        val left = ArrayDeque<String>()
        var chosen: String? = null
        endAccess(id, shown.name) { session, step ->
            if (out == null) {
                fun device() = devices(session.state.value).firstOrNull { it.id == id && !it.isThisDevice }
                if (device() == null) throw SessionError.InvalidCommand()
                if (!canEndAccess(session, EndingAccess(session.libraryId.orEmpty(), id, shown.name), shown.makesThisDeviceAKey, step)) return@endAccess
                // Another device removed it meanwhile.
                val device = device() ?: return@endAccess
                // The person said yes to what becomes of its key too.
                if (device.keyId != shown.keyId || device.mayHoldKey != shown.mayHoldKey ||
                    alsoKey && (shown.offeredKey == null || device.offeredKey?.id != shown.offeredKey.id)) throw SessionError.StaleRevision()
                val removed = try { revokeOrSayWhen(session, id) } catch (e: CancellationException) { throw e } catch (e: Exception) {
                    readAgain(session)
                    if (session.state.value.members.none { it.id == id && it.revokedAt != null }) throw e
                    true
                }
                if (!removed) return@endAccess
                out = device
                left += listOfNotNull(device.keyId, device.offeredKey?.id.takeIf { alsoKey })
                chosen = device.offeredKey?.id.takeIf { alsoKey }
            }
            // From here the device is out, whatever becomes of its key: what the library holds then says what the person hears.
            val device = out ?: return@endAccess
            while (left.isNotEmpty()) {
                // As it is by now: one that went before it can leave it the last that changes keys.
                val held = keys(session.state.value).firstOrNull { it.id == left.first() }
                if (held?.isLastOwner == true) _notice.value = LibraryFlowNotice.RemovedDeviceKeyStays(device.name, held.name, isLastOwner = true, wasChosen = held.id == chosen)
                else if (held != null) removeKeyOf(session, device, held, wasChosen = held.id == chosen)
                left.removeFirst()
            }
            if (device.mayHoldKey && !alsoKey && notice.value == null) _notice.value = LibraryFlowNotice.RemovedDeviceMayHoldKey(device.name, device.mayHoldKeyName ?: device.name)
            refreshDates(session)
        }
    }

    /** Removes the key a device that is out held. A question about who that leaves behind is asked beside the notice that the key stays. */
    private suspend fun removeKeyOf(session: ColophonSession, device: LibraryDevice, key: LibraryKey, wasChosen: Boolean) {
        val asks = try { removeKeyNow(session, key); null } catch (e: CancellationException) { throw e } catch (e: Exception) {
            readAgain(session)
            asksIn(e)
        }
        if (session.libraryKeys.any { it.id == key.id } && notice.value !is LibraryFlowNotice.KeyRemovedWithMore) {
            val removal = session.notices.waiting.firstOrNull { key.id in it.dropsKeys }
            _notice.value = if (removal == null) LibraryFlowNotice.RemovedDeviceKeyStays(device.name, key.name, wasChosen = wasChosen)
                else LibraryFlowNotice.RemovedDeviceKeyWaits(device.name, removal.knownEnd(settings.now()), chosenKey = key.name.takeIf { wasChosen })
        }
        asks?.let { throw it }
    }

    /** Ends an app's or agent's access. [shown] as for [removeDevice]. */
    suspend fun removeAccess(shown: LibraryAccess) = endAccess(shown.id, shown.name) { session, step ->
        fun isIn() = access(session.state.value).any { it.id == shown.id }
        if (!isIn()) throw SessionError.InvalidCommand()
        if (!canEndAccess(session, EndingAccess(session.libraryId.orEmpty(), shown.id, shown.name), shown.makesThisDeviceAKey, step)) return@endAccess
        val row = access(session.state.value).firstOrNull { it.id == shown.id } ?: return@endAccess
        if (row.mayHoldKeyName != shown.mayHoldKeyName) throw SessionError.StaleRevision()
        if (revokeOrSayWhen(session, shown.id) && row.mayHoldKeyName != null && notice.value == null)
            _notice.value = LibraryFlowNotice.RemovedDeviceMayHoldKey(row.name, row.mayHoldKeyName)
    }

    /**
     * Runs [body], which ends the access of member [id]. When this app's own key became a key of the library for it, the
     * person hears that whatever else there is to say, and whether [id] is still in when the rest failed.
     */
    private suspend fun endAccess(id: String, name: String, body: suspend (ColophonSession, OwnKeyStep) -> Unit) {
        val step = OwnKeyStep()
        act {
            val session = openSession()
            cutShort = null
            fun say(asking: Boolean) {
                if (!step.became) return
                val now = _notice.value.takeIf { it != LibraryFlowNotice.BecameKey }
                val still = !asking && session.state.value.members.any { it.id == id && it.revokedAt == null }
                _notice.value = if (now == null && !still) LibraryFlowNotice.BecameKey
                    else LibraryFlowNotice.BecameKeyAnd(now ?: LibraryFlowNotice.CouldNotFinish, name.takeIf { still })
            }
            // What became of this app's key is said, or nothing did. An app stopped before says it at its next start.
            fun said() { endingAccessFile.delete() }
            try { body(session, step) } catch (e: CancellationException) { throw e } catch (e: Exception) {
                val asks = asksIn(e) != null
                val chain = generateSequence<Throwable>(e) { it.cause }
                val changed = chain.any { it is SessionError.StaleRevision }
                if (!step.became) {
                    said()
                    if (!changed) throw e
                    _notice.value = LibraryFlowNotice.AccessChanged
                    return@act
                }
                if (!asks && chain.any { it is AppsNotAnsweringException }) throw e
                if (!asks) { readAgain(session); _notice.value = if (changed) LibraryFlowNotice.AccessChanged else failed(e) }
                say(asks)
                said()
                if (asks) throw e
                return@act
            }
            say(asking = false)
            said()
        }
    }

    /** After a step that threw: what the library holds now, not what the step said, tells how far it got. */
    private suspend fun readAgain(session: ColophonSession) {
        try { session.refresh() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    private suspend fun revokeOrSayWhen(session: ColophonSession, id: String): Boolean =
        orProposed(session) { session.revoke(id) }

    /**
     * Runs [change]; when the library's own rules refuse it because changes must wait, says that it has to be
     * proposed and until when, and returns false. Any other refusal is thrown.
     */
    private suspend fun orProposed(session: ColophonSession, change: suspend () -> Unit): Boolean {
        try { change() } catch (e: SessionError.InvalidCommand) {
            // What the core itself refused can't be proposed either.
            if (e.byCore) throw e
            val end = delayEnd(session) ?: throw e
            _notice.value = LibraryFlowNotice.ChangeNeedsProposal(end)
            return false
        }
        return true
    }

    /** When a change made now takes effect under the library's waiting time; null when changes take effect at once. */
    internal suspend fun delayEnd(session: ColophonSession): Long? =
        session.knownChangeDelaySeconds().takeIf { it > 0 }?.let { settings.now() + (it * 1000).toLong() }

    /**
     * Gives device, app or agent [id] more: [reads], [suggests] and [changes] only widen what it may do (each part at the
     * highest level asked). [endsMs]: the end it has now or a later one (null: no end). An agent's needs [reviewed], what the
     * person read of it, and gets the operations that review offers, never more; its end is moved by itself. Access that
     * ended is refused here: [giveAccessAgain] starts it again.
     */
    suspend fun changeAccess(id: String, reads: List<String>, suggests: List<String>, changes: List<String>, endsMs: Long?, reviewed: LibraryRenewal? = null) =
        act { accessStep { changeAccessNow(id, reads, suggests, changes, endsMs, reviewed) } }

    /** What [access] has, or had and would get back, for the person to read first. Null when it is current and no agent's, or can't be told whole. */
    suspend fun renewalReview(access: LibraryAccess): LibraryRenewal? = reviewOf(access)

    /** Gives the access [review] shows again, until [untilMs] (null: no end), only while it is still what the person read. */
    suspend fun giveAccessAgain(review: LibraryRenewal, untilMs: Long?): LibraryRenewal.Result {
        var result = LibraryRenewal.Result.REVIEW_AGAIN
        act { accessStep { giveAgainNow(review, untilMs) { result = it } } }
        return result
    }

    // Keys

    /** Adds a security key named [name]; the library needs a home first. Waiting changes say until when. */
    suspend fun addSecurityKey(name: String) = act {
        val session = openSession()
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        if (!canChangeKeys(session.state.value)) { _notice.value = LibraryFlowNotice.OwnerChangesKeys; return@act }
        if (note.home == null) { _notice.value = LibraryFlowNotice.NeedsHomeFirst; return@act }
        val rp = settings.securityKeyRelyingParty?.takeIf { it.isNotEmpty() && !it.equals(settings.relyingParty, ignoreCase = true) }
        if (rp == null) { _notice.value = LibraryFlowNotice.NotAvailableYet; return@act }
        if (name.toByteArray().size !in 1..200) throw SessionError.InvalidCommand()
        if (addsAnother(session, LibraryKey.Kind.SECURITY_KEY)) { _notice.value = LibraryFlowNotice.KeyPending; return@act }
        // One that waits goes on under the name its change carries.
        val named = waitingKey()?.name ?: name
        val account = session.libraryId ?: throw SessionError.NotReady()
        val pending = File(app.privateDirectory, "library-securitykey-$account.pending")
        val descriptor = try { registeredOnce(pending) { passkeys.registerSecurityKey(account, named, rp).descriptor } }
            catch (_: UnsupportedOperationException) { _notice.value = LibraryFlowNotice.NotAvailableYet; return@act }
        val key = passkeys.restoreAny(descriptor)
        addKey(session, key, named, LibraryKey.Kind.SECURITY_KEY, pending) {
            session.appointHomes(listOf(), AdditionalController(key, named, ColophonDevice.OWNER_ROLES))
        }
    }

    /** Finishes the key this app is still adding, once its waiting time has passed (Keys shows it with its date). */
    suspend fun finishWaitingKey() {
        // Its change may be another key's: read the library again.
        val waiting = waitingKey() ?: return checkKeys()
        // Not before its date, nor while the date isn't known.
        session?.notices?.waiting?.firstOrNull { change -> change.addsKeys.any { it.id == waiting.id } }?.let { change ->
            if (!change.recorded || change.dueMs > settings.now()) return act {
                _notice.value = LibraryFlowNotice.KeyWaiting(waiting.name, change.knownEnd(settings.now()))
            }
        }
        val replacing = waiting.replacing
        if (replacing != null && session?.libraryKeys?.any { it.id == replacing } == true) return replaceKey(replacing)
        when (waiting.kind) {
            LibraryKey.Kind.PASSKEY -> addPasskey()
            LibraryKey.Kind.SECURITY_KEY -> addSecurityKey(waiting.name)
            else -> {}
        }
    }

    /**
     * Makes this app's own key a key of the library, as [LibraryPageFacts.becomeKey] says: with the passkey this app holds,
     * or by [keyApproval]'s command on the computer that has the library's key. It signs from the moment it is one.
     */
    suspend fun makeThisDeviceAKey() = act { becomeKeyNow() }

    /** After the computer ran [keyApproval]'s command: reads the library again. Syncing alone finds it too. */
    suspend fun checkKeys() = act { checkKeysNow() }

    fun dismissKeyApproval() { approvalAsked.value = null }

    /**
     * Puts a new passkey or security key in the place of [id]: makes it, adds it, then removes the old one, so the library
     * never lacks a key. Stopped at any step, the same call goes on with the key already made.
     */
    suspend fun replaceKey(id: String) = act { replaceKeyNow(id) }

    /** What the library's keys say now, while it is open: this app's own key became one, or another app replaced the passkey. */
    private suspend fun watchKeys(session: ColophonSession, st: SessionState) {
        val became = ownKeyIsKey == false && st.opensAlone(deviceOwnerId)
        val tells = cutShort != null && (st.opensAlone(deviceOwnerId) || st.lastSyncedMs != null)
        if (!became && !tells && !passkeyIsGone(st)) return
        lock.withLock {
            if (this.session !== session) return
            try {
                followPasskey(session)
                if (ownKeyIsKey == false && session.state.value.opensAlone(deviceOwnerId)) {
                    // What an earlier step said, such as that this key still waits, is over.
                    _notice.value = null
                    becameKey(session)
                }
                tellCutShort(session)
            } catch (e: CancellationException) { throw e } catch (_: Exception) { /* Looked at again with the next change. */ }
        }
    }

    /** Removes key [id]; never the last key that changes keys. A removal that waits says until when. */
    suspend fun removeKey(id: String) = act {
        val session = openSession()
        val key = keys(session.state.value).firstOrNull { it.id == id && (!it.isWaiting || it.isUnfinished) } ?: throw SessionError.InvalidCommand()
        if (key.isLastOwner) { _notice.value = LibraryFlowNotice.LastKey; return@act }
        removeKeyNow(session, key)
        refreshDates(session)
    }

    private suspend fun removeKeyNow(session: ColophonSession, key: LibraryKey) {
        // This app's own key can't sign its own removal: the passkey this app keeps does.
        val other = if (key.id == signingKeyId) owner().takeIf { KeyCustody.keyId(it) != key.id } else null
        other?.let { signWithPasskey(session, it) }
        fun waits() = session.notices.waiting.any { key.id in it.dropsKeys }
        val waited = waits()
        try {
            try {
                if (!orProposed(session) { session.removeLibraryKey(key.id, ownerKeys(session, setOf(key.id))) }) return
            } finally { if (other != null) chooseSigner(session) }
        } catch (e: CancellationException) { throw e } catch (e: Exception) {
            readAgain(session)
            // Signed before it threw: the removal stands, and goes on as one.
            if (session.libraryKeys.any { it.id == key.id } && (waited || !waits())) throw e
        }
        // Noted before anything else can end it.
        session.libraryId?.let { library ->
            if (waits())
                storeAskedRemovals(library, askedRemovals(library).filter { id -> session.libraryKeys.any { it.id == id } }.toSet() + key.id)
        }
        if (session.homes.isNotEmpty()) session.syncNow()
        if (session.libraryKeys.any { it.id == key.id }) {
            val removal = session.notices.waiting.firstOrNull { key.id in it.dropsKeys }
            _notice.value = if (removal != null && !removal.removesKeyOnly && removal.recorded && removal.dueMs <= settings.now())
                LibraryFlowNotice.KeyRemovedWithMore(key.name) else LibraryFlowNotice.KeyRemovalWaiting(key.name, if (removal != null) removal.dueMs else session.notices.earlierRemoval(key.id)?.dueMs)
        } else if (waitingKey()?.id == key.id) {
            // It was still being added: nothing is left to finish, and adding one again registers a new one.
            waitingKeyFile.delete()
            session.libraryId?.let { account -> for (kind in PENDING_KINDS) File(app.privateDirectory, "library-$kind-$account.pending").delete() }
        }
    }

    /** Key [id] stays after its removal ended without effect ([LibraryKey.removalEnded]): the row says nothing of it any more. */
    suspend fun keepKey(id: String) = act {
        val library = openSession().libraryId ?: throw SessionError.NotReady()
        storeAskedRemovals(library, askedRemovals(library) - id)
    }

    // Changes that wait

    /**
     * Finishes the waiting change the person read whole ([shown]), once its wait is over: with the passkeys and security keys
     * that stay, where it removes a key. One that does something else by now, or would take back what someone wrote while it
     * waited, stays waiting and says so.
     */
    suspend fun finishChange(shown: LibraryWaitingChange) = act {
        val session = openSession()
        // What the change does may have moved on with the library. Finishing it asks every home once more, and needs them all.
        if (session.homes.isNotEmpty()) session.syncNow()
        val change = facts(session.state.value).waitingChanges.firstOrNull { it.id == shown.id }
        _notice.value = when {
            change == null -> LibraryFlowNotice.ChangeNoLongerWaits
            change.does != shown.does -> LibraryFlowNotice.ChangeReadsDifferently
            change.finish == LibraryWaitingChange.Finish.ELSEWHERE -> LibraryFlowNotice.ChangeNotFinishedHere
            change.finish == LibraryWaitingChange.Finish.LATER -> LibraryFlowNotice.ChangeWaiting(change.dueMs.takeIf { change.isRecorded })
            else -> try {
                val removed = session.notices.waiting.firstOrNull { it.id == shown.id }?.dropsKeys.orEmpty().toSet()
                session.enactChange(shown.id, ownerKeys(session, removed))
                if (session.homes.isNotEmpty() && !session.syncWhole()) LibraryFlowNotice.NotSyncing else null
            } catch (_: SessionError.WouldTakeBack) { LibraryFlowNotice.ChangeStaysWaiting
            } catch (_: SessionError.InvalidCommand) { LibraryFlowNotice.ChangeNotFinishedHere
            } catch (_: SessionError.StaleRevision) { LibraryFlowNotice.ChangeReadsDifferently
            } catch (_: SessionError.NotReady) { LibraryFlowNotice.HomeNotAnswering }
        }
        refreshDates(session)
    }

    /**
     * Calls off every change that waits, not one alone: [shown] is all of `waitingChanges` as the person read it. When something
     * else waits by then, nothing is stopped and the notice says so. A key this app was adding with one is no longer shown as waiting.
     */
    suspend fun stopChanges(shown: List<LibraryWaitingChange>) = act {
        val session = openSession()
        // Read from what this device holds: a sync first could put one in force that is due.
        val now = facts(session.state.value).waitingChanges
        if (now.isEmpty()) { _notice.value = LibraryFlowNotice.ChangeNoLongerWaits; return@act }
        if (now.any { change -> shown.none { it.id == change.id && it.does == change.does } }) { _notice.value = LibraryFlowNotice.WaitingChanged; return@act }
        try { session.cancelChanges(shown.map { it.id }) } catch (_: SessionError.WaitingChanged) {
            _notice.value = LibraryFlowNotice.WaitingChanged
            return@act
        }
        askedRemovalsFile.delete()
        waitingKey()?.let { key ->
            if (session.libraryKeys.none { it.id == key.id } && !session.notices.addsKey(key.id)) waitingKeyFile.delete()
        }
        if (session.homes.isNotEmpty() && !session.syncWhole()) _notice.value = LibraryFlowNotice.NotSyncing
        refreshDates(session)
    }

    // Suggestions

    private val suggested = DeviceLibrarySuggestions({ app }, { session })

    /** What apps and agents with propose access suggested, waiting for the person. Read it again after each answer. */
    suspend fun suggestions(): LibrarySuggestions = suggested.read()

    /** Accepts [suggestion] as it was shown. [notice] says so when the library holds another answer, or it couldn't be confirmed. */
    suspend fun accept(suggestion: LibrarySuggestion) = resolve(suggestion, accept = true)
    suspend fun decline(suggestion: LibrarySuggestion) = resolve(suggestion, accept = false)
    private suspend fun resolve(suggestion: LibrarySuggestion, accept: Boolean) = act {
        val session = openSession()
        val context = session.context
        if (!suggested.sign(suggestion, accept, session)) throw SessionError.DestinationChanged()
        sayAnswer(suggested.confirmed(listOf(suggestion), accept, session, context)?.get(suggestion.id))
    }
    /** A notice for an answer that isn't settled. */
    private fun sayAnswer(answer: SuggestionAnswer?) {
        when (answer) {
            is SuggestionAnswer.Differs -> _notice.value = LibraryFlowNotice.SuggestionChanged(answer.accepted)
            is SuggestionAnswer.Split -> _notice.value = LibraryFlowNotice.AppChoiceSplit(answer.detailsAccepted)
            SuggestionAnswer.Unconfirmed -> _notice.value = LibraryFlowNotice.SuggestionUnconfirmed
            is SuggestionAnswer.NotAnswered -> _notice.value = answer.notice ?: LibraryFlowNotice.CouldNotFinish
            SuggestionAnswer.Settled, null -> {}
        }
    }

    /**
     * Answers several at once, each checked again first and all confirmed with one sync. What became of each, by its ID.
     * Those that would leave someone behind are asked about once, for all of them ([leavingBehind]); going ahead answers them again.
     */
    suspend fun answer(suggestions: List<LibrarySuggestion>, accept: Boolean): Map<String, SuggestionAnswer> {
        val answers = LinkedHashMap<String, SuggestionAnswer>()
        var asked = listOf<LibrarySuggestion>()
        suspend fun answering(suggestions: List<LibrarySuggestion>) {
            val session = openSession()
            val left = LinkedHashMap<String, LibraryLeftBehind>()
            val asking = ArrayList<LibrarySuggestion>()
            asked = asking
            val context = session.context
            val signed = ArrayList<LibrarySuggestion>()
            // An app's details are answered with the row that offers the app as a default.
            val twins = suggestions.mapNotNull { it.registrationId }.toSet()
            for (one in suggestions.filter { it.id !in twins }.distinctBy { it.id }) {
                if (this.session !== session || session.context != context) break
                // Each is read again: an answer before it may have changed what it is about.
                val done = try { suggested.sign(one, accept, session) } catch (e: CancellationException) { throw e }
                    catch (e: SessionError.LeavesBehind) {
                        if (e.who.isNotEmpty()) asking.add(one)
                        e.who.associateByTo(left) { it.id }
                        answers[one.id] = SuggestionAnswer.NotAnswered(null)
                        continue
                    }
                    catch (e: Exception) { answers[one.id] = SuggestionAnswer.NotAnswered(failed(e)); continue }
                if (done) { signed.add(one); answers[one.id] = SuggestionAnswer.Unconfirmed } else answers[one.id] = SuggestionAnswer.NotAnswered(null)
            }
            if (signed.isNotEmpty()) suggested.confirmed(signed, accept, session, context)?.let(answers::putAll)
            if (left.isNotEmpty()) throw SessionError.LeavesBehind(left.values.toList())
        }
        act({
            val again = asked
            answering(again)
            // The call that asked has returned, so the notice says what became of them.
            sayAnswer(again.mapNotNull { answers[it.id] }.firstOrNull { it != SuggestionAnswer.Settled })
        }) { answering(suggestions) }
        for (one in suggestions) {
            val twin = one.registrationId?.takeIf { id -> suggestions.any { it.id == id } } ?: continue
            answers[one.id]?.let { answers[twin] = it }
        }
        return answers
    }

    // Homes

    /** Adds the home at [address] (`https://` origin), asking it for a place with [setupCode] when it needs one. */
    suspend fun addHome(address: String, setupCode: String?) = act {
        val session = openSession()
        val account = session.libraryId ?: throw SessionError.NotReady()
        val typed = accountTypedAddress(address, false) ?: run { _notice.value = LibraryFlowNotice.HomeAddressInvalid; return@act }
        // With one key a lost home could never be removed.
        if (keys(session.state.value).count { it.changesKeys && !it.isWaiting } < 2) { _notice.value = LibraryFlowNotice.HomeNeedsSecondKey; return@act }
        val origin = "https://" + typed.removePrefix("https://").substringBefore('/')
        val endpoint = "$origin/v1/libraries/$account"
        if (homes(session.state.value).any { placeOf(it.address) == endpoint }) return@act
        val transport = app.homeTransport ?: HttpHomeTransport()
        val configuration = HomeConfiguration(endpoint, origin.removePrefix("https://").substringBefore(':'), request = { requested ->
            if (requested != account) throw SessionError.DestinationChanged()
            provision(transport, origin, setupCode, account, endpoint)
        }, transport = app.homeTransport)
        if (!configuration.isAllowed) { _notice.value = LibraryFlowNotice.HomeAddressInvalid; return@act }
        val outcome = try { session.appointHomes(listOf(configuration)) } catch (_: ProvisionRefusal) {
            _notice.value = LibraryFlowNotice.HomeRefused; return@act
        }
        val synced = session.syncWhole()
        if (outcome !is HomesAppointment.Done && homes(session.state.value).none { placeOf(it.address) == endpoint }) {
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

    private fun owner(): AsyncKeyProvider = journeys.libraryOwner(app)

    internal fun storeDescriptor(descriptor: ByteArray) { store(descriptorFile, descriptor); unsurePasskeyFile.delete() }

    internal fun store(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
        if (!tmp.renameTo(file)) throw StorageException.Unavailable("cannot store the passkey")
    }

    internal fun passkeyName(): String =
        "LUFF library, made in ${settings.appName}, " +
            DateTimeFormatter.ofPattern("MMMM yyyy", Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(settings.now()))

    companion object {
        /** How often the app looks whether another device allowed the bring-in, while the person is here. */
        private const val JOURNEY_CHECK_MS = 30_000L
        /** How long an app without the library's keys looks for another key that could hand them on. */
        private const val LOOK_FOR_KEYS_MS = 10_000L
        /**
         * How long a device's request to join can be allowed after it was made: the rule Swift and the `colophon` CLI
         * keep (`JOIN_REQUEST_LIFETIME_MS`). The waiting screen shows when its request ends.
         */
        const val REQUEST_LIFETIME_MS: Long = 7 * 86_400_000L
        /** How long this app may get no further before a person is told (the core's `STUCK_MS`): a home between two steps passes. */
        const val CANNOT_FOLLOW_MS: Long = 3_600_000L
        /** How long after a request was read it can be allowed: the core's `CONFIRMED_PAIRING_LIFETIME_MS`. */
        private const val REVIEW_LASTS_MS = 10 * 60_000L
        private val givenTerms = setOf("records", "expires", "writes", "conditions")
        private val withheldTerms = setOf("services", "depth", "serves", "import")
        /** Whether a request's terms ask for something beside records and services, which Let In never gives. */
        internal fun asksForMore(termsJson: String, services: List<ServiceTerms>): Boolean =
            Json.obj(termsJson).orEmpty().any { (key, value) -> key in withheldTerms && key != "services" &&
                // Sessions sign only for services, so `depth` asks for nothing without them.
                (key != "depth" || ((value as? Number)?.toInt() != 0 && services.isNotEmpty())) }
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
            val value = requestBody(raw)
            if (value?.string("kind") != "device") null
            else value.string("created")?.let { Instant.parse(it).toEpochMilli() + REQUEST_LIFETIME_MS }
        } catch (_: IllegalArgumentException) { null } catch (_: java.time.format.DateTimeParseException) { null }

        /** When a device's request (an envelope) was made, as it says itself. */
        internal fun requestMade(raw: ByteArray): Long? = requestEnd(raw)?.let { it - REQUEST_LIFETIME_MS }

        /** The end of the request in [code]; from [askedAtMs] when it doesn't say when it was made. */
        internal fun requestEnds(code: String, askedAtMs: Long): Long =
            requestEnvelope(code)?.let(::requestEnd) ?: (askedAtMs + REQUEST_LIFETIME_MS)

        /** What a request's envelope signs, as it was signed. */
        private fun requestBody(raw: ByteArray): Map<String, Any?>? {
            val body = Json.obj(raw.toString(Charsets.UTF_8))?.string("body") ?: return null
            return Json.obj(java.util.Base64.getDecoder().decode(body).toString(Charsets.UTF_8))
        }
    }

    /** What the person is told when a step failed with [error]. */
    private fun failed(error: Exception): LibraryFlowNotice {
        val chain = generateSequence<Throwable>(error) { it.cause }.toList()
        val busy = chain.any { it is JoinError.Refused && (it.status == 429 || it.status == 503) ||
            it is HomeInbox.Failure.Refused && (it.status == 429 || it.status == 503) }
        chain.firstNotNullOfOrNull { it as? SessionError.HomeNeedsUpdate }?.let { return LibraryFlowNotice.HomeNeedsUpdate(it.home) }
        return when {
            chain.any(passkeys::isCancellation) -> LibraryFlowNotice.PasskeyCancelled
            chain.any(passkeys::isMissing) -> LibraryFlowNotice.PasskeyNotHere
            chain.any { it is KeyCustodyException.NoSecureHardware } -> LibraryFlowNotice.NoSecureHardware
            chain.any { it is JoinError.Waits } -> chain.firstNotNullOf { it as? JoinError.Waits }.let { LibraryFlowNotice.WaitsToBeLetIn(it.untilMs, it.again) }
            busy -> LibraryFlowNotice.HomeBusy
            chain.any { it is HomeTransportException } -> LibraryFlowNotice.HomeNotAnswering
            // An address this phone has no way to: what the person can do is look at the address.
            chain.any { it is SessionError.InsecureHome } -> LibraryFlowNotice.JoinFailed(JoinProblem.HOME_UNREACHABLE)
            else -> LibraryFlowNotice.CouldNotFinish
        }
    }

    /**
     * Runs one step. A failure leaves the person on the screen they were on, with a notice that says why; only a
     * failure before anything showed becomes a screen of its own ([LibraryFlowState.Unreachable] when the home did not
     * answer, else [LibraryFlowState.Unavailable]), and both have Try Again.
     */
    private suspend fun act(body: suspend () -> Unit) = act(body, body)
    /** The words over the screen when the action under way began. */
    private var saidBefore: LibraryFlowNotice? = null
    /** [held]: what to run again when the person chooses to leave someone behind. */
    private suspend fun act(held: suspend () -> Unit, body: suspend () -> Unit) = lock.withLock {
        saidBefore = _notice.value
        _notice.value = null
        val before = state.value
        val ended = removalsEnded().map { it.id }
        try {
            body()
            // This step, or what it read from the homes, ended a removal that waited: that is never left unsaid.
            if (_notice.value == null) removalsEnded().firstOrNull { it.id !in ended }?.let { _notice.value = LibraryFlowNotice.KeyRemovalEnded(it.name) }
            session?.let { open ->
                if (open.libraryId?.let { ColophonDevice.isUnchecked(app, it) } == true) _notice.compareAndSet(null, LibraryFlowNotice.FreshCopyUnchecked)
                tellOfLost(open.state.value)
            }
        } catch (e: CancellationException) { throw e } catch (e: Exception) {
            asksIn(e)?.let {
                _state.value = before
                askAbout(it.who, held)
                return@withLock
            }
            val silent = generateSequence<Throwable>(e) { it.cause }.firstNotNullOfOrNull { it as? AppsNotAnsweringException }
            val kind = failed(e)
            when {
                silent != null -> _state.value = LibraryFlowState.AppsNotAnswering(silent.apps)
                before !is LibraryFlowState.Starting && before !is LibraryFlowState.Unavailable && before !is LibraryFlowState.Unreachable -> {
                    _state.value = before; _notice.value = kind
                }
                kind == LibraryFlowNotice.HomeBusy || kind == LibraryFlowNotice.HomeNotAnswering -> { _state.value = LibraryFlowState.Unreachable; _notice.value = kind }
                kind == LibraryFlowNotice.PasskeyCancelled || kind == LibraryFlowNotice.PasskeyNotHere -> { _state.value = before; _notice.value = kind }
                else -> { _state.value = LibraryFlowState.Unavailable; _notice.value = kind }
            }
        }
    }

}

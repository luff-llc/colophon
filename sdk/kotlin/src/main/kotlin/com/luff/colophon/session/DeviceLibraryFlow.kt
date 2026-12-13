package com.luff.colophon.session

import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.accountCheckLibraryExpiry
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
) {
    @get:JvmSynthetic @set:JvmSynthetic
    internal var testLibraryExpiry: TestLibraryExpiry? = null
}

internal class TestLibraryExpiry(val duration: Duration, val homeBase: String, val stagingPrefix: String?) {
    fun checked(nowMs: Long): LibraryExpirySpec {
        val latest = 253_402_300_799_000L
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
}

sealed class LibraryFlowState {
    object Starting : LibraryFlowState() { override fun toString() = "Starting" }
    /**
     * No LUFF app on this device is in a library. Nothing is made until the person chooses: a new library
     * ([DeviceLibraryFlow.startNewLibrary]), or the one they already have, by its address, with its passkey
     * ([DeviceLibraryFlow.signInWithPasskey]) or by asking a device that has it ([DeviceLibraryFlow.askAnotherDevice]).
     */
    object FirstOpen : LibraryFlowState() { override fun toString() = "FirstOpen" }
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
     * [DeviceLibraryFlow.stopAsking] goes back to [FirstOpen].
     */
    class Waiting(val code: String, val askedAtMs: Long, val address: LibraryAddress) : LibraryFlowState()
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
    class Removed(val session: ColophonSession) : LibraryFlowState()
    /** The library's home did not answer before anything opened. Nothing here is lost; [DeviceLibraryFlow.start] tries again. */
    object Unreachable : LibraryFlowState() { override fun toString() = "Unreachable" }
    /** The local records and the selected library are separate. Both stay in place. */
    class OtherLibrary(val sourceLibrary: String, val kept: DeviceNote) : LibraryFlowState()
    /** Nothing opened; [LibraryFlowNotice] says why. Starting again is safe. */
    object Unavailable : LibraryFlowState() { override fun toString() = "Unavailable" }
}

enum class LibraryFlowNotice {
    /** The person closed the passkey prompt. */
    PASSKEY_CANCELLED,
    /** No passkey of the relying party is on this device. */
    PASSKEY_NOT_HERE,
    /** The library known on this device has no passkey yet: add one in the app that made it, or let this app in from another device. */
    NO_PASSKEY_YET,
    /** The change is waiting out the library's delay (a library that already has a home). */
    PENDING,
    /** The text is not a library address (`<library ID> <https home>`). */
    NOT_AN_ADDRESS,
    /** Checked: the request is not let in yet. */
    NOT_LET_IN_YET,
    /** The home did not answer (offline, or a network failure). */
    HOME_NOT_ANSWERING,
    /** The home answered that it is busy; try again in a moment. */
    HOME_BUSY,
    COULD_NOT_FINISH,
}

/**
 * The one library flow for LUFF apps on Android (Colophon 0.6), shared so each app shows the same states and keeps no
 * join code of its own. With no library on the device the first app asks first ([LibraryFlowState.FirstOpen]): a new
 * library, made at once with this app's own key, or the one the person already has, by its address. Apple makes the
 * library at once after a quiet passkey check; Android has no quiet check, so it asks rather than risk a second
 * library. The person adds a passkey when the app suggests it, and that gives the library its home. Every later app
 * finds the library through the apps already installed and asks the passkey once; an app that does not answer is
 * never taken as "no library".
 */
class DeviceLibraryFlow(
    private val app: DeviceApp,
    private val settings: LibraryFlowSettings,
    private val passkeys: LibraryPasskeys,
    /** This app's own owner key (Android Keystore, never exported): the controller of a library this app makes. */
    private val deviceOwner: AsyncKeyProvider,
) {
    private val _state = MutableStateFlow<LibraryFlowState>(LibraryFlowState.Starting)
    val state: StateFlow<LibraryFlowState> = _state.asStateFlow()
    private val _notice = MutableStateFlow<LibraryFlowNotice?>(null)
    val notice: StateFlow<LibraryFlowNotice?> = _notice.asStateFlow()
    private val lock = Mutex()
    private val descriptorFile = File(app.privateDirectory, "library-passkey.json")
    /** The request this app is waiting on, while it asks another device ([LibraryFlowState.Waiting]). */
    private val asking = File(app.privateDirectory, "library-asking.json")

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

    suspend fun start() = act { launch() }

    private suspend fun launch() {
        when (val opening = ColophonDevice.open(app, owner())) {
            is DeviceOpening.Opened -> { asking.delete(); opened(opening.session) }
            is DeviceOpening.NeedsPasskey -> {
                val asked = askedFor(opening.note.account)
                if (asked != null) _state.value = asked else needsPasskey(opening.note)
            }
            is DeviceOpening.OtherLibrary -> {
                session?.shutdown()
                _state.value = LibraryFlowState.OtherLibrary(opening.sourceLibrary, opening.kept)
            }
            is DeviceOpening.DifferentLibraries -> _state.value = LibraryFlowState.ChooseLibrary(opening.choices)
            is DeviceOpening.AppsNotAnswering -> _state.value = LibraryFlowState.AppsNotAnswering(opening.apps)
            // A staging test library is made at once; anything else waits for the person's choice.
            DeviceOpening.NoLibrary -> if (settings.testLibraryExpiry != null) create(evenIfAppsSilent = false) else _state.value = LibraryFlowState.FirstOpen
        }
    }

    private suspend fun create(evenIfAppsSilent: Boolean) {
        val expiry = settings.testLibraryExpiry?.checked(app.now())
        val home = expiry?.let {
            HomeConfiguration(it.home, settings.homeLabel,
                request = { account -> settings.homeRequest(account, it.libraryEndpoint(account)) },
                transport = app.homeTransport)
        }
        opened(ColophonDevice.create(app, home, deviceOwner, expires = expiry, evenIfAppsSilent = evenIfAppsSilent))
    }

    /**
     * Makes a new library on this device, with this app's own key and no prompt. Refused while a LUFF app installed
     * here does not answer ([LibraryFlowState.AppsNotAnswering]) unless [evenIfAppsSilent]: the person chose a library
     * separate from the one that app may hold.
     */
    suspend fun startNewLibrary(evenIfAppsSilent: Boolean = false) = act {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering) throw SessionError.DestinationChanged()
        create(evenIfAppsSilent)
    }

    /**
     * Opens the library at [address] (the line a Library page shows) with the person's passkey: one system prompt. The
     * passkey must be one of the library's; nothing is made when it is not.
     */
    suspend fun signInWithPasskey(address: String) = act {
        val target = choosable(address) ?: return@act
        app.notes.write(DeviceNote(target.libraryId, target.home, settings.homeLabel, null))
        try { letInWithPasskey(app.notes.read() ?: throw SessionError.DestinationChanged()) }
        catch (e: Exception) { if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) ColophonDevice.leave(app); throw e }
    }

    /**
     * Asks a device that has the library at [address] to let this app in: [LibraryFlowState.Waiting] shows the
     * request for Let a Device In or `colophon approve`.
     */
    suspend fun askAnotherDevice(address: String) = act {
        val target = choosable(address) ?: return@act
        ask(target)
    }

    private suspend fun ask(target: LibraryAddress) {
        val code = P256.base64url(ColophonDevice.askToJoin(app, target))
        val asked = app.now()
        asking.parentFile?.mkdirs()
        asking.writeText(Json.write(mapOf("code" to code, "asked" to asked, "account" to target.libraryId, "home" to target.home)))
        _state.value = LibraryFlowState.Waiting(code, asked, target)
    }

    /** While [LibraryFlowState.Waiting]: opens the library if this app was let in, else says it is not yet. */
    suspend fun checkAgain() = act {
        if (state.value !is LibraryFlowState.Waiting) throw SessionError.DestinationChanged()
        launch()
        if (state.value is LibraryFlowState.Waiting) _notice.value = LibraryFlowNotice.NOT_LET_IN_YET
    }

    /** Stops asking: the request and the note are forgotten, and the first choice shows again. */
    suspend fun stopAsking() = act {
        if (state.value !is LibraryFlowState.Waiting) throw SessionError.DestinationChanged()
        ColophonDevice.leave(app)
        asking.delete()
        _state.value = LibraryFlowState.FirstOpen
    }

    /** From [LibraryFlowState.ChooseLibrary]: this app opens [account], the library some apps on this device are in. */
    suspend fun choose(account: String) = act {
        val choice = (state.value as? LibraryFlowState.ChooseLibrary)?.choices?.firstOrNull { it.note.account == account }
            ?: throw SessionError.DestinationChanged()
        if (app.notes.read() != null) throw SessionError.DestinationChanged()
        app.notes.write(choice.note)
        launch()
    }

    /** From [LibraryFlowState.Removed]: this app asks the same library to let it in again. */
    suspend fun askAgain() = act {
        val removed = state.value as? LibraryFlowState.Removed ?: throw SessionError.DestinationChanged()
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        val home = note.home ?: throw SessionError.NoHome()
        removed.session.shutdown()
        ColophonDevice.leave(app)
        descriptorFile.delete()
        ask(LibraryAddress(note.account, home))
    }

    /**
     * Call when the open session's phase turns [SessionPhase.Denied]: this app was removed from the library. The flow
     * shows [LibraryFlowState.Removed] (also at the next [start]).
     */
    fun noticeRemoved() {
        val open = state.value as? LibraryFlowState.Open ?: return
        if (open.session.phase == SessionPhase.Denied) _state.value = LibraryFlowState.Removed(open.session)
    }

    private fun choosable(address: String): LibraryAddress? {
        val current = state.value
        if (current !is LibraryFlowState.FirstOpen && current !is LibraryFlowState.AppsNotAnswering) throw SessionError.DestinationChanged()
        return LibraryAddress.parse(address) ?: run { _notice.value = LibraryFlowNotice.NOT_AN_ADDRESS; null }
    }

    /** The request this app is waiting on for [account], when it asked one. */
    private fun askedFor(account: String): LibraryFlowState.Waiting? {
        val o = runCatching { Json.obj(asking.readText()) }.getOrNull() ?: return null
        val code = o.string("code") ?: return null
        val home = o.string("home") ?: return null
        val asked = (o["asked"] as? Number)?.toLong() ?: return null
        if (o.string("account") != account) return null
        return LibraryFlowState.Waiting(code, asked, LibraryAddress(account, home))
    }

    /** Lets this app into the device's library with the passkey: one system prompt. */
    suspend fun letIn() = act {
        val note = (state.value as? LibraryFlowState.NeedsPasskey)?.note ?: app.notes.read() ?: throw SessionError.DestinationChanged()
        // A library with a home is read with any of its passkeys; one without needs the passkey another app added.
        if (note.passkey == null && note.home == null) { _notice.value = LibraryFlowNotice.NO_PASSKEY_YET; return@act }
        letInWithPasskey(note)
    }

    private suspend fun letInWithPasskey(note: DeviceNote) {
        var descriptor: ByteArray? = null
        val session = ColophonDevice.letIn(app, passkeys.authenticator()) { found ->
            found.registrationDescriptor().also { descriptor = it }.let(passkeys::restore)
        }
        descriptor?.let(::storeDescriptor)
        asking.delete()
        opened(session)
    }

    /**
     * Makes the person's passkey for this library (named "LUFF library, made in <app>, <Month yyyy>") and adds it; a
     * library without a home is given the default home in the same change.
     */
    suspend fun addPasskey() = act {
        val session = session ?: throw SessionError.NotReady()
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
        val pending = File(app.privateDirectory, "library-passkey-$account.pending")
        val descriptor = pending.takeIf { it.isFile }?.readBytes()
            ?: passkeys.register(account, passkeyName()).descriptor.also { store(pending, it) }
        when (ColophonDevice.addPasskey(app, session, passkeys.restore(descriptor), passkeyName(), home)) {
            is HomesAppointment.Done -> {
                storeDescriptor(descriptor)
                pending.delete()
                session.syncNow()
                _state.value = LibraryFlowState.Open(session, hasPasskey = true)
            }
            else -> _notice.value = LibraryFlowNotice.PENDING
        }
    }

    /** This app leaves the library on this device; other LUFF apps stay in. The first choice shows again. */
    suspend fun leave() = act {
        (state.value as? LibraryFlowState.Removed)?.session?.shutdown()
        session?.shutdown()
        ColophonDevice.leave(app)
        descriptorFile.delete()
        asking.delete()
        _state.value = LibraryFlowState.FirstOpen
    }

    private fun opened(session: ColophonSession) {
        _state.value = if (session.phase == SessionPhase.Denied) LibraryFlowState.Removed(session)
            else LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
    }

    private suspend fun needsPasskey(note: DeviceNote) {
        val apps = runCatching { app.siblings() }.getOrDefault(listOf())
            .filter { s -> runCatching { s.note()?.account }.getOrNull() == note.account }.map { it.label }
        _state.value = LibraryFlowState.NeedsPasskey(note, apps)
        if (note.passkey == null && note.home == null) _notice.value = LibraryFlowNotice.NO_PASSKEY_YET
    }

    private fun owner(): AsyncKeyProvider =
        descriptorFile.takeIf { it.isFile }?.readBytes()?.let { passkeys.restore(it) } ?: deviceOwner

    private fun storeDescriptor(descriptor: ByteArray) = store(descriptorFile, descriptor)

    private fun store(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
        if (!tmp.renameTo(file)) throw StorageException.Unavailable("cannot store the passkey")
    }

    private fun passkeyName(): String =
        "LUFF library, made in ${settings.appName}, " +
            DateTimeFormatter.ofPattern("MMMM yyyy", Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(settings.now()))

    /**
     * Runs one step. A failure leaves the person on the screen they were on, with a notice that says why; only a
     * failure before anything showed becomes a screen of its own ([LibraryFlowState.Unreachable] when the home did not
     * answer, else [LibraryFlowState.Unavailable]), and both have Try Again.
     */
    private suspend fun act(body: suspend () -> Unit) = lock.withLock {
        _notice.value = null
        val before = state.value
        try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            val chain = generateSequence<Throwable>(e) { it.cause }.toList()
            val silent = chain.firstNotNullOfOrNull { it as? AppsNotAnsweringException }
            val busy = chain.any { it is JoinError.Refused && (it.status == 429 || it.status == 503) }
            val offline = chain.any { it is HomeTransportException }
            val kind = when {
                chain.any(passkeys::isCancellation) -> LibraryFlowNotice.PASSKEY_CANCELLED
                chain.any(passkeys::isMissing) -> LibraryFlowNotice.PASSKEY_NOT_HERE
                busy -> LibraryFlowNotice.HOME_BUSY
                offline -> LibraryFlowNotice.HOME_NOT_ANSWERING
                else -> LibraryFlowNotice.COULD_NOT_FINISH
            }
            when {
                silent != null -> _state.value = LibraryFlowState.AppsNotAnswering(silent.apps)
                before !is LibraryFlowState.Starting && before !is LibraryFlowState.Unavailable && before !is LibraryFlowState.Unreachable -> {
                    _state.value = before; _notice.value = kind
                }
                busy || offline -> { _state.value = LibraryFlowState.Unreachable; _notice.value = kind }
                kind == LibraryFlowNotice.PASSKEY_CANCELLED || kind == LibraryFlowNotice.PASSKEY_NOT_HERE -> { _state.value = before; _notice.value = kind }
                else -> { _state.value = LibraryFlowState.Unavailable; _notice.value = kind }
            }
        }
    }

}

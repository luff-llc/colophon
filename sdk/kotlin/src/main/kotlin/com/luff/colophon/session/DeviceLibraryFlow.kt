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
}

sealed class LibraryFlowState {
    object Starting : LibraryFlowState() { override fun toString() = "Starting" }
    /** The library is open in this app. [hasPasskey]: false until the person adds one (the nudge). */
    class Open(val session: ColophonSession, val hasPasskey: Boolean) : LibraryFlowState()
    /** Another LUFF app on this device is in a library; this app joins it with the passkey ([DeviceLibraryFlow.letIn]). */
    class NeedsPasskey(val note: DeviceNote) : LibraryFlowState()
    /** The local records and the selected library are separate. Both stay in place. */
    class OtherLibrary(val sourceLibrary: String, val kept: DeviceNote) : LibraryFlowState()
    /** Nothing opened; [LibraryFlowNotice] says why. Starting again is safe. */
    object Unavailable : LibraryFlowState() { override fun toString() = "Unavailable" }
}

enum class LibraryFlowNotice {
    /** The person closed the passkey prompt. */
    PASSKEY_CANCELLED,
    /** The library known on this device has no passkey yet: add one in the app that made it, or let this app in from another device. */
    NO_PASSKEY_YET,
    /** The change is waiting out the library's delay (a library that already has a home). */
    PENDING,
    COULD_NOT_FINISH,
}

/**
 * The one library flow for LUFF apps on Android (Colophon 0.6), shared so each app shows the same states and keeps no
 * join code of its own. With no library on the device the first app makes one at once, with its own key, as on Apple;
 * the person adds a passkey when the app suggests it, and that gives the library its home. Every later app finds the
 * library through the apps already installed and asks the passkey once.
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

    suspend fun start() = act {
        when (val opening = ColophonDevice.open(app, owner())) {
            is DeviceOpening.Opened -> opened(opening.session)
            is DeviceOpening.NeedsPasskey -> needsPasskey(opening.note)
            is DeviceOpening.OtherLibrary -> {
                session?.shutdown()
                _state.value = LibraryFlowState.OtherLibrary(opening.sourceLibrary, opening.kept)
            }
            DeviceOpening.NoLibrary -> {
                val expiry = settings.testLibraryExpiry?.checked(app.now())
                val home = expiry?.let {
                    HomeConfiguration(it.home, settings.homeLabel,
                        request = { account -> settings.homeRequest(account, it.libraryEndpoint(account)) },
                        transport = app.homeTransport)
                }
                opened(ColophonDevice.create(app, home, deviceOwner, expires = expiry))
            }
        }
    }

    /** Lets this app into the device's library with the passkey: one system prompt. */
    suspend fun letIn() = act {
        val note = (state.value as? LibraryFlowState.NeedsPasskey)?.note ?: app.notes.read() ?: throw SessionError.DestinationChanged()
        if (note.passkey == null) { _notice.value = LibraryFlowNotice.NO_PASSKEY_YET; return@act }
        var descriptor: ByteArray? = null
        val session = ColophonDevice.letIn(app, passkeys.authenticator()) { found ->
            found.registrationDescriptor().also { descriptor = it }.let(passkeys::restore)
        }
        descriptor?.let(::storeDescriptor)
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
        val registered = passkeys.register(account, passkeyName())
        when (ColophonDevice.addPasskey(app, session, registered.key, passkeyName(), home)) {
            is HomesAppointment.Done -> {
                storeDescriptor(registered.descriptor)
                session.syncNow()
                _state.value = LibraryFlowState.Open(session, hasPasskey = true)
            }
            else -> _notice.value = LibraryFlowNotice.PENDING
        }
    }

    /** This app leaves the library on this device; other LUFF apps stay in. */
    suspend fun leave() = act {
        session?.shutdown()
        ColophonDevice.leave(app)
        descriptorFile.delete()
        _state.value = LibraryFlowState.Unavailable
    }

    private fun opened(session: ColophonSession) {
        _state.value = LibraryFlowState.Open(session, hasPasskey = app.notes.read()?.passkey != null)
    }

    private fun needsPasskey(note: DeviceNote) {
        _state.value = LibraryFlowState.NeedsPasskey(note)
        if (note.passkey == null) _notice.value = LibraryFlowNotice.NO_PASSKEY_YET
    }

    private fun owner(): AsyncKeyProvider =
        descriptorFile.takeIf { it.isFile }?.readBytes()?.let { passkeys.restore(it) } ?: deviceOwner

    private fun storeDescriptor(descriptor: ByteArray) {
        descriptorFile.parentFile?.mkdirs()
        val tmp = File(descriptorFile.parentFile, ".${descriptorFile.name}.tmp")
        FileOutputStream(tmp).use { it.write(descriptor); it.fd.sync() }
        if (!tmp.renameTo(descriptorFile)) throw StorageException.Unavailable("cannot store the passkey")
    }

    private fun passkeyName(): String =
        "LUFF library, made in ${settings.appName}, " +
            DateTimeFormatter.ofPattern("MMMM yyyy", Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(settings.now()))

    private suspend fun act(body: suspend () -> Unit) = lock.withLock {
        _notice.value = null
        val before = state.value
        try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
            if (generateSequence<Throwable>(e) { it.cause }.any(passkeys::isCancellation)) { _notice.value = LibraryFlowNotice.PASSKEY_CANCELLED; _state.value = before }
            else {
                _notice.value = LibraryFlowNotice.COULD_NOT_FINISH
                if (before !is LibraryFlowState.Open) _state.value = LibraryFlowState.Unavailable
            }
        }
    }

}

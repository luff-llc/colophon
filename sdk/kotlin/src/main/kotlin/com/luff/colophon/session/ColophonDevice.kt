package com.luff.colophon.session

import com.luff.colophon.AccountIdentity
import com.luff.colophon.AccountIdentityKind
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AuthorityObjects
import com.luff.colophon.ByteString
import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.ListedPath
import com.luff.colophon.SavedState
import com.luff.colophon.accountCurrentWebauthnController
import com.luff.colophon.accountReadsHeader
import com.luff.colophon.accountRequestInfo
import com.luff.colophon.accountVerifyHistory
import java.io.File
import java.io.FileOutputStream
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

/**
 * Which library this app is in: the library's ID, its home (none for a library without one) and the key ID of the
 * passkey that lets apps in. Not secret. Each app keeps its own; an app installed later takes another app's.
 */
data class DeviceNote(val account: String, val home: String?, val homeLabel: String, val passkey: String?,
                      /** This app's request, while it asks to join this library: null once it is in. */
                      val asked: JoinAsked? = null,
                      /** This app came in with the passkey: it signs owner steps, also once this app's own key is a key. */
                      val signsWithPasskey: Boolean = false) {
    init {
        require(account.length == 64 && account.all { it in '0'..'9' || it in 'a'..'f' }) { "a library ID is 64 hex" }
        require(passkey == null || (passkey.length == 32 && passkey.all { it in '0'..'9' || it in 'a'..'f' })) { "a key ID is 32 hex" }
    }

    fun encoded(): ByteArray = Json.write(mapOf("account" to account, "home" to home, "homeLabel" to homeLabel, "passkey" to passkey) +
        listOfNotNull(asked?.let { "asked" to it.fields() }, ("signsWithPasskey" to true).takeIf { signsWithPasskey })).toByteArray()

    companion object {
        fun decode(bytes: ByteArray): DeviceNote {
            val o = Json.obj(bytes.toString(Charsets.UTF_8)) ?: throw IllegalArgumentException("not a device note")
            require(o.keys - setOf("asked", "signsWithPasskey") == setOf("account", "home", "homeLabel", "passkey")) { "not a device note" }
            return DeviceNote(o.string("account") ?: throw IllegalArgumentException("no library ID"), o.string("home"),
                o.string("homeLabel") ?: "", o.string("passkey"), o["asked"]?.let { JoinAsked.of(o.obj("asked")) ?: throw IllegalArgumentException("not a request") },
                o["signsWithPasskey"] == true)
        }
    }
}

/**
 * This app's request to join the library of its [DeviceNote], kept with the note from its first write: one write makes it,
 * puts a new one in its place or gives it up. [code]: the signed request as one base64url line. [comparesCheck]: a home's
 * meeting place named the library, so nothing of it is stored or opened before the person said that both devices show the
 * same ([compared], for this request).
 */
data class JoinAsked(val code: String, val askedAtMs: Long, val comparesCheck: Boolean = false, val compared: Boolean = false) {
    /** The person hasn't said yet that both devices show the same. */
    val mustCompare: Boolean get() = comparesCheck && !compared
    internal fun fields(): Map<String, Any?> = mapOf("code" to code, "askedAtMs" to askedAtMs, "comparesCheck" to comparesCheck, "compared" to compared)
    internal companion object {
        fun of(o: Map<String, Any?>?): JoinAsked? {
            return JoinAsked(o?.string("code") ?: return null, o.long("askedAtMs") ?: return null,
                o["comparesCheck"] as? Boolean ?: return null, o["compared"] as? Boolean ?: return null)
        }
    }
}

interface DeviceNoteStore {
    fun read(): DeviceNote?
    fun write(note: DeviceNote)
    fun clear()
    /** Puts [new] in the place of [expected] (null: no note any more) in one step. False, and nothing changed: the note says something else by now. */
    fun replace(expected: DeviceNote, new: DeviceNote?): Boolean = synchronized(this) {
        if (read() != expected) return false
        if (new == null) clear() else write(new)
        true
    }
}

/** The note in one app-private file, replaced atomically. */
class FileDeviceNote(private val file: File) : DeviceNoteStore {
    /** Null only where there is none: one that can't be read throws. */
    @Synchronized override fun read(): DeviceNote? =
        try { DeviceNote.decode(java.nio.file.Files.readAllBytes(file.toPath())) } catch (_: java.nio.file.NoSuchFileException) { null }
    @Synchronized override fun write(note: DeviceNote) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        FileOutputStream(tmp).use { it.write(note.encoded()); it.fd.sync() }
        if (!tmp.renameTo(file)) throw StorageException.Unavailable("cannot store the library note")
    }
    @Synchronized override fun clear() { file.delete() }
}

/**
 * Another LUFF app on this device, reached over a channel the platform verifies. On Android: the app's
 * `org.luff.colophon.device` provider, called only once each side has checked that the other is signed with its own
 * certificate. It shares no key: only which library it is in and, for a library without a home, the library's
 * authority objects, which the caller verifies before storing.
 */
interface DeviceSibling {
    val name: String
    /** The app's name as the person knows it ("Taupe"), for the screens. */
    val label: String get() = name
    suspend fun note(): DeviceNote?
    /** The authority objects the sibling holds for `account` (empty when it holds none or is in another library). */
    suspend fun authority(account: String): Map<String, ByteArray>
}

/** What an app answers another LUFF app on the device; the platform transport calls it after checking the caller. */
class DeviceSiblingAnswers(private val notes: DeviceNoteStore, private val medium: RecordMedium, private val now: () -> Long = { System.currentTimeMillis() }) {
    /** The request this app may still wait on and the key it signs with are its own, and a library the person hasn't confirmed yet is not one this phone is in. */
    fun note(): DeviceNote? = notes.read()?.takeIf { it.asked?.mustCompare != true }?.copy(asked = null, signsWithPasskey = false)
    fun authority(account: String): Map<String, ByteArray> =
        // The records say which library they are. An app that moved on from it still tells the others what became of it.
        if (note() != null) DeviceAuthority.files(medium, account, now()) else mapOf()
}

/**
 * One LUFF app on an Android device. Each app is its own member of the library, with its own non-exportable key, shown
 * as "<app> on <device>"; the library's passkey lets each app in once (Mike, 5 December 2026: each app has its own key,
 * and the key that grants access is the passkey). Apple shares one device key between apps instead (`DeviceKeychain`).
 */
class DeviceApp(
    val appName: String,
    /** The device's name ("Pixel 9"). */
    val deviceLabel: String,
    val namespaces: List<String>,
    val libraryNamespaces: List<String> = namespaces,
    /** This app's own records (app-private storage). */
    val medium: RecordMedium,
    /** This app's own session directory. */
    val privateDirectory: File,
    /**
     * This app's member key: on Android a non-exportable Android Keystore key (`AndroidDevice.memberKeys`). Give a
     * [ReplaceableKeyProvider], or an app that was removed from its library can't be let in to it again.
     */
    private val memberKeys: AsyncKeyProvider,
    val deviceSecrets: DeviceSecretStore,
    val notes: DeviceNoteStore,
    /** The other LUFF apps installed on the device, found afresh on each call. */
    val siblings: suspend () -> List<DeviceSibling> = { listOf() },
    val homeTransport: HomeTransport? = null,
    val now: () -> Long = { System.currentTimeMillis() },
    /** The one owner of the library's background work in this process ([Library] sets its mode). */
    val scheduler: LibraryScheduler = LibraryScheduler(),
    /**
     * Where this app keeps the records of a second library ([DeviceLibraryFlow.useExistingLibrary]) beside its own:
     * app-private storage, one place per library ID.
     */
    val otherLibraryMedium: (String) -> RecordMedium = { library -> FolderMedium(File(File(privateDirectory, "Libraries/$library"), "records")) },
    /** The app's version ("1.4"), told to the library's homes with [appName]. */
    val appVersion: String = "",
) {
    val memberLabel: String get() = "$appName on $deviceLabel"
    /** What this app says it reads, with a request it sends to a home ([HomeInbox.post]). */
    internal val reads: String get() = accountReadsHeader(appName, appVersion)

    /** This app over another library's records on this device: the same key, its own files and note. */
    internal fun over(medium: RecordMedium, directory: File, notes: DeviceNoteStore) = DeviceApp(appName, deviceLabel, namespaces,
        libraryNamespaces, medium, directory, memberKeys, deviceSecrets, notes, siblings, homeTransport, now, scheduler, otherLibraryMedium, appVersion)
        .also { it.first = own }

    internal val historyMarks: HistoryMarks get() = HistoryMarks(privateDirectory, deviceSecrets)

    private var first: DeviceApp? = null
    /** The app itself, also when this is that app [over] another library's records: they have one key. */
    internal val own: DeviceApp get() = first ?: this

    /** This app's member key's ID: what the library knows this app by. */
    internal suspend fun memberKeyId(): String = KeyCustody.keyId(memberKeys)

    /** Opens the records of a library this app left, to ask it again. */
    internal suspend fun rejoin(session: ColophonSession) = session.rejoin(memberKeys)

    /** Whether this app can go on with a new key once its library removed the one it has. */
    internal val canReplaceMemberKey: Boolean get() = memberKeys is ReplaceableKeyProvider

    /** Throws when this device can't make the new key, before anything is given up for it. */
    internal suspend fun checkReplaceMemberKey() {
        (memberKeys as? ReplaceableKeyProvider ?: throw KeyCustodyException.Unsupported()).checkReplace()
    }

    /** This app was removed and has left: it goes on with a new key ([ColophonDevice.settleRemoval]). */
    internal suspend fun replaceMemberKey() {
        (memberKeys as? ReplaceableKeyProvider ?: throw KeyCustodyException.Unsupported()).replace()
    }

    internal fun configuration(note: DeviceNote?, owner: AsyncKeyProvider, home: HomeConfiguration? = note?.home?.let {
        HomeConfiguration(it, note.homeLabel, transport = homeTransport) }, recoveryKeys: AsyncKeyProvider? = null,
                               additional: List<AdditionalController> = listOf()) =
        // Every app keeps its own decisions in the library it opens, whatever else it asks for.
        SessionConfiguration(memberLabel = memberLabel, memberKind = AccountMemberKind.DEVICE,
            namespaces = (namespaces + DeviceRecordsTerms.DEVICE_NAMESPACE).distinct(),
            libraryNamespaces = (libraryNamespaces + DeviceRecordsTerms.DEVICE_NAMESPACE).distinct(), medium = medium, privateDirectory = privateDirectory, keys = memberKeys,
            ownerController = owner, recoveryKeys = recoveryKeys, homes = listOfNotNull(home), createWithoutHome = home == null,
            additionalControllers = additional, deviceSecrets = deviceSecrets, now = now, scheduler = scheduler, appName = appName, appVersion = appVersion)
            .also { it.earlierMembers = ColophonDevice.earlierMembers(this); it.knowsEarlierMembers = ColophonDevice.knowsEarlierMembers(this) }
}

/** What [ColophonDevice.openOwn] found: this app's library open, or this app not let in yet. */
internal sealed class OwnOpening {
    class Opened(val session: ColophonSession) : OwnOpening()
    /** [letIn]: its home says it was, and the person hasn't compared the check yet ([JoinAsked.mustCompare]): nothing was stored. */
    class NotLetIn(val letIn: Boolean = false) : OwnOpening()
}

/**
 * What the device holds before a launch, for the core's device machine, and the notes behind the other apps' libraries
 * (what this app adopts when it is let in to one of them).
 */
internal class LaunchFacts(val facts: DeviceMachine.Facts, val choices: List<LibraryChoice>)

/** A placeholder in [DeviceMachine.Facts.notAnswering] when the list of LUFF apps itself failed: which app is not known. */
internal const val UNKNOWN_APP = ""

/** One library the apps on this device are in, and the apps ([DeviceSibling.label]) that are in it. */
class LibraryChoice(val note: DeviceNote, val apps: List<String>)

/** [ColophonDevice.create] was refused because a LUFF app installed here did not answer ([apps], by label). */
class AppsNotAnsweringException(val apps: List<String>) : Exception("a LUFF app on this device did not answer")

/**
 * Opening the device's library from one LUFF app on Android (Colophon 0.6). The first app creates the library with its
 * own key and adds the person's passkey; every app installed later finds the library through the apps already installed and is let in by that
 * passkey, once. Each app keeps its own key, records and session files; nothing secret passes between apps.
 */
object ColophonDevice {
    /**
     * What this app and the LUFF apps installed here hold, for a launch: no network, no engine. Android apps each hold
     * their own key, so another app's library is one this app still has to be let in to.
     */
    internal suspend fun launchFacts(app: DeviceApp, testLibrary: Boolean): LaunchFacts {
        settleRemoval(app)
        val saved = app.notes.read()
        val answers = answers(app)
        val choices = answers.libraries()
        val damaged = DeviceAuthority.isDamaged(app.medium, app.now())
        val local = if (damaged) null else DeviceAuthority.localLibrary(app.medium, app.now())
        // A missing key is made at this call, so one that can't be read is there: with a note, the launch says so. Taken for
        // none, it would have the note of this app's library, and what it asked, removed.
        val member = if (saved == null) attempt { app.memberKeyId() } else try { app.memberKeyId() } catch (e: CancellationException) { throw e
            } catch (e: Exception) { throw e as? SessionKeyFailure ?: SessionKeyFailure(e.message ?: "The key can't be read", e) }
        return LaunchFacts(DeviceMachine.Facts(
            recordsPresent = hasAuthority(app.medium),
            recordsLibrary = local,
            note = saved?.let { DeviceMachine.Facts.Note(it.account, member = null, hasHome = it.home != null,
                joiningKeptFrom = null, ownerPasskey = it.passkey != null) },
            memberKey = member,
            // Each app's own owner key made its library; an app let in by the passkey signs owner steps with it.
            hasOwnerKey = saved?.passkey == null,
            testLibrary = testLibrary,
            unfinishedLibrary = saved == null && local != null && madeHere(app) == local,
            inLibraries = choices.map { it.note.account to it.apps },
            notAnswering = if (answers.complete) listOf() else answers.silent.ifEmpty { listOf(UNKNOWN_APP) },
            quietPasskeyCheck = false,
            recordsDamaged = damaged,
        ), choices)
    }

    /**
     * Opens the library this app's note names. [owner] is the controller for owner steps: the passkey this app stored
     * when it was let in ([OwnerPasskey.registrationDescriptor]), or a provider that refuses when it has none.
     */
    internal suspend fun openOwn(app: DeviceApp, owner: AsyncKeyProvider): OwnOpening {
        settleRemoval(app)
        noteOwnKey(app)
        val known = app.notes.read() ?: throw SessionError.DestinationChanged()
        if (known.asked?.mustCompare == true) return OwnOpening.NotLetIn(letIn = isLetIn(app, known, known.asked))
        val siblings = answers(app).siblings
        val note = caughtUp(app, known, siblings)
        if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) {
            val home = note.home ?: run {
                adoptAuthority(app, note, siblings)
                return OwnOpening.NotLetIn()
            }
            // Let in from another device meanwhile: the home serves this app's own key the history.
            val join = joining(app, app.configuration(note, owner), note.account, home)
            // The note says which request is asked now; the records follow it.
            note.asked?.let { asked -> DeviceLibraryFlow.requestEnvelope(asked.code)?.let { OwnRequest.keep(it, app.medium, join.memberId()) } }
            val (history, from) = deviceHistory(app, note, owner, join)
            when (history) {
                is JoinHistory.NotAdmitted -> return OwnOpening.NotLetIn()
                is JoinHistory.Admitted -> {
                    // Given up or asked anew while its home answered: that stands.
                    if (app.notes.read() != note) throw SessionError.DestinationChanged()
                    // The home served it: from here on it shows no less. A note of that which can't be written now is made by the next sync.
                    history.files.filterKeys { it.startsWith("authority/") }.maxByOrNull { it.key }?.let { (_, entry) -> KnownHead.of(entry) }
                        ?.let { attempt { app.historyMarks.raise(note.account, it, listOf(from)) } }
                    join.store(history.files, history.request, join.memberId())
                }
            }
        } else if (note.home == null) {
            // A library without a home: what another app changed (a passkey added, a home appointed) is in its authority
            // objects. Take what verifies; pass over a sibling whose history does not fit this one.
            for (s in siblings) {
                val files = attempt { s.authority(note.account) } ?: continue
                try { DeviceAuthority.import(files, app.medium, note.account, app.now()) } catch (_: StorageException.Conflict) {}
            }
        }
        val session = restore(app, app.configuration(note, owner), note)
        // It asks for the library it left, and was stopped before it took up the records it kept.
        if (note.asked != null && session.phase == SessionPhase.NoLibrary) app.rejoin(session)
        // Let in again beside the records it kept: its home serves this app's new key the history.
        if (session.phase == SessionPhase.WaitingForApproval && note.home != null) {
            note.asked?.let { asked -> DeviceLibraryFlow.requestEnvelope(asked.code)?.let { OwnRequest.keep(it, app.medium, app.memberKeyId()) } }
            session.syncNow(); session.refresh()
        }
        if (session.phase == SessionPhase.WaitingForApproval) { session.shutdown(); return OwnOpening.NotLetIn() }
        // Let in and open: nothing waits any more.
        if (note.asked != null && !app.notes.replace(note, note.copy(asked = null))) { session.shutdown(); throw SessionError.DestinationChanged() }
        return OwnOpening.Opened(session)
    }

    /** How this app reads [library] at [home]: never less of the history than it knows the home had. */
    private fun joining(app: DeviceApp, configuration: SessionConfiguration, library: String, home: String): ColophonJoin {
        val known = app.historyMarks.read(library)?.head
        return ColophonJoin(configuration, library, home, known?.seq ?: 1, known?.digest ?: library).also { it.homeHadIt = known != null }
    }

    /**
     * The history as [join] reads it at the note's home, and the address that served it. Where that home shows less than this app
     * knows (the library moved there, or another of its homes was first), one that had it all is asked too; only a history that
     * lets this app in counts there.
     */
    private suspend fun deviceHistory(app: DeviceApp, note: DeviceNote, owner: AsyncKeyProvider, join: ColophonJoin): Pair<JoinHistory, String> {
        try { return join.fetchDeviceHistory() to join.home } catch (less: JoinError.Rejected) {
            if (less.code != "refused:rollback") throw less
            for (other in app.historyMarks.read(note.account)?.homes.orEmpty()) {
                if (LibraryAddress.samePlace(other, join.home)) continue
                val there = try { joining(app, app.configuration(note.copy(home = other), owner), note.account, other).fetchDeviceHistory() }
                catch (e: CancellationException) { throw e } catch (_: Exception) { continue }
                if (there is JoinHistory.Admitted) return there to other
            }
            throw less
        }
    }

    /** Whether the library's home lets this app read, asked without keeping anything of what it answers. */
    private suspend fun isLetIn(app: DeviceApp, note: DeviceNote, asked: JoinAsked): Boolean {
        val home = note.home ?: return false
        val join = joining(app, app.configuration(note, NoOwner), note.account, home)
        DeviceLibraryFlow.requestEnvelope(asked.code)?.let { OwnRequest.keep(it, app.medium, join.memberId()) }
        return deviceHistory(app, note, NoOwner, join).first is JoinHistory.Admitted
    }

    /** The first verified history another app holds for a library without a home, stored here; false when none has one. */
    private suspend fun adoptAuthority(app: DeviceApp, note: DeviceNote, siblings: List<DeviceSibling>): Boolean {
        val files = siblings.firstNotNullOfOrNull { s -> attempt { s.authority(note.account) }?.takeIf { it.isNotEmpty() } }
            ?: return false
        DeviceAuthority.import(files, app.medium, note.account, app.now())
        return true
    }

    /**
     * Before [letIn] to [choice], a library other apps here are in: this app takes their note and, for a library without
     * a home, its verified history from them.
     */
    internal suspend fun adopt(app: DeviceApp, choice: LibraryChoice) {
        settleRemoval(app)
        if (app.notes.read() != null || hasAuthority(app.medium)) throw SessionError.DestinationChanged()
        app.notes.write(choice.note)
        if (choice.note.home == null) adoptAuthority(app, choice.note, answers(app).siblings)
    }

    /**
     * Lets this app into the device's library with its passkey: one system prompt (two the first time a homed library
     * is read without a known passkey). [owner] makes the session's owner controller from the passkey the history names
     * (on Android `PasskeyProvider.restore(passkey.registrationDescriptor(), …)`); store that descriptor and pass the same
     * provider to [open] at every launch. When it throws after the passkey let this app in, only because the home couldn't be
     * told, the note says so all the same ([DeviceNote.passkey], [DeviceNote.signsWithPasskey]): [open] opens the library, and
     * its sync tells the home.
     */
    suspend fun letIn(app: DeviceApp, passkey: PasskeyAuthenticator, owner: (OwnerPasskey) -> AsyncKeyProvider): ColophonSession =
        try { letInOrKeep(app, passkey, owner) } catch (e: LetInHere) { throw e.why }

    /** As [letIn], and [LetInHere] when the passkey let this app in and its home doesn't know yet: the note is written, and [openOwn] opens the library. */
    internal suspend fun letInOrKeep(app: DeviceApp, passkey: PasskeyAuthenticator, owner: (OwnerPasskey) -> AsyncKeyProvider): ColophonSession {
        settleRemoval(app)
        noteOwnKey(app)
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        // A library a home named: the person compares the check first, whatever keys that library says are its own.
        if (note.asked?.mustCompare == true) throw SessionError.DestinationChanged()
        if (DeviceAuthority.localLibrary(app.medium, app.now())?.let { it != note.account } == true)
            throw SessionError.DestinationChanged()
        val home = note.home
        if (home != null) {
            var takenUp = false
            try {
                val session = joining(app, app.configuration(note, NoOwner), note.account, home).approveOwnJoinOrKeep(passkey, note.passkey) { found ->
                    // An app that left this library kept its records: the session reads them as a library in use.
                    ColophonSession(app.configuration(note, owner(found))).also { takenUp = it.worker.takeUp() }
                }
                return letIn(app, note, session)
            } catch (e: Throwable) {
                // What the passkey signed is kept and sent later: without it, no later try fits the records here. A note that
                // can't be written now still names this library and its home.
                if (e is LetInHere && app.notes.read()?.account == note.account)
                    try { app.notes.write(note.copy(passkey = e.passkey, asked = null, signsWithPasskey = true)) } catch (f: Exception) { e.addSuppressed(f) }
                // Else they are again those of a library it left.
                else if (takenUp) withContext(NonCancellable) {
                    try { onRecords(app, note) { it.worker.leave() } } catch (f: Exception) { e.addSuppressed(f) }
                }
                throw e
            }
        }
        val id = note.passkey ?: throw SessionError.OwnerRequired()
        val entries = app.medium.listing().map { it.path }.filter { it.startsWith("authority/") || it.startsWith("receipts/") }
            .sorted().map { ByteString(app.medium.read(it)) }
        if (entries.isEmpty()) throw SessionError.NotReady()
        val found = accountCurrentWebauthnController(entries, id, app.now())?.let { OwnerPasskey.of(it) } ?: throw SessionError.OwnerRequired()
        val session = restore(app, app.configuration(note, owner(found)), note)
        try {
            session.approveOwnRequest()
            if (session.phase != SessionPhase.Ready && session.phase != SessionPhase.Refreshing) throw SessionError.NotReady()
        } catch (e: Exception) { session.shutdown(); throw e }
        return letIn(app, note, session)
    }
    /** The passkey let this app in: its note says so. */
    private suspend fun letIn(app: DeviceApp, note: DeviceNote, session: ColophonSession): ColophonSession {
        val id = KeyCustody.keyId(session.worker.configuration.ownerController)
        if (app.notes.read()?.account != note.account) { session.shutdown(); throw SessionError.DestinationChanged() }
        app.notes.write(note.copy(passkey = id, asked = null, signsWithPasskey = true))
        return session
    }

    /** After [letIn]: an app whose [own] key was a key of this library already goes on signing with that. */
    internal suspend fun keepsItsOwnSigner(app: DeviceApp, session: ColophonSession, own: AsyncKeyProvider) {
        val id = try { KeyCustody.keyId(own) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
        if (session.state.value.opensAlone(id)) app.notes.read()?.let { app.notes.write(it.copy(signsWithPasskey = false)) }
    }

    /**
     * Creates a library with this app as its first member and [owner] as its controller, appointing [home] when given:
     * on Android the creating app's own non-exportable owner key (`AndroidDevice.ownerKeys`), so the library is made
     * without a prompt, as on Apple; the passkey is added after ([addPasskey]), with the library ID as its user handle.
     * Refused when this app or another LUFF app on the device is already in a library. A library this app made whose
     * set-up stopped, or that has no note yet, is finished instead of a second one being made.
     */
    suspend fun create(app: DeviceApp, home: HomeConfiguration?, owner: AsyncKeyProvider, recoveryKeys: AsyncKeyProvider? = null,
                       additionalControllers: List<AdditionalController> = listOf()): ColophonSession =
        create(app, home, owner, recoveryKeys, additionalControllers, expires = null)

    /**
     * Also refused, as [AppsNotAnsweringException], while a LUFF app installed here does not answer, unless
     * [evenIfAppsSilent]: the person chose a new library knowing that app may already hold one.
     */
    @JvmSynthetic
    internal suspend fun create(app: DeviceApp, home: HomeConfiguration?, owner: AsyncKeyProvider, recoveryKeys: AsyncKeyProvider? = null,
                                additionalControllers: List<AdditionalController> = listOf(), expires: LibraryExpirySpec?,
                                evenIfAppsSilent: Boolean = false): ColophonSession {
        settleRemoval(app)
        noteOwnKey(app)
        if (app.notes.read() != null) throw SessionError.DestinationChanged()
        val finishing = hasAuthority(app.medium)
        if (finishing) {
            if (madeHere(app) != DeviceAuthority.localLibrary(app.medium, app.now())) throw SessionError.DestinationChanged()
        } else {
            val answers = answers(app)
            if (answers.notes.isNotEmpty()) throw SessionError.DestinationChanged()
            if (!answers.complete && !evenIfAppsSilent) throw AppsNotAnsweringException(answers.silent)
        }
        if (home != null && !home.isAllowed) throw SessionError.InsecureHome()
        val session = ColophonSession(app.configuration(null, owner, home, recoveryKeys, additionalControllers))
        try {
            session.create(expires)
            session.refusedHome?.let { throw it }
            val account = session.libraryId
            // Made once its set-up is done: whether the first sync reached the home yet does not matter.
            if (account == null || session.phase == SessionPhase.NoLibrary || session.setupPending()) throw SessionError.NotReady()
            if (app.notes.read() != null) throw SessionError.DestinationChanged()
            val passkey = if (owner.form == com.luff.colophon.SignForm.WEBAUTHN) KeyCustody.keyId(owner) else null
            val endpoint = if (expires == null) home?.endpoint else {
                session.homes.singleOrNull()?.endpoints?.singleOrNull() ?: throw SessionError.NoHome()
            }
            val note = DeviceNote(account, endpoint, home?.label ?: "", passkey)
            app.notes.write(note)
            if (!finishing) return session
            // Opened again by its note, as at every launch from now on.
            session.shutdown()
            return restore(app, app.configuration(note, owner), note)
        } catch (e: Exception) {
            session.shutdown()
            throw e
        }
    }

    /** The roles the library's passkey holds, as on Apple: let in, change who has access, recover. */
    val OWNER_ROLES = listOf(com.luff.colophon.ControllerRole.APPROVE, com.luff.colophon.ControllerRole.CONTROL, com.luff.colophon.ControllerRole.RECOVER)

    /**
     * Adds the person's passkey ([key], already registered with the library ID as its user handle) as a controller of
     * this app's library and, for a library without one, appoints [home] in the same change, as Apple's "Add passkey"
     * does. Once done, this app's note names the passkey (and the home), so apps installed later are let in by it.
     */
    suspend fun addPasskey(app: DeviceApp, session: ColophonSession, key: AsyncKeyProvider, label: String, home: HomeConfiguration?): HomesAppointment {
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        if (session.libraryId != note.account) throw SessionError.DestinationChanged()
        if (home != null && (note.home != null || !home.isAllowed)) throw SessionError.InvalidCommand()
        val outcome = session.appointHomes(listOfNotNull(home), AdditionalController(key, label, OWNER_ROLES))
        if (outcome is HomesAppointment.Done) {
            if (app.notes.read() != note) throw SessionError.DestinationChanged()
            app.notes.write(note.copy(passkey = KeyCustody.keyId(key), home = home?.endpoint ?: note.home, homeLabel = home?.label ?: note.homeLabel))
        }
        return outcome
    }

    /**
     * This app leaves the library on this device: its session leaves and its note is forgotten. Other apps stay in. It
     * does not remove the app's member; another device or the passkey does.
     */
    suspend fun leave(app: DeviceApp) = leave(app, endsPushes = true)
    /** [endsPushes] as [ColophonSession.leave] has it. */
    internal suspend fun leave(app: DeviceApp, endsPushes: Boolean) {
        // Leaving takes back the asking, never the new key that is owed.
        if (app === app.own) owed(app)?.let { if (it.home != null) AtomicFile.write(owedFile(app), it.copy(home = null).bytes()) }
        leaveLibrary(app, endsPushes)
    }

    private suspend fun leaveLibrary(app: DeviceApp, endsPushes: Boolean) {
        val note = app.notes.read()
        val damaged = DeviceAuthority.isDamaged(app.medium, app.now())
        // Nothing opens a damaged copy, to say in it that this app left: it goes beside where the next library's records go.
        if (damaged) setAsideDamaged(app)
        val local = if (damaged) null else DeviceAuthority.localLibrary(app.medium, app.now())
        if (local != null && note != null) {
            if (local != note.account) throw SessionError.DestinationChanged()
            val session = ColophonSession(app.configuration(note, NoOwner))
            try { session.leave(endsPushes) } finally { session.shutdown() }
        }
        note?.let { forgetKey(app, it.account) }
        forgetUnchecked(app)
        // The records that stay are of keys this app knows: the one it keeps, and those noted.
        if (keyNote(app).current == null && app.own.memberKeyId() !in earlierMembers(app).orEmpty()) noteOwnKey(app)
        app.notes.clear()
    }

    /**
     * Moves this app's damaged copy of its library ([DeviceAuthority.isDamaged]) beside where its records go, and the
     * session's journal and what the engine had read of it with it. Nothing is deleted; the note, this app's keys and the
     * device key stay, so [openOwn] gets the library from its home again, and the history this app had verified stays too: where
     * it can be read ([noteUnlessCheckable]), a home that shows less of it isn't believed. Throws, and changes nothing, when the copy isn't damaged.
     */
    internal fun setAsideDamaged(app: DeviceApp) {
        if (!DeviceAuthority.isDamaged(app.medium, app.now())) throw SessionError.DestinationChanged()
        val label = "set aside ${java.time.Instant.ofEpochMilli(app.now()).toString().replace(':', '-')} ${java.util.UUID.randomUUID()}"
        val journal = SessionJournal.file(app.privateDirectory)
        // Which library the copy is of, only its session knows: the note can name another one.
        val library = runCatching { SessionJournal.read(journal)?.account }.getOrNull() ?: app.notes.read()?.account
        val noted = SetAsideNote(app.privateDirectory)
        library?.let { noted.add(SetAsideNote.Copy(label, it, System.currentTimeMillis())) }
        SavedStateCache(app.privateDirectory).setAside(label)
        app.medium.setAside(label)
        // Stopped before this, the journal is that of the same library, which the next open reads as it did.
        if (journal.isFile && !journal.renameTo(File(journal.parentFile, "session $label.json"))) throw StorageException.Unavailable("cannot set the session's journal aside")
    }

    /**
     * Before [setAsideDamaged] for a fresh copy: whether this app still knows how far its home had the history
     * ([HistoryMarks]), or can read what it had verified without the records. Where it can do neither, nothing here tells an older history the home shows from a current one, and that is noted for the person.
     */
    internal suspend fun noteUnlessCheckable(app: DeviceApp, library: String) {
        if (attempt { app.historyMarks.read(library) } != null) return
        val saved = SavedStateCache(app.privateDirectory).load(library)?.let { SavedState(it.verifier, ByteArray(0), listOf(), listOf()) }
        val reads = saved != null && try {
            val me = app.memberKeyId()
            app.deviceSecrets.key(library).use { key ->
                // Without records only what was verified before names the library.
                ColophonEngine.open(source = MediumSource(MemoryMedium()), listing = listOf(),
                    identity = AccountIdentity(AccountIdentityKind.MEMBER, me), account = library, saved = saved, deviceKey = key, nowMs = app.now())
            }.lock()
            true
        } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
        if (!reads) AtomicFile.write(uncheckedFile(app), library.toByteArray())
    }
    private fun uncheckedFile(app: DeviceApp) = File(app.privateDirectory, "library-copy-unchecked")
    /** Whether [library] is open here from a fresh copy that could not be checked, and the person hasn't answered that yet. */
    internal fun isUnchecked(app: DeviceApp, library: String): Boolean =
        try { uncheckedFile(app).let { it.isFile && it.readText() == library } } catch (_: java.io.IOException) { false }
    internal fun forgetUnchecked(app: DeviceApp) { uncheckedFile(app).delete() }

    /**
     * Says to [hears] which library's damaged copy was set aside and when, until it answers true, also after a stop. One whose
     * records stayed where they were after all is forgotten.
     */
    internal suspend fun tellSetAside(app: DeviceApp, hears: suspend (String, Long) -> Boolean) {
        val noted = SetAsideNote(app.privateDirectory)
        val copies = noted.read().ifEmpty { return }
        val there = app.medium.asides().map { it.label }.toSet()
        for (copy in copies) if (copy.label !in there || hears(copy.library, copy.atMs)) noted.remove(copy)
    }

    /** The damaged copies set aside that nobody was told of yet. */
    private class SetAsideNote(privateDirectory: File) {
        data class Copy(val label: String, val library: String, val atMs: Long)
        private val file = File(privateDirectory, "library-copies-set-aside.json")
        fun read(): List<Copy> = (AtomicFile.read(file, 1024 * 1024)?.let { runCatching { Json.obj(it.toString(Charsets.UTF_8)) }.getOrNull() }?.get("copies") as? List<*>).orEmpty().mapNotNull {
            val copy = it as? Map<*, *> ?: return@mapNotNull null
            Copy(copy["label"] as? String ?: return@mapNotNull null, copy["library"] as? String ?: return@mapNotNull null, (copy["atMs"] as? Number)?.toLong() ?: 0)
        }
        fun add(copy: Copy) = write(read() + copy)
        fun remove(copy: Copy) = write(read() - copy)
        private fun write(copies: List<Copy>) = AtomicFile.write(file, Json.write(mapOf("copies" to copies.map {
            mapOf("label" to it.label, "library" to it.library, "atMs" to it.atMs) })).toByteArray())
    }

    /**
     * Forgets the device key for [library], and first the count of pairings sealed with it: without its key that would close
     * the first hour after the app came back. Whoever sits between two pairing devices can't make one of them leave.
     */
    private fun forgetKey(app: DeviceApp, library: String) =
        PairingLedgerFiles.forget(app.privateDirectory, library) { app.deviceSecrets.remove(library) }

    // A library removed this app's key

    internal const val PASSKEY_FILE = "library-passkey.json"
    internal const val UNSURE_PASSKEY_FILE = "library-passkey.unsure"
    internal const val WAITING_KEY_FILE = "library-key-waiting.json"
    internal const val ENDING_ACCESS_FILE = "library-ending-access.json"

    /** The library [account] removed the key [member]; [home] is where the app asks it again, or null when it only leaves. */
    private data class OwedKey(val member: String, val account: String?, val home: String?) {
        fun bytes() = Json.write(mapOf("member" to member, "account" to account, "home" to home)).toByteArray()
    }
    /**
     * Written before anything changes and gone once the rest is done, so an app stopped in between never goes on with
     * that key.
     */
    private fun owedFile(app: DeviceApp) = File(app.own.privateDirectory, "library-key-removed.json")
    private fun owed(app: DeviceApp): OwedKey? {
        if (!owedFile(app).isFile) return null
        val o = runCatching { Json.obj(owedFile(app).readText()) }.getOrNull()
        return o?.string("member")?.let { OwedKey(it, o.string("account"), o.string("home")) }
    }
    private fun File.gone() { if (!delete() && exists()) throw StorageException.Unavailable("cannot remove $name") }
    /** One at a time, however many [DeviceApp]s this process has over the same files. */
    private val settling = Mutex()

    /**
     * What this app knows of its keys: [members], those it had before the one it has now, oldest first, whose records are this
     * app's own; null when that can't be read. [current]: the one it had when it last looked. [unknown]: there was one that
     * nobody noted.
     */
    private class KeyNote(val members: List<String>?, val unknown: Boolean, val current: String?)
    private fun keyNoteFile(app: DeviceApp) = File(app.own.privateDirectory, "library-earlier-keys.json")
    private fun keyNote(app: DeviceApp): KeyNote {
        val o = try { Json.obj(java.nio.file.Files.readAllBytes(keyNoteFile(app).toPath()).toString(Charsets.UTF_8)) }
            catch (_: java.nio.file.NoSuchFileException) { return KeyNote(listOf(), unknown = false, current = null) } catch (_: Exception) { null }
        return KeyNote((o?.get("members") as? List<*>)?.filterIsInstance<String>(), unknown = o == null || o["unknown"] == true, current = o?.string("current"))
    }
    private fun noteKeys(app: DeviceApp, members: List<String>, unknown: Boolean, current: String?) = AtomicFile.write(keyNoteFile(app),
        Json.write(mapOf("members" to members) + (if (unknown) mapOf("unknown" to true) else mapOf()) + (current?.let { mapOf("current" to it) } ?: mapOf())).toByteArray())

    internal fun earlierMembers(app: DeviceApp): List<String>? = keyNote(app).members
    /** Whether that note names them all: not where records were found here that no note says the key of. */
    internal fun knowsEarlierMembers(app: DeviceApp): Boolean = !keyNote(app).unknown
    /**
     * Notes the key this app has now, before a session goes by the note. One noted before is an earlier one, however it went:
     * a device can lose its key while its files stay. Where no note says which key it had, records of a library that never let
     * this one in are of a key nobody noted: what theirs left unsent stays here, whoever's it is.
     */
    private suspend fun noteOwnKey(app: DeviceApp) {
        val key = app.own.memberKeyId(); val note = keyNote(app)
        val members = note.members ?: return
        if (note.current == key) return
        // Keys only go forward: a store that lists its keys badly for a moment gives an earlier one, which this app never uses again.
        if (key in members) throw SessionKeyFailure("The key read is an earlier one of this app")
        val unknown = note.unknown || note.current == null && hasAuthority(app.medium) && !DeviceAuthority.names(key, app.medium)
        noteKeys(app, (members - listOfNotNull(note.current).toSet() + listOfNotNull(note.current)) - key, unknown, key)
    }

    /** The library [account] removed this app's key: the app owes itself a new one, and [asks] that library again when given. */
    internal suspend fun owe(app: DeviceApp, account: String?, asks: LibraryAddress?) =
        AtomicFile.write(owedFile(app), OwedKey(app.memberKeyId(), account, asks?.home).bytes())

    /**
     * Finishes what [owe] noted, from wherever it stopped: the app leaves, takes a new key, and asks again. Every way to
     * a library here does this before it uses the app's key.
     */
    internal suspend fun settleRemoval(anyApp: DeviceApp) {
        val app = anyApp.own
        if (!owedFile(app).isFile) return
        settling.withLock {
            if (!owedFile(app).isFile) return
            // A note that can't be read says only that a key was owed. Outside a library, or once the key is noted as an
            // earlier one, a new one is made. Else nothing was begun: the library is still open here, and its home says
            // again that this key was removed before anything is asked with it.
            val member = app.memberKeyId()
            val owed = owed(app) ?: app.notes.read().let { note ->
                OwedKey(member, note?.account, null).takeIf { note == null || member in earlierMembers(app).orEmpty() }
            } ?: return owedFile(app).gone()
            if (member == owed.member) {
                noteKeys(app, earlierMembers(app).orEmpty() - owed.member + owed.member, unknown = !knowsEarlierMembers(app), current = owed.member)
                // A home keeps no push address of a removed device.
                if (app.notes.read()?.account == owed.account) leaveLibrary(app, endsPushes = false)
                for (kept in listOf(PASSKEY_FILE, UNSURE_PASSKEY_FILE, WAITING_KEY_FILE, ENDING_ACCESS_FILE)) File(app.privateDirectory, kept).gone()
                app.replaceMemberKey()
                // The one that was removed is still what is read: the new key is owed until it is there.
                if (app.memberKeyId() == owed.member) throw SessionKeyFailure("The removed key wasn't replaced")
            } else if (owed.member !in earlierMembers(app).orEmpty()) {
                // It was lost before it could be replaced: this app's all the same.
                noteKeys(app, earlierMembers(app).orEmpty() + owed.member, unknown = !knowsEarlierMembers(app), current = keyNote(app).current)
            }
            noteOwnKey(app)
            if (owed.account != null && owed.home != null) {
                val target = LibraryAddress(owed.account, owed.home)
                val note = app.notes.read()
                // Stopped after it asked with the new key: that request stands.
                val stands = note?.account == owed.account && note.asked?.let { DeviceLibraryFlow.requestEnvelope(it.code) }
                    ?.let { runCatching { accountRequestInfo(it).member }.getOrNull() } == app.memberKeyId()
                if (!stands && (note == null || note.account == owed.account)) {
                    if (note != null) leaveLibrary(app, endsPushes = false)
                    ask(app, target, comparesCheck = note?.asked?.comparesCheck == true)
                }
            }
            owedFile(app).gone()
        }
    }

    private suspend fun restore(app: DeviceApp, configuration: SessionConfiguration, note: DeviceNote): ColophonSession {
        val session = ColophonSession(configuration)
        session.restore()
        if (app.notes.read()?.account != note.account || (session.libraryId != null && session.libraryId != note.account)) {
            session.shutdown(); throw SessionError.DestinationChanged()
        }
        if (session.phase is SessionPhase.Failed) { session.shutdown(); throw session.deviceFault ?: SessionError.NotReady() }
        return session
    }

    /**
     * What the LUFF apps installed here answer. A sibling that answers wrongly or not at all is never a reason to fail,
     * but it is not taken as "no library" either: [complete] is false and [silent] names it.
     */
    private class Answers(val siblings: List<DeviceSibling>, val notes: List<Pair<DeviceSibling, DeviceNote>>,
                          val silent: List<String>, val complete: Boolean) {
        fun libraries(): List<LibraryChoice> = notes.groupBy { it.second.account }.map { (_, named) ->
            LibraryChoice(agreedNote(named.map { it.second }), named.map { it.first.label })
        }
    }

    private suspend fun answers(app: DeviceApp): Answers {
        val siblings = try { app.siblings() } catch (e: CancellationException) { throw e } catch (_: Exception) {
            return Answers(listOf(), listOf(), listOf(), complete = false)
        }
        val notes = ArrayList<Pair<DeviceSibling, DeviceNote>>()
        val silent = ArrayList<String>()
        for (s in siblings) {
            try { s.note()?.let { notes.add(s to it) } } catch (e: CancellationException) { throw e } catch (_: Exception) { silent.add(s.label) }
        }
        return Answers(siblings, notes, silent, complete = silent.isEmpty())
    }

    /**
     * Asks the library at [address] to let this app in from another device: the note names that library, and the
     * signed request is returned for Let a Device In or `colophon approve` (one base64url line). [open] finds this app
     * admitted once it is; [leave] forgets the request. [comparesCheck]: a home's meeting place gave the address, not the
     * person ([JoinAsked.comparesCheck]).
     */
    suspend fun askToJoin(app: DeviceApp, address: LibraryAddress, comparesCheck: Boolean = false): ByteArray {
        settleRemoval(app)
        return ask(app, address, comparesCheck)
    }

    private suspend fun ask(app: DeviceApp, address: LibraryAddress, comparesCheck: Boolean): ByteArray {
        // An app that left this library, or was removed from it, still holds its records: they stay, and it asks beside them.
        noteOwnKey(app)
        val here = hasAuthority(app.medium)
        if (here && DeviceAuthority.localLibrary(app.medium, app.now()) != address.libraryId) throw SessionError.DestinationChanged()
        // A passkey sign-in that waits left its note: another device may still let this app in sooner.
        // The passkey read the library at the home that note names, so it is asked there and nowhere else.
        val left = app.notes.read()
        if (left != null && (left.account != address.libraryId || left.home?.let { LibraryAddress.samePlace(it, address.home) } != true || left.asked != null || waitingAdmission(app) == null))
            throw SessionError.DestinationChanged()
        val home = HomeConfiguration(address.home, "", transport = app.homeTransport)
        if (!home.isAllowed) throw SessionError.InsecureHome()
        val note = left ?: DeviceNote(address.libraryId, address.home, "", null)
        // One an earlier try left counts while a device can still allow it; one for another library, or past its end, doesn't.
        val stored = try { app.medium.read(OwnRequest.path(app.memberKeyId())) } catch (_: StorageException) { null }
            ?.takeIf { raw -> OwnRequest.account(raw) == note.account && (DeviceLibraryFlow.requestEnd(raw) ?: 0) > app.now() }
        val request = stored ?: newRequest(app, note)
        app.notes.write(note.copy(asked = JoinAsked(P256.base64url(request), app.now(), comparesCheck)))
        OwnRequest.keep(request, app.medium, app.memberKeyId())
        // After the note: records that are in use again always have one that says for what. [openOwn] finishes this.
        if (here) onRecords(app, note) { app.rejoin(it) }
        return request
    }

    /**
     * The change that lets this app into the library its records are of by the request stored here, as the next sign-in
     * takes it up, while that waits and as the history kept here says it. Without a stored request, as after Stop Asking,
     * one that lets in this app alone. Nothing is asked, and no more is written than a device key for that library where there is none.
     */
    internal suspend fun waitingAdmission(app: DeviceApp): WaitingChange? {
        val library = DeviceAuthority.localLibrary(app.medium, app.now()) ?: return null
        val me = app.memberKeyId()
        val request = try { app.medium.read(OwnRequest.path(me)) } catch (_: StorageException) { null }
        val engine = app.deviceSecrets.key(library).use { key ->
            ColophonEngine.open(source = MediumSource(app.medium), listing = app.medium.listing().map { ListedPath(it.path, it.version) },
                identity = AccountIdentity(AccountIdentityKind.MEMBER, me), account = library, deviceKey = key, nowMs = app.now())
        }
        try { return WaitingChange.list(engine.run { it.lawWaitingJson() }).filter { if (request == null) it.letsInOnly != null && it.admits.singleOrNull()?.id == me else it.ownRequest(me, request) != null }.minByOrNull { it.dueMs } }
        finally { engine.lock() }
    }

    private suspend fun onRecords(app: DeviceApp, note: DeviceNote, body: suspend (ColophonSession) -> Unit) {
        val session = ColophonSession(app.configuration(note, NoOwner))
        try { body(session) } finally { session.shutdown() }
    }

    private suspend fun newRequest(app: DeviceApp, note: DeviceNote): ByteArray {
        val configuration = app.configuration(note, NoOwner)
        return OwnRequest.make(configuration, configuration.keys, note.account, app.now())
    }

    /** The note while this app still waits on the request [code]; null once it was let in, asked anew or gave up. */
    private fun waitingOn(app: DeviceApp, code: String): DeviceNote? = app.notes.read()?.takeIf { it.asked?.code == code }

    /**
     * A new request takes the place of [code], in one write: until then the earlier one stays the one that counts. False,
     * and nothing changed: this app doesn't wait on [code] any more.
     */
    internal suspend fun askAgain(app: DeviceApp, code: String): Boolean {
        val note = waitingOn(app, code) ?: return false
        val request = newRequest(app, note)
        // It has another check, so an answer about the earlier one doesn't count for it.
        val asked = JoinAsked(P256.base64url(request), app.now(), comparesCheck = note.asked?.comparesCheck == true)
        if (!app.notes.replace(note, note.copy(asked = asked))) return false
        // The note has it: records that can't take it now take it when the app next looks.
        try { OwnRequest.keep(request, app.medium, app.memberKeyId()) } catch (_: StorageException) {}
        return true
    }

    /** The person said that both devices show the check of the request [code]. False, and nothing changed: this app doesn't wait on it any more. */
    internal fun checkMatches(app: DeviceApp, code: String): Boolean {
        val note = waitingOn(app, code) ?: return false
        return app.notes.replace(note, note.copy(asked = note.asked?.copy(compared = true)))
    }

    /** Gives up the request [code] and the library it asks for, in one write. False, and nothing changed: this app doesn't wait on [code] any more. */
    internal suspend fun stopAsking(app: DeviceApp, code: String): Boolean {
        val note = waitingOn(app, code) ?: return false
        // A request given up on is never the one a later ask shows. One that stays asked is stored again from the note.
        app.medium.forget(OwnRequest.path(app.memberKeyId()))
        // Records it kept from before it asked are again those of a library it left, before the note goes. Stopped in
        // between, [openOwn] takes them up again.
        val kept = hasAuthority(app.medium)
        if (kept) onRecords(app, note) { it.leave() }
        if (!app.notes.replace(note, null)) {
            // It was let in, or asked anew, just now: the records are in use again.
            if (kept) app.notes.read()?.takeIf { it.account == note.account }?.let { now -> onRecords(app, now) { app.rejoin(it) } }
            return false
        }
        forgetKey(app, note.account)
        return true
    }

    /**
     * What another app on the device learned about this library since this app's note was written (the passkey added,
     * a home appointed), taken into this app's note. The authority objects or the home still decide what holds.
     */
    private suspend fun caughtUp(app: DeviceApp, note: DeviceNote, siblings: List<DeviceSibling>): DeviceNote {
        if (note.home != null && note.passkey != null) return note
        var merged = note
        for (s in siblings) {
            val other = attempt { s.note() }?.takeIf { it.account == note.account } ?: continue
            if (merged.home == null && other.home != null) merged = merged.copy(home = other.home, homeLabel = other.homeLabel)
            if (merged.passkey == null && other.passkey != null) merged = merged.copy(passkey = other.passkey)
        }
        if (merged != note && !app.notes.replace(note, merged)) throw SessionError.DestinationChanged()
        return merged
    }

    /** The most complete of the notes that name one library. */
    private fun agreedNote(notes: List<DeviceNote>): DeviceNote =
        notes.firstOrNull { it.home != null && it.passkey != null } ?: notes.firstOrNull { it.home != null } ?: notes.first()

    /** The library this app made itself and has not left, from its session journal. */
    private fun madeHere(app: DeviceApp): String? =
        SessionJournal.read(SessionJournal.file(app.privateDirectory))?.takeIf { it.madeHere && !it.left }?.account

    internal fun hasAuthority(medium: RecordMedium) = medium.listing().any { it.path.startsWith("authority/") }

    /** A sibling that cannot be reached, or answers wrongly, is passed over: it is never a reason to fail. */
    private suspend fun <T> attempt(body: suspend () -> T): T? =
        try { body() } catch (e: CancellationException) { throw e } catch (_: Exception) { null }

    /** A session that holds no owner controller (joining, leaving). */
    private object NoOwner : AsyncKeyProvider {
        override suspend fun publicKeys(): KeyPublicPoints = throw SessionError.OwnerRequired()
        override suspend fun sign(body: ByteArray): ByteArray = throw SessionError.OwnerRequired()
        override suspend fun sharedSecret(peer: ByteArray): SecretBytes = throw SessionError.OwnerRequired()
    }
}

/** The authority objects one app hands another on the same device, for a library without a home. */
object DeviceAuthority {
    const val MAXIMUM_BYTES = 256 * 1024
    const val MAXIMUM_FILES = 4_096

    /**
     * Whether this copy of a library can be read and yet isn't one: its first entry is missing, or doesn't verify. Storage
     * that doesn't answer throws, and an entry of a later version is not damaged ([localLibrary] says so).
     */
    internal fun isDamaged(medium: RecordMedium, nowMs: Long): Boolean {
        if (!ColophonDevice.hasAuthority(medium)) return false
        if (!medium.holds(GENESIS)) return true
        val report = accountVerifyHistory(AuthorityObjects(listOf(ByteString(medium.read(GENESIS))), listOf(), listOf()), nowMs)
        // One that is no entry at all is passed over by the core, which then says nothing against it.
        return report.account == null && report.kind != com.luff.colophon.StatusKind.NEWER_FORMAT &&
            report.kind != com.luff.colophon.StatusKind.UNAVAILABLE && report.kind != com.luff.colophon.StatusKind.HELD
    }

    private const val GENESIS = "authority/00000001.json"

    /** Establish the library from its verified genesis before touching the journal or making a request. */
    internal fun localLibrary(medium: RecordMedium, nowMs: Long): String? {
        if (!ColophonDevice.hasAuthority(medium)) return null
        val report = accountVerifyHistory(AuthorityObjects(listOf(ByteString(medium.read(GENESIS))), listOf(), listOf()), nowMs)
        return report.account ?: throw if (report.kind == com.luff.colophon.StatusKind.NEWER_FORMAT)
            com.luff.colophon.AccountException.NewerFormat(report.code, report.detail ?: "")
            else com.luff.colophon.AccountException.Malformed(report.code, "This device could not verify the local library.")
    }

    /**
     * Whether the library's history in [medium] names the key [member] anywhere, as it does once that key was let in. Read
     * without checking the history: an answer for the note of this app's keys alone.
     */
    internal fun names(member: String, medium: RecordMedium): Boolean {
        // What a request or a waiting change says stands in an entry as base64.
        fun inside(value: Any?, depth: Int): Boolean = when (value) {
            is Map<*, *> -> member in value.keys || value.values.any { inside(it, depth) }
            is List<*> -> value.any { inside(it, depth) }
            is String -> value == member || depth < 6 && value.length > member.length && runCatching {
                inside(Json.parse(java.util.Base64.getDecoder().decode(value.replace('-', '+').replace('_', '/')).toString(Charsets.UTF_8)), depth + 1)
            }.getOrDefault(false)
            else -> false
        }
        return medium.listing().any { it.path.startsWith("authority/") &&
            runCatching { inside(Json.parse(medium.read(it.path).toString(Charsets.UTF_8)), 0) }.getOrDefault(false) }
    }

    fun contains(path: String) = path.startsWith("authority/") || path.startsWith("transitions/") || path.startsWith("vetoes/") ||
        path.startsWith("receipts/") || path.startsWith("heads/")

    /** What `medium` holds for `account`, bounded; empty when it holds none or another library's. */
    fun files(medium: RecordMedium, account: String, nowMs: Long): Map<String, ByteArray> {
        val entries = medium.listing().filter { contains(it.path) }
        if (entries.isEmpty() || entries.size > MAXIMUM_FILES) return mapOf()
        val files = entries.associate { it.path to medium.read(it.path) }
        if (files.values.sumOf { it.size.toLong() } > MAXIMUM_BYTES) return mapOf()
        return if (verify(files, nowMs) == account) files else mapOf()
    }

    /** The library the objects are a complete, verified history of; null when they are not one. */
    fun verify(files: Map<String, ByteArray>, nowMs: Long): String? {
        fun objects(prefix: String) = files.toSortedMap().filterKeys { it.startsWith(prefix) }.values.map { ByteString(it.copyOf()) }
        val entries = objects("authority/")
        if (entries.isEmpty()) return null
        val pending = objects("transitions/") + objects("vetoes/") + objects("receipts/")
        return try { accountVerifyHistory(AuthorityObjects(entries, pending, objects("heads/")), nowMs).account } catch (_: com.luff.colophon.AccountException) { null }
    }

    /** The objects as one byte string for a platform channel: per file a u16 path length, the path, a u32 length, the bytes. */
    fun pack(files: Map<String, ByteArray>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val data = java.io.DataOutputStream(out)
        for ((path, bytes) in files.toSortedMap()) {
            val p = path.toByteArray(Charsets.UTF_8)
            require(p.size <= 512) { "path too long" }
            data.writeShort(p.size); data.write(p); data.writeInt(bytes.size); data.write(bytes)
        }
        return out.toByteArray()
    }

    /** Reads [pack]; anything malformed or past the bounds is refused. */
    fun unpack(packed: ByteArray): Map<String, ByteArray> {
        if (packed.size > MAXIMUM_BYTES + MAXIMUM_FILES * 520) throw StorageException.LimitExceeded()
        val data = java.io.DataInputStream(packed.inputStream())
        val files = LinkedHashMap<String, ByteArray>()
        while (data.available() > 0) {
            if (files.size >= MAXIMUM_FILES) throw StorageException.LimitExceeded()
            val p = ByteArray(data.readUnsignedShort().also { require(it in 1..512) { "bad path length" } }).also { data.readFully(it) }
            val n = data.readInt()
            if (n < 0 || n > data.available()) throw IllegalArgumentException("bad object length")
            val path = p.toString(Charsets.UTF_8)
            require(contains(path) && path !in files) { "not an authority object" }
            files[path] = ByteArray(n).also { data.readFully(it) }
        }
        return files
    }

    /**
     * Stores the objects this medium lacks once they verify as `account`'s history; only authority objects are taken.
     * A path held with other bytes is [StorageException.Conflict] and nothing is written (`heads/` excepted: the engine
     * keeps the newest head it verified).
     */
    fun import(files: Map<String, ByteArray>, medium: RecordMedium, account: String, nowMs: Long) {
        if (files.size > MAXIMUM_FILES || files.values.sumOf { it.size.toLong() } > MAXIMUM_BYTES) throw StorageException.LimitExceeded()
        if (!files.keys.all(::contains) || verify(files, nowMs) != account) throw SessionError.DestinationChanged()
        val held = medium.listing().map { it.path }.toSet()
        val writes = ArrayList<MediumWrite>()
        for ((path, bytes) in files.toSortedMap()) {
            if (path in held) {
                if (!path.startsWith("heads/") && !medium.read(path).contentEquals(bytes)) throw StorageException.Conflict(path)
            } else writes.add(MediumWrite(path, bytes))
        }
        if (writes.isNotEmpty()) medium.write(writes)
    }
}

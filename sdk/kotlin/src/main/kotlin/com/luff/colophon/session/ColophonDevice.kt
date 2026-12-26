package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AuthorityObjects
import com.luff.colophon.ByteString
import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.accountCurrentWebauthnController
import com.luff.colophon.accountVerifyHistory
import java.io.File
import java.io.FileOutputStream
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.cancellation.CancellationException

/**
 * Which library this app is in: the library's ID, its home (none for a library without one) and the key ID of the
 * passkey that lets apps in. Not secret. Each app keeps its own; an app installed later takes another app's.
 */
data class DeviceNote(val account: String, val home: String?, val homeLabel: String, val passkey: String?) {
    init {
        require(account.length == 64 && account.all { it in '0'..'9' || it in 'a'..'f' }) { "a library ID is 64 hex" }
        require(passkey == null || (passkey.length == 32 && passkey.all { it in '0'..'9' || it in 'a'..'f' })) { "a key ID is 32 hex" }
    }

    fun encoded(): ByteArray = Json.write(mapOf("account" to account, "home" to home, "homeLabel" to homeLabel, "passkey" to passkey)).toByteArray()

    companion object {
        fun decode(bytes: ByteArray): DeviceNote {
            val o = Json.obj(bytes.toString(Charsets.UTF_8)) ?: throw IllegalArgumentException("not a device note")
            require(o.keys == setOf("account", "home", "homeLabel", "passkey")) { "not a device note" }
            return DeviceNote(o.string("account") ?: throw IllegalArgumentException("no library ID"), o.string("home"),
                o.string("homeLabel") ?: "", o.string("passkey"))
        }
    }
}

interface DeviceNoteStore {
    fun read(): DeviceNote?
    fun write(note: DeviceNote)
    fun clear()
}

/** The note in one app-private file, replaced atomically. */
class FileDeviceNote(private val file: File) : DeviceNoteStore {
    @Synchronized override fun read(): DeviceNote? = if (file.isFile) DeviceNote.decode(file.readBytes()) else null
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
    fun note(): DeviceNote? = notes.read()
    fun authority(account: String): Map<String, ByteArray> =
        // The records say which library they are. An app that moved on from it still tells the others what became of it.
        if (notes.read() != null) DeviceAuthority.files(medium, account, now()) else mapOf()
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
) {
    val memberLabel: String get() = "$appName on $deviceLabel"

    /** This app over another library's records on this device: the same key, its own files and note. */
    internal fun over(medium: RecordMedium, directory: File, notes: DeviceNoteStore) = DeviceApp(appName, deviceLabel, namespaces,
        libraryNamespaces, medium, directory, memberKeys, deviceSecrets, notes, siblings, homeTransport, now, scheduler, otherLibraryMedium)
        .also { it.first = own }

    private var first: DeviceApp? = null
    /** The app itself, also when this is that app [over] another library's records: they have one key. */
    internal val own: DeviceApp get() = first ?: this

    /** This app's member key's ID: what the library knows this app by. */
    internal suspend fun memberKeyId(): String = KeyCustody.keyId(memberKeys)

    /** Opens the records of a library this app left, to ask it again. */
    internal suspend fun rejoin(session: ColophonSession) = session.rejoin(memberKeys)

    /** Whether this app can go on with a new key once its library removed the one it has. */
    internal val canReplaceMemberKey: Boolean get() = memberKeys is ReplaceableKeyProvider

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
            additionalControllers = additional, deviceSecrets = deviceSecrets, now = now, scheduler = scheduler)
            .also { it.earlierMembers = ColophonDevice.earlierMembers(this) }
}

/** What [ColophonDevice.openOwn] found: this app's library open, or this app not let in yet. */
internal sealed class OwnOpening {
    class Opened(val session: ColophonSession) : OwnOpening()
    data object NotLetIn : OwnOpening()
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
        val local = DeviceAuthority.localLibrary(app.medium, app.now())
        val member = attempt { app.memberKeyId() }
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
        ), choices)
    }

    /**
     * Opens the library this app's note names. [owner] is the controller for owner steps: the passkey this app stored
     * when it was let in ([OwnerPasskey.registrationDescriptor]), or a provider that refuses when it has none.
     */
    internal suspend fun openOwn(app: DeviceApp, owner: AsyncKeyProvider): OwnOpening {
        settleRemoval(app)
        val known = app.notes.read() ?: throw SessionError.DestinationChanged()
        val siblings = answers(app).siblings
        val note = caughtUp(app, known, siblings)
        if (DeviceAuthority.localLibrary(app.medium, app.now()) == null) {
            val home = note.home ?: run {
                adoptAuthority(app, note, siblings)
                return OwnOpening.NotLetIn
            }
            // Let in from another device meanwhile: the home serves this app's own key the history.
            val join = ColophonJoin.recovery(app.configuration(note, owner), note.account, home)
            when (val history = join.fetchDeviceHistory()) {
                is JoinHistory.NotAdmitted -> return OwnOpening.NotLetIn
                is JoinHistory.Admitted -> join.store(history.files, history.request, join.memberId())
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
        // Let in again beside the records it kept: its home serves this app's new key the history.
        if (session.phase == SessionPhase.WaitingForApproval && note.home != null) { session.syncNow(); session.refresh() }
        if (session.phase == SessionPhase.WaitingForApproval) { session.shutdown(); return OwnOpening.NotLetIn }
        return OwnOpening.Opened(session)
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
     * provider to [open] at every launch.
     */
    suspend fun letIn(app: DeviceApp, passkey: PasskeyAuthenticator, owner: (OwnerPasskey) -> AsyncKeyProvider): ColophonSession {
        settleRemoval(app)
        val note = app.notes.read() ?: throw SessionError.DestinationChanged()
        if (DeviceAuthority.localLibrary(app.medium, app.now())?.let { it != note.account } == true)
            throw SessionError.DestinationChanged()
        val home = note.home
        val session = if (home != null) {
            ColophonJoin.recoverWithPasskey(app.configuration(note, NoOwner), note.account, home, passkey, note.passkey) { found ->
                ColophonSession(app.configuration(note, owner(found)))
            }
        } else {
            val id = note.passkey ?: throw SessionError.OwnerRequired()
            val entries = app.medium.listing().map { it.path }.filter { it.startsWith("authority/") || it.startsWith("receipts/") }
                .sorted().map { ByteString(app.medium.read(it)) }
            if (entries.isEmpty()) throw SessionError.NotReady()
            val found = accountCurrentWebauthnController(entries, id, app.now())?.let { OwnerPasskey.of(it) } ?: throw SessionError.OwnerRequired()
            val opened = restore(app, app.configuration(note, owner(found)), note)
            try {
                opened.approveOwnRequest()
                if (opened.phase != SessionPhase.Ready && opened.phase != SessionPhase.Refreshing) throw SessionError.NotReady()
            } catch (e: Exception) { opened.shutdown(); throw e }
            opened
        }
        val id = KeyCustody.keyId(session.worker.configuration.ownerController)
        if (app.notes.read()?.account != note.account) { session.shutdown(); throw SessionError.DestinationChanged() }
        if (note.passkey != id) app.notes.write(note.copy(passkey = id))
        return session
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
    suspend fun leave(app: DeviceApp) {
        // Leaving takes back the asking, never the new key that is owed.
        if (app === app.own) owed(app)?.let { if (it.home != null) AtomicFile.write(owedFile(app), it.copy(home = null).bytes()) }
        leaveLibrary(app)
    }

    private suspend fun leaveLibrary(app: DeviceApp) {
        val note = app.notes.read()
        val local = DeviceAuthority.localLibrary(app.medium, app.now())
        if (local != null && note != null) {
            if (local != note.account) throw SessionError.DestinationChanged()
            val session = ColophonSession(app.configuration(note, NoOwner))
            try { session.leave() } finally { session.shutdown() }
        }
        note?.let { app.deviceSecrets.remove(it.account) }
        app.notes.clear()
    }

    // A library removed this app's key

    internal const val PASSKEY_FILE = "library-passkey.json"
    internal const val WAITING_KEY_FILE = "library-key-waiting.json"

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

    /** The keys this app had before the one it has now, oldest first: what they wrote is this app's own. Null when the note can't be read. */
    private fun earlierKeysFile(app: DeviceApp) = File(app.own.privateDirectory, "library-earlier-keys.json")
    internal fun earlierMembers(app: DeviceApp): List<String>? {
        val file = earlierKeysFile(app).takeIf { it.isFile } ?: return listOf()
        return (runCatching { Json.obj(file.readText()) }.getOrNull()?.get("members") as? List<*>)?.filterIsInstance<String>()
    }

    /** What [app] waits for: the request, when it was made and the library. */
    internal fun askingFile(app: DeviceApp) = File(app.privateDirectory, "library-asking.json")
    internal suspend fun keepAsking(app: DeviceApp, request: ByteArray, target: LibraryAddress): Pair<String, Long> {
        val code = P256.base64url(request)
        val asked = app.now()
        AtomicFile.write(askingFile(app), Json.write(mapOf("code" to code, "asked" to asked, "account" to target.libraryId,
            "home" to target.home, "member" to app.memberKeyId())).toByteArray())
        return code to asked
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
                AtomicFile.write(earlierKeysFile(app),
                    Json.write(mapOf("members" to earlierMembers(app).orEmpty() - owed.member + owed.member)).toByteArray())
                if (app.notes.read()?.account == owed.account) leaveLibrary(app)
                for (kept in listOf(PASSKEY_FILE, WAITING_KEY_FILE)) File(app.privateDirectory, kept).gone()
                app.replaceMemberKey()
            }
            if (owed.account != null && owed.home != null) {
                val target = LibraryAddress(owed.account, owed.home)
                val note = app.notes.read()
                // Stopped after it asked with the new key: that request stands.
                val stands = note?.account == owed.account && runCatching { Json.obj(askingFile(app).readText()) }.getOrNull()
                    ?.string("member") == app.memberKeyId()
                if (!stands && (note == null || note.account == owed.account)) {
                    if (note != null) leaveLibrary(app)
                    keepAsking(app, ask(app, target), target)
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
        if (session.phase is SessionPhase.Failed) { session.shutdown(); throw SessionError.NotReady() }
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
     * admitted once it is; [leave] forgets the request.
     */
    suspend fun askToJoin(app: DeviceApp, address: LibraryAddress): ByteArray {
        settleRemoval(app)
        return ask(app, address)
    }

    private suspend fun ask(app: DeviceApp, address: LibraryAddress): ByteArray {
        // An app that left this library, or was removed from it, still holds its records: they stay, and it asks beside them.
        val here = hasAuthority(app.medium)
        if (app.notes.read() != null || here && DeviceAuthority.localLibrary(app.medium, app.now()) != address.libraryId)
            throw SessionError.DestinationChanged()
        val home = HomeConfiguration(address.home, "", transport = app.homeTransport)
        if (!home.isAllowed) throw SessionError.InsecureHome()
        val note = DeviceNote(address.libraryId, address.home, "", null)
        if (here) {
            val session = ColophonSession(app.configuration(note, NoOwner))
            try {
                app.rejoin(session)
                val request = session.exportRequest()
                app.notes.write(note)
                return request
            } finally { session.shutdown() }
        }
        val request = ColophonJoin.recovery(app.configuration(note, NoOwner), note.account, address.home).request()
        app.notes.write(note)
        return request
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
        if (merged != note) app.notes.write(merged)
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

    /** Establish the library from its verified genesis before touching the journal or making a request. */
    internal fun localLibrary(medium: RecordMedium, nowMs: Long): String? {
        if (!ColophonDevice.hasAuthority(medium)) return null
        val genesis = "authority/00000001.json"
        return verify(mapOf(genesis to medium.read(genesis)), nowMs)
            ?: throw StorageException.Unavailable("This device could not verify the local library.")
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

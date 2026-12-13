package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AuthorityObjects
import com.luff.colophon.ByteString
import com.luff.colophon.LibraryExpirySpec
import com.luff.colophon.accountCurrentWebauthnController
import com.luff.colophon.accountVerifyHistory
import java.io.File
import java.io.FileOutputStream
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
        if (notes.read()?.account == account) DeviceAuthority.files(medium, account, now()) else mapOf()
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
    /** This app's member key: on Android a non-exportable Android Keystore key (`AndroidSession.memberKeys`). */
    private val memberKeys: AsyncKeyProvider,
    val deviceSecrets: DeviceSecretStore,
    val notes: DeviceNoteStore,
    /** The other LUFF apps installed on the device, found afresh on each call. */
    val siblings: suspend () -> List<DeviceSibling> = { listOf() },
    val homeTransport: HomeTransport? = null,
    val now: () -> Long = { System.currentTimeMillis() },
) {
    val memberLabel: String get() = "$appName on $deviceLabel"

    internal fun configuration(note: DeviceNote?, owner: AsyncKeyProvider, home: HomeConfiguration? = note?.home?.let {
        HomeConfiguration(it, note.homeLabel, transport = homeTransport) }, recoveryKeys: AsyncKeyProvider? = null,
                               additional: List<AdditionalController> = listOf()) =
        SessionConfiguration(memberLabel = memberLabel, memberKind = AccountMemberKind.DEVICE, namespaces = namespaces,
            libraryNamespaces = libraryNamespaces, medium = medium, privateDirectory = privateDirectory, keys = memberKeys,
            ownerController = owner, recoveryKeys = recoveryKeys, homes = listOfNotNull(home), createWithoutHome = home == null,
            additionalControllers = additional, deviceSecrets = deviceSecrets, now = now)
}

sealed class DeviceOpening {
    class Opened(val session: ColophonSession) : DeviceOpening()
    /** The app has another library's records in its local storage. */
    class OtherLibrary(val sourceLibrary: String, val kept: DeviceNote) : DeviceOpening()
    /**
     * The device's library is known (from this app or another LUFF app on the device) but this app is not in it yet: ask
     * the passkey once ([ColophonDevice.letIn]), or let it in from another device.
     */
    class NeedsPasskey(val note: DeviceNote) : DeviceOpening()
    /** No LUFF app on this device is in a library, and every one installed answered: create or join. */
    object NoLibrary : DeviceOpening() { override fun toString() = "NoLibrary" }
    /** Other LUFF apps on this device name different libraries: the person chooses which one this app opens. */
    class DifferentLibraries(val choices: List<LibraryChoice>) : DeviceOpening()
    /**
     * A LUFF app installed here did not answer, so whether this device already has a library is not known. Nothing is
     * created: a second library on one device would split it. [apps] names them (empty when the list itself failed).
     */
    class AppsNotAnswering(val apps: List<String>) : DeviceOpening()
}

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
     * Opens this app's library, or finds the device's. [owner] is the controller for owner steps: the passkey this app
     * stored when it was let in ([OwnerPasskey.registrationDescriptor]), or a provider that refuses when it has none.
     */
    suspend fun open(app: DeviceApp, owner: AsyncKeyProvider): DeviceOpening {
        val saved = app.notes.read()
        val answers = answers(app)
        val siblings = answers.siblings
        val known = saved ?: run {
            val libraries = answers.libraries()
            when {
                libraries.size > 1 -> return DeviceOpening.DifferentLibraries(libraries)
                libraries.size == 1 -> agreedNote(answers.notes.map { it.second })
                !answers.complete -> return DeviceOpening.AppsNotAnswering(answers.silent)
                else -> return DeviceOpening.NoLibrary
            }
        }
        val local = DeviceAuthority.localLibrary(app.medium, app.now())
        if (local != null && local != known.account) return DeviceOpening.OtherLibrary(local, known)
        if (saved == null) app.notes.write(known)
        val note = caughtUp(app, known, siblings)
        if (local == null) {
            val home = note.home ?: run {
                val files = siblings.firstNotNullOfOrNull { s -> attempt { s.authority(note.account) }?.takeIf { it.isNotEmpty() } }
                    ?: return DeviceOpening.NeedsPasskey(note)
                DeviceAuthority.import(files, app.medium, note.account, app.now())
                return DeviceOpening.NeedsPasskey(note)
            }
            // Let in from another device meanwhile: the home serves this app's own key the history.
            val join = ColophonJoin.recovery(app.configuration(note, owner), note.account, home)
            when (val history = join.fetchDeviceHistory()) {
                is JoinHistory.NotAdmitted -> return DeviceOpening.NeedsPasskey(note)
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
        if (session.phase == SessionPhase.WaitingForApproval) { session.shutdown(); return DeviceOpening.NeedsPasskey(note) }
        return DeviceOpening.Opened(session)
    }

    /**
     * Lets this app into the device's library with its passkey: one system prompt (two the first time a homed library
     * is read without a known passkey). [owner] makes the session's owner controller from the passkey the history names
     * (on Android `PasskeyProvider.restore(passkey.registrationDescriptor(), …)`); store that descriptor and pass the same
     * provider to [open] at every launch.
     */
    suspend fun letIn(app: DeviceApp, passkey: PasskeyAuthenticator, owner: (OwnerPasskey) -> AsyncKeyProvider): ColophonSession {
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
                if (opened.phase != SessionPhase.Ready) throw SessionError.NotReady()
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
     * Refused when this app or another LUFF app on the device is already in a library.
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
        if (app.notes.read() != null || hasAuthority(app.medium)) throw SessionError.DestinationChanged()
        val answers = answers(app)
        if (answers.notes.isNotEmpty()) throw SessionError.DestinationChanged()
        if (!answers.complete && !evenIfAppsSilent) throw AppsNotAnsweringException(answers.silent)
        if (home != null && !home.isAllowed) throw SessionError.InsecureHome()
        val session = ColophonSession(app.configuration(null, owner, home, recoveryKeys, additionalControllers))
        try {
            session.create(expires)
            val account = session.libraryId
            if (session.phase != SessionPhase.Ready || account == null) throw SessionError.NotReady()
            if (app.notes.read() != null) throw SessionError.DestinationChanged()
            val passkey = if (owner.form == com.luff.colophon.SignForm.WEBAUTHN) KeyCustody.keyId(owner) else null
            val endpoint = if (expires == null) home?.endpoint else {
                session.homes.singleOrNull()?.endpoints?.singleOrNull() ?: throw SessionError.NoHome()
            }
            app.notes.write(DeviceNote(account, endpoint, home?.label ?: "", passkey))
            return session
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
        if (app.notes.read() != null || hasAuthority(app.medium)) throw SessionError.DestinationChanged()
        val home = HomeConfiguration(address.home, "", transport = app.homeTransport)
        if (!home.isAllowed) throw SessionError.InsecureHome()
        val note = DeviceNote(address.libraryId, address.home, "", null)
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

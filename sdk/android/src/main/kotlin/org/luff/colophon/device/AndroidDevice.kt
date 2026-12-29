package org.luff.colophon.device

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import com.luff.colophon.session.DeviceApp
import com.luff.colophon.session.DeviceLibraryFlow
import com.luff.colophon.session.LibraryFlowSettings
import com.luff.colophon.session.ReplaceableKeyProvider
import org.luff.colophon.KeystoreKeys
import org.luff.colophon.holds
import org.luff.colophon.keys.CredentialClient
import com.luff.colophon.session.DeviceAuthority
import com.luff.colophon.session.DeviceNote
import com.luff.colophon.session.DeviceSibling
import com.luff.colophon.session.DeviceSiblingAnswers
import com.luff.colophon.session.FileDeviceNote
import com.luff.colophon.session.HomeTransport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.luff.colophon.session.AndroidSession
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

/**
 * One LUFF app on this Android device, ready for `ColophonDevice` (Colophon 0.6). The app's member key is its own
 * non-exportable Android Keystore key; its records, session files and note are in app-private storage outside backups.
 * Other LUFF apps on the device are found through [DeviceLibraryProvider], which this library's manifest declares in
 * every app that links it, and are trusted only when signed with this app's own certificate.
 */
object AndroidDevice {
    /** The library folder every LUFF app uses for the device's library (`AndroidSession.medium`). */
    const val LIBRARY = "device"
    internal const val ACTION = "org.luff.colophon.DEVICE_LIBRARY"
    private const val KEY_ALIAS = "org.luff.colophon.device.member"
    private const val OWNER_ALIAS = "org.luff.colophon.device.owner"

    fun app(
        context: Context,
        appName: String,
        namespaces: List<String>,
        libraryNamespaces: List<String> = namespaces,
        deviceLabel: String = deviceName(context),
        homeTransport: HomeTransport? = null,
    ): DeviceApp {
        val app = context.applicationContext
        return DeviceApp(appName = appName, deviceLabel = deviceLabel, namespaces = namespaces, libraryNamespaces = libraryNamespaces,
            medium = AndroidSession.medium(app, LIBRARY), privateDirectory = AndroidSession.privateDirectory(app, LIBRARY),
            memberKeys = memberKeys(app), deviceSecrets = AndroidSession.deviceSecrets(app), notes = notes(app),
            siblings = { siblings(app) }, homeTransport = homeTransport, scheduler = AndroidLibrary.scheduler())
    }

    /**
     * This app's member key: made on first use in Android Keystore (StrongBox first, then the TEE), never exported. An app
     * that was removed from its library goes on with another one; the earlier stays in Keystore.
     */
    fun memberKeys(context: Context): MemberKeys = MemberKeys(context.applicationContext)

    /**
     * The member key with the highest number in Keystore; the first has none. Keystore alone says which that is. Its list can
     * come back short or empty while it is busy, with no error, so a pick is asked for by name before it counts, and this
     * process never goes back to a lower one than it used or made: every call throws instead.
     * [securityLevel] and [inSecureHardware] tell what keeps it, as in [KeystoreKeys]: not on the main thread.
     */
    class MemberKeys internal constructor(
        private val aliases: () -> Set<String>,
        /** Throws when Keystore can't say. */
        private val holds: (alias: String) -> Boolean,
        private val open: (prefix: String) -> KeystoreKeys,
        private val checkNew: () -> Unit,
        /** The highest number any of these used or made in this process. */
        private val floor: AtomicInteger,
    ) : ReplaceableKeyProvider {
        internal constructor(context: Context) : this(
            aliases = { store().aliases().toList().toSet() }, holds = { store().holds(it) },
            open = { AndroidSession.memberKeys(context, it) }, checkNew = { KeystoreKeys.check(context, "$KEY_ALIAS.check") }, floor = USED)

        private var opened: Pair<Int, KeystoreKeys>? = null
        val securityLevel: Int get() = current().securityLevel
        val inSecureHardware: Boolean get() = current().inSecureHardware

        private fun prefix(number: Int) = if (number == 0) KEY_ALIAS else "$KEY_ALIAS.$number"
        private fun numbers(aliases: Set<String>): List<Int> =
            aliases.mapNotNull { NUMBERED.matchEntire(it)?.groupValues?.get(1)?.toIntOrNull() }

        @Synchronized private fun current(): KeystoreKeys {
            val aliases = aliases()
            // A pair whose making was cut short is none, and so is one still marked as being made.
            val number = numbers(aliases).filter { n -> listOf("signing", "agreement").all { "${prefix(n)}.$it" in aliases } && "${prefix(n)}.making" !in aliases }.maxOrNull() ?: 0
            check(number >= floor.get()) { "Keystore's list of keys is short" }
            opened?.takeIf { it.first == number }?.let { return it.second }
            confirmNoneAfter(number, numbers(aliases).maxOrNull() ?: 0)
            return open(prefix(number)).also { use(number, it) }
        }
        @Synchronized private fun use(number: Int, keys: KeystoreKeys) {
            floor.accumulateAndGet(number, ::maxOf)
            if (number >= (opened?.first ?: 0)) opened = number to keys
        }
        /** Throws where a pair after [number] can be used. Numbers leave no gap, so the first that Keystore holds nothing of ends them. */
        private fun confirmNoneAfter(number: Int, listed: Int) {
            var next = number + 1
            while (true) {
                val signing = holds("${prefix(next)}.signing"); val agreement = holds("${prefix(next)}.agreement"); val making = holds("${prefix(next)}.making")
                check(!(signing && agreement && !making)) { "Keystore's list of keys is short" }
                if (next > listed && !signing && !agreement && !making) return
                next++
            }
        }
        override suspend fun publicKeys() = withContext(Dispatchers.IO) { current() }.publicKeys()
        override suspend fun sign(body: ByteArray) = withContext(Dispatchers.IO) { current() }.sign(body)
        override suspend fun sharedSecret(peer: ByteArray) = withContext(Dispatchers.IO) { current() }.sharedSecret(peer)
        override suspend fun replace() {
            // The first use makes the pair, and from then on it is the highest.
            withContext(Dispatchers.IO) {
                var next = (numbers(aliases()).maxOrNull() ?: 0) + 1
                while (holds("${prefix(next)}.signing") || holds("${prefix(next)}.agreement")) next++
                val keys = open(prefix(next))
                keys.publicKeys()
                use(next, keys)
            }
        }
        // Its name has no number, so it is never taken for a member key.
        override suspend fun checkReplace() = withContext(Dispatchers.IO) { checkNew() }

        private companion object {
            val USED = AtomicInteger(0)
            fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val NUMBERED = Regex(Regex.escape(KEY_ALIAS) + "\\.([0-9]+)\\.(?:signing|agreement)")
        }
    }

    /**
     * This app's owner key: the controller of a library this app makes, so the library is made without a prompt, as on
     * Apple. Android Keystore (StrongBox first, then the TEE), never exported, used without asking the person.
     * Off the main thread, `inSecureHardware` of either pair tells whether to warn (`LibraryFlowWords.keysInSoftware`).
     */
    fun ownerKeys(context: Context): KeystoreKeys = AndroidSession.memberKeys(context, OWNER_ALIAS)

    /** The shared library flow for this app: `start()` at launch, then show its state. */
    fun flow(context: Context, app: DeviceApp, settings: LibraryFlowSettings, credentials: CredentialClient): DeviceLibraryFlow =
        DeviceLibraryFlow(app, settings, AndroidLibraryPasskeys(context, settings.relyingParty, credentials), ownerKeys(context.applicationContext))

    /** The name the person gave the device, else its model ("Pixel 9"). */
    fun deviceName(context: Context): String =
        Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() } ?: Build.MODEL

    internal fun notes(context: Context) = FileDeviceNote(File(context.noBackupFilesDir, "colophon/$LIBRARY/note.json"))

    /** The other LUFF apps installed, each signed with every certificate this app is signed with. */
    suspend fun siblings(context: Context): List<DeviceSibling> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val mine = Signers.of(context)
        pm.queryIntentContentProviders(Intent(ACTION), 0).mapNotNull { it.providerInfo }
            .filter { it.packageName != context.packageName && Signers.sameAs(pm, it.packageName, mine) }
            .map { ProviderSibling(context, it.packageName, it.authority, it.applicationInfo?.loadLabel(pm)?.toString() ?: it.packageName) }
    }

    /** Another LUFF app's provider, called through the content resolver; the system starts that app if needed. */
    private class ProviderSibling(private val context: Context, override val name: String, authority: String,
                                  override val label: String) : DeviceSibling {
        private val uri = Uri.parse("content://$authority")
        private suspend fun call(method: String, arg: String?): Bundle? = withContext(Dispatchers.IO) {
            withTimeout(5_000) { context.contentResolver.call(uri, method, arg, null) }
        }
        override suspend fun note(): DeviceNote? = call(DeviceLibraryProvider.NOTE, null)?.getByteArray(DeviceLibraryProvider.VALUE)?.let(DeviceNote::decode)
        override suspend fun authority(account: String): Map<String, ByteArray> =
            call(DeviceLibraryProvider.AUTHORITY, account)?.getByteArray(DeviceLibraryProvider.VALUE)?.let(DeviceAuthority::unpack) ?: mapOf()
    }
}

/**
 * Answers other LUFF apps on this device: which library this app is in, and, for a library without a home, its
 * authority objects (which the caller verifies). It holds and hands over no key. Every call is refused unless the
 * calling app is signed with every certificate this app is signed with; the provider is exported for that reason
 * only. Declared by this library's manifest under `${applicationId}.colophon.device`.
 */
class DeviceLibraryProvider : ContentProvider() {
    override fun onCreate() = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        val context = context ?: return null
        val uid = Binder.getCallingUid()
        if (uid != android.os.Process.myUid() && !Signers.callerIsSameAs(context.packageManager, uid, Signers.of(context))) {
            throw SecurityException("not a LUFF app")
        }
        val answers = DeviceSiblingAnswers(AndroidDevice.notes(context), AndroidSession.medium(context, AndroidDevice.LIBRARY))
        val value: ByteArray? = when (method) {
            NOTE -> answers.note()?.encoded()
            AUTHORITY -> {
                val account = arg?.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } } ?: return null
                DeviceAuthority.pack(answers.authority(account))
            }
            else -> return null
        }
        return Bundle().apply { putByteArray(VALUE, value) }
    }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0

    internal companion object {
        const val NOTE = "note"
        const val AUTHORITY = "authority"
        const val VALUE = "value"
    }
}

/** This app's signing certificates (SHA-256), and whether another app holds every one of them. */
internal object Signers {
    fun of(context: Context): List<ByteArray> {
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
            ?: throw SecurityException("this app has no signing information")
        val signers = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory.takeLast(1).toTypedArray()
        check(signers.isNotEmpty()) { "this app has no signer" }
        return signers.map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()) }
    }

    fun sameAs(pm: PackageManager, packageName: String, mine: List<ByteArray>): Boolean =
        mine.all { pm.hasSigningCertificate(packageName, it, PackageManager.CERT_INPUT_SHA256) }

    fun callerIsSameAs(pm: PackageManager, uid: Int, mine: List<ByteArray>): Boolean =
        mine.all { pm.hasSigningCertificate(uid, it, PackageManager.CERT_INPUT_SHA256) }
}

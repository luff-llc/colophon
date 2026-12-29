package org.luff.colophon

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.luff.colophon.session.AsyncKeyProvider
import com.luff.colophon.session.KeyCustodyException
import com.luff.colophon.session.SecretBytes
import com.luff.colophon.PlatformKeys
import java.security.InvalidAlgorithmParameterException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.spec.ECGenParameterSpec

/**
 * Non-exportable P-256 signing and agreement keys in Android Keystore.
 * StrongBox is requested first. A [ProviderException] or [InvalidAlgorithmParameterException]
 * (including a StrongBox HAL that rejects [KeyProperties.PURPOSE_AGREE_KEY]) falls back to the TEE.
 * Construction does not touch Keystore. The first provider call, on the session thread, does.
 * A pair that Keystore would keep in software is not made, except in a debuggable app (an emulator has nothing else):
 * the first call throws [KeyCustodyException.NoSecureHardware] and nothing is left behind. A pair made earlier always
 * loads, whatever keeps it; [inSecureHardware] says so. Until a new pair is checked, a third entry marks it as being made:
 * a pair found with that mark is deleted and made anew.
 * An incomplete alias pair fails closed and is left in place. Hardware failure does not mint a
 * software key. Replacing a lost alias pair is refused by the session journal, not by generating
 * a second identity for an existing library.
 */
class KeystoreKeys private constructor(
    private val load: () -> Loaded,
) : AsyncKeyProvider {
    private class Loaded(val keys: PlatformKeys, val securityLevel: Int)
    private val loaded by lazy { load() }

    /** Whether StrongBox keeps the pair. Like every call here, it makes the pair when there is none, and touches Keystore: not on the main thread. */
    val usedStrongBox: Boolean get() = securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
    /** What keeps the pair, as `KeyProperties.SECURITY_LEVEL_…`: that of the weaker of its two keys. */
    val securityLevel: Int get() = loaded.securityLevel
    /** False for a pair kept in software, or where Keystore doesn't say: the app can warn (`LibraryFlowWords.keysInSoftware`). */
    val inSecureHardware: Boolean get() = isSecureHardware(securityLevel)

    override suspend fun publicKeys() = loaded.keys.publicKeys()
    override suspend fun sign(body: ByteArray) = loaded.keys.sign(body)
    override suspend fun sharedSecret(peer: ByteArray): SecretBytes = loaded.keys.sharedSecret(peer)

    companion object {
        /**
         * Opens a distinct alias pair. API 31+ is required for Keystore agreement keys.
         * With [presence] the host authenticates once within its configured validity window,
         * allowing both creation rounds to share the same presence check.
         */
        fun openOrCreate(context: Context, aliasPrefix: String, presence: KeystorePresence? = null): KeystoreKeys {
            val prefix = aliasPrefix.trim()
            require(prefix.isNotEmpty() && prefix.length < 80 && prefix.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) {
                "Invalid Keystore alias prefix"
            }
            val debuggable = isDebuggable(context)
            return KeystoreKeys {
                if (Build.VERSION.SDK_INT < 31) throw IllegalStateException("Keystore agreement keys require Android API 31+")
                materialize(prefix, presence, AndroidPairs, debuggable)
            }
        }

        /** The same over [pairs], for a test: no Keystore answers there. Synthetic, so Java code can't allow software keys through it. */
        @JvmSynthetic internal fun over(pairs: KeystorePairs, prefix: String, softwareAllowed: Boolean) =
            KeystoreKeys { materialize(prefix, null, pairs, softwareAllowed) }

        /**
         * Throws what opening a new pair here would, and keeps nothing: a pair is made as [prefix], which is no pair in use,
         * and deleted. One that an earlier check left behind goes first.
         */
        @JvmSynthetic internal fun check(context: Context, prefix: String) = check(AndroidPairs, prefix, isDebuggable(context))
        @JvmSynthetic @Synchronized
        internal fun check(pairs: KeystorePairs, prefix: String, softwareAllowed: Boolean) {
            val signingAlias = "$prefix.signing"
            val agreementAlias = "$prefix.agreement"
            val making = "$prefix.making"
            val gone = { for (alias in listOf(signingAlias, agreementAlias, making)) pairs.delete(alias) }
            gone()
            create(signingAlias, agreementAlias, making, null, pairs, softwareAllowed)
            gone()
        }

        /** One at a time in a process: another object of the same prefix must not take a pair being made for one left behind. */
        @Synchronized
        private fun materialize(prefix: String, presence: KeystorePresence?, pairs: KeystorePairs, softwareAllowed: Boolean): Loaded {
            return try {
                val signingAlias = "$prefix.signing"
                val agreementAlias = "$prefix.agreement"
                val making = "$prefix.making"
                if (pairs.contains(making)) for (alias in listOf(signingAlias, agreementAlias, making)) pairs.delete(alias)
                val hasSigning = pairs.contains(signingAlias)
                val hasAgreement = pairs.contains(agreementAlias)
                if (hasSigning != hasAgreement) {
                    throw IllegalStateException("Incomplete Keystore identity for $prefix")
                }
                if (hasSigning) {
                    pairs.checkPresence(signingAlias, presence)
                    pairs.checkPresence(agreementAlias, presence)
                } else create(signingAlias, agreementAlias, making, presence, pairs, softwareAllowed)
                Loaded(PlatformKeys(pairs.load(signingAlias), pairs.load(agreementAlias)),
                    weaker(pairs.securityLevel(signingAlias), pairs.securityLevel(agreementAlias)))
            } catch (error: KeyCustodyException.NoSecureHardware) { throw error
            } catch (error: Exception) {
                throw IllegalStateException(error.message ?: "Keystore operation failed")
            }
        }

        /** Only a new pair is refused for what keeps it: refusing one that is in use would lock the person out of their library. */
        private fun create(signingAlias: String, agreementAlias: String, making: String, presence: KeystorePresence?, pairs: KeystorePairs, softwareAllowed: Boolean) {
            val deletePartial = { pairs.delete(signingAlias); pairs.delete(agreementAlias) }
            // The mark is any entry of that name, in the same store as the pair: it goes last, and only then is the pair used.
            pairs.generate(making, KeyProperties.PURPOSE_SIGN, false, null)
            try {
                generateIdentity(signingAlias, agreementAlias,
                    generate = { alias, purpose, strong -> pairs.generate(alias, purpose, strong, presence) }, deletePartial = deletePartial)
                if (!softwareAllowed && !(isSecureHardware(pairs.securityLevel(signingAlias)) && isSecureHardware(pairs.securityLevel(agreementAlias))))
                    throw KeyCustodyException.NoSecureHardware()
            } catch (error: Exception) {
                deletePartial()
                pairs.delete(making)
                throw error
            }
            pairs.delete(making)
        }

        /**
         * Returns whether the identity is StrongBox-backed. Deletes aliases this attempt created
         * before falling back or rethrowing. An exception that is not a StrongBox/provider
         * capability failure is not retried on the TEE.
         */
        internal fun generateIdentity(
            signingAlias: String,
            agreementAlias: String,
            generate: (alias: String, purpose: Int, strongBox: Boolean) -> Unit,
            deletePartial: () -> Unit,
        ): Boolean {
            return try {
                generate(signingAlias, KeyProperties.PURPOSE_SIGN, true)
                generate(agreementAlias, KeyProperties.PURPOSE_AGREE_KEY, true)
                true
            } catch (error: Exception) {
                deletePartial()
                if (!isStrongBoxUnavailable(error)) throw error
                try {
                    generate(signingAlias, KeyProperties.PURPOSE_SIGN, false)
                    generate(agreementAlias, KeyProperties.PURPOSE_AGREE_KEY, false)
                    false
                } catch (fallback: Exception) {
                    deletePartial()
                    throw fallback
                }
            }
        }

        internal fun isStrongBoxUnavailable(error: Throwable): Boolean {
            var current: Throwable? = error
            while (current != null) {
                if (current is ProviderException || current is InvalidAlgorithmParameterException) return true
                if (current.javaClass.name.contains("StrongBoxUnavailable")) return true
                val message = current.message?.lowercase().orEmpty()
                if ("strongbox" in message && ("unavailable" in message || "not available" in message)) return true
                current = current.cause
            }
            return false
        }
    }
}

/** An app built for debugging may keep keys in software: an emulator has no secure hardware. */
internal fun isDebuggable(context: Context): Boolean = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

/** Whether `KeyProperties.SECURITY_LEVEL_…` [level] is secure hardware. A level Keystore can't tell isn't. */
internal fun isSecureHardware(level: Int): Boolean = level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
    level == KeyProperties.SECURITY_LEVEL_STRONGBOX || level == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE

private fun weaker(a: Int, b: Int): Int = if (isSecureHardware(a) == isSecureHardware(b)) minOf(a, b) else if (isSecureHardware(a)) b else a

/**
 * Whether Keystore holds the key [alias]; throws when it can't say. `containsAlias` alone answers false then too, and a
 * key taken for missing would be made anew over the one that is there. `getKey` is null only for a key that isn't there.
 */
internal fun KeyStore.holds(alias: String): Boolean = containsAlias(alias) || getKey(alias, null) != null

/** Throws unless [alias] is gone afterwards. */
internal fun KeyStore.deleteForSure(alias: String) {
    // Asked for also where nothing seems to be there: deleting a missing entry is no error, and one that can't be read goes too.
    deleteEntry(alias)
    check(!holds(alias)) { "Keystore still holds $alias" }
}

/** The key pairs Keystore holds for this app, by alias. */
internal interface KeystorePairs {
    /** Throws when Keystore can't say. */
    fun contains(alias: String): Boolean
    fun generate(alias: String, purpose: Int, strongBox: Boolean, presence: KeystorePresence?)
    fun load(alias: String): KeyPair
    fun checkPresence(alias: String, presence: KeystorePresence?)
    /** `KeyProperties.SECURITY_LEVEL_…`; unknown when it can't be read, which never keeps a key from loading. */
    fun securityLevel(alias: String): Int
    /** Throws unless [alias] is gone. */
    fun delete(alias: String)
}

private object AndroidPairs : KeystorePairs {
    private const val STORE = "AndroidKeyStore"
    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }
    private fun info(alias: String): KeyInfo {
        val key = store().getKey(alias, null) ?: throw IllegalStateException("Missing Keystore key $alias")
        return KeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java)
    }

    override fun contains(alias: String) = store().holds(alias)

    override fun generate(alias: String, purpose: Int, strongBox: Boolean, presence: KeystorePresence?) {
        val builder = KeyGenParameterSpec.Builder(alias, purpose)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setInvalidatedByBiometricEnrollment(false)
        if (purpose and KeyProperties.PURPOSE_SIGN != 0) {
            builder.setDigests(KeyProperties.DIGEST_SHA256)
        }
        if (presence != null) {
            builder.setUserAuthenticationRequired(true)
            builder.setUserAuthenticationParameters(presence.validitySeconds, presence.authenticationTypes)
        }
        if (strongBox) builder.setIsStrongBoxBacked(true)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
            initialize(builder.build())
            generateKeyPair()
        }
    }

    override fun load(alias: String): KeyPair {
        val store = store()
        val private = store.getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("Missing Keystore private key $alias")
        val public = store.getCertificate(alias)?.publicKey
            ?: throw IllegalStateException("Missing Keystore certificate $alias")
        return KeyPair(public, private)
    }

    override fun checkPresence(alias: String, presence: KeystorePresence?) {
        val info = info(alias)
        if (info.isUserAuthenticationRequired != (presence != null) ||
            (presence != null && (info.userAuthenticationValidityDurationSeconds != presence.validitySeconds ||
                info.userAuthenticationType != presence.authenticationTypes))) {
            throw IllegalStateException("Existing Keystore presence policy differs for $alias; use a separate alias pair")
        }
    }

    override fun securityLevel(alias: String): Int = try { info(alias).securityLevel } catch (_: Exception) { KeyProperties.SECURITY_LEVEL_UNKNOWN }

    override fun delete(alias: String) = store().deleteForSure(alias)
}

/**
 * Host-selected authentication window for both controller keys; authenticate before using them.
 * @property validitySeconds Positive authentication validity window, shared by the signing rounds.
 * @property authenticationTypes Allowed Android strong-biometric and/or device-credential flags.
 */
data class KeystorePresence(
    val validitySeconds: Int,
    val authenticationTypes: Int = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
) {
    init {
        require(validitySeconds > 0) { "Presence window must be positive" }
        require(authenticationTypes != 0 && authenticationTypes and
            (KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL).inv() == 0) { "Unsupported authentication types" }
    }
}

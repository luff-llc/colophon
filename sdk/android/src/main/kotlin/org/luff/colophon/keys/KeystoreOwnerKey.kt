package org.luff.colophon.keys

import android.security.keystore.KeyProperties
import com.luff.colophon.session.AsyncKeyProvider
import com.luff.colophon.session.KeyCustodyException
import com.luff.colophon.session.KeyPublicPoints
import com.luff.colophon.session.SecretBytes
import org.luff.colophon.isSecureHardware
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement

/** Positive validity window: the host authenticates once before an action's signing rounds. */
data class OwnerPresence(val validitySeconds: Int = 30,
                         val authenticationTypes: Int = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL) {
    init {
        require(validitySeconds > 0) { "Authentication validity must be positive" }
        require(authenticationTypes != 0 && authenticationTypes and
            (KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL).inv() == 0)
    }
}
/** Separate Android Keystore purposes; agreement requires API 31+. */
enum class OwnerKeyUsage { SIGN, AGREE }
/** Loaded opaque JCA handles and their actual persisted authentication/hardware policy. */
data class StoredOwnerKey(val pair: KeyPair, val presence: OwnerPresence, val strongBox: Boolean,
                          /** `KeyProperties.SECURITY_LEVEL_…`. A store that doesn't say has its new keys refused, unless StrongBox made them. */
                          val securityLevel: Int = if (strongBox) KeyProperties.SECURITY_LEVEL_STRONGBOX else KeyProperties.SECURITY_LEVEL_UNKNOWN)
/** Capability failure permitting retry in the platform TEE, never software. */
class StrongBoxUnavailableException(cause: Throwable? = null) : Exception("StrongBox unavailable", cause)

/** Injectable Keystore boundary. load must fail for a present but inaccessible alias. */
interface OwnerKeyStore {
    /** Android API level, checked before loading or generating keys. */
    val apiLevel: Int
    /** Whether a new key may be kept in software: only in a debuggable app. */
    val allowsSoftwareKeys: Boolean get() = false
    /** Null means absent, never an inaccessible or invalidated key. */
    fun load(alias: String): StoredOwnerKey?
    /** Generate a non-exportable P-256 key with this purpose and authentication policy. */
    fun generate(alias: String, usage: OwnerKeyUsage, strongBox: Boolean, presence: OwnerPresence): StoredOwnerKey
    /** Delete an alias of a creation attempt. Throws unless it is gone afterwards. */
    fun delete(alias: String)
}

/**
 * Raw owner controller, separate from the content member. Both independent P-256 private keys
 * stay in Android Keystore. Authenticate through BiometricPrompt/device credentials before an
 * action; the positive validity window covers its signing and ECDH rounds.
 */
class KeystoreOwnerKey private constructor(private val signing: StoredOwnerKey, private val agreement: StoredOwnerKey) : AsyncKeyProvider {
    /** True when both keys reside in StrongBox; otherwise custody is Android Keystore/TEE. */
    val usedStrongBox: Boolean get() = signing.strongBox && agreement.strongBox
    /** False for keys made earlier that are kept in software, or where the store doesn't say: the app can warn. */
    val inSecureHardware: Boolean get() = isSecureHardware(signing.securityLevel) && isSecureHardware(agreement.securityLevel)
    /** Persisted authentication validity shared by both keys. */
    val presence: OwnerPresence get() = signing.presence
    private fun signingPublicKey(): ByteArray = point(signing.pair.public as ECPublicKey)
    private fun agreementPublicKey(): ByteArray = point(agreement.pair.public as ECPublicKey)
    override suspend fun publicKeys() = KeyPublicPoints(signingPublicKey(), agreementPublicKey())
    override suspend fun sign(body: ByteArray): ByteArray = keyCall {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(signing.pair.private)
        signer.update(body)
        rawSignature(signer.sign())
    }
    override suspend fun sharedSecret(peer: ByteArray): SecretBytes = keyCall {
        require(peer.size == 65 && peer[0] == 4.toByte()) { "Expected P-256 point" }
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val public = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
            ECPoint(BigInteger(1, peer.copyOfRange(1, 33)), BigInteger(1, peer.copyOfRange(33, 65))), params))
        val private = agreement.pair.private
        val ka = if (private.javaClass.name.contains("AndroidKeyStore")) KeyAgreement.getInstance("ECDH", "AndroidKeyStore")
            else KeyAgreement.getInstance("ECDH")
        ka.init(private)
        ka.doPhase(public, true)
        val secret = ka.generateSecret()
        val point = when {
            secret.size == 32 -> secret
            secret.size in 1..31 -> ByteArray(32 - secret.size) + secret
            secret.size == 33 && secret[0] == 0.toByte() -> secret.copyOfRange(1, 33)
            else -> keyFailure(KeyOutcome.HARDWARE_UNAVAILABLE, "Invalid P-256 ECDH output")
        }
        if (point !== secret) secret.fill(0)
        SecretBytes.adopt(point)
    }

    companion object {
        /**
         * Open a dedicated owner alias pair. Existing partial/lost keys are never replaced. A new pair that would be kept in
         * software is refused ([KeyCustodyException.NoSecureHardware]) unless [store] allows it; one made earlier always loads. Until
         * a new pair is checked, a third entry of [store] marks it: a pair found with that mark is deleted and made anew.
         */
        @Synchronized
        fun openOrCreate(aliasPrefix: String, presence: OwnerPresence = OwnerPresence(), store: OwnerKeyStore = AndroidOwnerKeyStore()): KeystoreOwnerKey = keyCall {
            require(aliasPrefix.isNotEmpty() && aliasPrefix.length < 80 && aliasPrefix.all { it.isLetterOrDigit() || it in "._-" }) { "Invalid owner alias prefix" }
            if (store.apiLevel < 31) keyFailure(KeyOutcome.UNSUPPORTED_HERE, "Keystore agreement requires API 31+")
            val signingAlias = "$aliasPrefix.owner.signing"
            val agreementAlias = "$aliasPrefix.owner.agreement"
            val making = "$aliasPrefix.owner.making"
            if (store.load(making) != null) for (alias in listOf(signingAlias, agreementAlias, making)) store.delete(alias)
            val signing = store.load(signingAlias)
            val agreement = store.load(agreementAlias)
            if ((signing == null) != (agreement == null)) keyFailure(KeyOutcome.CREDENTIAL_MISSING, "Incomplete owner alias pair")
            val keys = if (signing != null && agreement != null) signing to agreement else {
                fun generate(strong: Boolean): Pair<StoredOwnerKey, StoredOwnerKey> {
                    try {
                        val made = store.generate(signingAlias, OwnerKeyUsage.SIGN, strong, presence) to
                            store.generate(agreementAlias, OwnerKeyUsage.AGREE, strong, presence)
                        if (!store.allowsSoftwareKeys && !(isSecureHardware(made.first.securityLevel) && isSecureHardware(made.second.securityLevel)))
                            throw KeyCustodyException.NoSecureHardware()
                        return made
                    } catch (error: Exception) {
                        // Cleanup failures stop the fallback, preserving evidence of an incomplete pair.
                        store.delete(signingAlias)
                        store.delete(agreementAlias)
                        throw error
                    }
                }
                store.generate(making, OwnerKeyUsage.SIGN, false, presence)
                val made = try {
                    try { generate(true) } catch (_: StrongBoxUnavailableException) { generate(false) }
                } catch (error: Exception) {
                    // The mark goes last: it stays when something of the pair does.
                    for (alias in listOf(signingAlias, agreementAlias, making)) store.delete(alias)
                    throw error
                }
                store.delete(making)
                made
            }
            if (keys.first.presence != presence || keys.second.presence != presence) keyFailure(KeyOutcome.PRESENCE_FAILED, "Existing owner authentication policy differs")
            val result = KeystoreOwnerKey(keys.first, keys.second)
            if (result.signingPublicKey().contentEquals(result.agreementPublicKey())) keyFailure(KeyOutcome.HARDWARE_UNAVAILABLE, "Owner signing and agreement keys must differ")
            result
        }
    }
}
private fun coordinate(value: BigInteger): ByteArray {
    val bytes = value.toByteArray()
    require(bytes.size <= 33)
    return ByteArray(32).also { bytes.copyInto(it, maxOf(0, 32 - bytes.size), maxOf(0, bytes.size - 32)) }
}
private fun point(public: ECPublicKey): ByteArray = byteArrayOf(4) + coordinate(public.w.affineX) + coordinate(public.w.affineY)
private fun rawSignature(der: ByteArray): ByteArray {
    require(der.size in 8..72 && der[0] == 0x30.toByte() && der[1].toInt() == der.size - 2)
    var offset = 2
    fun scalar(): ByteArray {
        require(offset + 2 <= der.size && der[offset++] == 2.toByte())
        val length = der[offset++].toInt()
        require(length in 1..33 && offset + length <= der.size)
        val value = BigInteger(1, der.copyOfRange(offset, offset + length))
        offset += length
        require(value.signum() > 0 && value.bitLength() <= 256)
        return coordinate(value)
    }
    val raw = scalar() + scalar()
    require(offset == der.size)
    return raw
}

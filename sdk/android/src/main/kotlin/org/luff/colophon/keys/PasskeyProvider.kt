package org.luff.colophon.keys

import com.luff.colophon.KeyJson
import com.luff.colophon.session.KeyAssertion
import com.luff.colophon.session.SecretBytes
import com.luff.colophon.keyObject
import com.luff.colophon.keyQuote
import java.security.MessageDigest
import java.util.Base64

/** Suspends for platform UI. Implementations return Credential Manager's original JSON. */
interface CredentialClient {
    /** Perform CreatePublicKeyCredentialRequest. */
    suspend fun create(requestJson: String): String
    /** Perform GetPublicKeyCredentialOption, preserving extension outputs. */
    suspend fun get(requestJson: String): String
}

/**
 * Async passkey assertions through Credential Manager.
 */
class PasskeyProvider private constructor(descriptor: ByteArray, private val credentials: CredentialClient) {
    private val key = descriptor.copyOf()
    private val fields = keyObject(key)
    private val rp = required(fields, "rp")
    private val credential = Base64.getDecoder().decode(required(fields, "credential"))
    /** Descriptor parsed by the core; add this app's origin to the controller before publication. */
    fun descriptor(): ByteArray = key.copyOf()
    /** Public signing point, for selecting native signing steps. */
    fun signingPublicKey(): ByteArray = Base64.getDecoder().decode(required(fields, "signing"))

    /** Exact core challenge; every get allows only this one credential and requires UV. */
    suspend fun assert(challenge: String, prfSalt: ByteArray? = null): KeyAssertion {
        require(prfSalt == null || prfSalt.size == 32) { "PRF salt must be 32 bytes" }
        val extension = prfSalt?.let { ",\"extensions\":{\"prf\":{\"eval\":{\"first\":\"${url(it)}\"}}}" }.orEmpty()
        val request = """{"challenge":${keyQuote(challenge)},"rpId":${keyQuote(rp)},"allowCredentials":[{"type":"public-key","id":"${url(credential)}"}],"userVerification":"required"$extension}"""
        val result = keyObject(keyCall { credentials.get(request) }.toByteArray())
        if (!decode(required(result, "rawId")).contentEquals(credential)) keyFailure(KeyOutcome.CREDENTIAL_MISSING, "Unexpected credential")
        val response = obj(result, "response")
        val output = if (prfSalt == null) null else {
            val first = optionalObj(optionalObj(optionalObj(result, "clientExtensionResults"), "prf"), "results")?.string("first")
                ?: keyFailure(KeyOutcome.UNSUPPORTED_HERE, "WebAuthn PRF missing results.first")
            decode(first).also { if (it.size != 32) keyFailure(KeyOutcome.UNSUPPORTED_HERE, "WebAuthn PRF result must be 32 bytes") }
        }
        return KeyAssertion(decode(required(response, "signature")), decode(required(response, "authenticatorData")),
            decode(required(response, "clientDataJSON")), output?.let { SecretBytes.adopt(it) })
    }

    companion object {
        /**
         * Registers an ES256 discoverable credential for [rp] (`residentKey: "required"`, user verification required,
         * the PRF extension asked for) and returns it from the descriptor the core parses out of the attestation object
         * (`parseRegistration`: the RP ID hash checked, no attestation trust). [userID] is the library ID's UTF-8 bytes
         * ([userID] below), so a passkey names the library it opens, as on Apple. No registration-time PRF output is kept.
         */
        suspend fun register(rp: String, rpName: String, userID: ByteArray, name: String, credentials: CredentialClient,
                             challenge: ByteArray = ByteArray(32).also(java.security.SecureRandom()::nextBytes),
                             /** A hardware security key (USB or NFC) rather than a passkey kept by a password manager. */
                             securityKey: Boolean = false): PasskeyProvider {
            val attachment = if (securityKey) ""","authenticatorAttachment":"cross-platform"""" else ""
            val request = """{"rp":{"id":${keyQuote(rp)},"name":${keyQuote(rpName)}},"user":{"id":"${url(userID)}","name":${keyQuote(name)},"displayName":${keyQuote(name)}},"challenge":"${url(challenge)}","pubKeyCredParams":[{"type":"public-key","alg":-7}],"attestation":"none","authenticatorSelection":{"userVerification":"required","residentKey":"required","requireResidentKey":true$attachment},"extensions":{"prf":{}}}"""
            val result = keyObject(keyCall { credentials.create(request) }.toByteArray())
            val attestation = decode(required(obj(result, "response"), "attestationObject"))
            val descriptor = try { com.luff.colophon.parseRegistration(attestation, rp).toByteArray() } catch (e: com.luff.colophon.AccountException) {
                keyFailure(KeyOutcome.CREDENTIAL_MISSING, "The registration is not a passkey for $rp")
            }
            if (!decode(required(result, "rawId")).contentEquals(Base64.getDecoder().decode(required(keyObject(descriptor), "credential")))) {
                keyFailure(KeyOutcome.CREDENTIAL_MISSING, "Registration credential does not match attestation")
            }
            return PasskeyProvider(descriptor, credentials)
        }

        /** A library passkey's user handle: the library ID's UTF-8 bytes (Apple: `PasskeyProvider.userID(account:)`). */
        fun userID(account: String): ByteArray {
            require(account.length == 64 && account.all { it in '0'..'9' || it in 'a'..'f' }) { "a library ID is 64 hex" }
            return account.toByteArray(Charsets.UTF_8)
        }

        /** Restore the core-validated descriptor persisted by the host, without registering again. */
        fun restore(descriptor: ByteArray, credentials: CredentialClient): PasskeyProvider {
            require(required(keyObject(descriptor), "form") == "webauthn") { "Expected WebAuthn descriptor" }
            return PasskeyProvider(descriptor, credentials)
        }
    }
}

/**
 * The passkeys of [rp] through Credential Manager, for a device that does not know their public keys yet (Colophon
 * 0.5.7): a joining or recovering device reads the history with one ([com.luff.colophon.session.ColophonJoin.readHistoryWithPasskey]).
 * Every get requires user verification; with no credential it is discoverable (any passkey of [rp] the provider lists),
 * otherwise it allows only that credential. Once the history names the passkey, restore it with
 * [PasskeyProvider.restore] from [com.luff.colophon.session.OwnerPasskey.registrationDescriptor].
 */
class CredentialManagerPasskeys(override val rp: String, credentials: CredentialClient) : com.luff.colophon.session.PasskeyAuthenticator {
    private val client = credentials
    override suspend fun get(challenge: String, credential: ByteArray?) = getAmong(challenge, listOfNotNull(credential))

    /** Any passkey of [rp] when [credentials] is empty. */
    override suspend fun getAmong(challenge: String, credentials: List<ByteArray>): com.luff.colophon.session.PasskeyGet {
        val allow = if (credentials.isEmpty()) "" else
            credentials.joinToString(",", ",\"allowCredentials\":[", "]") { "{\"type\":\"public-key\",\"id\":\"${url(it)}\"}" }
        val request = """{"challenge":${keyQuote(challenge)},"rpId":${keyQuote(rp)}$allow,"userVerification":"required"}"""
        val result = keyObject(keyCall { client.get(request) }.toByteArray())
        val raw = decode(required(result, "rawId"))
        if (credentials.isNotEmpty() && credentials.none(raw::contentEquals)) keyFailure(KeyOutcome.CREDENTIAL_MISSING, "Unexpected credential")
        val response = obj(result, "response")
        return com.luff.colophon.session.PasskeyGet(raw, decode(required(response, "signature")),
            decode(required(response, "authenticatorData")), decode(required(response, "clientDataJSON")), response.string("userHandle")?.let(::decode))
    }
}

/** SHA-256 of the DER APK signing certificate, encoded as the exact Android WebAuthn origin. */
fun apkKeyHashOrigin(signingCertificate: ByteArray): String =
    "android:apk-key-hash:" + url(MessageDigest.getInstance("SHA-256").digest(signingCertificate))

internal fun url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
private fun required(value: KeyJson.Obj, name: String): String = value.string(name)
    ?: throw IllegalArgumentException("Missing $name")
private fun obj(value: KeyJson.Obj, name: String): KeyJson.Obj = optionalObj(value, name)
    ?: throw IllegalArgumentException("Missing $name")
private fun optionalObj(value: KeyJson.Obj?, name: String): KeyJson.Obj? = value?.fields?.get(name) as? KeyJson.Obj

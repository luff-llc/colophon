package com.luff.colophon.session

import com.luff.colophon.KeyDescriptorView
import com.luff.colophon.SignForm
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.util.concurrent.atomic.AtomicInteger

/**
 * A software WebAuthn authenticator for tests: the assertions a platform passkey makes (authenticator data with UP and
 * UV, client data over the core's challenge, a DER signature) and a deterministic PRF. A test double, not a key store.
 */
class TestPasskey(val rp: String = "id.example.com", val credential: ByteArray = byteArrayOf(1, 2, 3)) : AsyncKeyProvider {
    private val key = P256.generate()
    private val signing = P256.point(key.public as ECPublicKey)
    private val assertions = AtomicInteger()
    val assertCount: Int get() = assertions.get()
    private val changes = AtomicInteger()
    /** How often it signed as a key of the library, for a change to it. The reads of [authenticator] don't count. */
    val changeCount: Int get() = changes.get()
    /** What the platform kept with it when it was made: a library's passkey carries the library's ID. */
    @Volatile var userHandle: ByteArray? = null
    override val form: SignForm get() = SignForm.WEBAUTHN
    override val supportsPrf: Boolean get() = true
    override suspend fun publicKeys() = KeyPublicPoints(signing.copyOf(), ByteArray(0))
    override suspend fun sign(body: ByteArray): ByteArray = throw KeyCustodyException.Unsupported()
    override suspend fun sharedSecret(peer: ByteArray): SecretBytes = throw KeyCustodyException.Unsupported()
    override suspend fun keyDescriptor() = KeyDescriptorView(SignForm.WEBAUTHN, signing.copyOf(), null, rp, credential.copyOf(), listOf(), listOf())
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    private fun prfOutput(salt: ByteArray) = SecretBytes.adopt(sha("test-prf".toByteArray() + salt))
    override suspend fun assert(challenge: String, prfSalt: ByteArray?): KeyAssertion {
        changes.incrementAndGet()
        return assertFrom("https://$rp", challenge, prfSalt)
    }
    private fun assertFrom(origin: String, challenge: String, prfSalt: ByteArray?): KeyAssertion {
        assertions.incrementAndGet()
        val clientData = "{\"challenge\":\"$challenge\",\"origin\":\"$origin\",\"type\":\"webauthn.get\"}".toByteArray()
        val authData = sha(rp.toByteArray()) + byteArrayOf(0x05, 0, 0, 0, 0)
        val der = java.security.Signature.getInstance("SHA256withECDSA").run { initSign(key.private); update(authData + sha(clientData)); sign() }
        return KeyAssertion(der, authData, clientData, prfSalt?.let { prfOutput(it) })
    }
    override suspend fun prf(salt: ByteArray): SecretBytes? = prfOutput(salt)

    /**
     * This passkey as a device that does not know its public key sees it (a discoverable get): every get answers with
     * this credential, made from [origin], for relying party [rp] as the authenticator claims it ([claimedRp]).
     */
    fun authenticator(origin: String = "https://$rp", claimedRp: String = rp): PasskeyAuthenticator = object : PasskeyAuthenticator {
        override val rp: String get() = claimedRp
        override suspend fun get(challenge: String, credential: ByteArray?): PasskeyGet {
            if (credential != null && !credential.contentEquals(this@TestPasskey.credential)) throw KeyCustodyException.Unsupported()
            val a = assertFrom(origin, challenge, null)
            return PasskeyGet(this@TestPasskey.credential.copyOf(), a.signature, a.authenticatorData, a.clientData, userHandle)
        }
    }
}

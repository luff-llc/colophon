package org.luff.colophon.keys

import android.security.keystore.KeyProperties
import com.luff.colophon.KeyJson
import com.luff.colophon.PlatformKeys
import com.luff.colophon.keyObject
import com.luff.colophon.session.KeyCustodyException
import java.security.KeyPairGenerator
import java.security.ProviderException
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.Assert.*

private fun assertContentEquals(expected: ByteArray?, actual: ByteArray?) = assertArrayEquals(expected, actual)
private inline fun <reified T : Throwable> assertFailsWith(block: () -> Unit): T {
    try { block() } catch (error: Throwable) {
        if (error is T) return error
        throw AssertionError("Expected ${T::class.java.name}, got ${error.javaClass.name}", error)
    }
    throw AssertionError("Expected ${T::class.java.name}")
}

class KeyProvidersTest {
    private fun repeated(value: Int) = ByteArray(32) { value.toByte() }
    private fun b64(value: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(value)
    private fun provider(credentials: Credentials) = PasskeyProvider.restore(
        """{"form":"webauthn","rp":"id.luff.works","credential":"AQ==","signing":"BA=="}""".toByteArray(), credentials)

    private inner class Credentials : CredentialClient {
        val requests = mutableListOf<KeyJson.Obj>()
        var missingPRF = false
        var outputSize = 32
        var rawID = "AQ"
        var error: Exception? = null
        var rp = "id.luff.works"
        override suspend fun create(requestJson: String): String = error("Unused")
        override suspend fun get(requestJson: String): String {
            error?.let { throw it }
            val request = keyObject(requestJson.toByteArray())
            requests.add(request)
            assertEquals(rp, request.string("rpId"))
            assertEquals("required", request.string("userVerification"))
            val allowed = request.array("allowCredentials")
            assertEquals(1, allowed.size)
            assertEquals("AQ", (allowed.single() as KeyJson.Obj).string("id"))
            val ext = if (missingPRF) "" else """, "clientExtensionResults":{"prf":{"results":{"first":"${b64(ByteArray(outputSize) { 71 })}"}}}"""
            return """{"rawId":"$rawID","response":{"signature":"${b64(byteArrayOf(2))}","authenticatorData":"${b64(byteArrayOf(3))}","clientDataJSON":"${b64(byteArrayOf(4))}"}$ext}"""
        }
    }
    @Test fun assertionPreservesSignedBytesAndUsesTheExactSalt() = runBlocking {
        val credentials = Credentials()
        val provider = provider(credentials)
        val salt = repeated(31)
        val result = provider.assert("AQ", salt)
        assertContentEquals(byteArrayOf(2), result.signature)
        assertContentEquals(byteArrayOf(3), result.authenticatorData)
        assertContentEquals(byteArrayOf(4), result.clientData)
        checkNotNull(result.prf).use { assertEquals(32, it.size) }
        val request = credentials.requests.single()
        assertEquals("AQ", request.string("challenge"))
        val extensions = request.fields.getValue("extensions") as KeyJson.Obj
        val prf = extensions.fields.getValue("prf") as KeyJson.Obj
        assertEquals(b64(salt), (prf.fields.getValue("eval") as KeyJson.Obj).string("first"))
    }

    @Test fun passkeyMissingOutputsForeignCredentialAndCancellation() = runBlocking {
        val credentials = Credentials()
        val provider = provider(credentials)
        credentials.missingPRF = true
        assertEquals(KeyOutcome.UNSUPPORTED_HERE, keyOutcome(assertFailsWith<Exception> { provider.assert("AQ", repeated(1)) }))
        assertNull(provider.assert("AQ").prf)
        credentials.missingPRF = false
        credentials.outputSize = 31
        assertEquals(KeyOutcome.UNSUPPORTED_HERE, keyOutcome(assertFailsWith<Exception> { provider.assert("AQ", repeated(1)) }))
        credentials.rawID = "Ag"
        assertEquals(KeyOutcome.CREDENTIAL_MISSING, keyOutcome(assertFailsWith<Exception> { provider.assert("AQ") }))
        credentials.error = CancellationException("cancel")
        assertEquals(KeyOutcome.CANCELLED, keyOutcome(assertFailsWith<Exception> { provider.assert("AQ") }))
    }
    @Test fun originIsDerivedFromTheApkSigningCertificate() {
        assertEquals("android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", apkKeyHashOrigin(byteArrayOf()))
    }
    private class Store(override val apiLevel: Int = 35) : OwnerKeyStore {
        val keys = mutableMapOf<String, StoredOwnerKey>()
        /** What was made and deleted of the pair; the mark beside it is in [keys] alone. */
        val generations = mutableListOf<Triple<String, OwnerKeyUsage, Boolean>>()
        val deleted = mutableListOf<String>()
        var strongBoxAvailable = true
        var loadError: Exception? = null
        var generationError: Exception? = null
        var deleteError: Exception? = null
        /** The one key that can't be deleted. */
        var keeps: String? = null
        /** The process ends once this key is made: an `Error`, which no cleanup answers. */
        var diesAfter: String? = null
        /** What keeps a key that StrongBox doesn't. */
        var level = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        var strongBoxLevel = KeyProperties.SECURITY_LEVEL_STRONGBOX
        /** The level of the agreement key alone, when it is another. */
        var agreementLevel: Int? = null
        override var allowsSoftwareKeys = false
        override fun load(alias: String): StoredOwnerKey? { loadError?.let { throw it }; return keys[alias] }
        override fun generate(alias: String, usage: OwnerKeyUsage, strongBox: Boolean, presence: OwnerPresence): StoredOwnerKey {
            if (!alias.endsWith(".making")) generations.add(Triple(alias, usage, strongBox))
            if (usage == OwnerKeyUsage.AGREE) generationError?.let { throw it }
            if (strongBox && !strongBoxAvailable && usage == OwnerKeyUsage.AGREE) throw StrongBoxUnavailableException()
            val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val kept = if (strongBox) strongBoxLevel else agreementLevel?.takeIf { usage == OwnerKeyUsage.AGREE } ?: level
            return StoredOwnerKey(pair, presence, strongBox, kept).also {
                keys[alias] = it
                if (alias == diesAfter) { diesAfter = null; throw Error("the process ended") }
            }
        }
        override fun delete(alias: String) {
            deleteError?.let { throw it }
            if (alias == keeps && alias in keys) throw ProviderException("cannot delete")
            if (!alias.endsWith(".making")) deleted.add(alias); keys.remove(alias)
        }
    }
    @Test fun keystoreOwnerCreatesAndSignsAnActionWithOnePresencePolicy() = runBlocking {
        val store = Store()
        val owner = KeystoreOwnerKey.openOrCreate("app", OwnerPresence(45), store)
        assertTrue(owner.usedStrongBox)
        assertEquals(45, owner.presence.validitySeconds)
        assertEquals(listOf(OwnerKeyUsage.SIGN, OwnerKeyUsage.AGREE), store.generations.map { it.second })
        assertNotEquals(store.generations[0].first, store.generations[1].first)
        assertFalse(owner.publicKeys().signing.contentEquals(owner.publicKeys().agreement))
        assertEquals(64, owner.sign("body".toByteArray()).size)
        val member = PlatformKeys.software()
        val reopened = KeystoreOwnerKey.openOrCreate("app", OwnerPresence(45), store)
        assertContentEquals(owner.publicKeys().signing, reopened.publicKeys().signing)
        assertEquals(2, store.generations.size)
        owner.sharedSecret(member.publicKeys().agreement).use { left ->
            member.sharedSecret(owner.publicKeys().agreement).use { right ->
                left.lend { a -> right.lend { b -> assertContentEquals(a, b) } }
            }
        }
        assertEquals(KeyOutcome.PRESENCE_FAILED, keyOutcome(assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("app", OwnerPresence(46), store) }))
    }
    @Test fun strongBoxFallbackAndLostKeysFailClosed() {
        val store = Store().apply { strongBoxAvailable = false }
        assertFalse(KeystoreOwnerKey.openOrCreate("owner", store = store).usedStrongBox)
        assertEquals(listOf(true, true, false, false), store.generations.map { it.third })
        assertEquals(2, store.deleted.size)
        assertEquals(setOf("owner.owner.signing", "owner.owner.agreement"), store.keys.keys)
        store.keys.remove("owner.owner.agreement")
        assertEquals(KeyOutcome.CREDENTIAL_MISSING, keyOutcome(assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("owner", store = store) }))
        assertEquals(4, store.generations.size)
        assertEquals(KeyOutcome.UNSUPPORTED_HERE, keyOutcome(assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("old", store = Store(30)) }))
        store.loadError = ProviderException("unavailable")
        assertEquals(KeyOutcome.HARDWARE_UNAVAILABLE, keyOutcome(assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("owner", store = store) }))
        assertEquals(4, store.generations.size)
    }
    /** A released app makes no owner key that software would keep, and one it already has goes on opening the library. */
    @Test fun onlyANewOwnerKeyIsRefusedForWhatKeepsIt() {
        for (level in listOf(KeyProperties.SECURITY_LEVEL_SOFTWARE, KeyProperties.SECURITY_LEVEL_UNKNOWN)) {
            val store = Store().apply { strongBoxAvailable = false; agreementLevel = level }
            val refused = assertFailsWith<KeyCustodyException.NoSecureHardware> { KeystoreOwnerKey.openOrCreate("owner", store = store) }
            assertEquals(KeyOutcome.HARDWARE_UNAVAILABLE, keyOutcome(refused))
            assertTrue("nothing is left behind", store.keys.isEmpty())
            store.allowsSoftwareKeys = true
            assertFalse(KeystoreOwnerKey.openOrCreate("owner", store = store).inSecureHardware)
            store.allowsSoftwareKeys = false
            assertFalse(KeystoreOwnerKey.openOrCreate("owner", store = store).inSecureHardware)
        }
        assertTrue(KeystoreOwnerKey.openOrCreate("owner", store = Store().apply { strongBoxAvailable = false }).inSecureHardware)
    }

    /** The process ends before the check, or the delete fails: what is left is never loaded. */
    @Test fun anOwnerPairThatWasNotCheckedIsMadeAnew() = runBlocking<Unit> {
        for (last in listOf("making", "signing", "agreement")) {
            val store = Store().apply { strongBoxAvailable = false; level = KeyProperties.SECURITY_LEVEL_SOFTWARE; diesAfter = "app.owner.$last" }
            assertFailsWith<Error> { KeystoreOwnerKey.openOrCreate("app", store = store) }
            val left = store.keys.toMap()
            assertFailsWith<KeyCustodyException.NoSecureHardware> { KeystoreOwnerKey.openOrCreate("app", store = store) }
            assertTrue("nothing is left behind", store.keys.isEmpty())
            store.keys.putAll(left); store.level = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            val made = KeystoreOwnerKey.openOrCreate("app", store = store)
            assertTrue(made.inSecureHardware)
            assertEquals(setOf("app.owner.signing", "app.owner.agreement"), store.keys.keys)
            for ((alias, key) in store.keys) assertNotEquals(left[alias]?.pair, key.pair)
            assertContentEquals(made.publicKeys().signing, KeystoreOwnerKey.openOrCreate("app", store = store).publicKeys().signing)
        }

        // StrongBox makes both, so only the delete of what was refused, or of the mark, can fail.
        for (keeps in listOf("app.owner.agreement", "app.owner.making")) {
            val stuck = Store().apply { this.keeps = keeps; if (keeps != "app.owner.making") strongBoxLevel = KeyProperties.SECURITY_LEVEL_SOFTWARE }
            repeat(2) { assertEquals("cannot delete", assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("app", store = stuck) }.message) }
            assertTrue("what is left is marked", "app.owner.making" in stuck.keys)
        }
    }

    /** Keys from before the mark have none. */
    @Test fun anOwnerPairWithoutAMarkLoads() {
        val store = Store()
        for ((alias, usage) in listOf("app.owner.signing" to OwnerKeyUsage.SIGN, "app.owner.agreement" to OwnerKeyUsage.AGREE)) store.generate(alias, usage, false, OwnerPresence())
        val before = store.keys.toMap()
        KeystoreOwnerKey.openOrCreate("app", store = store)
        assertEquals(before, store.keys)
    }

    /** One prompt offers every passkey named to it, and takes no other's answer. */
    @Test fun aGetAmongSeveralPasskeysOffersThemAll() = runBlocking {
        val requests = mutableListOf<KeyJson.Obj>()
        val passkeys = CredentialManagerPasskeys("id.luff.works", object : CredentialClient {
            override suspend fun create(requestJson: String): String = error("Unused")
            override suspend fun get(requestJson: String): String {
                requests.add(keyObject(requestJson.toByteArray()))
                return """{"rawId":"Ag","response":{"signature":"${b64(byteArrayOf(2))}","authenticatorData":"${b64(byteArrayOf(3))}","clientDataJSON":"${b64(byteArrayOf(4))}"}}"""
            }
        })
        assertContentEquals(byteArrayOf(2), passkeys.getAmong("AQ", listOf(byteArrayOf(1), byteArrayOf(2))).credential)
        assertEquals(listOf("AQ", "Ag"), requests.single().array("allowCredentials").map { (it as KeyJson.Obj).string("id") })
        assertEquals(KeyOutcome.CREDENTIAL_MISSING, keyOutcome(assertFailsWith<Exception> { passkeys.getAmong("AQ", listOf(byteArrayOf(1), byteArrayOf(3))) }))
        passkeys.get("AQ", null)
        assertNull(requests.last().fields["allowCredentials"])
    }
    private class UserNotAuthenticatedException : Exception("Authenticate again")
    @Test fun nonCapabilityFailureAndCleanupFailureNeverRetryGeneration() {
        val failed = Store().apply { generationError = ProviderException("hardware failed") }
        assertEquals(KeyOutcome.HARDWARE_UNAVAILABLE, keyOutcome(assertFailsWith<Exception> {
            KeystoreOwnerKey.openOrCreate("failed", store = failed)
        }))
        assertEquals(listOf(true, true), failed.generations.map { it.third })
        assertTrue(failed.keys.isEmpty())
        val cleanup = Store().apply { strongBoxAvailable = false; deleteError = ProviderException("cannot delete") }
        assertEquals(KeyOutcome.HARDWARE_UNAVAILABLE, keyOutcome(assertFailsWith<Exception> {
            KeystoreOwnerKey.openOrCreate("cleanup", store = cleanup)
        }))
        assertEquals(listOf(true, true), cleanup.generations.map { it.third })
        assertEquals("what is left is marked", setOf("cleanup.owner.signing", "cleanup.owner.making"), cleanup.keys.keys)
    }
    @Test fun authenticationFailureReportsPresenceFailure() {
        val store = Store().apply { loadError = UserNotAuthenticatedException() }
        assertEquals(KeyOutcome.PRESENCE_FAILED, keyOutcome(assertFailsWith<Exception> { KeystoreOwnerKey.openOrCreate("owner", store = store) }))
    }
}

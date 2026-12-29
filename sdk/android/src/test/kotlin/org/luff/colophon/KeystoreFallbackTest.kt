package org.luff.colophon

import android.security.keystore.KeyProperties
import com.luff.colophon.session.KeyCustodyException
import com.luff.colophon.session.P256
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.security.InvalidAlgorithmParameterException
import java.security.Key
import java.security.KeyPair
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.util.Collections
import java.util.Date

class KeystoreFallbackTest {
    @Test
    fun signingAndAgreementUseDistinctAliasesAndPurposes() {
        val calls = mutableListOf<Pair<String, Int>>()
        assertEquals(true, KeystoreKeys.generateIdentity("owner.signing", "owner.agreement", { alias, purpose, _ ->
            calls.add(alias to purpose)
        }, {}))
        assertEquals(listOf("owner.signing" to android.security.keystore.KeyProperties.PURPOSE_SIGN,
            "owner.agreement" to android.security.keystore.KeyProperties.PURPOSE_AGREE_KEY), calls)
    }

    @Test
    fun strongBoxPurposeFailureFallsBackToTheTee() {
        val calls = mutableListOf<Boolean>()
        var deletes = 0
        val used = KeystoreKeys.generateIdentity(
            "alias.signing",
            "alias.agreement",
            generate = { _, _, strongBox ->
                calls.add(strongBox)
                if (strongBox && calls.count { it } == 2) {
                    throw ProviderException("KM_ERROR_UNSUPPORTED_PURPOSE")
                }
            },
            deletePartial = { deletes += 1 },
        )
        assertFalse(used)
        assertEquals(listOf(true, true, false, false), calls)
        assertEquals(1, deletes)
    }

    @Test
    fun invalidAlgorithmParameterOnStrongBoxFallsBack() {
        val calls = mutableListOf<Boolean>()
        val used = KeystoreKeys.generateIdentity(
            "alias.signing",
            "alias.agreement",
            generate = { _, _, strongBox ->
                calls.add(strongBox)
                if (strongBox) throw InvalidAlgorithmParameterException("PURPOSE_AGREE_KEY")
            },
            deletePartial = {},
        )
        assertFalse(used)
        assertEquals(listOf(true, false, false), calls)
    }

    @Test
    fun unrelatedGenerationFailureDoesNotFallBack() {
        val calls = mutableListOf<Boolean>()
        var deletes = 0
        try {
            KeystoreKeys.generateIdentity(
                "alias.signing",
                "alias.agreement",
                generate = { _, _, strongBox ->
                    calls.add(strongBox)
                    throw IllegalStateException("keystore locked")
                },
                deletePartial = { deletes += 1 },
            )
            fail("expected the original failure")
        } catch (error: IllegalStateException) {
            assertEquals("keystore locked", error.message)
        }
        assertEquals(listOf(true), calls)
        assertEquals(1, deletes)
    }

    @Test
    fun providerExceptionDuringTeeFallbackStillDeletesThePartialIdentity() {
        var deletes = 0
        try {
            KeystoreKeys.generateIdentity(
                "alias.signing",
                "alias.agreement",
                generate = { _, _, strongBox ->
                    if (strongBox) throw ProviderException("StrongBox unavailable")
                    throw IllegalStateException("tee failed")
                },
                deletePartial = { deletes += 1 },
            )
            fail("expected tee failure")
        } catch (_: IllegalStateException) {
        }
        assertEquals(2, deletes)
    }

    /** Keystore's pairs, kept at [level] ([agreementLevel] for the agreement key, when it is another). */
    private class Pairs(var level: Int, var agreementLevel: Int = level) : KeystorePairs {
        val held = mutableMapOf<String, KeyPair>()
        var strongBox = false
        /** The one key that can't be deleted. */
        var keeps: String? = null
        /** The process ends once this key is made: an `Error`, which no cleanup answers. */
        var diesAfter: String? = null
        override fun contains(alias: String) = alias in held
        override fun generate(alias: String, purpose: Int, strongBox: Boolean, presence: KeystorePresence?) {
            if (strongBox && !this.strongBox) throw ProviderException("no StrongBox")
            held[alias] = P256.generate()
            if (alias == diesAfter) { diesAfter = null; throw Error("the process ended") }
        }
        override fun load(alias: String) = held.getValue(alias)
        override fun checkPresence(alias: String, presence: KeystorePresence?) {}
        override fun securityLevel(alias: String) = if (alias.endsWith(".agreement")) agreementLevel else level
        override fun delete(alias: String) { if (alias == keeps && alias in held) throw ProviderException("can't delete"); held.remove(alias) }
    }

    /** A released app makes no key that software would keep, and one it already has goes on opening the library. */
    @Test
    fun onlyANewPairIsRefusedForWhatKeepsIt() = runBlocking {
        val safe = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        for (level in listOf(KeyProperties.SECURITY_LEVEL_SOFTWARE, KeyProperties.SECURITY_LEVEL_UNKNOWN)) {
            for (pairs in listOf(Pairs(level, safe), Pairs(safe, level))) {
                try { KeystoreKeys.over(pairs, "app", softwareAllowed = false).publicKeys(); fail("made at $level") }
                catch (_: KeyCustodyException.NoSecureHardware) {}
                assertEquals("nothing is left behind", 0, pairs.held.size)
                val made = KeystoreKeys.over(pairs, "app", softwareAllowed = true)
                assertFalse(made.inSecureHardware)
                val later = KeystoreKeys.over(pairs, "app", softwareAllowed = false)
                assertArrayEquals(made.publicKeys().signing, later.publicKeys().signing)
                assertEquals(level to false, later.securityLevel to later.inSecureHardware)
            }
        }
        assertEquals(safe to true, KeystoreKeys.over(Pairs(safe), "app", softwareAllowed = false).let { it.securityLevel to it.inSecureHardware })
    }

    /** The process ends before the check, or the delete fails: what is left is never loaded, not by the same object either. */
    @Test
    fun aPairThatWasNotCheckedIsMadeAnew() = runBlocking {
        val safe = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        for (last in listOf("app.making", "app.signing", "app.agreement")) {
            val pairs = Pairs(KeyProperties.SECURITY_LEVEL_SOFTWARE).apply { diesAfter = last }
            try { KeystoreKeys.over(pairs, "app", softwareAllowed = false).publicKeys(); fail("made") } catch (_: Error) {}
            val left = pairs.held.toMap()
            try { KeystoreKeys.over(pairs, "app", softwareAllowed = false).publicKeys(); fail("loaded after $last") }
            catch (_: KeyCustodyException.NoSecureHardware) {}
            assertEquals("nothing is left behind", 0, pairs.held.size)
            pairs.held.putAll(left); pairs.level = safe; pairs.agreementLevel = safe
            val made = KeystoreKeys.over(pairs, "app", softwareAllowed = false)
            assertEquals(true, made.inSecureHardware)
            assertEquals(setOf("app.signing", "app.agreement"), pairs.held.keys)
            for (alias in pairs.held.keys) assertNotEquals(left[alias], pairs.held[alias])
            assertArrayEquals(made.publicKeys().signing, KeystoreKeys.over(pairs, "app", softwareAllowed = false).publicKeys().signing)
        }

        val stuck = Pairs(KeyProperties.SECURITY_LEVEL_SOFTWARE).apply { strongBox = true; keeps = "app.agreement" }
        val keys = KeystoreKeys.over(stuck, "app", softwareAllowed = false)
        repeat(2) {
            // Not `NoSecureHardware`, which says that nothing is left behind.
            try { keys.publicKeys(); fail("loaded") } catch (error: IllegalStateException) { assertEquals("can't delete", error.message) }
        }
        assertEquals(setOf("app.making", "app.agreement"), stuck.held.keys)
        stuck.keeps = null
        try { keys.publicKeys(); fail("loaded") } catch (_: KeyCustodyException.NoSecureHardware) {}
        assertEquals(0, stuck.held.size)

        // A good pair isn't used before its mark is gone, or the next open would delete a pair in use.
        val good = Pairs(safe).apply { strongBox = true; keeps = "app.making" }
        try { KeystoreKeys.over(good, "app", softwareAllowed = false).publicKeys(); fail("used with its mark") } catch (_: IllegalStateException) {}
        assertEquals(setOf("app.making", "app.signing", "app.agreement"), good.held.keys)
    }

    /** Whether a new pair could be made is found out without keeping one, or touching the pair in use. */
    @Test
    fun aCheckKeepsNothing() = runBlocking {
        val safe = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        val pairs = Pairs(KeyProperties.SECURITY_LEVEL_SOFTWARE)
        val used = KeystoreKeys.over(pairs, "app", softwareAllowed = true).publicKeys().signing
        try { KeystoreKeys.check(pairs, "app.check", softwareAllowed = false); fail("could be made") } catch (_: KeyCustodyException.NoSecureHardware) {}
        assertEquals(setOf("app.signing", "app.agreement"), pairs.held.keys)
        KeystoreKeys.check(pairs, "app.check", softwareAllowed = true)
        pairs.level = safe; pairs.agreementLevel = safe
        // One that a check left behind when the process ended is no answer, and goes.
        pairs.diesAfter = "app.check.agreement"
        try { KeystoreKeys.check(pairs, "app.check", softwareAllowed = false); fail("went on") } catch (_: Error) {}
        KeystoreKeys.check(pairs, "app.check", softwareAllowed = false)
        assertEquals(setOf("app.signing", "app.agreement"), pairs.held.keys)
        assertArrayEquals(used, KeystoreKeys.over(pairs, "app", softwareAllowed = false).publicKeys().signing)
    }

    /** Keystore as Android has it: while it can't answer, `containsAlias` says no and `getKey` throws. */
    private class Store : KeyStoreSpi() {
        val held = mutableMapOf<String, Key>()
        var busy = false
        override fun engineContainsAlias(alias: String) = !busy && alias in held
        override fun engineGetKey(alias: String, password: CharArray?): Key? =
            if (busy) throw UnrecoverableKeyException("busy") else held[alias]
        override fun engineDeleteEntry(alias: String) { if (busy) throw KeyStoreException("busy"); held.remove(alias) }
        override fun engineLoad(stream: InputStream?, password: CharArray?) {}
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String): Certificate? = null
        override fun engineGetCreationDate(alias: String): Date? = null
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) = throw UnsupportedOperationException()
        override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<Certificate>?) = throw UnsupportedOperationException()
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) = throw UnsupportedOperationException()
        override fun engineAliases() = Collections.enumeration(if (busy) setOf() else held.keys)
        override fun engineSize() = held.size
        override fun engineIsKeyEntry(alias: String) = alias in held
        override fun engineIsCertificateEntry(alias: String) = false
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = throw UnsupportedOperationException()
    }

    /** A Keystore that can't answer is never taken for one without the key, nor a key for deleted. */
    @Test
    fun aBusyKeystoreIsNotAnEmptyOne() {
        val spi = Store()
        val store = object : KeyStore(spi, null, "test") {}.apply { load(null) }
        assertFalse(store.holds("app.signing"))
        spi.held["app.signing"] = P256.generate().private
        assertEquals(true, store.holds("app.signing"))
        spi.busy = true
        try { store.holds("app.signing"); fail("said that it isn't there") } catch (_: UnrecoverableKeyException) {}
        try { store.deleteForSure("app.signing"); fail("said that it is gone") } catch (_: KeyStoreException) {}
        assertEquals(setOf("app.signing"), spi.held.keys)
        spi.busy = false
        store.deleteForSure("app.signing")
        assertEquals(0, spi.held.size)
        // One that isn't there is gone too.
        store.deleteForSure("app.signing")
    }

    /** Whether the pair is there can't be told: none is made over it. */
    @Test
    fun noPairIsMadeWhereOneMayBe() = runBlocking {
        val held = Pairs(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
        val used = KeystoreKeys.over(held, "app", softwareAllowed = false).publicKeys().signing
        val before = held.held.toMap()
        var busy = true
        val pairs = object : KeystorePairs by held {
            override fun contains(alias: String) = if (busy) throw UnrecoverableKeyException("busy") else held.contains(alias)
        }
        val keys = KeystoreKeys.over(pairs, "app", softwareAllowed = false)
        try { keys.publicKeys(); fail("made") } catch (_: IllegalStateException) {}
        assertEquals(before, held.held)
        busy = false
        assertArrayEquals(used, keys.publicKeys().signing)
    }

    /** Keys from before the mark have none. */
    @Test
    fun aPairWithoutAMarkLoads() = runBlocking {
        val pairs = Pairs(KeyProperties.SECURITY_LEVEL_SOFTWARE)
        pairs.held["app.signing"] = P256.generate(); pairs.held["app.agreement"] = P256.generate()
        val before = pairs.held.toMap()
        assertFalse(KeystoreKeys.over(pairs, "app", softwareAllowed = false).inSecureHardware)
        assertEquals(before, pairs.held)
    }
}

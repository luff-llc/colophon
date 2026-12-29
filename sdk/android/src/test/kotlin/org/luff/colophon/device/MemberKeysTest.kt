package org.luff.colophon.device

import android.security.keystore.KeyProperties
import com.luff.colophon.session.P256
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.fail
import org.junit.Test
import org.luff.colophon.KeystoreKeys
import org.luff.colophon.KeystorePairs
import org.luff.colophon.KeystorePresence
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.util.concurrent.atomic.AtomicInteger

private const val KEY = "org.luff.colophon.device.member"

/** Which of its keys an app uses, over a Keystore whose list can come back short. */
class MemberKeysTest {
    private class Store : KeystorePairs {
        val held = sortedMapOf<String, KeyPair>()
        /** What the list leaves out, with no error. */
        var omits: (String) -> Boolean = { false }
        override fun contains(alias: String) = alias in held
        override fun generate(alias: String, purpose: Int, strongBox: Boolean, presence: KeystorePresence?) { held[alias] = P256.generate() }
        override fun load(alias: String) = held.getValue(alias)
        override fun checkPresence(alias: String, presence: KeystorePresence?) {}
        override fun securityLevel(alias: String) = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        override fun delete(alias: String) { held.remove(alias) }
        /** The app's keys, as a process that just started has them, or with [floor] another object in one that runs. */
        fun keys(floor: AtomicInteger = AtomicInteger()) = AndroidDevice.MemberKeys({ held.keys.filterNot(omits).toSet() }, ::contains, { KeystoreKeys.over(this, it, softwareAllowed = false) }, {}, floor)
    }
    private suspend fun AndroidDevice.MemberKeys.id() = publicKeys().signing.toList()
    private suspend fun refused(body: suspend () -> Unit) {
        try { body() } catch (e: IllegalStateException) { assertEquals("Keystore's list of keys is short", e.message); return }
        fail("used a key it had before")
    }

    @Test
    fun aShortListNeverBringsAnEarlierKeyBack() = runBlocking {
        val store = Store()
        val running = store.keys()
        val first = running.id()
        running.replace()
        val second = running.id()
        assertNotEquals(first, second)
        val held = store.held.toMap()
        for (omits in listOf<(String) -> Boolean>({ true }, { it.startsWith("$KEY.1.") }, { it == "$KEY.1.agreement" })) {
            store.omits = omits
            for (keys in listOf(running, store.keys())) {
                refused { keys.sign(ByteArray(1)) }
                refused { keys.sharedSecret(ByteArray(65)) }
                refused { keys.publicKeys() }
            }
            store.omits = { false }
            for (keys in listOf(running, store.keys())) assertEquals(second, keys.id())
            assertEquals(held, store.held.toMap())
        }
        // A replacing goes on past what is there, whatever the list says.
        store.omits = { true }
        running.replace()
        store.omits = { false }
        assertEquals(held, store.held.filterKeys { it in held })
        assertEquals(setOf("$KEY.2.signing", "$KEY.2.agreement"), store.held.keys - held.keys)
        for (keys in listOf(running, store.keys())) {
            val third = keys.id()
            assertNotEquals(first, third); assertNotEquals(second, third)
        }
    }

    /** Right after a replacing the list leaves the new pair out, or everything: the replaced key isn't used once more, by no object of the process. */
    @Test
    fun aKeyJustMadeIsTheLowestFromThen() = runBlocking {
        for (omits in listOf<(String) -> Boolean>({ it.startsWith("$KEY.1.") }, { true })) {
            val store = Store()
            val floor = AtomicInteger()
            val keys = store.keys(floor); val other = store.keys(floor)
            val first = keys.id()
            assertEquals(first, other.id())
            keys.replace()
            store.omits = omits
            for (one in listOf(keys, other)) refused { one.sign(ByteArray(1)) }
            store.omits = { false }
            assertNotEquals(first, keys.id())
            assertEquals(keys.id(), other.id())
        }
    }

    /** What a making that was cut short left behind is no key, and hides none. */
    @Test
    fun aPairThatWasNotFinishedIsPassedOver() = runBlocking {
        val store = Store()
        val first = store.keys().id()
        for (left in listOf("making", "signing")) store.held["$KEY.1.$left"] = P256.generate()
        assertEquals(first, store.keys().id())
        store.held["$KEY.1.agreement"] = P256.generate()
        assertEquals("still marked", first, store.keys().id())
        store.keys().replace()
        val second = store.keys().id()
        assertNotEquals(first, second)
        assertArrayEquals(P256.point(store.held.getValue("$KEY.2.signing").public as ECPublicKey), store.keys().publicKeys().signing)
        store.omits = { true }
        refused { store.keys().publicKeys() }
    }

    @Test
    fun aNewInstallMakesItsFirstPair() = runBlocking {
        val store = Store()
        val first = store.keys().id()
        assertEquals(setOf("$KEY.signing", "$KEY.agreement"), store.held.keys)
        assertEquals(first, store.keys().id())
    }
}

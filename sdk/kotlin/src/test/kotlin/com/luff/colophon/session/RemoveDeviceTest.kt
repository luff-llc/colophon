package com.luff.colophon.session

import com.luff.colophon.HttpMethod
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A device that is also a key of the library loses the key with its place, at the real relay. */
class RemoveDeviceTest {
    @Test(timeout = 300_000)
    fun aRemovedDeviceTakesItsKeyWithIt() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-device")
        suspend fun sync(phone: PhonesAtAHome.Phone) = repeat(3) { test.pass(1000); phone.session.syncNow(); test.relay.tick() }
        suspend fun PhonesAtAHome.Phone.madeAKey(address: String) {
            flow.start(); flow.signInWithPasskey(address)
            assertEquals<LibraryFlowNotice?>(null, flow.notice.value)
            sync(this)
            flow.makeThisDeviceAKey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, flow.notice.value, "${session.lastError} ${session.state.value.phase}")
            sync(this)
        }
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val pad = test.Phone("Pad"); val watch = test.Phone("Watch")
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.library(phone)
            // Another key's lock is made again with each key that goes, which takes a prompt.
            phone.flow.addSecurityKey("Blue key")
            sync(phone)
            tablet.madeAKey(address); pad.madeAKey(address); watch.madeAKey(address)
            sync(phone)
            fun device(name: String) = phone.flow.facts(phone.session.state.value).devices.singleOrNull { it.name.endsWith(name) }
            fun holds(key: String) = phone.session.libraryKeys.any { it.id == key }

            val row = assertNotNull(device("Tablet"))
            val key = assertNotNull(row.keyId)
            assertTrue(holds(key))
            assertTrue(LibraryFlowWords("Taupe", "notes").confirmRemoveDevice(row).lines.any { "Its key goes with it" in it })
            phone.flow.removeDevice(row.id)
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value)
            assertTrue(device("Tablet") == null && !holds(key))

            sync(phone)

            // Something fails once the home has the device's removal: its key goes all the same, and nobody hears that nothing changed.
            val gone = assertNotNull(device("Pad"))
            suspend fun failsOnceSent(change: suspend () -> Unit) {
                var sent = false
                phone.before = { r -> if (!sent && r.method == HttpMethod.POST && r.url.endsWith("/authority")) { sent = true; phone.readFails = true } }
                change()
                phone.before = {}
                assertTrue(sent && !phone.readFails, "$sent")
            }
            failsOnceSent { phone.flow.removeDevice(gone.id) }
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(device("Pad") == null && !holds(gone.keyId!!))
            sync(phone)

            // The prompt for the key's removal is closed: the device is out, and the person hears that its key is not.
            val other = assertNotNull(device("Watch"))
            test.closesPrompt = true
            phone.flow.removeDevice(other.id)
            val stays = LibraryFlowNotice.RemovedDeviceKeyStays(other.name, other.name)
            assertEquals<LibraryFlowNotice?>(stays, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(device("Watch") == null && holds(other.keyId!!))
            // The page goes on saying so, after the next act and a relaunch too: the library's own state says it.
            fun left() = phone.flow.facts(phone.session.state.value).removedDeviceKeys.map { it.id to it.removedDevice }
            phone.flow.keepKey(other.keyId!!)
            assertNull(phone.flow.notice.value)
            phone.session.shutdown()
            phone.launch().start()
            sync(phone)
            assertEquals(listOf<Pair<String, String?>>(other.keyId!! to other.name), left())
            val stayed = phone.flow.facts(phone.session.state.value).removedDeviceKeys.single()
            assertTrue("Open Library > Keys" in words.removedDeviceKey(stayed) && "its device was removed" in words.key(stayed))
            // Where changes wait, so does its removal, and the page says until when.
            val own = phone.flow.facts(phone.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            phone.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"$own"}}""")
            sync(phone)
            phone.flow.removeKey(other.keyId!!)
            sync(phone)
            fun said() = words.removedDeviceKey(phone.flow.facts(phone.session.state.value).removedDeviceKeys.single(), test.now.get())
            assertTrue("was removed, but its key can still change your library. It stops being a key" in said(), said())
            test.pass(3_700_000); sync(phone)
            assertTrue("again in Library > Keys to finish" in said(), said())
            // Something fails once the home has it: the key is gone all the same, and nobody hears that nothing changed.
            failsOnceSent { phone.flow.removeKey(other.keyId!!) }
            assertNull(phone.flow.notice.value)
            assertTrue(!holds(other.keyId!!), "${phone.flow.notice.value}")
            assertTrue(left().isEmpty())
        } finally { test.close() }
    }
    /** A device and its key are two changes. When the second one asks who it leaves behind, going ahead does only that one. */
    @Test(timeout = 300_000)
    fun goingAheadWithTheKeyDoesNotRemoveTheDeviceAgain() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-leaving")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet")
            suspend fun sync(some: PhonesAtAHome.Phone) = repeat(3) { test.pass(1000); some.session.syncNow(); test.relay.tick() }
            val address = test.library(phone)
            sync(phone)
            tablet.flow.start(); tablet.flow.signInWithPasskey(address); sync(tablet)
            tablet.flow.makeThisDeviceAKey(); sync(tablet)
            sync(phone)
            fun device() = phone.flow.facts(phone.session.state.value).devices.singleOrNull { it.name.endsWith("Tablet") }
            val row = assertNotNull(device()); val key = assertNotNull(row.keyId)
            val old = LibraryLeftBehind("a", "Old tablet"); val other = LibraryLeftBehind("b", "Old phone")
            var signed = 0
            // Stands in for the core's refusal: a library made by this build leaves nobody behind.
            phone.signing = {
                val who = if (device() == null) other else old
                if (who.id !in currentCoroutineContext()[LeavingBehindChosen]?.ids.orEmpty()) throw SessionError.LeavesBehind(listOf(who))
                signed++
            }
            phone.flow.removeDevice(row.id)
            assertEquals(LibraryLeavingBehind(listOf(old)), phone.flow.leavingBehind.value, "${phone.flow.notice.value}")
            assertTrue(device() != null && signed == 0)
            phone.flow.continueLeavingBehind()
            assertEquals(LibraryLeavingBehind(listOf(other)), phone.flow.leavingBehind.value, "${phone.flow.notice.value} $signed ${device()} ${phone.session.libraryKeys.any { it.id == key }} ${phone.session.lastError}")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.RemovedDeviceKeyStays(row.name, row.name), phone.flow.notice.value)
            assertTrue(device() == null && phone.session.libraryKeys.any { it.id == key })
            phone.flow.continueLeavingBehind()
            assertNull(phone.flow.leavingBehind.value)
            assertNull(phone.flow.notice.value)
            assertTrue(phone.session.libraryKeys.none { it.id == key })
        } finally { test.close() }
    }
}

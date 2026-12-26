package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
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
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val watch = test.Phone("Watch")
            val address = test.library(phone)
            // Another key's lock is made again with each key that goes, which takes a prompt.
            phone.flow.addSecurityKey("Blue key")
            sync(phone)
            tablet.madeAKey(address); watch.madeAKey(address)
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

            // The prompt for the key's removal is closed: the device is out, and the person hears that its key is not.
            val other = assertNotNull(device("Watch"))
            test.closesPrompt = true
            phone.flow.removeDevice(other.id)
            val stays = LibraryFlowNotice.RemovedDeviceKeyStays(other.name, other.name)
            assertEquals<LibraryFlowNotice?>(stays, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(device("Watch") == null && holds(other.keyId!!))
            phone.flow.removeKey(other.keyId!!)
            assertTrue(!holds(other.keyId!!), "${phone.flow.notice.value}")
        } finally { test.close() }
    }
}

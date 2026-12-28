package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.CameSecond
import com.luff.colophon.HttpMethod
import com.luff.colophon.LostChange
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A device that is also a key of the library loses the key with its place, at the real relay. */
class RemoveDeviceTest {
    private suspend fun PhonesAtAHome.sync(phone: PhonesAtAHome.Phone) = repeat(3) { pass(1000); phone.session.syncNow(); relay.tick() }
    private suspend fun PhonesAtAHome.madeAKey(phone: PhonesAtAHome.Phone, address: String) {
        phone.flow.start(); phone.flow.signInWithPasskey(address)
        assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value)
        sync(phone)
        phone.flow.makeThisDeviceAKey()
        assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, phone.flow.notice.value, "${phone.session.lastError} ${phone.session.state.value.phase}")
        sync(phone)
    }

    /** A removal made as the connection to the home was lost, and sent too late for it to take: it did not happen, which the person is told, and makes it again. */
    @Test(timeout = 300_000)
    fun aRemovalThatReachesTheHomeTooLateIsToldAndMadeAgain() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-too-late")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet")
            val address = test.library(phone)
            test.sync(phone)
            test.madeAKey(tablet, address)
            test.sync(phone)
            val id = assertNotNull(tablet.session.memberId)
            fun state() = phone.session.state.value
            fun out() = state().members.first { it.id == id }.revokedAt != null

            phone.heard = { if (it.method == HttpMethod.POST) throw HomeTransportException.Offline("connection lost") else null }
            phone.session.revoke(id)
            assertTrue(out())
            test.pass(6 * 60_000)
            phone.heard = { null }
            test.sync(phone)
            assertTrue(!out(), "${phone.session.homeFaults}")
            val told = assertNotNull(state().notices.cameSecond)
            assertEquals(listOf("revoked" to true), told.changes.map { it.event to it.tooLate })
            assertEquals(listOf(id), told.stillIn)
            val words = LibraryFlowWords("Taupe", "notes")
            val shown = words.changesLost(told) { "Tablet" }
            assertEquals(listOf("A change you made didn’t happen", told.changes[0].text, "“Tablet” is still in your library.",
                "What you write on this phone stays here until you remove them again or let them stay.",
                "Your library’s home takes a change only within five minutes, and this phone couldn’t reach it in time. If this keeps happening, check that its date and time are right. Make your change again if you still want it."),
                listOf(shown.title) + shown.lines)
            assertEquals("Let Them Stay", words.answerLost(told))
            // The flow says it without being asked, in the notice every app draws, until the person dismisses it.
            val notice = withTimeout(10_000) { phone.flow.notice.first { it is LibraryFlowNotice.ChangesLost } }!!
            assertEquals("A change you made didn’t happen. " + words.changesLost(told) { "Taupe on Tablet" }.lines.joinToString(" "), words.notice(notice))
            phone.flow.dismissNotice()
            test.sync(phone)
            assertEquals(null, phone.flow.notice.value)
            // One of each says both.
            val both = words.changesLost(CameSecond(listOf(told.changes[0], LostChange("b", "law", "Two.", false)), listOf(), 0uL, 2uL, 2uL)) { it }
            assertEquals(listOf("Another of your devices changed the library first, or this phone couldn’t reach your library’s home within five minutes. Make your changes again if you still want them.",
                "2 things you wrote on this phone after a change that didn’t happen can’t reach your other devices yet. Nothing is deleted."), both.lines.drop(2))

            phone.session.revoke(id)
            test.sync(phone)
            assertTrue(out() && state().notices.cameSecond?.stillIn.orEmpty().isEmpty())
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun aRemovedDeviceTakesItsKeyWithIt() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-device")
        suspend fun sync(phone: PhonesAtAHome.Phone) = test.sync(phone)
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val pad = test.Phone("Pad"); val watch = test.Phone("Watch")
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.library(phone)
            // Another key's lock is made again with each key that goes, which takes a prompt.
            phone.flow.addSecurityKey("Blue key")
            sync(phone)
            for (other in listOf(tablet, pad, watch)) test.madeAKey(other, address)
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
            // Remove Key isn't offered for the last key that changes keys, so the way there is another key first.
            val now = phone.session.state.value
            val last = phone.flow.facts(now.copy(libraryOwnerSlots = listOf(setOf(other.keyId!!)))).removedDeviceKeys.single()
            assertTrue("Add another key first" in words.removedDeviceKey(last), words.removedDeviceKey(last))
            assertTrue("Add another key first" in words.notice(LibraryFlowNotice.RemovedDeviceKeyStays(other.name, last.name, isLastOwner = true)))
            // A device that is in the library now holds its own key, whatever was removed under its ID before.
            val again = now.members.single { it.id == other.id }.copy(revokedAt = null)
            assertTrue(phone.flow.facts(now.copy(members = now.members + again)).removedDeviceKeys.isEmpty())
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

    /** Another device makes the library's changes wait after a device was removed and before its key is: the person hears until when. */
    @Test(timeout = 300_000)
    fun aKeyWhoseRemovalHasToWaitIsSaid() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-waits")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val watch = test.Phone("Watch")
            val address = test.library(phone)
            test.sync(phone)
            test.madeAKey(tablet, address); test.madeAKey(watch, address)
            test.sync(phone); test.sync(tablet)
            val lost = phone.flow.facts(phone.session.state.value).devices.single { it.name.endsWith("Watch") }
            val veto = tablet.flow.facts(tablet.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            var came = false
            phone.before = { r -> if (r.method == HttpMethod.POST && r.url.endsWith("/authority") && !came) {
                came = true
                // The home has the removal; before the phone goes on, the tablet's change reaches it.
                phone.beforeTakingIn = { runBlocking {
                    test.sync(tablet)
                    tablet.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"$veto"}}""")
                    test.sync(tablet)
                    val held = phone.medium().listing().map { it.path }.toSet()
                    val from = tablet.medium()
                    phone.medium().write(from.listing().map { it.path }.filter { DeviceAuthority.contains(it) && it !in held }.map { MediumWrite(it, from.read(it)) })
                } }
            } }
            phone.flow.removeDevice(lost.id)
            phone.before = {}
            assertTrue(came && phone.beforeTakingIn == null)
            val waits = assertIs<LibraryFlowNotice.RemovedDeviceKeyWaits>(phone.flow.notice.value, "${phone.session.lastError}")
            assertEquals(lost.name, waits.name)
            assertTrue(assertNotNull(waits.untilMs) > test.now.get() + 3_000_000)
            val page = phone.flow.facts(phone.session.state.value)
            assertTrue(page.devices.none { it.id == lost.id })
            assertEquals(listOf(true), page.removedDeviceKeys.map { it.isBeingRemoved })
        } finally { test.close() }
    }

    /** A key that only shares a device's name is never removed with it: the person is told to look. */
    @Test(timeout = 300_000)
    fun aKeyWithOnlyADevicesNameStays() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-by-name")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet")
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.library(phone)
            test.sync(phone)
            tablet.flow.start(); tablet.flow.signInWithPasskey(address)
            test.sync(tablet); test.sync(phone)
            fun page() = phone.flow.facts(phone.session.state.value)
            val name = page().devices.single { !it.isThisDevice }.name
            // An older key: it names no holder.
            val older = SoftwareKeys()
            phone.session.appointHomes(listOf(), AdditionalController(older, name, ColophonDevice.OWNER_ROLES))
            test.sync(phone)
            val key = page().keys.single { it.id == KeyCustody.keyId(older) }
            val row = page().devices.single { !it.isThisDevice }
            assertEquals(null to true, row.keyId to row.mayHoldKey)
            assertTrue("may hold a key" in words.device(row) && words.confirmRemoveDevice(row).lines.any { "which stays" in it })
            phone.flow.removeDevice(row.id)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.RemovedDeviceMayHoldKey(name), phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(page().devices.none { it.id == row.id } && phone.session.libraryKeys.any { it.id == key.id })
            val left = page().removedDeviceKeys.single()
            assertEquals(Triple(key.id, name, true), Triple(left.id, left.removedDevice, left.removedDeviceIsByName))
            assertTrue("may still hold a key" in words.removedDeviceKey(left))
        } finally { test.close() }
    }

    /** The phone that made the library holds a key from the start: it goes with the phone as any other device's does. */
    @Test(timeout = 300_000)
    fun thePhoneThatMadeTheLibraryTakesItsKeyWithIt() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-maker")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet")
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.library(phone)
            test.sync(phone)
            val made = phone.flow.facts(phone.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            test.madeAKey(tablet, address)
            fun page() = tablet.flow.facts(tablet.session.state.value)
            fun holds() = tablet.session.libraryKeys.any { it.id == made }
            val lost = page().devices.single { !it.isThisDevice }
            assertEquals<Pair<String?, Boolean>>(made to false, lost.keyId to lost.mayHoldKey)
            assertTrue(holds() && words.confirmRemoveDevice(lost).lines.any { "Its key goes with it" in it })
            tablet.flow.removeDevice(lost.id)
            assertEquals<LibraryFlowNotice?>(null, tablet.flow.notice.value, "${tablet.session.lastError}")
            assertTrue(!holds() && page().devices.none { it.id == lost.id } && page().removedDeviceKeys.isEmpty())
            // At the home too: another device hears it from there.
            test.sync(tablet); test.pass(60_000)
            val third = test.Phone("Third")
            third.flow.start(); third.flow.signInWithPasskey(address); test.sync(third)
            assertTrue(third.session.libraryKeys.isNotEmpty() && third.session.libraryKeys.none { it.id == made })
        } finally { test.close() }
    }

    /** A library made before its first key named the device that holds it: the person hears, before and after, that the key stays. */
    @Test(timeout = 300_000)
    fun anOlderLibrarysFirstKeyIsSaidToStay() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-older-maker")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val watch = test.Phone("Watch")
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.library(phone)
            test.sync(phone)
            val made = phone.flow.facts(phone.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            test.madeAKey(tablet, address); test.madeAKey(watch, address); test.sync(tablet)
            val lost = tablet.flow.facts(tablet.session.state.value).devices.single { it.keyId == made }
            // The same library with a first key that names no holder.
            fun SessionState.older() = copy(libraryKeys = libraryKeys.map { if (it.id == made) it.copy(holder = null) else it })
            fun page(st: SessionState = tablet.session.state.value) = tablet.flow.facts(st.older())
            val row = page().devices.single { it.id == lost.id }
            assertEquals(Triple<String?, Boolean, String?>(null, true, "Owner"), Triple(row.keyId, row.mayHoldKey, row.mayHoldKeyName))
            assertTrue(words.confirmRemoveDevice(row).lines.any { "the key “Owner”" in it && "which stays" in it })
            assertTrue(page().devices.filter { it.id != lost.id }.none { it.mayHoldKey } && page().removedDeviceKeys.isEmpty())
            // The phone that holds it knows it is its own.
            assertTrue(phone.flow.facts(phone.session.state.value.older()).devices.none { it.mayHoldKey })

            val now = tablet.session.state.value
            val out = now.copy(members = now.members.map { if (it.id == lost.id) it.copy(revokedAt = 99uL) else it })
            val left = page(out).removedDeviceKeys.single()
            assertEquals(Triple<String, String?, Boolean>(made, lost.name, true), Triple(left.id, left.removedDevice, left.removedDeviceIsByName))
            val said = words.removedDeviceKey(left)
            assertTrue("“${lost.name}” was removed, but it may still hold a key" in said && "called “Owner” stays" in said, said)
            assertEquals(said, words.notice(LibraryFlowNotice.RemovedDeviceMayHoldKey(lost.name, "Owner")))
            // Another device's removal says nothing of it, and one that may be let in again holds it.
            val other = now.members.single { it.kind == AccountMemberKind.DEVICE && it.label.endsWith("Watch") }
            assertTrue(page(now.copy(members = now.members.map { if (it.id == other.id) it.copy(revokedAt = 99uL) else it })).removedDeviceKeys.none { it.id == made })
            assertTrue(page(out.copy(members = out.members + now.members.single { it.id == lost.id })).removedDeviceKeys.isEmpty())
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

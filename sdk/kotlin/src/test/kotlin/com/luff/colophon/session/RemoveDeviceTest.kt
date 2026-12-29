package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountRequest
import com.luff.colophon.CameSecond
import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.LostChange
import com.luff.colophon.RequestSpec
import com.luff.colophon.Signature
import com.luff.colophon.accountFormatDate
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test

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

    /** A phone that signed in with the passkey removes a lost one: at a home its own key has to sign, so it becomes one first. */
    @Test(timeout = 300_000)
    fun aPhoneLetInByThePasskeyRemovesAnother() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-removes")
        try {
            val lost = test.Phone("Lost"); val phone = test.Phone("Phone"); val pad = test.Phone("Pad")
            val address = test.library(lost)
            test.sync(lost)
            for (other in listOf(phone, pad)) {
                other.flow.start(); other.flow.signInWithPasskey(address)
                assertEquals<LibraryFlowNotice?>(null, other.flow.notice.value)
                test.sync(other)
            }
            test.sync(phone)
            fun page() = phone.flow.facts(phone.session.state.value)
            fun out(id: String) = phone.session.state.value.members.first { it.id == id }.revokedAt != null
            val first = page().devices.single { it.name.endsWith("Lost") }
            assertEquals(BecomeKey.WithPasskey, page().becomeKey)
            // The person reads before their yes what else it does.
            val words = LibraryFlowWords("Taupe", "notes")
            fun said(id: String) = words.confirmRemoveDevice(page().devices.single { it.id == id }).lines.any { "becomes a key of your library, and stays one" in it }
            assertTrue(said(first.id))
            assertTrue(page().devices.filter { it.makesThisDeviceAKey }.none { it.isThisDevice })

            // The person closes the passkey's prompt: nothing changed, and they hear why.
            test.closesPrompt = true
            phone.flow.removeDevice(first)
            test.closesPrompt = false
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyCancelled, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(!out(first.id) && page().becomeKey == BecomeKey.WithPasskey)

            phone.flow.removeDevice(first)
            assertTrue(out(first.id), "${phone.flow.notice.value} ${phone.session.lastError}")
            assertTrue(phone.session.libraryKeys.none { it.id == first.keyId }, "the lost phone's own key goes with it")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, phone.flow.notice.value)
            assertNull(page().becomeKey)

            // After a relaunch the passkey signs again, until its own key has to.
            phone.session.shutdown()
            phone.launch().start()
            test.sync(phone)
            val second = page().devices.single { it.name.endsWith("Pad") }
            assertTrue(!said(second.id))
            phone.flow.removeDevice(second)
            assertTrue(out(second.id), "${phone.flow.notice.value} ${phone.session.lastError}")
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value)
        } finally { test.close() }
    }

    /** A library made on "Lost", and a phone with the passkey alone. */
    private suspend fun PhonesAtAHome.passkeyPhone(): PhonesAtAHome.Phone {
        val lost = Phone("Lost"); val phone = Phone("Phone"); val address = library(lost)
        sync(lost)
        phone.flow.start(); phone.flow.signInWithPasskey(address)
        assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value)
        sync(phone)
        sync(lost)
        return phone
    }
    private fun PhonesAtAHome.Phone.page() = flow.facts(session.state.value)
    private fun PhonesAtAHome.Phone.isKey() = session.libraryKeys.any { it.holder == session.state.value.memberId }

    /** Without its home the phone asks for nothing. When the home is lost after the person's yes, they hear both: it is a key, and the lost phone is still in. */
    @Test(timeout = 300_000)
    fun aPasskeyPhoneThatLosesItsHomeSaysWhatItDid() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-cut")
        try {
            val phone = test.passkeyPhone(); val words = LibraryFlowWords("Taupe", "notes")
            val lost = phone.page().devices.single { !it.isThisDevice }
            test.closesPrompt = true
            phone.online = false
            phone.flow.removeDevice(lost)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.HomeNotAnswering, phone.flow.notice.value)
            assertTrue(test.closesPrompt, "nobody was asked")
            assertTrue(!phone.isKey() && phone.page().devices.any { it.id == lost.id })
            test.closesPrompt = false
            phone.online = true

            // The phone's key signs that it wants to be one right before the passkey's prompt.
            phone.signing = { phone.online = false }
            phone.flow.removeDevice(lost)
            phone.signing = {}
            val both = LibraryFlowNotice.BecameKeyAnd(LibraryFlowNotice.HomeNotAnswering, lost.name)
            assertEquals<LibraryFlowNotice?>(both, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(phone.isKey() && phone.page().devices.any { it.id == lost.id })
            val said = words.notice(both)
            assertTrue("is a key of your library now" in said && "“${lost.name}” still has access" in said && "home isn’t answering" in said, said)

            // Once the home is back it goes on, and asks for nothing more.
            phone.online = true
            test.sync(phone)
            assertTrue(!phone.page().devices.single { it.id == lost.id }.makesThisDeviceAKey)
            phone.flow.removeDevice(lost)
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(phone.page().devices.none { it.id == lost.id })
        } finally { test.close() }
    }

    /** The app is stopped once the home has the phone's key: its next start says that it is one, and that the lost phone is still in. */
    @Test(timeout = 300_000)
    fun aPasskeyPhoneStoppedHalfWaySaysItAtItsNextStart() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-stopped")
        try {
            val phone = test.passkeyPhone()
            val lost = phone.page().devices.single { !it.isThisDevice }
            val step = launch(Dispatchers.IO, CoroutineStart.LAZY) { phone.flow.removeDevice(lost) }
            phone.answered = { r, answer -> if (r.method == HttpMethod.POST && r.url.endsWith("/authority")) step.cancel(); answer }
            step.join()
            phone.answered = { _, answer -> answer }
            phone.session.shutdown()
            assertTrue(phone.flow.endingAccessFile.isFile, "noted before the prompt")
            phone.launch().start()
            test.sync(phone)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKeyAnd(LibraryFlowNotice.CouldNotFinish, lost.name), phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(phone.isKey() && phone.page().devices.any { it.id == lost.id })

            // Said once.
            phone.session.shutdown()
            phone.launch().start()
            test.sync(phone)
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value)
            assertTrue(!phone.flow.endingAccessFile.exists())
        } finally { test.close() }
    }

    /** The person's yes counts for the row they saw, and a home that answers and refuses isn't called silent. */
    @Test(timeout = 300_000)
    fun aPasskeyPhoneAsksOnlyForWhatWasShown() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-shown")
        try {
            val phone = test.passkeyPhone(); val words = LibraryFlowWords("Taupe", "notes")
            val lost = phone.page().devices.single { !it.isThisDevice }
            test.closesPrompt = true
            phone.flow.removeDevice(lost.copy(makesThisDeviceAKey = false))
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, phone.flow.notice.value)
            assertTrue(test.closesPrompt && !phone.isKey())
            note(phone.session, "one")
            phone.heard = { if (it.method != HttpMethod.GET) HttpAnswer(507u, listOf(Header("Content-Type", "application/json")), """{"result":"refused:overQuota"}""".toByteArray()) else null }
            phone.flow.removeDevice(lost)
            val refused = LibraryFlowNotice.HomeRefusedChanges(LibraryRefusal.HOME_FULL)
            assertEquals<LibraryFlowNotice?>(refused, phone.flow.notice.value, "${phone.session.state.value.syncStatus}")
            assertTrue(words.notice(refused).endsWith("Nothing was changed."))
            assertTrue(test.closesPrompt && !phone.isKey() && !phone.flow.endingAccessFile.exists(), "nobody was asked")
            phone.heard = { null }
        } finally { test.close() }
    }

    /** What else there is to say of the removed device doesn't take the place of what became of this one, nor the other way round. */
    @Test(timeout = 300_000)
    fun aPasskeyPhoneSaysTheRestToo() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-both")
        try {
            val phone = test.passkeyPhone(); val lost = test.phoneNamed("Lost")
            val pad = test.Phone("Pad")
            pad.flow.start(); pad.flow.signInWithPasskey(phone.page().libraryAddress!!); test.sync(pad); test.sync(phone); test.sync(lost)
            val name = phone.page().devices.single { it.name.endsWith("Pad") }.name
            // An older key with the pad's name.
            lost.session.appointHomes(listOf(), AdditionalController(SoftwareKeys(), name, ColophonDevice.OWNER_ROLES))
            test.sync(lost); test.sync(phone)
            val row = phone.page().devices.single { it.name == name }
            // Someone couldn't follow the removal: it runs again after the person's answer.
            val old = LibraryLeftBehind("a", "Old tablet")
            phone.signing = {
                if (phone.isKey() && old.id !in currentCoroutineContext()[LeavingBehindChosen]?.ids.orEmpty()) throw SessionError.LeavesBehind(listOf(old))
            }
            phone.flow.removeDevice(row)
            assertEquals(LibraryLeavingBehind(listOf(old)), phone.flow.leavingBehind.value, "${phone.flow.notice.value} ${phone.session.lastError}")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, phone.flow.notice.value)
            assertTrue(phone.isKey() && phone.page().devices.any { it.id == row.id })
            phone.flow.continueLeavingBehind()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKeyAnd(LibraryFlowNotice.RemovedDeviceMayHoldKey(row.name)), phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(phone.page().devices.none { it.id == row.id })
        } finally { test.close() }
    }

    /** An agent's access ends the same way. Where changes wait nothing is started, and a key put aside is not called a key. */
    @Test(timeout = 300_000)
    fun aPasskeyPhoneEndsAnAgentsAccess() = runBlocking<Unit> {
        val test = PhonesAtAHome("passkey-agent")
        try {
            val phone = test.passkeyPhone(); val lost = test.phoneNamed("Lost"); val words = LibraryFlowWords("Taupe", "notes")
            val keys = SoftwareKeys(); val public = keys.publicKeys()
            val raw = AccountRequest.prepare(RequestSpec(lost.session.libraryId!!, public.signing, public.agreement, "Book helper", AccountMemberKind.AGENT,
                """{"records":[{"access":"read","namespace":"notes"}]}""", accountFormatDate(test.now.get() - 1000), null, null, listOf())).use { r ->
                r.finish(Signature(keys.sign(r.step().body), null, null)).raw
            }
            val asked = lost.session.scanRequest(raw)
            lost.session.approve(asked.request, asked.pairing, ServiceGrant(listOf(), records = listOf("notes")))
            test.sync(lost); test.sync(phone)
            val row = phone.page().access.single()
            assertTrue(row.makesThisDeviceAKey && words.confirmEndAccess(row).lines.any { "becomes a key of your library" in it })

            // Its own key as someone put it aside: nothing here makes it a key again, and nothing says so.
            val st = phone.session.state.value; val own = assertNotNull(phone.flow.deviceOwnerId)
            val aside = st.libraryKeys.first { it.holder != null }.copy(id = own, holder = st.memberId, suspended = true)
            assertTrue(!phone.flow.becomesKeyToEndAccess(st.copy(libraryKeys = st.libraryKeys + aside)))
            assertTrue(!phone.flow.becomesKeyToEndAccess(st.copy(libraryKeys = st.libraryKeys + aside.copy(suspended = false, roles = listOf(com.luff.colophon.ControllerRole.APPROVE)))))
            assertTrue(phone.flow.becomesKeyToEndAccess(st))

            phone.flow.removeAccess(row)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(phone.isKey() && phone.page().access.isEmpty())
        } finally { test.close() }

        val slow = PhonesAtAHome("passkey-waits")
        try {
            val phone = slow.passkeyPhone(); val lost = slow.phoneNamed("Lost")
            val veto = lost.page().keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            lost.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"$veto"}}""")
            slow.sync(lost); slow.sync(phone)
            slow.closesPrompt = true
            phone.flow.removeDevice(phone.page().devices.single { !it.isThisDevice })
            assertIs<LibraryFlowNotice.ChangeNeedsProposal>(phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(slow.closesPrompt && !phone.isKey(), "nobody was asked")
            assertTrue(phone.page().devices.none { it.makesThisDeviceAKey }, "nothing is started here, so the question doesn't say so")
        } finally { slow.close() }
    }

    /** A phone let in without the passkey can't remove anyone, and becomes nothing. */
    @Test(timeout = 300_000)
    fun aPhoneWithoutThePasskeyBecomesNoKey() = runBlocking<Unit> {
        val test = PhonesAtAHome("no-passkey")
        try {
            val lost = test.Phone("Lost"); val phone = test.Phone("Phone"); val address = test.library(lost)
            phone.flow.start(); phone.flow.askAnotherDevice(address)
            lost.flow.allow(assertNotNull(lost.flow.read(phone.waiting.code, RequestSource.CAMERA)))
            test.sync(lost)
            phone.flow.checkWaiting()
            test.sync(phone)
            val row = phone.page().devices.single { !it.isThisDevice }
            assertTrue(!row.makesThisDeviceAKey)
            phone.flow.removeDevice(row)
            assertNotNull(phone.flow.notice.value)
            assertTrue(!phone.isKey() && phone.page().devices.any { it.id == row.id })
        } finally { test.close() }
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
            phone.flow.removeDevice(row)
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
            failsOnceSent { phone.flow.removeDevice(gone) }
            assertEquals<LibraryFlowNotice?>(null, phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(device("Pad") == null && !holds(gone.keyId!!))
            sync(phone)

            // The prompt for the key's removal is closed: the device is out, and the person hears that its key is not.
            val other = assertNotNull(device("Watch"))
            test.closesPrompt = true
            phone.flow.removeDevice(other)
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
            phone.flow.removeDevice(lost)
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
            assertTrue(row.offeredKey == null && "may hold a key" in words.device(row) && words.confirmRemoveDevice(row).lines.any { "which stays" in it })
            phone.flow.removeDevice(row)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.RemovedDeviceMayHoldKey(name), phone.flow.notice.value, "${phone.session.lastError}")
            assertTrue(page().devices.none { it.id == row.id } && phone.session.libraryKeys.any { it.id == key.id })
            val left = page().removedDeviceKeys.single()
            assertEquals(Triple(key.id, name, true), Triple(left.id, left.removedDevice, left.removedDeviceIsByName))
            assertTrue("may still hold a key" in words.removedDeviceKey(left))
        } finally { test.close() }
    }

    /** Such a key goes along only when the person says so, and only the one they were shown. */
    @Test(timeout = 300_000)
    fun aKeyADeviceMayHoldGoesWithItWhenThePersonSaysSo() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-also")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val older = SoftwareKeys(); val id = KeyCustody.keyId(older)
            val words = LibraryFlowWords("Taupe", "notes")
            val address = test.olderLibrary(phone, older)
            test.madeAKey(tablet, address)
            fun page() = tablet.flow.facts(tablet.session.state.value)
            val row = page().devices.single { !it.isThisDevice }
            assertEquals(id to "Owner", row.offeredKey?.id to words.alsoRemoveKey(row)?.substringAfter("“")?.substringBefore("”"))
            assertTrue(row.mayHoldKey && row.keyId != null && row.keyId != id, "$row")
            assertTrue(words.confirmRemoveDevice(row).lines.any { "which stays unless you choose to remove it too" in it })
            // Nobody was shown a choice there.
            tablet.flow.removeDevice(row.copy(offeredKey = null), alsoKey = true)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.AccessChanged, tablet.flow.notice.value)
            assertEquals(listOf(row.id), page().devices.filter { !it.isThisDevice }.map { it.id })

            tablet.flow.removeDevice(row, alsoKey = true)
            assertEquals<LibraryFlowNotice?>(null, tablet.flow.notice.value, "${tablet.session.lastError}")
            val left = page()
            assertTrue(left.devices.all { it.isThisDevice } && left.keys.none { it.id == id || it.id == row.keyId } && left.removedDeviceKeys.isEmpty())
        } finally { test.close() }
    }

    /** The device is out and the change that removes the chosen key fails: the person hears which key stays, and Keys goes on saying it. */
    @Test(timeout = 300_000)
    fun aChosenKeyThatCouldNotBeRemovedIsSaidToStay() = runBlocking<Unit> {
        val test = PhonesAtAHome("remove-also-fails")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet"); val older = SoftwareKeys(); val id = KeyCustody.keyId(older)
            val words = LibraryFlowWords("Taupe", "notes")
            test.madeAKey(tablet, test.olderLibrary(phone, older))
            fun page() = tablet.flow.facts(tablet.session.state.value)
            val row = page().devices.single { !it.isThisDevice }
            tablet.signing = { if (page().devices.none { it.id == row.id } && page().keys.none { it.id == row.keyId }) throw IllegalStateException("not now") }
            tablet.flow.removeDevice(row, alsoKey = true)
            tablet.signing = {}
            val said = LibraryFlowNotice.RemovedDeviceKeyStays(row.name, "Owner", wasChosen = true)
            assertEquals<LibraryFlowNotice?>(said, tablet.flow.notice.value, "${tablet.session.lastError}")
            assertTrue("the key “Owner”, which you chose to remove too," in words.notice(said) && "its key" !in words.notice(said), words.notice(said))
            assertTrue(page().devices.none { it.id == row.id })
            assertEquals(listOf(id), page().removedDeviceKeys.map { it.id })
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
            tablet.flow.removeDevice(lost)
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
            // One was let in since, under its name or another: the key may be either's. One that was in before is another.
            val back = out.copy(members = out.members + now.members.single { it.id == lost.id }.copy(id = "back", since = 98uL))
            fun other(since: ULong) = out.copy(members = out.members + now.members.single { it.id == lost.id }.copy(id = "back", label = "New phone", since = since))
            assertEquals(listOf(true, false), listOf(other(100uL), other(98uL)).map { page(it).removedDeviceKeys.single().removedDeviceMayBeBack })
            // A computer called after the key works with it, whichever device was first: nobody is told to remove it.
            fun computer(gone: ULong?) = now.copy(members = now.members.map { if (it.id == lost.id) it.copy(label = "Owner", revokedAt = gone) else it } +
                now.members.single { it.id == lost.id }.copy(id = "computer", label = "Owner's device", since = 90uL))
            val works = page(computer(null)).devices.filter { it.id == lost.id || it.id == "computer" }.associate { it.name to (it.mayHoldKey to it.offeredKey) }
            assertEquals(mapOf("Owner" to (false to null), "Owner's device" to (true to null)), works)
            assertTrue(page(computer(99uL)).removedDeviceKeys.isEmpty())
            // A computer that got a key of its own later, under the same name: the first key is still the first device's.
            fun SessionState.withLater() = copy(libraryKeys = libraryKeys + libraryKeys.single { it.id == made }.copy(id = "later", holder = null, addedSeq = 95uL))
            val apart = page(computer(null).withLater()).devices.filter { it.id == lost.id || it.id == "computer" }.associate { it.name to (it.mayHoldKey to it.offeredKey?.id) }
            assertEquals(mapOf("Owner" to (true to made), "Owner's device" to (false to null)), apart)
            assertEquals(listOf(made to "Owner"), page(computer(99uL).withLater()).removedDeviceKeys.map { it.id to it.removedDevice })
            // Let in again under the same ID and another name, it holds the key: nothing else is guessed from the key's name.
            val renamed = computer(99uL).let { st -> st.copy(members = st.members.filter { it.id != "computer" } + now.members.single { it.id == lost.id }.copy(label = "New phone", since = 100uL)) }
            assertTrue(page(renamed).removedDeviceKeys.isEmpty())
            val either = page(back).removedDeviceKeys.single()
            assertTrue(either.removedDeviceMayBeBack && "if one shows it as its own key, keep it. If none does, remove it." in words.removedDeviceKey(either), words.removedDeviceKey(either))
            assertEquals("Owner", row.offeredKey?.name)
            // The computer that made the library works with this key.
            val computer = page(now.copy(members = now.members.map { if (it.id == lost.id) it.copy(label = "Owner's device") else it }))
            assertEquals(true to null, computer.devices.single { it.id == lost.id }.let { it.mayHoldKey to it.offeredKey })
            // An app that made the library: its key is said to stay, and marked once it is out.
            fun app(st: SessionState) = st.copy(members = st.members.map { if (it.id == lost.id) it.copy(kind = AccountMemberKind.APP) else it })
            val maker = page(app(now)).access.single { it.id == lost.id }
            assertTrue(maker.mayHoldKeyName == "Owner" && words.confirmEndAccess(maker).lines.any { "the key “Owner”" in it && "which stays" in it })
            assertEquals(listOf(made), page(app(out)).removedDeviceKeys.map { it.id })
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
            phone.flow.removeDevice(row)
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

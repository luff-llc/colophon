package com.luff.colophon.session

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * An Android app's own key becomes a key of the library (`DeviceLibraryFlowKeys.kt`): with the passkey it was let in by,
 * by a computer's `colophon keys add <line>`, and after the library's waiting time; and a passkey is replaced without
 * leaving a second one behind. With a home (the REAL relay) where another app or device is involved.
 */
class DeviceKeysTest {
    private val homeBase = "https://home-keys.test/v1/libraries/"
    private class PromptClosed : Exception("the person closed the prompt")
    private class NoPasskeyHere : Exception("the passkey is on another device")

    /** A passkey that counts every system prompt: an assertion, or a PRF evaluation of its own. */
    private class Prompted(val key: TestPasskey, val prompts: AtomicInteger) : AsyncKeyProvider by key {
        var closes = false
        private fun prompt() { prompts.incrementAndGet(); if (closes) throw PromptClosed() }
        override suspend fun assert(challenge: String, prfSalt: ByteArray?): KeyAssertion? { prompt(); return key.assert(challenge, prfSalt) }
        override suspend fun prf(salt: ByteArray): SecretBytes? { prompt(); return key.prf(salt) }
    }

    /** The phone's passkeys, stored and restored by descriptor as Credential Manager's are. */
    private class Passkeys(val made: MutableList<Prompted> = ArrayList()) : LibraryPasskeys {
        val prompts = AtomicInteger()
        /** The one this device has, of all that were made; null: every one. */
        var here: Prompted? = null
        /** The credentials each prompt offered, where it offered several. */
        val offered = ArrayList<List<ByteArray>>()
        private fun isHere(key: Prompted) = here.let { it == null || it === key }
        /** The next passkey is made, but its first prompt after that is closed. */
        var closesNext = false
        override suspend fun register(account: String, name: String): RegisteredPasskey {
            val key = Prompted(TestPasskey(credential = byteArrayOf(7, made.size.toByte())), prompts)
            key.closes = closesNext
            made.add(key)
            return RegisteredPasskey(key, descriptor(key))
        }
        suspend fun descriptor(key: Prompted): ByteArray = OwnerPasskey.of(key.keyDescriptor())!!.registrationDescriptor()
        override fun authenticator(): PasskeyAuthenticator = (here ?: made.last()).let { mine -> object : PasskeyAuthenticator by mine.key.authenticator() {
            override suspend fun getAmong(challenge: String, credentials: List<ByteArray>): PasskeyGet {
                offered.add(credentials)
                if (mine.closes) throw PromptClosed()
                if (credentials.none { it.contentEquals(mine.key.credential) }) throw NoPasskeyHere()
                return mine.key.authenticator().get(challenge, null)
            }
        } }
        override fun restore(descriptor: ByteArray): AsyncKeyProvider {
            val credential = Base64.getDecoder().decode(Json.obj(descriptor.decodeToString())!!.string("credential"))
            val key = made.first { it.key.credential.contentEquals(credential) }
            return if (isHere(key)) key else object : AsyncKeyProvider by key {
                override suspend fun assert(challenge: String, prfSalt: ByteArray?): KeyAssertion? = throw NoPasskeyHere()
                override suspend fun prf(salt: ByteArray): SecretBytes? = throw NoPasskeyHere()
            }
        }
        override fun isMissing(error: Throwable) = error is NoPasskeyHere
        override fun isCancellation(error: Throwable) = error is PromptClosed
    }

    private inner class App(val name: String, private val phone: MutableList<App>, private val transport: HomeTransport?, now: () -> Long = System::currentTimeMillis) {
        val medium = MemoryMedium()
        val dir: File = Files.createTempDirectory("colophon-device-keys-").toFile()
        val notes = FileDeviceNote(File(dir, "note.json"))
        val owner = SoftwareKeys()
        private val answers = DeviceSiblingAnswers(notes, medium)
        val device = DeviceApp(appName = name, deviceLabel = "Pixel", namespaces = listOf("notes"), medium = medium,
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = notes,
            siblings = { phone.filter { it !== this }.map { it.sibling() } }, homeTransport = transport, now = now)
        private var flow: DeviceLibraryFlow? = null
        private fun sibling() = object : DeviceSibling {
            override val name = this@App.name
            override suspend fun note() = answers.note()
            override suspend fun authority(account: String) = answers.authority(account)
        }
        /** The app launched (again): the same key, records and files, a new process. */
        suspend fun launch(settings: LibraryFlowSettings, passkeys: LibraryPasskeys): DeviceLibraryFlow {
            flow?.session?.shutdown()
            return DeviceLibraryFlow(device, settings, passkeys, owner).also { flow = it; it.start() }
        }
        suspend fun close() { flow?.session?.shutdown(); dir.deleteRecursively() }
    }

    /** One relay, made when the library that it keeps is known. */
    private inner class Home(private val clock: (() -> Long)? = null) {
        var relay: RelayHome? = null
        /** Before that it does not answer: a home is asked what it reads before a library is made there. */
        val transport = HomeTransport { request -> (relay ?: throw HomeTransportException.Offline("not started")).transport().send(request) }
        fun request(account: String): ByteArray {
            val home = relay ?: RelayHome("$homeBase$account", clock).also { relay = it; it.start(account) }
            return home.memberRequest(account)
        }
        fun settings(app: String) = LibraryFlowSettings(appName = app, relyingParty = "id.example.com", homeFor = { "$homeBase$it/" },
            homeLabel = "Test home", homeRequest = { account, _ -> request(account) }, now = clock ?: System::currentTimeMillis)
    }

    private fun DeviceLibraryFlow.open() = assertIs<LibraryFlowState.Open>(state.value, "${notice.value}").session
    private fun DeviceLibraryFlow.page() = facts(open().state.value)
    private fun DeviceLibraryFlow.ownKey() = page().keys.singleOrNull { it.kind == LibraryKey.Kind.THIS_DEVICE }

    @Test(timeout = 600_000)
    fun thePasskeyMakesAnAppAKeyAndIsReplaced() = runBlocking<Unit> {
        val home = Home()
        val phone = ArrayList<App>()
        try {
            val passkeys = Passkeys()
            val taupe = App("Taupe", phone, home.transport).also { phone.add(it) }
            val first = taupe.launch(home.settings("Taupe"), passkeys)
            first.startNewLibrary()
            assertEquals(null, first.page().becomeKey, "the app that made the library is a key of it")
            first.addPasskey()
            assertEquals(null, first.notice.value)
            settle(first.open())

            // Tawny is let in with the passkey, and closes the prompt once: nothing is signed or left waiting.
            val tawny = App("Tawny", phone, home.transport).also { phone.add(it) }
            var second = tawny.launch(home.settings("Tawny"), passkeys)
            second.letIn()
            assertEquals(BecomeKey.WithPasskey, second.page().becomeKey)
            passkeys.made[0].closes = true
            second.makeThisDeviceAKey()
            assertEquals(LibraryFlowNotice.PasskeyCancelled, second.notice.value)
            assertEquals(null, second.ownKey())
            passkeys.made[0].closes = false

            // Its own key: the passkey opens the library, agrees to the change and signs it.
            var prompts = passkeys.prompts.get()
            second.makeThisDeviceAKey()
            assertEquals(LibraryFlowNotice.BecameKey, second.notice.value)
            assertTrue(passkeys.prompts.get() - prompts in 1..3, "${passkeys.prompts.get() - prompts} prompts")
            assertEquals(null, second.page().becomeKey)
            assertEquals("Tawny on Pixel", second.ownKey()?.name)
            assertTrue(second.ownKey()!!.let { it.changesKeys && !it.isWaiting && !it.isLastOwner })
            val own = second.open().libraryKeys.single { it.id == tawny.owner.id }
            assertEquals(second.open().memberId, own.holder)
            assertEquals(ColophonDevice.OWNER_ROLES.toSet(), own.roles.toSet())
            assertEquals(tawny.owner.id, second.page().devices.single { it.isThisDevice }.keyId)
            settle(second.open())

            // It signs from now on without a prompt. After a relaunch the passkey this app came in with signs again, until
            // the keys are checked.
            for ((name, asks) in listOf("Sepia" to false, "Fawn" to true, "Umber" to false)) {
                if (name == "Umber") second.checkKeys()
                prompts = passkeys.prompts.get()
                val asking = App(name, mutableListOf(), home.transport)
                try {
                    val address = LibraryAddress.parse(second.page().libraryAddress!!)!!
                    val read = assertNotNull(second.read(P256.base64url(ColophonDevice.askToJoin(asking.device, address)), RequestSource.CAMERA), "${second.letInProblem.value}")
                    second.allow(read)
                    assertEquals(null, second.notice.value)
                    assertTrue(second.page().devices.any { it.name == "$name on Pixel" })
                } finally { asking.close() }
                assertEquals(asks, passkeys.prompts.get() > prompts, "$name: ${passkeys.prompts.get() - prompts} prompts")
                settle(second.open())
                if (name == "Sepia") second = tawny.launch(home.settings("Tawny"), passkeys)
            }

            // The passkey is replaced. The first try stops at the new passkey's prompt; the next goes on with the same one.
            settle(first.open())
            val old = first.page().keys.single { it.kind == LibraryKey.Kind.PASSKEY }
            passkeys.closesNext = true
            first.replaceKey(old.id)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyCancelled, first.notice.value)
            assertTrue(first.page().keys.none { it.isWaiting } && first.page().canChangeKeys)
            assertEquals(2, passkeys.made.size)
            passkeys.made[1].closes = false
            first.replaceKey(old.id)
            assertEquals(null, first.notice.value)
            assertEquals(2, passkeys.made.size, "no second new passkey")
            val new = first.page().keys.single { it.kind == LibraryKey.Kind.PASSKEY }
            assertEquals(KeyCustody.keyId(passkeys.made[1]), new.id)
            assertTrue(!new.isWaiting)
            assertEquals(new.id, taupe.notes.read()?.passkey)
            settle(first.open())

            // Tawny, still open, follows the new passkey, and its own key stays.
            settle(second.open())
            eventually("Tawny follows the new passkey") { tawny.notes.read()?.passkey == new.id }
            assertTrue(second.ownKey()!!.changesKeys)
            first.removeDevice(first.page().devices.single { it.id == second.open().memberId })
            assertEquals(null, first.notice.value)
            assertTrue(first.open().libraryKeys.none { it.id == tawny.owner.id })
        } finally {
            phone.forEach { it.close() }
            home.relay?.stop()
        }
    }

    /** The passkey an app came in with is gone, and the library has two others: only the person's answer says which one is here. */
    @Test(timeout = 600_000)
    fun ofSeveralPasskeysTheOneOnThisDeviceSigns() = runBlocking<Unit> {
        val home = Home()
        val all = Passkeys()
        val taupe = App("Taupe", mutableListOf(), home.transport); val tawny = App("Tawny", mutableListOf(), home.transport)
        try {
            val first = taupe.launch(home.settings("Taupe"), all)
            first.startNewLibrary(); first.addPasskey()
            settle(first.open())
            val here = Passkeys(all.made)
            var second = tawny.launch(home.settings("Tawny"), here)
            second.signInWithPasskey(first.page().libraryAddress!!)
            settle(second.open())
            val old = first.page().keys.single { it.kind == LibraryKey.Kind.PASSKEY }.id
            repeat(2) { settle(first.open()); first.addPasskey(); assertEquals(null, first.notice.value) }
            first.removeKey(old)
            assertEquals(null, first.notice.value)
            settle(first.open())
            // This device has the older of the two; the newest is on another one.
            val mine = all.made[1]; val newest = all.made[2]; val newestId = KeyCustody.keyId(newest)
            here.here = mine
            settle(second.open())
            eventually("Tawny notes a passkey the library has") { tawny.notes.read()?.passkey == newestId }
            assertTrue(here.offered.isEmpty(), "nobody is asked before a step needs the passkey")

            // A closed prompt changes nothing, and after a relaunch too the next step offers them all again.
            mine.closes = true
            second.makeThisDeviceAKey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyCancelled, second.notice.value)
            mine.closes = false
            second = tawny.launch(home.settings("Tawny"), here)
            second.makeThisDeviceAKey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.BecameKey, second.notice.value)
            assertEquals(List(2) { listOf(newest, mine).map { k -> k.key.credential.toList() } }, here.offered.map { o -> o.map { it.toList() } })
            // The one that answered is noted, so nobody is asked which again.
            assertEquals(KeyCustody.keyId(mine), tawny.notes.read()?.passkey)
            assertEquals(all.descriptor(mine).toList(), File(tawny.device.privateDirectory, "library-passkey.json").readBytes().toList())
            settle(second.open())
            second = tawny.launch(home.settings("Tawny"), here)
            val prompts = mine.prompts.get()
            second.replaceKey(newestId)
            assertTrue(mine.prompts.get() > prompts, "the passkey here signs: ${second.notice.value}")
            assertEquals(2, here.offered.size)
        } finally { taupe.close(); tawny.close(); home.relay?.stop() }
    }

    @Test(timeout = 600_000)
    fun aComputerMakesAnAppAKey() = runBlocking<Unit> {
        val home = Home()
        val phone = ArrayList<App>()
        val dir = Files.createTempDirectory("colophon-computer-").toFile()
        val computer = ColophonSession(SessionConfiguration(memberLabel = "MacBook's device", namespaces = listOf("notes"),
            memberKind = com.luff.colophon.AccountMemberKind.DEVICE, medium = MemoryMedium(), privateDirectory = dir, keys = SoftwareKeys(),
            ownerController = SoftwareKeys(), homes = listOf(), createWithoutHome = true, deviceSecrets = MemoryDeviceSecrets()))
        try {
            computer.create()
            val account = computer.libraryId!!
            computer.appointHomes(listOf(HomeConfiguration("$homeBase$account/", "Test home", request = { home.request(it) }, transport = home.transport)))
            settle(computer)

            val tawny = App("Tawny", phone, home.transport).also { phone.add(it) }
            val passkeys = Passkeys()
            val flow = tawny.launch(home.settings("Tawny"), passkeys)
            flow.askAnotherDevice("$account https://home-keys.test")
            val waiting = assertIs<LibraryFlowState.Waiting>(flow.state.value, "${flow.notice.value}")
            val scanned = computer.scanRequest(DeviceLibraryFlow.requestEnvelope(waiting.code)!!)
            computer.approve(scanned.request, scanned.pairing)
            settle(computer)
            flow.checkAgain()
            settle(flow.open())

            assertEquals(BecomeKey.AtComputer("MacBook"), flow.page().becomeKey)
            assertEquals(false, flow.page().canChangeKeys)
            flow.makeThisDeviceAKey()
            val approval = assertNotNull(flow.keyApproval.value, "${flow.notice.value}")
            assertEquals("MacBook", approval.computer)
            flow.checkKeys()
            assertEquals(null, flow.notice.value)
            assertNotNull(flow.keyApproval.value, "still asked while the computer has not answered")

            // What `colophon keys add <line>` does: the change that carries the proven key. The next sync finds it.
            computer.performAct("device.add", askedFor(approval, flow))
            settle(computer)
            settle(flow.open())
            eventually("the app says that it is a key") { flow.notice.value == LibraryFlowNotice.BecameKey }
            assertEquals(null, flow.keyApproval.value)
            assertEquals(null, flow.page().becomeKey)
            assertTrue(flow.page().canChangeKeys && flow.ownKey()!!.changesKeys)
            // It changes the library's keys itself: the passkey is added from here.
            flow.addPasskey()
            assertEquals(null, flow.notice.value)
            assertEquals(LibraryProtection.PASSKEY, flow.page().protection)
        } finally {
            computer.shutdown(); dir.deleteRecursively()
            phone.forEach { it.close() }
            home.relay?.stop()
        }
    }

    /** The act `colophon keys add` makes of the command's line. */
    private fun askedFor(approval: LibraryKeyApproval, flow: DeviceLibraryFlow): String {
        val asked = Json.obj(Base64.getUrlDecoder().decode(approval.command.removePrefix("colophon keys add ")).decodeToString())!!
        assertEquals(1L, asked.long("keyRequest"))
        assertEquals(flow.open().libraryId, asked.string("account"))
        val controller = asked.obj("controller")!!
        assertEquals(flow.open().memberId, controller.string("holder"))
        return Json.write(mapOf("key" to controller + ("proof" to asked["proof"]), "standing" to "owner"))
    }
    private suspend fun eventually(what: String, met: () -> Boolean) {
        repeat(100) { if (met()) return; delay(50) }
        fail("not in time: $what")
    }

    @Test(timeout = 300_000)
    fun aKeyThatWaitsLetsNobodyInBeforeItsDate() = runBlocking<Unit> {
        val now = AtomicLong(System.currentTimeMillis())
        val home = Home(now::get)
        val dir = Files.createTempDirectory("colophon-computer-").toFile()
        val computer = ColophonSession(SessionConfiguration(memberLabel = "MacBook's device", namespaces = listOf("notes"),
            memberKind = com.luff.colophon.AccountMemberKind.DEVICE, medium = MemoryMedium(), privateDirectory = dir, keys = SoftwareKeys(),
            ownerController = SoftwareKeys(), homes = listOf(), createWithoutHome = true, deviceSecrets = MemoryDeviceSecrets(), now = now::get))
        val tawny = App("Tawny", mutableListOf(), home.transport, now::get)
        try {
            computer.create()
            val account = computer.libraryId!!
            computer.appointHomes(listOf(HomeConfiguration("$homeBase$account/", "Test home", request = { home.request(it) }, transport = home.transport)))
            settleAt(computer, now, home)
            val flow = tawny.launch(home.settings("Tawny"), Passkeys())
            flow.askAnotherDevice("$account https://home-keys.test")
            val scanned = computer.scanRequest(DeviceLibraryFlow.requestEnvelope(assertIs<LibraryFlowState.Waiting>(flow.state.value, "${flow.notice.value}").code)!!)
            computer.approve(scanned.request, scanned.pairing)
            computer.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${computer.libraryKeys.single().id}"}}""")
            settleAt(computer, now, home)
            flow.checkAgain()
            flow.letInByShortCode("K7Q4-MP2X")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.CannotLetIn, flow.notice.value)

            flow.makeThisDeviceAKey()
            computer.performAct("device.add", askedFor(assertNotNull(flow.keyApproval.value), flow))
            settleAt(computer, now, home)
            settleAt(flow.open(), now, home)
            val due = computer.notices.waiting.single().dueMs
            // Its row says when, offers nothing to finish, and letting a device in says what it waits for.
            assertTrue(flow.ownKey()!!.let { it.isWaiting && it.waitingUntilMs == due && !it.canFinish && !it.changesKeys }, "${flow.ownKey()}")
            assertEquals(null, flow.page().becomeKey)
            flow.checkKeys()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.KeyWaiting("Tawny on Pixel", due), flow.notice.value)
            flow.finishWaitingKey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.KeyWaiting("Tawny on Pixel", due), flow.notice.value)
            flow.letInByShortCode("K7Q4-MP2X")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.WaitsForKeyChange(due), flow.notice.value)
            assertEquals(false, flow.page().canChangeKeys)

            now.set(due + 60_000)
            home.relay!!.tick()
            settleAt(computer, now, home)
            computer.notices.waiting.singleOrNull()?.let { computer.enactChange(it.id) }
            settleAt(computer, now, home)
            settleAt(flow.open(), now, home)
            eventually("the app says that it is a key") { flow.notice.value == LibraryFlowNotice.BecameKey }
            assertTrue(flow.page().canChangeKeys && flow.ownKey()!!.let { it.changesKeys && !it.isWaiting })
        } finally { computer.shutdown(); dir.deleteRecursively(); tawny.close(); home.relay?.stop() }
    }

    @Test(timeout = 120_000)
    fun wherePasskeyChangesWaitNothingIsStarted() = runBlocking<Unit> {
        val now = AtomicLong(System.currentTimeMillis())
        val home = Home(now::get)
        val passkeys = Passkeys()
        val tawny = App("Tawny", mutableListOf(), home.transport, now::get)
        try {
            // An app whose owner key is the passkey it holds, in a library whose rules make changes wait an hour.
            val passkey = passkeys.register("", "").key as Prompted
            // The library's ID names its home's address, so the home comes once the library is made.
            val made = ColophonDevice.create(tawny.device, null, passkey)
            val account = made.libraryId!!
            made.appointHomes(listOf(HomeConfiguration("$homeBase$account/", "Test home", request = { home.request(it) }, transport = home.transport)))
            tawny.notes.write(tawny.notes.read()!!.copy(home = "$homeBase$account/", homeLabel = "Test home"))
            settleAt(made, now, home)
            made.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${KeyCustody.keyId(passkey)}"}}""")
            settleAt(made, now, home)
            made.shutdown()
            File(tawny.device.privateDirectory, "library-passkey.json").writeBytes(passkeys.descriptor(passkey))
            val settings = home.settings("Tawny")
            val flow = tawny.launch(settings, passkeys)
            assertEquals(BecomeKey.WithPasskey, flow.page().becomeKey)
            val prompts = passkeys.prompts.get()
            flow.makeThisDeviceAKey()
            assertTrue(assertIs<LibraryFlowNotice.ChangeNeedsProposal>(flow.notice.value).untilMs!! > now.get() + 3_500_000)
            val old = flow.page().keys.single()
            flow.replaceKey(old.id)
            assertIs<LibraryFlowNotice.ChangeNeedsProposal>(flow.notice.value)
            // Nothing was made or signed: no passkey nobody can finish, and no change nobody can end.
            assertEquals(listOf(prompts, 1), listOf(passkeys.prompts.get(), passkeys.made.size))
            assertEquals(old, flow.page().keys.single())
            assertTrue(flow.page().waitingChanges.isEmpty())
        } finally { tawny.close(); home.relay?.stop() }
    }

    /** Heads are published by hand: the delay counts from the home's recording. */
    private suspend fun settleAt(session: ColophonSession, now: AtomicLong, home: Home) {
        repeat(8) { round ->
            now.addAndGet(1000)
            val ok = session.syncNow()
            home.relay!!.tick()
            if (round >= 3 && ok && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return
        }
        fail("did not settle: ${session.phase} ${session.lastError} ${session.homeIssues}")
    }

    private suspend fun settle(session: ColophonSession) {
        repeat(40) { if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return; delay(150) }
        fail("did not settle: ${session.phase} ${session.lastError} ${session.homeIssues}")
    }
}

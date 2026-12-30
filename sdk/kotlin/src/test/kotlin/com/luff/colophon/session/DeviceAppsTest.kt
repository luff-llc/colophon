package com.luff.colophon.session

import com.luff.colophon.Pending
import com.luff.colophon.accountTypedAddress
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.minutes

/**
 * LUFF apps on one Android device (Colophon 0.6, `ColophonDevice`): each app its own member with its own key, the
 * library's passkey letting each in once. The journey, with a home (the REAL relay) and without one: the first app
 * creates the library with the passkey; a second app finds it through the first and is let in by the passkey; a third
 * likewise; each writes only its own kinds of data. Refused: apps that name different libraries (the person chooses)
 * and authority objects that are another library's.
 */
class DeviceAppsTest {
    private val base = "https://home-device.test/v1/accounts/kotlin"

    /** One app on the test device: its own medium, key, directory and note; its siblings are the other apps' answers. */
    private inner class App(val name: String, namespace: String, private val apps: MutableList<App>, home: RelayHome? = null,
                            transport: HomeTransport? = home?.transport(), now: () -> Long = System::currentTimeMillis) {
        val medium = MemoryMedium()
        val dir: File = Files.createTempDirectory("colophon-device-app-").toFile()
        val notes = FileDeviceNote(File(dir, "note.json"))
        val answers = DeviceSiblingAnswers(notes, medium)
        val device: DeviceApp = DeviceApp(appName = name, deviceLabel = "Test phone", namespaces = listOf(namespace), medium = medium,
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = notes,
            siblings = { apps.filter { it !== this }.map { it.sibling() } }, homeTransport = transport, now = now)
        val sessions = ArrayList<ColophonSession>()
        /** An app installed here that does not answer (stopped, mid-update). */
        var silent = false
        fun sibling() = object : DeviceSibling {
            override val name: String = this@App.name
            // Through the wire forms the Android provider carries.
            override suspend fun note() = if (silent) throw IllegalStateException("not answering") else answers.note()?.encoded()?.let(DeviceNote::decode)
            override suspend fun authority(account: String) = DeviceAuthority.unpack(DeviceAuthority.pack(answers.authority(account)))
        }
        fun keep(session: ColophonSession) = session.also { sessions.add(it) }
        suspend fun close() { sessions.forEach { it.shutdown() }; dir.deleteRecursively() }
    }

    /** What a launch finds, without the flow's screens: the core's machine over this app's facts. */
    private sealed class Launch {
        data object FirstOpen : Launch()
        class NeedsPasskey(val choice: LibraryChoice) : Launch() { val note get() = choice.note }
        class Choose(val choices: List<LibraryChoice>) : Launch()
        class Opened(val session: ColophonSession) : Launch()
        data object NotLetIn : Launch()
        class Other(val state: DeviceMachine.State) : Launch()
    }

    private suspend fun launched(app: DeviceApp, owner: AsyncKeyProvider): Launch {
        val facts = ColophonDevice.launchFacts(app, testLibrary = false)
        val step = DeviceMachine().step(DeviceMachine.Events.launch(facts.facts), System.currentTimeMillis())
        if (step.effects.any { it is DeviceMachine.Effect.OpenLibrary }) {
            return when (val opening = ColophonDevice.openOwn(app, owner)) {
                is OwnOpening.Opened -> Launch.Opened(opening.session)
                is OwnOpening.NotLetIn -> Launch.NotLetIn
            }
        }
        return when (val state = step.state) {
            DeviceMachine.State.FirstOpen -> Launch.FirstOpen
            is DeviceMachine.State.NeedsPasskey -> Launch.NeedsPasskey(facts.choices.single { it.note.account == state.library })
            is DeviceMachine.State.ChooseLibrary -> Launch.Choose(facts.choices)
            else -> Launch.Other(state)
        }
    }

    private suspend fun write(session: ColophonSession, namespace: String, id: String) =
        session.perform(DomainCommand(namespace, "note.put", Json.write(mapOf("id" to id, "text" to id))), session.observedRevision)

    @Test(timeout = 600_000)
    fun appsOnOneDeviceWithAHome() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val apps = ArrayList<App>()
        try {
            val passkey = TestPasskey()
            val taupe = App("Taupe", "notes", apps, relay).also { apps.add(it) }
            assertIs<Launch.FirstOpen>(launched(taupe.device, passkey))
            val home = HomeConfiguration("$base/", "Test home", request = { a -> relay.start(a); relay.memberRequest(a) }, transport = relay.transport())
            val first = taupe.keep(ColophonDevice.create(taupe.device, home, passkey))
            val account = first.libraryId!!
            write(first, "notes", "a")
            settle(first)

            // A second app: it finds the library through Taupe, asks the passkey once, and is in.
            val tawny = App("Tawny", "notes", apps, relay).also { apps.add(it) }
            val found = launched(tawny.device, passkey)
            assertIs<Launch.NeedsPasskey>(found)
            assertEquals(account, found.note.account)
            assertEquals("$base/", found.note.home)
            val before = passkey.assertCount
            ColophonDevice.adopt(tawny.device, found.choice)
            val second = tawny.keep(ColophonDevice.letIn(tawny.device, passkey.authenticator()) { passkey })
            assertTrue(second.phase == SessionPhase.Ready || second.phase == SessionPhase.Refreshing, "${second.phase} ${second.lastError}")
            assertTrue(passkey.assertCount - before <= 4, "passkey gets: ${passkey.assertCount - before}")
            assertEquals(KeyCustody.keyId(passkey), tawny.notes.read()?.passkey)
            write(second, "notes", "b")
            settle(second)

            // The library lists each app as its own member, by app and device.
            settle(first)
            val labels = first.state.value.members.filter { it.kind == com.luff.colophon.AccountMemberKind.DEVICE }.map { it.label }.toSet()
            assertEquals(setOf("Taupe on Test phone", "Tawny on Test phone"), labels)

            // A third app, then a relaunch of the second: it opens with no prompt.
            val sepia = App("Sepia", "notes", apps, relay).also { apps.add(it) }
            ColophonDevice.adopt(sepia.device, assertIs<Launch.NeedsPasskey>(launched(sepia.device, passkey)).choice)
            sepia.keep(ColophonDevice.letIn(sepia.device, passkey.authenticator()) { passkey })
            second.shutdown()
            val prompts = passkey.assertCount
            val reopened = launched(tawny.device, passkey)
            assertIs<Launch.Opened>(reopened)
            tawny.keep(reopened.session)
            assertEquals(prompts, passkey.assertCount, "an app already in opens without the passkey")
        } finally {
            apps.forEach { it.close() }
            relay.stop()
        }
    }

    @Test(timeout = 600_000)
    fun appsOnOneDeviceWithoutAHome() = runBlocking<Unit> {
        val apps = ArrayList<App>()
        try {
            val passkey = TestPasskey()
            val taupe = App("Taupe", "notes", apps).also { apps.add(it) }
            val first = taupe.keep(ColophonDevice.create(taupe.device, null, passkey))
            val account = first.libraryId!!
            write(first, "notes", "a")

            // The history comes from Taupe, verified; the passkey approves the second app's own request on this device.
            val tawny = App("Tawny", "notes", apps).also { apps.add(it) }
            ColophonDevice.adopt(tawny.device, assertIs<Launch.NeedsPasskey>(launched(tawny.device, passkey)).choice)
            assertTrue(ColophonDevice.hasAuthority(tawny.medium), "the history was taken from the other app")
            val second = tawny.keep(ColophonDevice.letIn(tawny.device, passkey.authenticator()) { passkey })
            assertTrue(second.phase == SessionPhase.Ready || second.phase == SessionPhase.Refreshing, "${second.phase} ${second.lastError}")
            assertEquals(account, second.libraryId)
            write(second, "notes", "b")

            // Taupe, opened again, takes Tawny's admission from Tawny and lists it.
            first.shutdown()
            val reopened = launched(taupe.device, passkey)
            assertIs<Launch.Opened>(reopened)
            taupe.keep(reopened.session)
            assertEquals(setOf("Taupe on Test phone", "Tawny on Test phone"), reopened.session.state.value.members.map { it.label }.toSet())

            // Another library's objects are refused, and so is anything that is not an authority object.
            val stranger = App("Fawn", "notes", mutableListOf())
            try {
                val other = stranger.keep(ColophonDevice.create(stranger.device, null, TestPasskey()))
                val foreign = DeviceAuthority.files(stranger.medium, other.libraryId!!, System.currentTimeMillis())
                assertTrue(foreign.isNotEmpty())
                refused { DeviceAuthority.import(foreign, MemoryMedium(), account, System.currentTimeMillis()) }
                val own = DeviceAuthority.files(taupe.medium, account, System.currentTimeMillis())
                refused { DeviceAuthority.import(own + ("records/x" to ByteArray(1)), MemoryMedium(), account, System.currentTimeMillis()) }
                assertTrue(DeviceAuthority.files(taupe.medium, other.libraryId!!, System.currentTimeMillis()).isEmpty())

                // Two apps in different libraries: a new app is never put in either silently; the person chooses.
                apps.add(stranger)
                val sepia = App("Sepia", "notes", apps).also { apps.add(it) }
                val choices = assertIs<Launch.Choose>(launched(sepia.device, passkey)).choices
                assertEquals(setOf(account, other.libraryId), choices.map { it.note.account }.toSet())
                assertEquals(null, sepia.notes.read())
            } finally { if (stranger !in apps) stranger.close() }
        } finally {
            apps.forEach { it.close() }
        }
    }

    /** The shared flow, as an app drives it: the first app opens at once, adds the passkey, a later app asks it once. */
    /** The home did not answer while the library was made: the next try, or the next launch, finishes that same library. */
    @Test(timeout = 300_000)
    fun aStoppedCreationIsFinished() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val apps = ArrayList<App>()
        try {
            val owner = SoftwareKeys()
            var answers = false
            val home = HomeConfiguration("$base/", "Test home", transport = relay.transport(), request = { a ->
                if (!answers) throw java.io.IOException("no connection")
                relay.start(a); relay.memberRequest(a)
            })
            val taupe = App("Taupe", "notes", apps, relay).also { apps.add(it) }
            assertFailsWith<SessionError.NotReady> { ColophonDevice.create(taupe.device, home, owner) }
            val library = DeviceAuthority.localLibrary(taupe.medium, System.currentTimeMillis())
            assertNotNull(library)
            assertEquals(null, taupe.notes.read())
            // A launch goes on with it, and asks for no second library.
            val step = DeviceMachine().step(DeviceMachine.Events.launch(ColophonDevice.launchFacts(taupe.device, testLibrary = false).facts),
                System.currentTimeMillis())
            assertTrue(step.effects.any { it is DeviceMachine.Effect.FinishNote && it.library == library }, "${step.effects}")
            // Still no connection: nothing is lost by trying.
            assertFailsWith<SessionError.NotReady> { ColophonDevice.create(taupe.device, home, owner) }
            answers = true
            val made = taupe.keep(ColophonDevice.create(taupe.device, home, owner))
            assertEquals(library, made.libraryId)
            assertEquals(DeviceNote(library, "$base/", "Test home", null), taupe.notes.read())
            write(made, "notes", "a")
            settle(made)
            assertEquals(1, made.homes.size)
            made.shutdown()
            assertIs<Launch.Opened>(launched(taupe.device, owner)).let { taupe.keep(it.session) }
            // A device in a library makes no second one.
            assertFailsWith<SessionError.DestinationChanged> { ColophonDevice.create(taupe.device, home, owner) }
        } finally {
            apps.forEach { it.close() }
            relay.stop()
        }
    }

    @Test(timeout = 600_000)
    fun theSharedFlow() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val apps = ArrayList<App>()
        val flows = ArrayList<DeviceLibraryFlow>()
        val local = App("Local", "notes", mutableListOf())
        try {
            val passkey = TestPasskey()
            var registeredHandle: ByteArray? = null
            val passkeys = object : LibraryPasskeys {
                override suspend fun register(account: String, name: String): RegisteredPasskey {
                    registeredHandle = account.toByteArray()
                    assertTrue(name.startsWith("LUFF library, made in Taupe, "), name)
                    return RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
                }
                override fun authenticator() = passkey.authenticator()
                override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
                override fun isCancellation(error: Throwable) = false
            }
            fun settings(name: String) = LibraryFlowSettings(appName = name, relyingParty = passkey.rp, homeFor = { "$base/" },
                homeLabel = "Test home", homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) })
            fun flow(app: App) = DeviceLibraryFlow(app.device, settings(app.name), passkeys, SoftwareKeys()).also { flows.add(it) }

            // The first app: the person chooses a new library; no prompt, a library at once, no passkey yet (the nudge).
            val taupe = App("Taupe", "notes", apps, relay).also { apps.add(it) }
            val first = flow(taupe)
            first.start()
            assertEquals(LibraryFlowState.FirstOpen, first.state.value)
            first.startNewLibrary()
            val opened = assertIs<LibraryFlowState.Open>(first.state.value)
            assertEquals(false, opened.hasPasskey)
            assertEquals(0, passkey.assertCount)
            write(opened.session, "notes", "a")
            // An address no home can have is refused as typed; a good one goes on to what a second home needs.
            first.addHome("https://h\u00f6me.example", null)
            assertEquals(LibraryFlowNotice.HomeAddressInvalid, first.notice.value)
            first.addHome(" HTTPS://Home.Example:443/ ", null)
            assertEquals(LibraryFlowNotice.HomeNeedsSecondKey, first.notice.value)

            // Two independent libraries. Empty counts still have a review bound to the exact pair and head.
            val source = local.keep(ColophonDevice.create(local.device, null, SoftwareKeys()))
            val review = first.previewRemoveImported(source)
            assertEquals(source.libraryId, review.sourceLibrary)
            assertEquals(opened.session.libraryId, review.keptLibrary)
            assertTrue(review.counts.isEmpty())
            refused { first.removeImported(opened.session, review) }
            refused { source.removeImported(opened.session, review) }
            source.lock()
            try {
                kotlin.test.assertFailsWith<SessionError> { first.removeImported(source, review) }
            } finally { source.unlock() }
            val saved = taupe.notes.read()!!
            taupe.notes.write(saved.copy(account = review.sourceLibrary))
            try { refused { first.removeImported(source, review) } } finally { taupe.notes.write(saved) }

            // A second app before the passkey exists: it knows the library but cannot get in alone.
            val tawny = App("Tawny", "notes", apps, relay).also { apps.add(it) }
            val second = flow(tawny)
            second.start()
            assertIs<LibraryFlowState.NeedsPasskey>(second.state.value)
            assertEquals(LibraryFlowNotice.NoPasskeyYet(listOf("Taupe")), second.notice.value)

            // The person adds the passkey in the first app: the library gets its home in the same change.
            first.addPasskey()
            assertEquals(null, first.notice.value)
            assertEquals(true, assertIs<LibraryFlowState.Open>(first.state.value).hasPasskey)
            assertEquals(opened.session.libraryId, registeredHandle?.toString(Charsets.UTF_8), "the passkey's user handle is the library ID")
            assertEquals("$base/", taupe.notes.read()?.home)
            settle(opened.session)
            // The Library page: this phone's key and the passkey, both able to change keys, each dated; one device;
            // the address another device types; no key or home that can't be removed is offered for removal.
            val page = first.facts(opened.session.state.value)
            assertEquals(setOf(LibraryKey.Kind.THIS_DEVICE, LibraryKey.Kind.PASSKEY), page.keys.map { it.kind }.toSet(), "${page.keys}")
            assertTrue(page.keys.all { it.changesKeys && !it.isLastOwner && it.madeMs != null }, "${page.keys}")
            assertEquals(LibraryProtection.PASSKEY, page.protection)
            assertTrue(page.canChangeKeys)
            assertEquals(listOf(true), page.devices.map { it.isThisDevice })
            assertEquals("${opened.session.libraryId} $base/", page.libraryAddress)
            first.removeHome(page.homes.single().id)
            assertEquals(LibraryFlowNotice.HomeCannotRemove, first.notice.value)
            // A code that is not a request is refused with words, not an error.
            assertEquals(null, first.read("not a code", RequestSource.CAMERA))
            assertEquals(LetInProblem.NotARequest, first.letInProblem.value)
            // Adding the passkey changed the authority head, even though both counts are still empty.
            refused { first.removeImported(source, review) }

            // The second app now: one passkey prompt, then in, and in again at its next launch with no prompt.
            second.start()
            assertIs<LibraryFlowState.NeedsPasskey>(second.state.value)
            second.letIn()
            val joined = assertIs<LibraryFlowState.Open>(second.state.value, "${second.notice.value}")
            assertEquals(opened.session.libraryId, joined.session.libraryId)
            // It signs with the passkey it came in with; the app that made the library with its own key. That is each app's own.
            assertEquals(false to true, taupe.notes.read()!!.signsWithPasskey to tawny.notes.read()!!.signsWithPasskey)
            assertFalse(DeviceSiblingAnswers(tawny.notes, tawny.medium).note()!!.signsWithPasskey)
            write(joined.session, "notes", "b")
            // Changing access only gives more: an end before the one it has is refused, not passed over.
            opened.session.syncNow()
            val letIn = joined.session.memberId!!
            fun ends() = opened.session.state.value.members.single { it.id == letIn }.expiresMs
            val had = ends()
            first.changeAccess(letIn, listOf(), listOf(), listOf("notes"), System.currentTimeMillis() + 60_000)
            assertEquals(LibraryFlowNotice.CouldNotFinish, first.notice.value)
            assertEquals(had, ends())
            joined.session.shutdown()
            val prompts = passkey.assertCount
            val relaunch = flow(tawny)
            relaunch.start()
            assertIs<LibraryFlowState.Open>(relaunch.state.value)
            assertEquals(prompts, passkey.assertCount)
        } finally {
            local.close()
            flows.forEach { it.session?.shutdown() }
            apps.forEach { it.close() }
            relay.stop()
        }
    }

    /** A passkey added while changes wait protects nothing until it is finished: in the library, but with no way in of its own yet. */
    @Test(timeout = 300_000)
    fun aPasskeyThatWaitedIsNotCalledAWayInUntilItIsFinished() = runBlocking<Unit> {
        val now = AtomicLong(System.currentTimeMillis())
        val relay = RelayHome(base, clockSource = now::get)
        val passkey = TestPasskey()
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
            override fun authenticator() = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        val settings = LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Test home",
            homeRequest = { a, _ -> relay.memberRequest(a) }, now = now::get)
        val app = App("Taupe", "notes", mutableListOf(), relay, now = now::get)
        val owner = SoftwareKeys()
        val flow = DeviceLibraryFlow(app.device, settings, passkeys, owner)
        try {
            flow.start(); flow.startNewLibrary()
            val session = app.keep(assertIs<LibraryFlowState.Open>(flow.state.value).session)
            assertEquals(HomesAppointment.Done, session.appointHomes(listOf(HomeConfiguration("$base/", request = { relay.start(it); relay.memberRequest(it) },
                transport = relay.transport()))))
            session.stopSync()
            suspend fun sync() { repeat(3) { now.addAndGet(1000); session.syncNow(); relay.tick() } }
            sync()
            session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${KeyCustody.keyId(owner)}"}}""")
            flow.addPasskey()
            session.stopSync()
            assertIs<LibraryFlowNotice.KeyWaiting>(flow.notice.value)
            fun row() = flow.facts(session.state.value).let { page -> page.protection to page.keys.single { it.kind == LibraryKey.Kind.PASSKEY } }
            assertTrue(row().second.isWaiting && !row().second.isUnfinished)
            sync()
            now.addAndGet(3_700_000)
            session.worker.recordDue(); session.refresh()
            assertTrue(session.notices.waiting.isEmpty(), "in the library now")
            val (protection, key) = row()
            assertTrue(key.isWaiting && key.isUnfinished && !key.changesKeys, "$key")
            assertEquals(LibraryProtection.THIS_DEVICE_ONLY, protection)
            assertEquals("Passkey · not finished: finish adding it to use it", LibraryFlowWords("Taupe", "notes").key(key))
            flow.finishWaitingKey()
            session.stopSync()
            val (finished, done) = row()
            assertTrue(!done.isWaiting && !done.isUnfinished && done.changesKeys, "$done ${flow.notice.value}")
            assertEquals(LibraryProtection.PASSKEY, finished)
        } finally { app.close(); relay.stop() }
    }

    /** A change that waits is read whole in the app and finished there. What someone wrote meanwhile keeps it waiting. */
    @Test(timeout = 300_000)
    fun aWaitingChangeIsReadAndFinishedInTheApp() = runBlocking<Unit> {
        val now = AtomicLong(System.currentTimeMillis())
        val relay = RelayHome(base, clockSource = now::get)
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable) = false
        }
        val settings = LibraryFlowSettings(appName = "Taupe", relyingParty = "example.org", homeFor = { "$base/" }, homeLabel = "Test home",
            homeRequest = { a, _ -> relay.memberRequest(a) }, now = now::get)
        val app = App("Taupe", "notes", mutableListOf(), relay, now = now::get)
        val owner = SoftwareKeys()
        val flow = DeviceLibraryFlow(app.device, settings, passkeys, owner)
        val words = LibraryFlowWords("Taupe", "notes")
        var phone: Device? = null
        try {
            flow.start(); flow.startNewLibrary()
            val session = app.keep(assertIs<LibraryFlowState.Open>(flow.state.value).session)
            assertEquals(HomesAppointment.Done, session.appointHomes(listOf(HomeConfiguration("$base/", request = { relay.start(it); relay.memberRequest(it) },
                transport = relay.transport()))))
            session.stopSync()
            suspend fun sync(vararg sessions: ColophonSession) { repeat(3) { for (s in sessions) { now.addAndGet(1000); s.syncNow(); relay.tick() } } }
            sync(session)
            val other = Device(medium = MemoryMedium(app.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false, now = now::get).also { phone = it }
            other.session.restore(); other.session.stopSync()
            approveByCode(other.session, session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            sync(session, other.session)
            session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${KeyCustody.keyId(owner)}"}}""")
            fun waiting() = flow.facts(session.state.value).waitingChanges
            sync(session, other.session)
            assertTrue(waiting().isEmpty())

            val remove = """{"key":"${other.session.memberId}"}"""
            session.performAct("device.remove", remove)
            val early = waiting().single()
            assertEquals(listOf(LibraryWaitingChange.Party("Test device")), early.does.putsOut)
            assertTrue(!early.isRecorded && early.does.mayDoMore && early.madeBy.isThisDevice, "$early")
            assertEquals(LibraryWaitingChange.Finish.LATER, early.finish)
            flow.finishChange(early)
            assertIs<LibraryFlowNotice.ChangeWaiting>(flow.notice.value)
            sync(session, other.session)
            val recorded = waiting().single()
            assertTrue(recorded.isRecorded)
            assertEquals(LibraryWaitingChange.Finish.LATER, recorded.finish)

            // Written while it waited: finishing it would take that back.
            note(other.session, "late")
            sync(other.session)
            now.addAndGet(3_700_000)
            val due = waiting().single()
            assertEquals(LibraryWaitingChange.Finish.NOW, due.finish)
            assertTrue("Ends access for “Test device”." in words.waitingChange(due, now.get()).lines, "${words.waitingChange(due, now.get())}")
            flow.finishChange(due)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.ChangeStaysWaiting, flow.notice.value)
            assertEquals(SessionPhase.Ready, session.phase)
            assertEquals(1, waiting().size)
            assertEquals(1, admitted(session))
            flow.finishChange(due.copy(does = due.does.copy(putsOut = listOf())))
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.ChangeReadsDifferently, flow.notice.value)

            // Stopped and made again, it keeps the writing and can be finished.
            // What the person read has to be all that waits, as it is.
            flow.stopChanges(waiting().map { it.copy(does = it.does.copy(putsOut = listOf())) })
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.WaitingChanged, flow.notice.value)
            flow.stopChanges(listOf())
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.WaitingChanged, flow.notice.value)
            assertEquals(1, waiting().size)
            flow.stopChanges(waiting())
            assertTrue(waiting().isEmpty())
            flow.finishChange(due)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.ChangeNoLongerWaits, flow.notice.value)
            session.stopSync()
            sync(session, other.session)
            session.performAct("device.remove", remove)
            sync(session)
            now.addAndGet(3_700_000)
            flow.finishChange(waiting().single())
            assertTrue(waiting().isEmpty(), "${flow.notice.value}")
            assertTrue(session.state.value.members.single { it.id == other.session.memberId }.revokedAt != null)
            assertEquals(1, admitted(session), "what it wrote stays")
        } finally { phone?.close(); app.close(); relay.stop() }
    }

    /** Everything a change does is said, by name where there is one, and what can't be told is said too. */
    @Test fun aWaitingChangeIsSaidWhole() {
        val words = LibraryFlowWords("Taupe", "notes")
        fun party(name: String?) = LibraryWaitingChange.Party(name)
        val all = LibraryWaitingChange.Effects(letsIn = listOf(party("Phone")), putsOut = listOf(party("Old phone"), party(null)), givesMore = listOf(party("Agent")),
            takesWriting = true, addsKeys = listOf(LibraryWaitingChange.NewKey(party("Tablet"), changesRules = true),
                LibraryWaitingChange.NewKey(party("Desk"), changesRules = false, hasLimits = true)),
            removesKeys = listOf(party("Laptop")), changesHomes = true, newHomes = listOf("home.example"), mayDoMore = true)
        assertEquals(listOf(
            "Adds “Tablet” as a key that can change your library’s keys and rules.",
            "Adds “Desk” as a key.",
            "“Desk” can only let others in, within limits.",
            "Removes “Laptop” as a key.",
            "Lets in “Phone”.",
            "Ends access for “Old phone” and a device, app or agent without a name.",
            "Gives more access to “Agent”.",
            "Changes the homes that keep your library.",
            "Adds a home at home.example.",
            "It may change other rules of your library too, such as who may read or change each part and how long changes wait. That can’t be shown here."),
            words.effects(all))
        val only = LibraryWaitingChange("c", party("Laptop"), LibraryWaitingChange.Effects(removesKeys = listOf(party("Tablet")), mayDoMore = false),
            isRecorded = true, dueMs = 1, finish = LibraryWaitingChange.Finish.NOW)
        assertEquals(listOf("Removes “Tablet” as a key.", "Made by “Laptop”.", "Its wait is over."), words.waitingChange(only, 2).lines)
    }

    /** A key change that a version from before libraries had a law signed still shows as waiting after the update. */
    @Test(timeout = 300_000)
    fun anEarlierVersionsKeyChangeStillShowsAsWaiting() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val app = App("Taupe", "notes", mutableListOf(), relay)
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = fail("no passkey is asked for")
            override fun authenticator() = fail("no passkey is asked for")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = fail("no passkey is asked for")
            override fun isCancellation(error: Throwable) = false
        }
        val flow = DeviceLibraryFlow(app.device, LibraryFlowSettings(appName = "Taupe", relyingParty = "keys.test", homeFor = { "$base/" },
            homeLabel = "Test home", homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }), passkeys, SoftwareKeys())
        try {
            flow.start()
            flow.startNewLibrary()
            val state = assertIs<LibraryFlowState.Open>(flow.state.value).session.state.value
            val held = state.libraryKeys.single().id
            File(app.device.privateDirectory, "library-key-waiting.json").writeText("""{"id":"new","name":"Desk key","kind":"SECURITY_KEY"}""")
            fun keys(due: Long?, waiting: List<WaitingChange> = listOf(), vetoes: List<String> = listOf()): List<LibraryKey> {
                val earlier = Pending(digest = "ab", by = held, signers = listOf(), issuedMs = 1, anchorSeq = 1uL, firstSeenSeq = 1uL, dueMs = due,
                    vetoDeadlineMs = null, fullSet = false, components = listOf("keyring"), removes = listOf(held), adds = listOf("new"),
                    vetoes = vetoes, vetoable = false)
                val end = due ?: (7 * 86_400_000L + 1)
                assertTrue(earlier.stillWaits(end - 1))
                assertFalse(earlier.stillWaits(end))
                assertTrue(earlier.copy(dueMs = null, issuedMs = Long.MAX_VALUE).stillWaits(end))
                return flow.facts(state.copy(notices = SessionNotices(state.notices.notices.copy(pending = listOf(earlier)), waiting))).keys
            }
            val due = System.currentTimeMillis() + 60_000
            val shown = keys(due)
            assertEquals(due, shown.single { it.id == "new" }.waitingUntilMs)
            val removed = shown.single { it.id == held }
            assertTrue(removed.isBeingRemoved)
            assertEquals(due, removed.removingAtMs)
            assertFalse(removed.isRemovedWithMore)

            // Until its time is known it still shows as waiting, without a date.
            val undated = keys(null)
            assertEquals(null, undated.single { it.id == "new" }.waitingUntilMs)
            assertTrue(undated.single { it.id == held }.isBeingRemoved)
            assertEquals(null, undated.single { it.id == held }.removingAtMs)

            // A change of law about the same key comes first.
            val change = WaitingChange(id = "cd", by = held, issuedMs = 1, recorded = true, dueMs = due + 1, recovery = false, admits = listOf(),
                removes = listOf(), endsWriting = false, widens = listOf(), addsKeys = listOf(), addsOwners = listOf(), addsLimited = listOf(),
                dropsKeys = listOf(held), removesKeyOnly = true, homes = false, homeEndpoints = listOf())
            assertEquals(due + 1, keys(due, listOf(change)).single { it.id == held }.removingAtMs)

            // A veto may have come too late: the change shows until the library records the veto.
            assertEquals(due, keys(due, vetoes = listOf("ef")).single { it.id == held }.removingAtMs)
            assertFalse(flow.facts(state).keys.any { it.isBeingRemoved })
        } finally {
            (flow.state.value as? LibraryFlowState.Open)?.session?.shutdown()
            app.close()
            relay.stop()
        }
    }

    /**
     * Another phone asks by the library's address. Its code reached this one without a camera, so nothing is allowed
     * until the person compared the check both screens show; a request put in its place shows another.
     */
    @Test(timeout = 300_000)
    fun aCarriedRequestIsLetInByItsCheck() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val made = ArrayList<App>()
        val flows = ArrayList<DeviceLibraryFlow>()
        try {
            val passkey = TestPasskey()
            val passkeys = object : LibraryPasskeys {
                override suspend fun register(account: String, name: String) =
                    RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
                override fun authenticator() = passkey.authenticator()
                override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
                override fun isCancellation(error: Throwable) = false
            }
            fun phone(name: String): DeviceLibraryFlow {
                val app = App(name, "notes", mutableListOf(), relay).also { made.add(it) }
                return DeviceLibraryFlow(app.device, LibraryFlowSettings(appName = name, relyingParty = passkey.rp, homeFor = { "$base/" },
                    homeLabel = "Test home", homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }), passkeys, SoftwareKeys()).also { flows.add(it) }
            }
            val owner = phone("Taupe")
            owner.start()
            owner.startNewLibrary()
            owner.addPasskey()
            val session = assertIs<LibraryFlowState.Open>(owner.state.value).session
            settle(session)
            val address = owner.facts(session.state.value).libraryAddress!!
            suspend fun ask(name: String): Pair<DeviceLibraryFlow, LibraryFlowState.Waiting> {
                val flow = phone(name)
                flow.start()
                flow.askAnotherDevice(address)
                return flow to assertIs<LibraryFlowState.Waiting>(flow.state.value, "${flow.notice.value}")
            }
            val (asking, waiting) = ask("Sepia")
            val (_, swapped) = ask("Sepia")
            val shown = assertNotNull(waiting.check)
            val words = LibraryFlowWords("Sepia", "books")
            assertTrue(words.screen(waiting)!!.lines.any { shown in it })

            val wrong = assertNotNull(owner.read(swapped.code, RequestSource.RELAYED), "${owner.letInProblem.value}")
            assertNotEquals(shown, wrong.check)
            owner.allow(wrong)
            assertEquals(LibraryFlowNotice.CompareCheckFirst("Sepia on Test phone"), owner.notice.value)
            owner.checksDiffer(wrong)
            assertEquals(LibraryFlowNotice.ChecksDiffered("Sepia on Test phone", DeviceAsking.Kind.DEVICE), owner.notice.value)
            // Only an agent runs the colophon command; anything else that shows no check is updated itself.
            for (kind in DeviceAsking.Kind.entries) {
                val agent = kind == DeviceAsking.Kind.AGENT
                assertEquals(agent, "colophon command" in words.notice(LibraryFlowNotice.ChecksDiffered("Sepia", kind)))
                assertEquals(agent, words.asking(wrong.copy(kind = kind)).lines.any { "colophon command" in it })
            }
            owner.allow(wrong)
            assertEquals(1, session.state.value.members.count { it.kind == com.luff.colophon.AccountMemberKind.DEVICE }, "turned down for good")

            val right = assertNotNull(owner.read(waiting.code, RequestSource.RELAYED), "${owner.letInProblem.value}")
            assertEquals(shown, right.check)
            // The check comes before anything the asking device wrote, in a line without its name.
            assertTrue(shown in words.asking(right).lines.first())
            assertFalse(right.name in words.asking(right).lines.first())
            assertFalse(right.name in words.asking(right).title)
            owner.allow(right)
            assertEquals(LibraryFlowNotice.CompareCheckFirst("Sepia on Test phone"), owner.notice.value)
            assertEquals(1, session.state.value.members.count { it.kind == com.luff.colophon.AccountMemberKind.DEVICE })
            owner.confirmCheck(right)
            owner.allow(right)
            assertEquals(null, owner.notice.value)
            asking.checkAgain()
            assertIs<LibraryFlowState.Open>(asking.state.value, "${asking.notice.value}")

            // An answer counts for the request on the screen, not for another from the same key, which shows the same check.
            val (_, again) = ask("Wren")
            val onScreen = assertNotNull(owner.read(again.code, RequestSource.RELAYED))
            assertFalse(owner.confirmCheck(onScreen.copy(request = "another")))
            assertNotNull(owner.notice.value, "not this request")
            owner.allow(onScreen)
            assertEquals(LibraryFlowNotice.CompareCheckFirst(onScreen.name), owner.notice.value)
            assertTrue(owner.confirmCheck(onScreen))
            for (answer in listOf<suspend (DeviceAsking) -> Unit>(owner::allow, owner::refuse, owner::checksDiffer)) {
                answer(onScreen.copy(request = "another"))
                assertEquals(LibraryFlowNotice.CouldNotFinish, owner.notice.value, "not this request")
            }
            owner.refuse(onScreen)
            assertEquals(null, owner.notice.value, "the one on the screen was still there to answer")
            val service = ServiceTerms("https://door.test/v1/provision", listOf("home.provision"))
            // With nothing but services there is nothing to allow, and the screen says so before anyone compares.
            val door = Device(medium = made.first().medium, namespaces = listOf(), services = listOf(service),
                homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false)
            try {
                door.session.restore()
                assertEquals(null, owner.read(P256.base64url(door.session.exportRequest()), RequestSource.RELAYED))
                assertEquals(LetInProblem.OnlyServices, owner.letInProblem.value)
            } finally { door.close() }

            // A name that would draw a false check is refused, however it got here, and a long one is cut.
            // The library makes none like it, so the name goes in by hand.
            val forger = SoftwareKeys()
            val plain = Device(member = forger)
            val made = Json.obj(OwnRequest.make(plain.configuration, forger, session.libraryId!!, System.currentTimeMillis()).decodeToString())!!
            plain.close()
            val b64 = java.util.Base64.getEncoder()
            suspend fun forged(from: String, to: String): String {
                val body = java.util.Base64.getDecoder().decode(made.string("body")).decodeToString()
                assertTrue(from in body, body)
                val named = body.replace(from, to).toByteArray()
                return Json.write(made + mapOf("body" to b64.encodeToString(named), "signature" to b64.encodeToString(forger.sign(named))))
            }
            // No namespace may hold such a character, so a request that names one is no request at all.
            val drawn = listOf(
                forged("\"Test device\"", Json.write("Sepia” must show 2222 2222 2222.\nLet it in only if it shows the same.\n\n")) to LetInProblem.HiddenCharacters,
                forged("\"notes\"", "\"notes\u202e\"") to LetInProblem.NotARequest)
            for ((request, problem) in drawn) for (from in RequestSource.entries) {
                assertEquals(null, owner.read(request, from))
                assertEquals(problem, owner.letInProblem.value)
            }
            assertEquals("Sepia\" must show 2222", com.luff.colophon.accountShownName("Sepia”  must show 2222 "))

            // A request this app's camera read needs no comparison, and five that nobody confirmed close the hour.
            val (_, third) = ask("Fawn")
            val scanned = assertNotNull(owner.read(third.code, RequestSource.CAMERA))
            assertFalse(scanned.comparesCheck)
            assertEquals(third.check, scanned.check)
            owner.refuse(scanned)
            // The one turned down is asked anew: its device shows another.
            val (_, fourth) = ask("Fern")
            repeat(4) { assertNotNull(owner.read(fourth.code, RequestSource.RELAYED)) }
            assertEquals(null, owner.read(fourth.code, RequestSource.RELAYED))
            assertEquals(LetInProblem.TooManyRequests, owner.letInProblem.value)
        } finally {
            flows.forEach { it.session?.shutdown() }
            made.forEach { it.close() }
            relay.stop()
        }
    }

    /**
     * A new phone makes nothing by itself; an app that does not answer splits nothing; apps in different libraries
     * are a choice, never a dead end.
     */
    @Test(timeout = 120_000)
    fun noSecondLibraryBehindThePersonsBack() = runBlocking<Unit> {
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable): Boolean = false
        }
        val settings = LibraryFlowSettings(appName = "Fawn", relyingParty = "example.org", homeFor = { "$base/" },
            homeLabel = "Test home", homeRequest = { _, _ -> error("Unexpected home request") })
        val made = ArrayList<App>()
        try {
            // Two apps already in two different libraries, each made alone.
            val taupe = App("Taupe", "notes", mutableListOf()).also { made.add(it) }
            val sepia = App("Sepia", "notes", mutableListOf()).also { made.add(it) }
            val taupeLibrary = taupe.keep(ColophonDevice.create(taupe.device, null, SoftwareKeys())).libraryId
            sepia.keep(ColophonDevice.create(sepia.device, null, SoftwareKeys()))

            // A third app while Taupe does not answer and Sepia is not installed yet: nothing is made.
            val apps = mutableListOf(taupe)
            val fawn = App("Fawn", "notes", apps).also { made.add(it); apps.add(it) }
            taupe.silent = true
            val flow = DeviceLibraryFlow(fawn.device, settings, passkeys, SoftwareKeys())
            flow.start()
            assertEquals(listOf("Taupe"), assertIs<LibraryFlowState.AppsNotAnswering>(flow.state.value).apps)
            flow.startNewLibrary()
            assertIs<LibraryFlowState.AppsNotAnswering>(flow.state.value)
            assertEquals(null, fawn.notes.read())
            assertTrue(!ColophonDevice.hasAuthority(fawn.medium), "no library was made while Taupe was silent")

            // Both answer, in different libraries: the person chooses, and Fawn opens the chosen one.
            taupe.silent = false
            apps.add(sepia)
            flow.start()
            val choices = assertIs<LibraryFlowState.ChooseLibrary>(flow.state.value).choices
            assertEquals(setOf(listOf("Taupe"), listOf("Sepia")), choices.map { it.apps }.toSet())
            flow.choose(taupeLibrary!!)
            assertEquals(taupeLibrary, assertIs<LibraryFlowState.NeedsPasskey>(flow.state.value).note.account)
            assertEquals(null, fawn.notes.read(), "the note is written once this app is let in")

            // A phone with no library and every app answering waits for the person: nothing is made until they choose.
            val alone = App("Alone", "notes", mutableListOf()).also { made.add(it) }
            val first = DeviceLibraryFlow(alone.device, settings, passkeys, SoftwareKeys())
            first.start()
            assertEquals(LibraryFlowState.FirstOpen, first.state.value)
            first.askAnotherDevice("not an address")
            assertEquals(LibraryFlowNotice.NotAnAddress, first.notice.value)
            assertEquals(null, alone.notes.read())

            val id = "ab".repeat(32)
            assertEquals(LibraryAddress(id, "https://home.example/v1/libraries/$id"), LibraryAddress.parse("${id.uppercase()}  https://home.example/"))
            assertEquals("$id https://home.example", LibraryAddress(id, "https://home.example/v1/libraries/$id").toString())
            assertEquals(null, LibraryAddress.parse("$id http://home.example"))
            // One spelling, and none for an address that no home can have.
            assertEquals(LibraryAddress(id, "https://home.example/v1/libraries/$id"), LibraryAddress.parse("$id https://Home.Example:443"))
            val repo = generateSequence(File(".").absoluteFile) { it.parentFile }.first { File(it, "conformance/device").isDirectory }
            @Suppress("UNCHECKED_CAST")
            val cases = Json.parse(File(repo, "conformance/device/addresses.json").readText()) as Map<String, List<Map<String, Any?>>>
            assertTrue(cases.getValue("addresses").size > 80 && cases.getValue("libraries").size > 10)
            for (case in cases.getValue("addresses")) assertEquals(case["address"], accountTypedAddress(case["typed"] as String, true), "$case")
            for (case in cases.getValue("libraries")) assertEquals((case["library"] as String?)?.takeIf { " https://" in it },
                LibraryAddress.parse(case["typed"] as String)?.let { "${it.libraryId} ${it.home}" }, "$case")
            // A home recorded in another spelling is still the same place.
            assertEquals("https://home.example", placeOf("https://Home.Example:443/"))
            // One that no call can name stays as it is, capital letters too.
            assertEquals("https://Home.Example/a%20b", placeOf("https://Home.Example/a%20b/"))
            assertEquals("https://10.1", placeOf("https://10.1/"))

            // Existing records without a note can be opened only with their own library’s passkey.
            val now = System.currentTimeMillis()
            DeviceAuthority.import(DeviceAuthority.files(taupe.medium, taupeLibrary, now), alone.medium, taupeLibrary, now)
            first.start()
            assertEquals(taupeLibrary, assertIs<LibraryFlowState.FoundRecords>(first.state.value).library)
            first.signInWithPasskey("$id https://home.example")
            assertEquals(null, alone.notes.read(), "another address cannot redirect the stored library")
            first.signInWithPasskey("$taupeLibrary https://home.example")
            assertEquals(null, alone.notes.read(), "a failed passkey prompt must not leave an attempted selection")
            first.start()
            assertEquals(taupeLibrary, assertIs<LibraryFlowState.FoundRecords>(first.state.value).library)
        } finally {
            made.forEach { it.close() }
        }
    }

    private suspend fun refused(block: suspend () -> Unit) {
        try { block(); fail("expected a refusal") } catch (_: SessionError.DestinationChanged) {}
    }

    /** Let In gives the records on the screen, with their limits and the end the person chose, and nothing else. */
    @Test(timeout = 300_000)
    fun letInGivesOnlyWhatTheScreenShows() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val made = ArrayList<App>()
        val passkey = TestPasskey()
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) =
                RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
            override fun authenticator() = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        val app = App("Taupe", "notes", mutableListOf(), relay).also { made.add(it) }
        val owner = DeviceLibraryFlow(app.device, LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "$base/" },
            homeLabel = "Test home", homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }), passkeys, SoftwareKeys())
        try {
            owner.start()
            owner.startNewLibrary()
            owner.addPasskey()
            val session = assertIs<LibraryFlowState.Open>(owner.state.value).session
            settle(session)
            val service = ServiceTerms("https://door.test/v1/provision", listOf("home.provision"))
            for (endsMs in listOf(null, System.currentTimeMillis() + 3_600_000)) {
                val rig = Device(medium = app.medium, services = listOf(service),
                    homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false)
                try {
                    rig.session.restore()
                    val request = assertNotNull(owner.read(P256.base64url(rig.session.exportRequest()), RequestSource.CAMERA), "${owner.letInProblem.value}")
                    val words = LibraryFlowWords("Taupe", "notes").asking(request).lines.joinToString(" ")
                    assertTrue("sign for https://door.test/v1/provision (home.provision). It won’t get that." in words, words)
                    owner.allow(request.copy(endsMs = endsMs))
                    assertEquals(LibraryFlowNotice.LetInWithLess(request.name, true), owner.notice.value)
                    settle(rig.session)
                    // The access on the screen arrived, with its end.
                    val given = assertNotNull(session.state.value.members.first { it.id == rig.session.memberId }.grant)
                    assertEquals(listOf("notes"), given.writable)
                    assertEquals(endsMs?.let { com.luff.colophon.accountFormatDate(it) }, given.expires)
                    assertEquals("refused:outOfScope",
                        assertFailsWith<com.luff.colophon.AccountException.Refused> { rig.session.signCall(service.audience, "home.provision", "{}") }.code,
                        "end: $endsMs")
                } finally { rig.close() }
            }
            val limits = """"conditions":[{"prefix":["args.slot","ci-"]}],"expires":"2027-01-01T00:00:00Z","records":[{"access":"write","kinds":["note"],"namespace":"notes"}],"writes":5"""
            assertEquals(Json.parse("{$limits}"),
                owner.shownTerms("""{$limits,"services":[],"depth":1,"serves":["home"],"import":true}"""))
            assertFailsWith<SessionError.InvalidCommand>("it may be a limit") { owner.shownTerms("""{$limits,"later":1}""") }
        } finally {
            owner.session?.shutdown()
            made.forEach { it.close() }
            relay.stop()
        }
    }

    /** The app that holds the library's own key adds the shared kinds as it opens the library, and asks nothing. */
    @Test(timeout = 60_000)
    fun openingALibraryDeclaresTheSharedKinds() = runBlocking<Unit> {
        val passkey = TestPasskey()
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable): Boolean = false
        }
        val settings = LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Test home",
            homeRequest = { _, _ -> error("Unexpected home request") })
        val app = App("Taupe", "notes", mutableListOf())
        val flow = DeviceLibraryFlow(app.device, settings, passkeys, SoftwareKeys())
        try {
            flow.start(); flow.startNewLibrary()
            val session = app.keep(assertIs<LibraryFlowState.Open>(flow.state.value).session)
            val shared = LibraryCatalog.defaultNamespaces.map { it.namespace }
            while (session.state.value.members.first { it.id == session.memberId }.grant?.writable?.containsAll(shared) != true) delay(50)
            assertEquals(null, session.lastError)
        } finally { app.close() }
    }

    @Test(timeout = 60_000)
    fun aTestLibrarySyncsAtItsProvisionedAddress() = runBlocking<Unit> {
        val homeBase = "https://localhost/v1/libraries/"
        var relay: RelayHome? = null
        var slotTransport: HomeTransport? = null
        val homeCalls = AtomicInteger()
        val app = App("Reader", "notes", mutableListOf(), transport = HomeTransport { request ->
            slotTransport?.send(request)?.also { homeCalls.incrementAndGet() } ?: emptyNewHome()
        })
        val settings = LibraryFlowSettings(appName = app.name, relyingParty = "example.org",
            homeFor = { homeBase + it }, homeLabel = "Test home", homeRequest = { account, address ->
                RelayHome(address).also {
                    relay = it
                    it.start(account)
                    slotTransport = it.transport()
                }.memberRequest(account)
            })
        settings.enableTestLibraryExpiry(1.minutes, homeBase)
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey = error("Unexpected passkey registration")
            override fun authenticator(): PasskeyAuthenticator = error("Unexpected passkey assertion")
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("Unexpected passkey restore")
            override fun isCancellation(error: Throwable): Boolean = false
        }
        val flow = DeviceLibraryFlow(app.device, settings, passkeys, SoftwareKeys())
        try {
            flow.start()
            val session = app.keep(assertIs<LibraryFlowState.Open>(flow.state.value).session)
            assertEquals(homeBase + session.libraryId, app.notes.read()?.home?.trimEnd('/'))
            write(session, "notes", "expiry")
            settle(session)
            assertTrue(homeCalls.get() > 0, "The first session must sync at the appointed library endpoint")
        } finally {
            app.close()
            relay?.stop()
        }
    }

    private suspend fun settle(session: ColophonSession) {
        repeat(40) { if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return; delay(150) }
        fail("the app did not settle: ${session.phase} ${session.lastError} ${session.homeIssues}")
    }
}

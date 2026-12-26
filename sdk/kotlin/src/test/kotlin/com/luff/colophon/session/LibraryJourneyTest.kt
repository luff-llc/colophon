package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A person's second library on one device, end to end over the real relay: what was decided is only ever in the two libraries. */
class LibraryJourneyTest {
    private val base = "https://home-journey.test/v1/accounts/kotlin"
    private val oldBase = "https://home-journey-old.test/v1/accounts/kotlin"
    private val ahead = AtomicLong()
    private val now = { System.currentTimeMillis() + ahead.get() }
    /** The home answers that it can't take the close: the one upload that is sent outside an exchange. */
    @Volatile private var refusesClose = false
    /** The home takes the close and its answer never arrives. */
    @Volatile private var losesAnswer = false

    /** An app on a device, and its flow as a fresh process would make it. */
    private inner class Phone(val name: String, transport: HomeTransport?, private val passkey: TestPasskey) {
        lateinit var old: RelayHome
        @Volatile var oldRuns = false
        /** What this phone had a home delete, and the answer. */
        val deleted = CopyOnWriteArrayList<Pair<String, Int>>()
        /** The library this phone makes gets a home of its own, with its passkey. */
        @Volatile var ownHome = false
        val dir: File = Files.createTempDirectory("colophon-journey-").toFile()
        private val medium = MemoryMedium()
        private val others = HashMap<String, MemoryMedium>()
        private val member = SoftwareKeys()
        private val owner = SoftwareKeys()
        private val secrets = MemoryDeviceSecrets()
        private val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String): RegisteredPasskey {
                check(ownHome) { "no passkey is made here" }
                return RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
            }
            override fun authenticator() = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        private val settings = LibraryFlowSettings(appName = name, relyingParty = passkey.rp, homeFor = { if (ownHome) "$oldBase/" else "$base/" }, homeLabel = "Test home",
            homeRequest = { account, _ -> check(ownHome); old.start(account); oldRuns = true; old.memberRequest(account) }, now = now)
        private val transport = transport?.let { inner -> object : HomeTransport {
            override suspend fun send(request: HttpRequest): HttpAnswer {
                val close = request.ticket == 0uL && request.url.endsWith("/authority")
                if (refusesClose && close) return HttpAnswer(503u, listOf(), ByteArray(0))
                return namingServices(request, inner.send(request)).also { if (losesAnswer && close) throw HomeTransportException.Offline("the answer was lost") }
            }
            override suspend fun delete(url: String, headers: List<Header>) = inner.delete(url, headers).also { deleted += url to it.status.toInt() }
        } }
        /** The app as this process has it: its own scheduler, so nothing of the last one runs on. */
        fun device() = DeviceApp(appName = name, deviceLabel = "Test phone", namespaces = listOf("notes"), medium = medium,
            privateDirectory = File(dir, "session"), memberKeys = member, deviceSecrets = secrets, notes = FileDeviceNote(File(dir, "note.json")),
            homeTransport = transport, now = now, otherLibraryMedium = { others.getOrPut(it) { MemoryMedium() } })
        fun flow(device: DeviceApp = device()) = DeviceLibraryFlow(device, settings, passkeys, owner)
    }

    private suspend fun write(session: ColophonSession, id: String) =
        session.perform(notebook(id), session.observedRevision)
    private fun notebook(id: String) = DomainCommand("notes", "createNotebook", Json.write(mapOf("id" to id, "title" to "text-$id")))
    private suspend fun holds(session: ColophonSession, id: String) = "text-$id" in session.view("notes")

    private suspend fun settle(session: ColophonSession) {
        repeat(100) { if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return; delay(100) }
        error("the library did not settle: ${session.phase} ${session.lastError} ${session.homeIssues} ${session.homeFaults}")
    }

    /** [ownKey]: the other library was made with its computer's own key, which signs the shared collections without asking. */
    private fun journey(ownKey: Boolean = false, pushes: Boolean = false, body: suspend (Phone, ColophonSession) -> Unit) = runBlocking<Unit> {
        val relay = RelayHome(base, clockSource = now)
        val passkey = TestPasskey()
        val computer = Phone("Sepia", relay.transport(), passkey)
        // The home of the phone's own library, once a test gives it one.
        val old = RelayHome(oldBase, clockSource = now)
        val (toKept, toOld) = relay.transport() to old.transport()
        val phone = Phone("Taupe", object : HomeTransport {
            private fun to(url: String) = if (url.startsWith(oldBase)) toOld else toKept
            override suspend fun send(request: HttpRequest) = to(request.url).send(request)
            override suspend fun delete(url: String, headers: List<Header>) = to(url).delete(url, headers)
        }, passkey)
        phone.old = old
        if (pushes) relay.settings = pushSettings(phone)
        var ticks: Job? = null
        try {
            coroutineScope {
                val home = HomeConfiguration("$base/", "Test home", request = { relay.start(it); relay.memberRequest(it) }, transport = relay.transport())
                val kept = if (!ownKey) ColophonDevice.create(computer.device(), home, passkey) else
                    ColophonDevice.create(computer.device(), home, SoftwareKeys(), additionalControllers = listOf(AdditionalController(passkey, "Passkey", ColophonDevice.OWNER_ROLES)))
                ticks = launch(Dispatchers.IO) { while (isActive) { relay.tick(); if (phone.oldRuns) old.tick(); delay(100) } }
                write(kept, "k")
                if (ownKey) { assertTrue(kept.worker.addCatalog()); kept.refresh() }
                settle(kept)
                body(phone, kept)
                kept.shutdown()
                ticks?.cancelAndJoin()
            }
        } finally {
            ticks?.cancel()
            relay.stop(); old.stop()
            computer.dir.deleteRecursively(); phone.dir.deleteRecursively()
        }
    }

    private fun open(flow: DeviceLibraryFlow): ColophonSession =
        assertIs<LibraryFlowState.Open>(flow.state.value, "${flow.state.value} ${flow.notice.value} ${flow.reason.value?.code} ${flow.journey.value}").session

    /** Asked once, never again on launch; the wait keeps the app's own library working and a relaunch keeps the step; edits made meanwhile come in; and they can be taken out again. */
    @Test(timeout = 600_000)
    fun theAppsOwnLibraryWorksUntilItsRecordsAreInTheOtherOneAndTheyCanComeBack() = journey { phone, kept ->
        var flow = phone.flow()
        flow.start(); flow.startNewLibrary()
        val own = open(flow).libraryId!!
        write(open(flow), "a")
        // The passkey suggestion is counted in the library: shown once, it waits a month, also after a relaunch.
        assertTrue(flow.passkeyNudgeDue())
        flow.passkeyNudgeShown()
        flow.session!!.shutdown()
        flow = phone.flow(); flow.start()
        assertEquals(DeviceNudge(1, open(flow).deviceNudge().lastMs), open(flow).deviceNudge())
        assertFalse(flow.passkeyNudgeDue())
        flow.useExistingLibrary("${kept.libraryId} $base/")
        assertIs<LibraryFlowState.OtherLibrary>(flow.state.value, "${flow.state.value} ${flow.notice.value} ${flow.journey.value}")
        assertEquals(LibraryPair(own, kept.libraryId!!), flow.journey.value?.pair)

        flow.continueWithoutCombining()
        assertEquals(own, open(flow).libraryId)
        flow.session!!.shutdown()
        flow = phone.flow(); flow.start()
        assertEquals(own, open(flow).libraryId)
        assertEquals(LibraryJourney.Step.NotNow, flow.journey.value?.step)

        // The other library's rules make changes wait an hour.
        kept.syncNow()
        kept.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${kept.libraryKeys.single().id}"}}""")
        settle(kept)
        val plan = flow.reviewBringIn()
        assertTrue(plan != null && !plan.canBringIn && plan.permissionFor == listOf("notes"), "${plan?.json} ${flow.journey.value}")
        flow.bringIn()
        val due = assertIs<LibraryJourney.Step.Waiting>(flow.journey.value?.step, "${flow.journey.value}").wait.dueMs
        write(open(flow), "b")
        flow.session!!.shutdown()
        flow = phone.flow(); flow.start()
        assertEquals(own, open(flow).libraryId)
        assertTrue(holds(open(flow), "b"))
        flow.refreshJourney()
        assertIs<LibraryJourney.Step.Waiting>(flow.journey.value?.step, "${flow.journey.value}")

        ahead.addAndGet(due - now() + 2_000)
        flow.refreshJourney()
        assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step, "${flow.journey.value}")
        assertEquals(kept.libraryId, open(flow).libraryId)
        for (id in listOf("k", "a", "b")) assertTrue(holds(open(flow), id), id)
        flow.session!!.shutdown()
        flow = phone.flow(); flow.start()
        assertEquals(kept.libraryId, open(flow).libraryId)
        assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step)

        assertTrue(flow.reviewTakeOut().orEmpty().values.sum() > 0, "${flow.journey.value}")
        flow.takeOutAgain()
        assertEquals(LibraryJourney.Step.NotNow, flow.journey.value?.step, "${flow.journey.value}")
        assertEquals(own, open(flow).libraryId)
        assertTrue(holds(open(flow), "a") && holds(open(flow), "b"))
        kept.syncNow()
        assertTrue(holds(kept, "k"))
        assertFalse(holds(kept, "a"))
        flow.session!!.shutdown()
    }

    /** With no wait the records come in as soon as the passkey allows it; the earlier library then closes into the other one and is never asked about again. */
    @Test(timeout = 600_000)
    fun theEarlierLibraryClosesIntoTheOneItsRecordsAreIn() = journey(ownKey = true) { phone, kept ->
        var flow = phone.flow()
        flow.start(); flow.startNewLibrary()
        write(open(flow), "a")
        flow.useExistingLibrary("${kept.libraryId} $base/")
        assertIs<LibraryFlowState.OtherLibrary>(flow.state.value, "${flow.state.value} ${flow.notice.value} ${flow.journey.value} ${flow.journey.value?.plan?.json}")
        flow.reviewBringIn()
        flow.bringIn()
        assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step, "${flow.journey.value}")
        assertTrue(flow.reviewBringIn()?.canCloseEarlier == true, "${flow.journey.value?.plan?.json} ${flow.journey.value}")
        val pair = flow.journey.value!!.pair
        flow.closeEarlier()
        assertNull(flow.journey.value, "${flow.journey.value}")
        flow.session!!.shutdown()
        flow = phone.flow(); flow.start()
        assertEquals(kept.libraryId, open(flow).libraryId)
        assertTrue(holds(open(flow), "a"))
        assertNull(flow.journey.value)
        // What this app decided is in the library the person kept.
        assertTrue(open(flow).pairDecisions(pair)?.closed != null, "${open(flow).pairDecisions(pair)}")
        flow.session!!.shutdown()
    }

    /** A home's settings with which it pushes. */
    private fun pushSettings(phone: Phone): Map<String, Any?> {
        val file = Files.createTempFile(phone.dir.toPath(), "push", ".pem").toFile()
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        file.writeText("-----BEGIN PRIVATE KEY-----\n${Base64.getMimeEncoder().encodeToString(pair.private.encoded)}\n-----END PRIVATE KEY-----\n")
        return mapOf("push" to mapOf("web" to mapOf("keyFile" to file.path, "contact" to "mailto:home@example.org")))
    }
    private suspend fun registerForPush(session: ColophonSession) =
        assertTrue(session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", session.pushKey())))

    /** The phone's own library, at a home of its own that has this app's push address. */
    private suspend fun pushesAtItsOwnHome(phone: Phone, flow: DeviceLibraryFlow) {
        phone.old.settings = pushSettings(phone)
        phone.ownHome = true
        flow.start(); flow.startNewLibrary()
        flow.addPasskey()
        val own = open(flow)
        assertTrue(own.homesConfigured, "${flow.notice.value} ${flow.reason.value?.code}")
        write(own, "a")
        settle(own)
        registerForPush(own)
    }

    /** The library the app no longer works on: its home stops pushing to this app, though the session that registered the address is gone. */
    @Test(timeout = 600_000)
    fun keepingThemSeparateEndsThePushesOfTheEarlierLibrary() = journey { phone, kept ->
        val flow = phone.flow()
        pushesAtItsOwnHome(phone, flow)
        flow.useExistingLibrary("${kept.libraryId} $base/")
        assertIs<LibraryFlowState.OtherLibrary>(flow.state.value, "${flow.state.value} ${flow.notice.value}")
        assertTrue(phone.deleted.isEmpty())
        flow.keepSeparate(LibrarySide.KEPT)
        assertEquals(kept.libraryId, open(flow).libraryId)
        val (url, status) = phone.deleted.single()
        assertTrue(url.startsWith("$oldBase/routes/") && status == 204, "$url $status")
        flow.session!!.shutdown()
    }

    /** The home of the library whose records went into the other one forgets the address; taken out again, the other one's home does. */
    @Test(timeout = 600_000)
    fun onlyTheLibraryTheAppWorksOnPushesAfterABringIn() = journey(ownKey = true, pushes = true) { phone, kept ->
        fun deletedAt(home: String) {
            val (url, status) = phone.deleted.single()
            assertTrue(url.startsWith("$home/routes/") && status == 204, "$url $status")
            phone.deleted.clear()
        }
        val flow = phone.flow()
        pushesAtItsOwnHome(phone, flow)
        flow.useExistingLibrary("${kept.libraryId} $base/")
        flow.reviewBringIn()
        assertTrue(phone.deleted.isEmpty())
        flow.bringIn()
        assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step, "${flow.journey.value}")
        deletedAt(oldBase)
        registerForPush(open(flow))
        flow.reviewTakeOut()
        flow.takeOutAgain()
        assertEquals(LibraryJourney.Step.NotNow, flow.journey.value?.step, "${flow.journey.value}")
        deletedAt(base)
        flow.session!!.shutdown()
    }

    /** The home has the close before the device keeps it: one that doesn't take it leaves the earlier library open. */
    @Test(timeout = 600_000)
    fun aHomeThatDoesNotTakeTheCloseLeavesTheEarlierLibraryOpen() = journey(ownKey = true) { phone, kept ->
        val flow = phone.flow()
        phone.ownHome = true
        flow.start(); flow.startNewLibrary()
        flow.addPasskey()
        assertTrue(open(flow).homesConfigured, "${flow.notice.value} ${flow.reason.value?.code}")
        write(open(flow), "a")
        settle(open(flow))
        flow.useExistingLibrary("${kept.libraryId} $base/")
        flow.reviewBringIn()
        flow.bringIn()
        assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step, "${flow.journey.value}")
        assertTrue(flow.reviewBringIn()?.canCloseEarlier == true, "${flow.journey.value?.plan?.json} ${flow.journey.value}")
        val pair = flow.journey.value!!.pair
        refusesClose = true
        flow.closeEarlier()
        assertTrue(flow.journey.value != null && flow.journey.value?.closePending == false, "${flow.journey.value}")
        assertEquals(LibraryJourneyFailure.EARLIER_UNREACHABLE, flow.journey.value?.failure)
        assertNull(open(flow).pairDecisions(pair)?.closed)
        refusesClose = false
        // One home has the close and this device doesn't: the next try reads it back and signs nothing again.
        losesAnswer = true
        assertTrue(flow.reviewBringIn()?.canCloseEarlier == true, "${flow.journey.value?.plan?.json} ${flow.journey.value}")
        flow.closeEarlier()
        assertEquals(LibraryJourneyFailure.EARLIER_UNREACHABLE, flow.journey.value?.failure, "${flow.journey.value}")
        assertNull(open(flow).pairDecisions(pair)?.closed)
        // `losesAnswer` stays set: a second close would lose its answer too and end as the first did.
        flow.reviewBringIn()
        flow.closeEarlier()
        assertNull(flow.journey.value, "${flow.journey.value}")
        assertTrue(open(flow).pairDecisions(pair)?.closed != null)
        flow.session!!.shutdown()
    }

    /** An app that writes all through a bring-in, its last copy and the switch included: every change is in the kept library, once. */
    @Test(timeout = 600_000)
    fun whatIsWrittenWhileRecordsComeInIsInTheKeptLibraryOnce() = journey(ownKey = true) { phone, kept ->
        val device = phone.device()
        val flow = phone.flow(device)
        flow.start(); flow.startNewLibrary()
        write(open(flow), "a")
        flow.useExistingLibrary("${kept.libraryId} $base/")
        flow.continueWithoutCombining()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val library = Library(device, flow, scope)
        try {
            val own = library.ready().libraryId
            assertTrue(flow.reviewBringIn()?.canBringIn == true || flow.journey.value?.plan?.permissionFor?.isNotEmpty() == true, "${flow.journey.value}")
            val tickets = LinkedHashMap<String, OutboxTicket>()
            val writer = scope.async {
                flow.journey.first { it?.step == LibraryJourney.Step.Bringing }
                while (flow.session?.libraryId != kept.libraryId || tickets.size < 20) {
                    val id = "w${tickets.size}"
                    tickets[id] = library.write(notebook(id))
                    delay(25)
                }
            }
            flow.bringIn()
            assertEquals(LibraryJourney.Step.BroughtIn, flow.journey.value?.step, "${flow.journey.value}")
            writer.await()
            assertTrue(own != kept.libraryId && open(flow).libraryId == kept.libraryId)
            for ((id, ticket) in tickets) assertIs<OutboxFate.Applied>(library.settled(ticket, 30_000), id)
            // Read from the worker: a sync may still move the session's revision.
            val notes = open(flow).worker.view("notes")
            assertEquals(listOf(), tickets.keys.filter { "text-$it\"" !in notes }, "of ${tickets.size}, not in the kept library")
            assertEquals(2L + tickets.size, open(flow).worker.operationCounts()["notes"])
        } finally { scope.cancel(); flow.session?.shutdown() }
    }
}

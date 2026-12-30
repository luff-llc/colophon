package com.luff.colophon.session

import com.luff.colophon.ControllerRole
import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import com.luff.colophon.Store
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Two devices of one person, each running a Kotlin `ColophonSession`, syncing through the REAL relay as their home
 * (`relay/server.js` on Bun with the Rust home module, started by [RelayHome]), which requires a signed call for
 * everything spec §13.4 and §14 say needs one. No simulated home. The same journey runs through the Rust exports in
 * `crates/colophon-ffi/tests/v05_relay_journey.rs` and through the Swift session in `RelayJourneyTests.swift`.
 *
 * The journey: an owner creates an account with the home (the relay is started for the new account ID when the
 * session asks the home for its request); a second device holding a copy of the history from before its approval
 * asks, is approved, learns its approval through the home and syncs; both write and read, with a required and an
 * optional blob; a third device is approved then revoked, reads nothing new and is refused with exactly
 * `refused:revoked`; a pending change proposed on the first device is shown on the second (which holds a control key)
 * and vetoed there. Under `members` and `public`, and with two homes at `headQuorum` 2.
 */
class RelayJourneyTest {
    private fun base(n: Int) = "https://home-$n.test/v1/accounts/kotlin"

    private fun homes(count: Int, answer: suspend (HttpRequest) -> HttpAnswer?): Pair<List<RelayHome>, List<HomeConfiguration>> {
        val relays = (0 until count).map { RelayHome(base(it)) }
        val configs = relays.map { relay ->
            val transport = relay.transport()
            HomeConfiguration("${relay.base}/", label = "Relay ${relay.base.take(14)}", request = { account ->
                relay.start(account, relays.filter { it !== relay })
                relay.memberRequest(account)
            }, transport = HomeTransport { answer(it) ?: transport.send(it) })
        }
        return relays to configs
    }
    private fun joining(relays: List<RelayHome>, refusals: RelayHome.Refusals? = null) =
        relays.map { HomeConfiguration("${it.base}/", transport = it.transport(refusals)) }

    /** Sync until the session says nothing is wrong (a home records entries and forwards heads on its own schedule). */
    private suspend fun settle(device: Device, tries: Int = 40): Boolean {
        repeat(tries) {
            val ok = device.session.syncNow()
            if (ok && device.session.homeIssues.isEmpty() && device.session.homeFaults.isEmpty()) return true
            delay(150)
        }
        return false
    }

    /**
     * A device that asked learns its approval through the home. The home signs a new head on its own tick (50 ms
     * here), so a pass that runs before it may find the approval not yet covered: then the device's own check of the
     * call it would need says `refused:revoked` (it is not a member at what it holds) and nothing is sent. Any other
     * issue or fault fails. Returns the number of passes it took.
     */
    private suspend fun untilApproved(device: Device, tries: Int = 20): Int {
        for (n in 1..tries) {
            device.session.syncNow()
            device.session.refresh()
            // A pending storage notification can start another refresh as soon as we observe Ready.
            if (device.session.phase == SessionPhase.Ready) return n
            assertTrue(device.session.homeFaults.isEmpty() && device.session.homeIssues.all { it.problem == HomeProblem.CallRefused("refused:revoked") },
                "only the device's own check may hold it back: ${device.describe()}")
            delay(100)
        }
        fail("the device did not learn its approval through the home: ${device.describe()}")
    }

    private fun journey(history: HistoryAccess, homeCount: Int) = runBlocking<Unit> {
        var answer: (HttpRequest) -> HttpAnswer? = { null }
        val (relays, configs) = homes(homeCount) { answer(it) }
        val devices = ArrayList<Device>()
        try {
            val phoneOwner = SoftwareKeys()
            val first = Device(homes = configs, createWithoutHome = false, additional = listOf(AdditionalController(phoneOwner, "Phone owner key")),
                history = history, headQuorum = homeCount).also { devices.add(it) }
            first.session.create()
            first.session.stopSync()
            // A refresh the first exchange asked for may still be running: it ends at Ready.
            withTimeoutOrNull(10_000) { first.session.state.first { it.phase == SessionPhase.Ready } } ?: fail(first.describe())
            assertEquals(homeCount, first.session.homes.size, "the homes are appointed at creation")
            note(first.session, "a")
            val required = ByteArray(90_000) { (it * 7).toByte() }
            val optional = ByteArray(20_000) { (it * 13).toByte() }
            val a = first.session.putBlob(required, "notes", "text/plain", "a", required = true)
            val b = first.session.putBlob(optional, "notes", "text/plain", "b", required = false)
            assertTrue(settle(first), "the first upload and the records reach the home: ${first.describe()}")

            // The second device: a copy of the history from before its approval; it asks and is approved.
            val second = Device(medium = MemoryMedium(first.medium.snapshot().filterKeys { it.startsWith("authority/") }), owner = phoneOwner,
                homes = joining(relays), createWithoutHome = false).also { devices.add(it) }
            second.session.restore()
            second.session.stopSync()
            assertTrue(second.session.phase is SessionPhase.WaitingForApproval, "expected waiting, got ${second.describe()}")
            // The two devices pair by the six-digit code (§7.3) and the owner approves what that pairing confirmed.
            approveByCode(second.session, first.session)
            assertTrue(settle(first), first.describe())
            val secondPasses = untilApproved(second)
            assertTrue(settle(second), second.describe())
            assertEquals(3, admitted(second.session), "the second device reads the note and the two blob publications")
            assertEquals(BlobAvailabilityState.Available, second.session.blobAvailability("notes", a.digest), "a required blob comes with the sync")
            assertContentEquals(required, second.session.blobData("notes", a.digest))
            assertTrue(second.session.blobAvailability("notes", b.digest) is BlobAvailabilityState.Missing, "an optional blob is not downloaded before it is asked for")
            second.session.prefetchBlob("notes", b.digest)
            assertEquals(BlobAvailabilityState.Available, second.session.blobAvailability("notes", b.digest), "fetched when asked")
            assertContentEquals(optional, second.session.blobData("notes", b.digest))
            note(second.session, "b")
            assertTrue(settle(second), second.describe())
            assertTrue(settle(first), first.describe())
            assertEquals(4, admitted(first.session), "the first device reads what the second wrote")

            // A third device is approved, then revoked: it reads nothing new and the home refuses it.
            val thirdRefusals = RelayHome.Refusals()
            val third = Device(medium = MemoryMedium(first.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = joining(relays, thirdRefusals), createWithoutHome = false).also { devices.add(it) }
            third.session.restore()
            third.session.stopSync()
            // The owner scans the third device's request from its screen (the scan path, §9.1).
            approveByScan(third.session, first.session)
            assertTrue(settle(first), first.describe())
            val thirdPasses = untilApproved(third)
            assertTrue(settle(third), third.describe())
            assertEquals(4, admitted(third.session))
            note(third.session, "before-removal")
            assertTrue(settle(third), third.describe())
            assertEquals(4, admitted(first.session), "the owner has not yet seen the last note")
            val departing = third.session.memberId ?: fail("the third device has a member ID")
            first.session.revoke(departing)
            assertEquals(5, admitted(first.session), "the owner retained the last published note")
            assertTrue(settle(first), first.describe())
            assertTrue(settle(second), second.describe())
            assertTrue(second.session.state.value.members.any { it.id == departing && it.revokedAt != null })
            assertEquals(5, admitted(second.session), "the other reader learns the note after removal")
            note(first.session, "c")
            assertTrue(settle(first), first.describe())
            thirdRefusals.clear()
            third.session.syncNow()
            // Under `members` the home refuses its call with `refused:revoked` (the home holds the revocation, the
            // device cannot fetch it); under `public` it may fetch the revocation without a call, and then its own
            // check refuses with the same code and sends nothing. Any other refusal fails the test.
            val byHome = third.session.homeFaults.any { it.fault.kind == ExchangeFaultKind.UNAUTHORIZED }
            val byItself = third.session.homeIssues.any { it.problem == HomeProblem.CallRefused("refused:revoked") }
            assertTrue(byHome || byItself, "the revoked device is refused: ${third.describe()} home said ${thirdRefusals.all}")
            if (byHome) {
                assertTrue(thirdRefusals.all.isNotEmpty() && thirdRefusals.all.all { it == "refused:revoked" }, "the home refuses it as revoked: ${thirdRefusals.all}")
            }
            if (history == HistoryAccess.MEMBERS) assertTrue(byHome, "the home refuses the revoked device: ${third.describe()}")
            assertTrue(third.session.homeIssues.all { (it.problem as? HomeProblem.CallRefused)?.code?.let { c -> c == "refused:revoked" } ?: true }, third.describe())
            println("journey ${history.wire}/$homeCount: approvals learnt in $secondPasses and $thirdPasses passes; revoked device refused by home=$byHome by itself=$byItself, home results ${thirdRefusals.all}")
            third.session.refresh()
            // A device that holds its own revocation is `Denied` and serves no read; one the home refused before it
            // could fetch the revocation still reads only what it had.
            if (byItself) assertEquals(SessionPhase.Denied, third.session.phase, third.describe())
            if (third.session.phase == SessionPhase.Denied) {
                try { admitted(third.session); fail("a denied session served a read") } catch (_: SessionError.NotReady) {}
            } else {
                assertTrue(admitted(third.session) <= 5, "the revoked device reads nothing new: ${third.describe()}")
            }

            // With a delay on changes of law, one made on the first device is shown on the second and called off there.
            first.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${KeyCustody.keyId(phoneOwner)}"}}""")
            first.session.addController(SoftwareKeys(), "Tablet", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL))
            assertTrue(settle(first), first.describe())
            assertTrue(settle(second), second.describe())
            val shown = second.session.notices.waiting.single()
            assertEquals(listOf("Tablet"), shown.addsKeys.map { it.label })
            assertTrue(shown.dueMs > System.currentTimeMillis())
            second.session.cancelChanges()
            assertTrue(second.session.notices.waiting.isEmpty(), "nothing waits on the second device: ${second.describe()}")
            assertTrue(settle(second), second.describe())
            assertTrue(settle(first), first.describe())
            assertTrue(first.session.notices.waiting.isEmpty(), "nor on the first: ${first.describe()}")
            if (homeCount == 2) {
                val session = first.session
                val order = session.worker.requireEngine().run { it.exchangeHomes() }.map { it.id }
                val last = session.state.value.lastSyncedMs
                val peer = relays.single { it.id == order.last() }
                val head = "${peer.base}/head"
                // A peer outage cannot prevent a read the core can still authorize using recently verified heads.
                val before = admitted(session)
                val revision = session.state.value.namespaceRevisions["notes"]
                note(second.session, "partial")
                assertTrue(settle(second), second.describe())
                val offlinePasses = linkedSetOf<String>()
                answer = { r ->
                    if (r.url == head) {
                        offlinePasses.add(r.home)
                        throw HomeTransportException.Offline("connection lost")
                    }
                    null
                }
                assertFalse(session.syncNow())
                assertEquals(order, offlinePasses.toList())
                assertTrue(session.homeFaults.none { it.fault.status == 0u })
                assertEquals(listOf(HomeIssue(peer.id, HomeProblem.Offline)), session.homeIssues)
                assertEquals(last, session.state.value.lastSyncedMs)
                assertTrue(session.state.value.namespaceRevisions["notes"] != revision)
                assertEquals(before + 1, admitted(session))

                // The peer now defers its public head during the first pass. Neither its own pass nor a retry may reach it.
                val passes = mutableListOf<String>()
                var continued = false
                answer = { r ->
                    if (r.url == head) {
                        passes.add(r.home)
                        HttpAnswer(429u, listOf(Header("Retry-After", "60")), ByteArray(0))
                    } else {
                        if (r.home == order.first() && !r.url.endsWith("/head")) continued = true
                        null
                    }
                }
                repeat(2) { attempt ->
                    continued = false
                    assertFalse(session.syncNow())
                    assertTrue(continued, "the reachable home continued after the missing peer head")
                    assertTrue(session.homeFaults.none { it.fault.status == 0u })
                    assertEquals(attempt == 0, session.homeFaults.any { it.home == peer.id && it.fault.status == 429u })
                    assertEquals(listOf(HomeIssue(peer.id, HomeProblem.HomeUnavailable(60))), session.homeIssues)
                    assertEquals(last, session.state.value.lastSyncedMs)
                }
                val other = second.session
                assertFailsWith<SessionError.NotReady> { session.performAct("device.remove", Json.write(mapOf("key" to (other.memberId ?: fail("missing second member"))))) }
                assertEquals(listOf(order.first()), passes)

                // On the other device the first home actually goes away. Its peer still gets a pass at quorum two.
                val reached = linkedSetOf<String>()
                other.worker.nextStepOverride = { reached.add(it); null }
                relays.single { it.id == order.first() }.stop()
                val prior = other.state.value.lastSyncedMs
                assertFalse(other.syncNow())
                assertEquals(order, reached.toList())
                assertEquals(listOf(HomeIssue(order.first(), HomeProblem.Offline)), other.homeIssues, second.describe())
                assertEquals(HomeSyncState.Offline(HomeWords.UNAVAILABLE), other.state.value.syncState)
                assertEquals(prior, other.state.value.lastSyncedMs)
            }
        } finally {
            devices.forEach { it.close() }
            relays.forEach { it.stop() }
        }
    }

    @Test(timeout = 600_000) fun twoDevicesAndARealHomeWithTheHistoryForMembers() = journey(HistoryAccess.MEMBERS, 1)
    @Test(timeout = 600_000) fun twoDevicesAndARealHomeWithAPublicHistory() = journey(HistoryAccess.EVERYONE, 1)
    @Test(timeout = 600_000) fun twoDevicesAndTwoRealHomesAtQuorumTwo() = journey(HistoryAccess.MEMBERS, 2)

    /**
     * Two owners' devices change the library at once, and the home has the second one's change first. The first takes it on
     * its next sync. The person is told that the access they ended goes on, and how much they wrote since waits, and has it written again.
     */
    @Test fun aChangeThatCameSecondIsToldWhereBothMadeAKey() = cameSecond { second, other, _ -> second.session.revoke(other) }
    @Test fun aChangeThatCameSecondIsToldWhereOnlyItMadeAKey() = cameSecond { second, _, asking -> approveByScan(asking.session, second.session) }

    private fun cameSecond(theirs: suspend (second: Device, other: String, asking: Device) -> Unit) = runBlocking<Unit> {
        var cut = false
        val (relays, configs) = homes(1) { r ->
            if (cut && r.method == HttpMethod.POST) throw HomeTransportException.Offline("connection lost")
            null
        }
        val devices = ArrayList<Device>()
        try {
            val secondOwner = SoftwareKeys()
            val first = Device(homes = configs, createWithoutHome = false,
                additional = listOf(AdditionalController(secondOwner, "Second owner key"))).also { devices.add(it) }
            first.session.create()
            first.session.stopSync()
            withTimeoutOrNull(10_000) { first.session.state.first { it.phase == SessionPhase.Ready } } ?: fail(first.describe())
            note(first.session, "before")
            assertTrue(settle(first), first.describe())
            suspend fun ask(owner: SoftwareKeys): Device {
                val device = Device(medium = MemoryMedium(first.medium.snapshot().filterKeys { it.startsWith("authority/") }), owner = owner,
                    homes = joining(relays), createWithoutHome = false).also { devices.add(it) }
                device.session.restore()
                device.session.stopSync()
                return device
            }
            suspend fun join(owner: SoftwareKeys): Device {
                val device = ask(owner)
                approveByScan(device.session, first.session)
                assertTrue(settle(first), first.describe())
                untilApproved(device)
                assertTrue(settle(device), device.describe())
                return device
            }
            val (second, third, fourth) = listOf(join(secondOwner), join(SoftwareKeys()), join(SoftwareKeys()))
            assertTrue(settle(second), second.describe())
            val (one, other) = listOf(third, fourth).map { it.session.memberId ?: fail("a joined device has an ID") }

            val asking = ask(SoftwareKeys())
            cut = true
            first.session.revoke(one)
            note(first.session, "under the first key"); note(first.session, "and another")
            theirs(second, other, asking)
            assertTrue(settle(second), second.describe())
            cut = false

            assertTrue(settle(first), first.describe())
            val told = first.session.state.value.notices.cameSecond ?: fail("nothing told: ${first.describe()}")
            assertEquals(listOf(1, 2), listOf(told.changes.size, told.waiting.toInt()))
            assertEquals(listOf(one), told.stillIn)
            assertEquals(1, admitted(third.session), "the one still in reads nothing written since")
            first.session.answerCameSecond(told.changes.map { it.id })
            val left = first.session.state.value.notices.cameSecond ?: fail("what waits is still told")
            assertEquals(listOf(0, 0, 2, 2), listOf(left.changes.size, left.stillIn.size, left.waiting.toInt(), left.again.toInt()))
            first.session.writeAgain()
            assertEquals(null, first.session.state.value.notices.cameSecond, "all of it was written again")
            first.session.writeAgain()
            note(first.session, "after")
            assertTrue(settle(first), first.describe())
            assertTrue(settle(second), second.describe())
            assertEquals(listOf(4, 4), listOf(first, second).map { admitted(it.session) }, "both read all of it, once")
            first.session.revoke(one)
            assertTrue(settle(first), first.describe())
            assertTrue(settle(second), second.describe())
            assertTrue(second.session.state.value.members.all { it.id != one || it.revokedAt != null })
        } finally {
            devices.forEach { it.close() }
            relays.forEach { it.stop() }
        }
    }

    /** What becomes of one upload of a change of the library. */
    private enum class Upload { REFUSED, TAKEN_AND_REFUSED, TAKEN_AND_LOST }

    /**
     * A change goes to the home before the device keeps it. One that the home refuses is not kept, so the next goes on from
     * what the home has; one whose answer is lost is; and one the home had after all is told when it comes back.
     */
    @Test fun aChangeTheHomeRefusesIsNotKept() = runBlocking<Unit> {
        var next: Upload? = null
        lateinit var relay: RelayHome
        val (relays, configs) = homes(1) { r ->
            val upload = next?.takeIf { r.method == HttpMethod.POST && r.url.endsWith("/authority") } ?: return@homes null
            next = null
            if (upload != Upload.REFUSED) assertEquals(200u, relay.transport().send(r).status)
            if (upload == Upload.TAKEN_AND_LOST) throw HomeTransportException.Offline("connection lost")
            HttpAnswer(422u, listOf(), "{\"result\":\"malformed\"}".toByteArray())
        }
        relay = relays.single()
        val devices = ArrayList<Device>()
        try {
            val first = Device(homes = configs, createWithoutHome = false).also { devices.add(it) }
            first.session.create()
            first.session.stopSync()
            assertTrue(settle(first), first.describe())
            val session = first.session
            fun history() = first.medium.snapshot().keys.filter { it.startsWith("authority/") }.toSet()
            suspend fun add(agent: String) = session.performAct("agent.add",
                """{"name":"$agent","holder":{"key":"${"%032x".format(agent.hashCode())}"},"scope":{"notes":"read"},"expires":4102444800,"sessions":false}""")

            val before = history()
            next = Upload.REFUSED
            assertEquals("malformed", assertFailsWith<SessionError.ChangeRefused> { add("one") }.code)
            assertEquals(null, next)
            assertEquals(before, history())
            add("one")
            assertTrue(settle(first), first.describe())

            // Also right after another change, before the next sync.
            add("first of two")
            val between = history()
            next = Upload.REFUSED
            assertFailsWith<SessionError.ChangeRefused> { add("second of two") }
            assertEquals(between, history())
            assertTrue(settle(first), first.describe())

            next = Upload.TAKEN_AND_LOST
            add("two")
            assertTrue(settle(first), first.describe())

            // The sync took the home further than the last answer to an offer did: the next change is still offered first.
            val then = history()
            next = Upload.TAKEN_AND_REFUSED
            assertFailsWith<SessionError.ChangeRefused> { add("three") }
            assertEquals(then, history())
            assertTrue(settle(first), first.describe())
            val told = session.state.value.notices.madeAfterAll
            assertTrue("changed the library's rules" in told.single().text, first.describe())
            session.answerCameSecond(told.map { it.id })
            assertEquals(listOf(), session.state.value.notices.madeAfterAll)
        } finally {
            devices.forEach { it.close() }
            relays.forEach { it.stop() }
        }
    }

    /**
     * A key whose right has an end changes the library only once a home recorded the change. The app waits for that, says so
     * when it fails, and keeps what was recorded.
     */
    @Test fun aKeyWithAnEndLetsAnAgentInOnlyOnceTheHomeRecordedIt() = runBlocking<Unit> {
        var next: String? = null
        var uploads = 0
        val (relays, configs) = homes(1) { r ->
            if (r.method != HttpMethod.POST || !r.url.endsWith("/authority")) return@homes null
            uploads++
            val now = next
            next = null
            when (now) {
                "noAnswer" -> throw HomeTransportException.Offline("connection lost")
                "malformed" -> HttpAnswer(422u, listOf(), "{\"result\":\"malformed\"}".toByteArray())
                else -> null
            }
        }
        val devices = ArrayList<Device>()
        try {
            val approver = SoftwareKeys()
            val id = KeyCustody.keyId(approver)
            val first = Device(homes = configs, createWithoutHome = false, additional = listOf(AdditionalController(approver, "Approver"))).also { devices.add(it) }
            first.session.create()
            first.session.stopSync()
            assertTrue(settle(first), first.describe())
            fun joins(owner: SoftwareKeys, homes: List<HomeConfiguration>, services: List<ServiceTerms> = listOf()) =
                Device(medium = MemoryMedium(first.medium.snapshot().filterKeys { it.startsWith("authority/") }), owner = owner, services = services,
                    homes = homes, createWithoutHome = false).also { devices.add(it) }
            val second = joins(approver, configs.map { HomeConfiguration(it.endpoint, transport = it.transport) })
            second.session.restore()
            second.session.stopSync()
            approveByScan(second.session, first.session)
            assertTrue(settle(first), first.describe())
            untilApproved(second)
            assertTrue(settle(second), second.describe())

            // From now on the second key alone may only let others in, for a service, for a day.
            val day = System.currentTimeMillis() / 1000 + 86_400
            first.session.performAct("approver.add", """{"key":"$id","services":{"https://deploy.example":["deploy"]},"expires":$day}""")
            val worker = first.session.worker
            worker.withOwner { owner, custody, own ->
                @Suppress("UNCHECKED_CAST")
                val law = (Json.obj(owner.run { it.lawShowJson() })!!["law"] as Map<String, Any?>).toMutableMap()
                val (me, other) = listOf(own, id).map { mapOf("key" to it) }
                law["amend"] = me
                law["sensitive"] = mapOf("either" to listOf(me, mapOf("both" to listOf(me, other))))
                worker.byLaw(owner, custody, own, Json.write(mapOf("operation" to "amend", "law" to law)), worker.persistOn(owner))
            }
            first.session.refresh()
            assertTrue(settle(first), first.describe())
            assertTrue(settle(second), second.describe())

            val agent = joins(SoftwareKeys(), joining(relays), listOf(ServiceTerms("https://deploy.example", listOf("deploy"))))
            agent.session.restore()
            agent.session.stopSync()
            val terms = """{"services":[{"audience":"https://deploy.example","purposes":["deploy"]}],"expires":"${com.luff.colophon.accountFormatDate((day - 3_600) * 1000)}"}"""
            fun isIn(device: Device) = device.session.state.value.members.any { it.id == agent.session.memberId }
            fun history() = second.medium.snapshot().keys.filter { it.startsWith("authority/") }.toSet()
            val before = history()
            for (how in listOf("noAnswer", "malformed")) {
                next = how
                // Copies a change relies on are stored before the home is asked, whatever it answers.
                val copy = Store("ops/copy/$how.json", "{}".toByteArray())
                second.session.worker.copiesForTests = listOf(copy)
                assertEquals(how, assertFailsWith<SessionError.ChangeRefused> { approveByScan(agent.session, second.session, terms) }.code)
                assertFalse(isIn(second))
                assertEquals(before, history())
                assertTrue(copy.path in second.medium.snapshot().keys, "the copy is stored all the same")
            }
            second.session.worker.copiesForTests = listOf()
            val asked = uploads
            approveByScan(agent.session, second.session, terms)
            assertEquals(1, uploads - asked, "the home was asked once")
            assertTrue(isIn(second), second.describe())
            assertEquals(before.size + 1, history().size)
            assertTrue(settle(first), first.describe())
            assertTrue(isIn(first), first.describe())
        } finally {
            devices.forEach { it.close() }
            relays.forEach { it.stop() }
        }
    }
}

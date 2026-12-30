package com.luff.colophon.session

import com.luff.colophon.accountReadsHeader
import com.luff.colophon.AccountAction
import com.luff.colophon.AccountDenial
import com.luff.colophon.AccountEngine
import com.luff.colophon.AccountIdentity
import com.luff.colophon.AccountIdentityKind
import com.luff.colophon.AccountSigningStep
import com.luff.colophon.Changes
import com.luff.colophon.Header
import com.luff.colophon.Home
import com.luff.colophon.HomeStatus
import com.luff.colophon.HttpAnswer
import com.luff.colophon.NoHandle
import com.luff.colophon.PrfRequest
import com.luff.colophon.Signature
import com.luff.colophon.Written
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Who follows the library, a change that would leave someone behind, and an app whose own access ended. */
class LeavingBehindTest {
    private val hour = 3_600_000L
    private val words = LibraryFlowWords(appName = "Taupe", items = "episodes", device = "phone")

    private class Action : AccountAction(NoHandle) {
        var chosen = false
        override fun denial(): AccountDenial? = null
        override fun prfRequests(): List<PrfRequest> = listOf()
        override fun steps(): List<AccountSigningStep> = listOf()
        override fun leaveBehind() { chosen = true }
    }
    /** An engine whose answer about who is left behind the test sets; it finishes only what the core would. */
    private class Engine(var left: String, var old: List<Home> = listOf(), var homes: List<Home> = listOf()) : AccountEngine(NoHandle) {
        var finished = 0
        override fun homesBehind(action: AccountAction) = old
        override fun homes() = homes
        override fun leftBehindJson(action: AccountAction) = left
        override fun finish(action: AccountAction, signatures: List<Signature>): Written {
            check(left == "[]" || (action as Action).chosen) { "the core refuses this" }
            finished++
            return Written(listOf(), Changes(0u, 0u, listOf(), listOf(), listOf(), listOf(), listOf(), false, false, false, listOf(), listOf(),
                listOf(), listOf(), listOf(), listOf(), 0u, null), null)
        }
    }
    private fun home(id: String, label: String, status: HomeStatus = HomeStatus.HOME) = Home(id, label, status, null, listOf("https://$id.test/"), true)
    private fun lane(engine: AccountEngine): ColophonEngine {
        val made = ColophonEngine::class.java.declaredConstructors.first { it.parameterCount == 3 }.apply { isAccessible = true }
            .newInstance("library", AccountIdentity(AccountIdentityKind.MEMBER, "me"), "test") as ColophonEngine
        ColophonEngine::class.java.getDeclaredField("engine").apply { isAccessible = true }.set(made, engine)
        return made
    }
    private fun row(id: String) = "{\"id\":\"$id\",\"label\":\"Name $id\",\"app\":\"Taupe\",\"version\":\"1.0\",\"lastMs\":5}"
    private val nobody = KeyCustody(mapOf())

    @Test
    fun aWriteThatLeavesSomeoneBehindWaitsForThePerson() = runBlocking<Unit> {
        val engine = Engine("[${row("a")}]")
        val lane = lane(engine)
        val action = Action()
        val refused = assertFailsWith<SessionError.LeavesBehind> { lane.execute(nobody) { action } }
        assertEquals(listOf(LibraryLeftBehind("a", "Name a", "Taupe", "1.0", 5)), refused.who)
        assertEquals(0, engine.finished)
        assertEquals(false, action.chosen)

        // The person saw them and goes ahead; someone they were not shown still stops the change.
        leavingBehind(refused.who) { lane.execute(nobody) { Action() } }
        assertEquals(1, engine.finished)
        engine.left = "[${row("a")},${row("b")}]"
        val more = assertFailsWith<SessionError.LeavesBehind> { leavingBehind(refused.who) { lane.execute(nobody) { Action() } } }
        assertEquals(listOf("a", "b"), more.who.map { it.id })
        assertEquals(1, engine.finished)
    }

    @Test
    fun anOwnerEngineAsksTheDevicesOwnEngine() = runBlocking<Unit> {
        // The owner engine has no home's word and would name everyone; the device's engine knows nobody is left.
        val owner = Engine("[${row("a")}]")
        val device = Engine("[]")
        val lane = lane(owner).also { it.follower = lane(device) }
        lane.execute(nobody) { Action() }
        assertEquals(1, owner.finished)
        device.left = "[${row("b")}]"
        assertEquals(listOf("b"), assertFailsWith<SessionError.LeavesBehind> { lane.execute(nobody) { Action() } }.who.map { it.id })
        assertEquals(1, owner.finished)
    }

    @Test
    fun aHomeThatCannotReadAChangeStopsItWhateverThePersonChose() = runBlocking<Unit> {
        val study = home("h", "Study")
        val owner = Engine("[]", homes = listOf(study))
        val device = Engine("[${row("a")}]", old = listOf(study))
        val lane = lane(owner).also { it.follower = lane(device) }
        val action = Action()
        val who = listOf(LibraryLeftBehind("a", "Name a"))
        assertEquals("Study", assertFailsWith<SessionError.HomeNeedsUpdate> { leavingBehind(who) { lane.execute(nobody) { action } } }.home)
        assertEquals(0 to false, owner.finished to action.chosen)
        // A home the same change took out of the library no longer counts.
        owner.homes = listOf()
        leavingBehind(who) { lane.execute(nobody) { Action() } }
        assertEquals(1, owner.finished)
        owner.homes = listOf(home("h", "Study", HomeStatus.REVOCATION_PENDING))
        leavingBehind(who) { lane.execute(nobody) { Action() } }
        // One of its name that stays is another home, and one let go hides no other that is too old.
        owner.homes = listOf(home("i", "Study"))
        leavingBehind(who) { lane.execute(nobody) { Action() } }
        assertEquals(3, owner.finished)
        val attic = home("j", "Attic")
        owner.homes = listOf(attic)
        device.old = listOf(study, attic)
        assertEquals("Attic", assertFailsWith<SessionError.HomeNeedsUpdate> { leavingBehind(who) { lane.execute(nobody) { Action() } } }.home)
        // What the owner engine heard itself counts too.
        device.old = listOf()
        owner.old = listOf(attic)
        assertEquals("Attic", assertFailsWith<SessionError.HomeNeedsUpdate> { leavingBehind(who) { lane.execute(nobody) { Action() } } }.home)
        assertEquals(3, owner.finished)
    }

    @Test
    fun whatAnAppWritesByItselfWaits() = runBlocking<Unit> {
        val engine = Engine("[${row("a")}]")
        val lane = lane(engine)
        assertEquals(false, lane.mayMakeByItself { Action() })
        engine.left = "[]"; engine.old = listOf(home("h", "Study"))
        assertEquals(false, lane.mayMakeByItself { Action() })
        engine.old = listOf()
        assertEquals(true, lane.mayMakeByItself { Action() })
        assertEquals(false, lane.mayMakeByItself { null }, "nothing to write")
        assertEquals(0, engine.finished)
    }

    @Test
    fun aHomesAddressIsComparedInOneSpelling() {
        val kept = "https://home.example/v1/libraries/a/"
        for (same in listOf("https://home.example/v1/libraries/a", "https://Home.Example:443/v1/libraries/a/"))
            assertTrue(LibraryAddress.samePlace(same, kept), same)
        for (other in listOf("https://home.example:8443/v1/libraries/a/", "https://home.example/v1/libraries/A/", "http://home.example/v1/libraries/a/"))
            assertTrue(!LibraryAddress.samePlace(other, kept), other)
        assertTrue(LibraryAddress.samePlace("https://home.example:8443/a", "https://HOME.example:8443/a/"))
    }

    @Test
    fun aHomeIsAskedWhatItReads() = runBlocking<Unit> {
        val urls = ArrayList<String>()
        fun home(vararg says: String) = HomeConfiguration("https://study.test/v1/libraries/a/", "Study", transport = { request ->
            assertTrue(request.headers.isEmpty(), "no credentials")
            urls.add(request.url)
            HttpAnswer(404u, says.map { Header("Colophon-Reads", it) }, ByteArray(0))
        })
        HomeReads.check(home("3"), 3u)
        HomeReads.check(home("4"), 3u)
        for (old in listOf(home("2"), home("junk"), home()))
            assertEquals("Study", assertFailsWith<SessionError.HomeNeedsUpdate> { HomeReads.check(old, 3u) }.home)
        assertEquals(setOf("https://study.test/v1/libraries/a/head"), urls.toSet())
        // Any version reads this library, or nobody answers: today's way on.
        urls.clear()
        HomeReads.check(home(), 0u)
        assertTrue(urls.isEmpty())
        HomeReads.check(HomeConfiguration("https://study.test/", transport = { throw HomeTransportException.Offline("no network") }), 3u)
    }

    @Test(timeout = 300_000)
    fun noLibraryIsMadeAtAHomeThatIsTooOld() = runBlocking<Unit> {
        var says = "2"
        var asked = 0
        val home = HomeConfiguration("https://study.test/v1/libraries/a/", "Study", request = { asked++; error("no request in this test") },
            transport = { HttpAnswer(404u, listOf(Header("colophon-reads", says)), ByteArray(0)) })
        val device = Device(homes = listOf(home), createWithoutHome = false)
        try {
            device.session.create()
            assertEquals(SessionPhase.NoLibrary, device.session.phase)
            assertEquals("Study", device.session.refusedHome?.home)
            assertEquals(0 to 0, asked to device.medium.listing().size)
            says = accountReadsHeader("", "")
            device.session.retry()
            assertNull(device.session.refusedHome)
            assertEquals(1, asked, "an updated home is asked for its request")
        } finally { device.close() }
    }

    private fun reader(id: String, follows: LibraryReader.Follows, app: String, lastMs: Long, isKey: Boolean = false) =
        LibraryReader(id, isKey, "Name", app, "1.0", lastMs, 0, 7, follows)

    @Test
    fun aDeviceStandsWhereItsWorstAppDoes() {
        val rows = listOf(reader("a", LibraryReader.Follows.CURRENT, "Taupe", 30), reader("a", LibraryReader.Follows.NEEDS_UPDATE, "Tawny", 20),
            reader("a", LibraryReader.Follows.STUCK, "Sepia", 10), reader("k", LibraryReader.Follows.STUCK, "Taupe", 40, isKey = true))
        val worst = LibraryFollowing.worst(rows, "a")!!
        assertEquals("Tawny", worst.app)
        assertEquals(LibraryFollowing.NeedsUpdate(7), LibraryFollowing.of(worst))
        assertEquals(30, LibraryFollowing.lastSeen(rows, "a"))
        assertEquals(40, LibraryFollowing.lastSeen(rows, "k"))
        assertNull(LibraryFollowing.worst(rows, "k"), "a key is not a device")
        assertNull(LibraryFollowing.worst(listOf(), "a"), "no home has said")
    }

    @Test
    fun onlyARealProblemIsAWarning() {
        for (quiet in listOf(null, LibraryFollowing.Current, LibraryFollowing.Away)) assertNull(words.followingLine(quiet, "Tawny"))
        val said = listOf(words.followingLine(LibraryFollowing.Stopped(1), "Tawny")!!, words.followingLine(LibraryFollowing.Stopped(null), null)!!,
            words.followingLine(LibraryFollowing.NeedsUpdate(1), "Tawny")!!, words.followingLine(LibraryFollowing.NeedsUpdate(null), null)!!)
        val change = words.leavingBehind(LibraryLeavingBehind(listOf(LibraryLeftBehind("a", "Old tablet", "Tawny", "1.0", 5), LibraryLeftBehind("b", "Helper"))))
        assertTrue(change.lines.any { "Old tablet" in it && "Tawny 1.0" in it } && change.lines.any { "Helper" in it })
        // One that goes on following is never said to stop.
        val misses = LibraryLeftBehind.list("""[{"id":"c","label":"Laptop","app":"Tawny","version":"","lastMs":null,"follows":true}]""")
        val only = words.leavingBehind(LibraryLeavingBehind(misses))
        assertEquals("“Laptop” won’t show these changes", only.title)
        assertTrue(only.lines.none { "stop getting" in it } && only.lines.any { "won’t show" in it })
        val both = words.leavingBehind(LibraryLeavingBehind(misses + LibraryLeftBehind("a", "Old tablet")))
        assertEquals("Leave “Old tablet” behind?", both.title)
        assertTrue(both.lines.indexOf("“Old tablet”") < both.lines.indexOf("“Laptop”, Tawny"))
        // A home that can't take a removal is no device that stops: the person hears what going ahead means.
        val home = LibraryLeftBehind.list("""[{"id":"h","label":"Attic","app":"","version":"","lastMs":null,"follows":false,"home":true}]""")
        val without = words.leavingBehind(LibraryLeavingBehind(home))
        assertEquals("Go ahead without “Attic”?", without.title)
        assertTrue(without.lines.any { "won’t take this change" in it } && without.lines.any { "may still answer" in it })
        val ended = listOf(true, false).flatMap { r -> listOf(true, false).map { words.ownAccessEnded(LibraryOwnAccessEnded(r, 5, it)) } }
        assertEquals(listOf(true, false, true, false), ended.map { it.action != null })
        val behind = words.cannotFollow(5)
        // Two reasons from the core's closed list have words of their own too.
        val reasons = listOf(mapOf("code" to "cannotFollow", "sinceMs" to 5L), mapOf("code" to "appAccessEnded", "removed" to true),
            mapOf("code" to "appAccessEnded", "sinceMs" to 5L, "removed" to false)).map { words.reason(LibraryReason(it)) }
        assertTrue(reasons.none { it.title == "That didn’t finish" })
        assertEquals("Update Taupe", reasons[0].action)
        assertNull(reasons[1].action)
        val oldHome = words.notice(LibraryFlowNotice.HomeNeedsUpdate("Study"))
        assertTrue("needs an update first" in oldHome && "Study" in oldHome)
        val asking = DeviceAsking("a", "Old tablet", DeviceAsking.Kind.DEVICE, listOf("notes"), listOf(), listOf(), null)
        val plain = words.asking(asking).lines
        // What it asks to do, how much and under what conditions is said too.
        val full = asking.copy(operations = listOf(DeviceAsking.Operations("notes", false, listOf("note.save"), listOf("note.clear"))), writes = 5, hasConditions = true)
        val more = words.asking(full).lines - plain.toSet()
        assertEquals(4, more.size, "$more")
        assertTrue(more.any { "note.clear" in it } && more.any { "5" in it }, "$more")
        val late = (words.asking(asking.copy(needsNewVersion = true)).lines - plain.toSet()).single()
        assertTrue("up to date" in late)
        val all = said + oldHome + late + change.title + change.lines + only.title + only.lines + (ended + behind + reasons).flatMap { listOf(it.title, it.line) }
        for (text in all) for (word in listOf("account", "member", "controller", "grant", "namespace", "authority", "sequence", "—"))
            assertTrue(!text.contains(word, ignoreCase = true), text)
    }

    /** The session is as usable as before; a refresh on its own may be under way for a moment. */
    private suspend fun ColophonSession.untilReady() = withTimeout(10_000) {
        while (phase != SessionPhase.Ready) { assertIs<SessionPhase.Refreshing>(phase); delay(5) }
    }

    /** The flow with a real relay, whose answers this test extends with a home's list of who follows the library. */
    @Test(timeout = 300_000)
    fun theFlowAsksShowsAndGivesBack() = runBlocking<Unit> {
        var ahead = 0L
        val now = { System.currentTimeMillis() + ahead }
        val base = "https://following.test/v1/accounts/kotlin"
        val relay = RelayHome(base, clockSource = now)
        val sent = java.util.Collections.synchronizedSet(HashSet<String>())
        var rows = "[]"
        var homeSays = "2"
        val inner = relay.transport()
        val home = HomeTransport { request ->
            request.headers.firstOrNull { it.name.equals("Colophon-Reads", ignoreCase = true) }?.let { sent.add(it.value) }
            val answer = if (request.url.endsWith("/readers")) HttpAnswer(200u, listOf(), "{\"since\":1,\"readers\":$rows}".toByteArray())
                else inner.send(request)
            answer.copy(headers = answer.headers.filter { !it.name.equals("colophon-reads", ignoreCase = true) } + Header("colophon-reads", homeSays))
        }
        val passkey = TestPasskey()
        var registered = 0
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = RegisteredPasskey(passkey, "{}".toByteArray()).also { registered++ }
            override fun authenticator() = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        val dir: File = Files.createTempDirectory("colophon-following-").toFile()
        fun device(name: String, at: File) = DeviceApp(appName = name, deviceLabel = "Test phone", namespaces = listOf("notes"), medium = MemoryMedium(),
            privateDirectory = File(at, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(),
            notes = FileDeviceNote(File(at, "note.json").also { it.parentFile.mkdirs() }), homeTransport = home, now = now, appVersion = "1.4")
        val libraryKey = SoftwareKeys()
        val old = LibraryLeftBehind("a", "Old tablet")
        var asked = 0
        fun flowFor(app: DeviceApp) = DeviceLibraryFlow(app, LibraryFlowSettings(appName = app.appName, relyingParty = passkey.rp, homeFor = { "$base/" },
            homeLabel = "Test home", now = now, homeRequest = { account, _ ->
                // Stands in for the core's refusal: a library made by this build leaves nobody behind.
                asked++
                if (kotlinx.coroutines.currentCoroutineContext()[LeavingBehindChosen]?.ids != setOf(old.id)) throw SessionError.LeavesBehind(listOf(old))
                relay.memberRequest(account)
            }), passkeys, libraryKey)
        val flow = flowFor(device("Taupe", dir))
        try {
            flow.start()
            flow.startNewLibrary()
            val session = assertIs<LibraryFlowState.Open>(flow.state.value).session

            // A home that is too old is not asked for a place, and no passkey is made.
            relay.start(session.libraryId!!)
            flow.addPasskey()
            assertEquals(LibraryFlowNotice.HomeNeedsUpdate("Test home"), flow.notice.value)
            assertEquals(0 to 0, asked to registered)
            assertEquals(1, session.libraryKeys.size)
            homeSays = accountReadsHeader("", "")

            // The change waits for the person; "Not now" drops it; asked again and allowed, the same change runs.
            flow.addPasskey()
            assertEquals(LibraryLeavingBehind(listOf(old)), flow.leavingBehind.value)
            assertNull(flow.notice.value)
            session.untilReady()
            flow.keepEveryone()
            flow.continueLeavingBehind()
            assertEquals(1, asked)
            flow.addPasskey()
            flow.continueLeavingBehind()
            assertNull(flow.leavingBehind.value)
            assertNull(flow.notice.value)
            assertTrue(assertIs<LibraryFlowState.Open>(flow.state.value).hasPasskey)

            // The home hears which app calls, and its list reaches the Library page.
            val own = session.memberId!!
            rows = "[{\"signer\":\"member:$own\",\"app\":\"Tawny\",\"version\":\"1.0\",\"reads\":1,\"seq\":1,\"at\":${now()},\"behindSince\":${now() - 2 * hour}}]"
            ahead += hour
            repeat(40) { if (session.state.value.readers.isEmpty()) { session.syncNow(); delay(100) } }
            assertEquals(setOf(accountReadsHeader("Taupe", "1.4")), sent.toSet())
            val device = flow.facts(session.state.value).devices.single()
            assertIs<LibraryFollowing.Stopped>(device.following)
            assertEquals("Tawny", device.followingApp)
            assertTrue(device.lastSeenMs != null)

            // Getting no further is said only after an hour.
            val state = session.state.value
            assertNull(flow.facts(state.copy(cannotFollowSinceMs = now() - hour / 2)).cannotFollowSinceMs)
            assertEquals(1, flow.facts(state.copy(cannotFollowSinceMs = 1)).cannotFollowSinceMs)

            // Another device is let in for an hour; it holds a library key too. Its access runs out, and it says so.
            val other = flowFor(device("Tawny", File(dir, "other")))
            other.start()
            other.askAnotherDevice(flow.facts(session.state.value).libraryAddress!!)
            val asking = flow.read(assertIs<LibraryFlowState.Waiting>(other.state.value).code, RequestSource.CAMERA)!!
            assertTrue(asking.needsNewVersion, "a new library asks for the newest version")
            flow.allow(asking.copy(endsMs = now() + hour))
            assertNull(flow.notice.value)
            other.checkAgain()
            val joined = assertIs<LibraryFlowState.Open>(other.state.value).session
            assertNull(other.facts(joined.state.value).ownAccessEnded)
            ahead += 2 * hour
            joined.refresh()
            other.noticeRemoved()
            // It wasn't removed: its library stays open and says it.
            assertIs<LibraryFlowState.Open>(other.state.value)
            val ended = assertNotNull(other.facts(joined.state.value).ownAccessEnded)
            assertEquals(false to true, ended.removed to ended.canGiveBack)
            assertTrue(words.ownAccessEnded(ended).title.contains("ended"))

            // Its key gives the access back, and the home takes that change.
            other.giveOwnAccessBack()
            assertIs<LibraryFlowState.Open>(other.state.value)
            assertNull(other.facts(joined.state.value).ownAccessEnded)
            assertNull(other.notice.value, "${joined.homeIssues} ${joined.homeFaults}")
            joined.untilReady()
            joined.shutdown()
        } finally {
            flow.session?.shutdown()
            relay.stop()
            dir.deleteRecursively()
        }
    }
}

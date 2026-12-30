package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.Notices
import com.luff.colophon.Pending
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.nio.file.Files
import java.util.Collections
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Changes that wait, told while the app is not in front: once each, and never one the person made in this app. */
class WaitingChangesToldTest {
    /** The app of [phone] with nothing on screen, and what it showed. */
    private class App(private val phone: PhonesAtAHome.Phone, val shown: MutableList<WaitingChangeNotice> = Collections.synchronizedList(ArrayList())) {
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val library = Library(phone.flow.app, phone.flow, scope, notices = { shown.add(it) }).also { it.background() }
        /** The system stops the app and starts it again later. */
        suspend fun relaunched(): App { stop(); phone.launch(); return App(phone, shown) }
        suspend fun stop() { scope.cancel(); phone.session.shutdown() }
    }

    @Test(timeout = 300_000)
    fun aSyncInTheBackgroundTellsOnceOfAChangeMadeOnAnotherPhone() = runBlocking<Unit> {
        val test = PhonesAtAHome("waiting-told")
        try {
            val old = test.Phone("Old phone"); val phone = test.Phone("Phone")
            val address = test.library(old)
            phone.flow.start(); phone.flow.askAnotherDevice(address)
            old.flow.allow(assertNotNull(old.flow.read(phone.waiting.code, RequestSource.CAMERA)))
            old.session.syncNow(); test.relay.tick()
            phone.flow.checkWaiting()
            val own = old.flow.facts(old.session.state.value).keys.single { it.kind == LibraryKey.Kind.THIS_DEVICE }.id
            old.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"$own"}}""")
            suspend fun sync() { repeat(2) { test.pass(1000); old.session.syncNow(); test.relay.tick() } }
            sync()
            var here = App(phone); var there = App(old)
            assertTrue(here.library.backgroundRefresh() && there.library.backgroundRefresh())
            for (p in listOf(phone, old)) p.session.stopSync()

            suspend fun addKey(name: String): String {
                old.flow.addSecurityKey(name)
                sync()
                return old.session.notices.waiting.single().id
            }
            val first = addKey("Blue key")
            // A sync that reaches no home, or a home that shows its history without its newest, tells of nothing.
            phone.online = false
            assertFalse(here.library.backgroundRefresh())
            phone.online = true
            phone.heard = { if (it.method == HttpMethod.POST || it.url.endsWith("/head")) HttpAnswer(500u, listOf(), ByteArray(0)) else null }
            here.library.backgroundRefresh()
            assertTrue(here.shown.isEmpty())
            phone.heard = { null }
            repeat(2) { assertTrue(here.library.backgroundRefresh()) }
            assertEquals(listOf(first), here.shown.map { it.id })
            assertEquals("A key is being added to your library", here.shown.single().title)
            assertTrue(here.shown.single().body.let { it.startsWith("It can take effect from about ") && "Blue key" !in it })
            // The phone it was made on doesn't tell its person of their own act, nor after a relaunch.
            assertTrue(there.library.backgroundRefresh())
            there = there.relaunched(); here = here.relaunched()
            assertTrue(there.library.backgroundRefresh() && here.library.backgroundRefresh())
            assertTrue(there.shown.isEmpty() && here.shown.size == 1, "${there.shown.map { it.title }} ${here.shown.size}")
            for (p in listOf(phone, old)) p.session.stopSync()

            // On screen the app shows it itself. What still waits when the app leaves the screen is told then.
            old.flow.stopChanges(old.flow.facts(old.session.state.value).waitingChanges); sync()
            here.library.foreground()
            val second = addKey("Red key")
            here.library.backgroundRefresh()
            assertEquals(1, here.shown.size)
            here.library.background()
            withTimeout(20_000) { while (here.shown.size < 2) delay(20) }
            assertEquals(listOf(first, second), here.shown.map { it.id })
            here.stop(); there.stop()
        } finally { test.close() }
    }

    /** Not allowed, failed, or the app on screen meanwhile: not told, and tried again. A disk that is full repeats nothing. */
    @Test(timeout = 60_000)
    fun onlyWhatWasSurelyShownCountsAsTold() = runBlocking<Unit> {
        val folder = Files.createTempDirectory("colophon-told-").toFile()
        try {
            var front = WaitingChangesTold.Front(now = false, times = 0)
            val shown = ArrayList<String>()
            var answer: (String) -> Boolean = { true }
            val file = folder.resolve("private/told.json")
            fun app() = WaitingChangesTold(file, { front }, { "then" }) { notice -> answer(notice.id).also { if (it) shown.add(notice.id) } }
            fun waits(vararg ids: String) = SessionNotices(SessionNotices.empty.notices, ids.map { WaitingChange(it, "k", 0, true, 5_000, false, listOf(), listOf(),
                false, listOf(), listOf(), listOf(), listOf(), listOf(), false, true, listOf()) })
            val told = app()
            answer = { false }
            told.tell(waits("a"), "one", setOf())
            answer = { error("no") }
            told.tell(waits("a"), "one", setOf())
            assertEquals(listOf(), shown)
            // The app is opened and left again while one is shown.
            answer = { if (it == "a") front = front.copy(times = front.times + 1); true }
            told.tell(waits("a", "b"), "one", setOf())
            answer = { true }
            told.leftFront(waits("a", "b", "c"), "one", setOf())
            assertEquals(listOf("a", "b", "a"), shown, "what no sync has told of is not told on leaving the screen")
            // Nothing can be written: this launch still knows, and saves it once it can.
            shown.clear(); folder.resolve("private").deleteRecursively(); folder.resolve("private").writeText("")
            repeat(2) { told.tell(waits("a", "b", "c"), "one", setOf()) }
            assertEquals(listOf("c"), shown)
            folder.resolve("private").delete()
            told.tell(waits("a", "b", "c"), "one", setOf())
            app().tell(waits("a", "b", "c"), "one", setOf())
            assertEquals(listOf("c"), shown)
            // One that no longer waits is forgotten; another library's are its own.
            app().tell(waits("b"), "one", setOf())
            app().tell(waits("a", "b"), "one", setOf())
            app().tell(waits("b"), "two", setOf())
            assertEquals(listOf("c", "a", "b"), shown)

            fun pending(due: Long?, adds: List<String>, vararg components: String) = Pending(digest = "p", by = "Laptop", signers = listOf(), issuedMs = 0, anchorSeq = 1u,
                firstSeenSeq = 1u, dueMs = due, vetoDeadlineMs = null, fullSet = null, components = components.toList(), removes = listOf(), adds = adds, vetoes = listOf(), vetoable = false)
            fun titles(p: Pending) = waitingNotices(SessionNotices(Notices(listOf(p), listOf(), listOf(), listOf(), false, false, null, listOf())), setOf("mine")) { "then" }.map { it.title }
            assertEquals(listOf(), titles(pending(null, listOf("k"), "controllers")), "told of once it has a time")
            assertEquals(listOf("Your new key is waiting"), titles(pending(1, listOf("mine"), "controllers")))
            assertEquals(listOf("A change to your library’s homes is waiting"), titles(pending(1, listOf(), "homes")))
        } finally { folder.deleteRecursively() }
    }
}

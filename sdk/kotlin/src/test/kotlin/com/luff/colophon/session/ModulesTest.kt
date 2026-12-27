package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** A module put in, upgraded and taken out from the session, against the reference relay. On a clock the test moves. */
class ModulesTest {
    private val now = AtomicLong(Instant.parse("2026-11-20T09:00:00Z").toEpochMilli())
    private val clock = { now.get() }

    private suspend fun settle(device: Device, relay: RelayHome) {
        repeat(8) {
            now.addAndGet(1000)
            val ok = device.session.syncNow()
            relay.tick()
            if (ok && device.session.homeIssues.isEmpty() && device.session.homeFaults.isEmpty()) return
        }
        fail("did not settle: ${device.describe()}")
    }

    /** A module that keeps asks and answers and says how one reads as the other, by each of these translations. */
    private fun tidy(vararg translations: Pair<String, String>): String {
        fun end(kind: String) = mapOf("namespace" to "@.tidy", "kind" to kind)
        return Json.write(mapOf("format" to "colophon/module/1", "name" to "tidy", "about" to "Tidies.", "asks" to listOf<Any>(),
            "kinds" to mapOf("@.tidy" to listOf("answer" to "text", "ask" to "title").map { (name, field) ->
                mapOf("name" to name, "version" to 2, "merge" to "fields", "required" to listOf<Any>(), "maxBytes" to 1024,
                    "fields" to mapOf(field to mapOf("type" to "string", "max" to 100))) }),
            "translations" to translations.associate { (name, about) -> name to mapOf("format" to "colophon/translation/1", "engine" to "fields/1",
                "name" to name, "about" to about, "from" to end("ask"), "to" to end("answer"), "fields" to mapOf("text" to mapOf("from" to "title"))) }))
    }

    @Test fun aModulesTranslationsGoInWithItAndOnlyWhatItBroughtComesOut() = runBlocking<Unit> {
        val device = Device(namespaces = listOf("notes", "library.translations"), now = clock)
        try {
            device.session.create()
            val modules = device.session.modules
            suspend fun kept(id: String) = Json.obj(Json.write(device.session.value("library.translations", "get", mapOf("kind" to "translation", "id" to id))))!!.obj("value")!!
            val first = tidy("a" to "First.", "b" to "Second.")
            assertEquals(listOf("a", "b").map { ModulePreview.Translation("$it@notes", false, "notes.tidy/ask", "notes.tidy/answer") }, modules.previewInstall(first, into = "notes").translations)
            assertTrue(modules.install(first, listOf(), into = "notes"))
            assertEquals("tidy@notes", kept("a@notes")["module"])
            assertTrue(modules.previewInstall(first, into = "notes").translations.isEmpty())
            assertTrue(modules.install(first, listOf(), into = "other"))
            assertTrue(modules.remove("tidy@other"))
            assertTrue(modules.upgrade(tidy("b" to "Second, better."), into = "notes"))
            assertEquals(true, kept("a@notes")["removed"])
            assertEquals("Second, better.", kept("b@notes").obj("document")!!["about"])
            assertTrue(modules.remove("tidy@notes"))
            assertEquals(true, kept("b@notes")["removed"])
        } finally { device.close() }
    }

    @Test fun anAgentDoesWhatAModuleAsksForUntilItIsTakenOut() = runBlocking<Unit> {
        val scribe = generateSequence(File(".").canonicalFile) { it.parentFile }
            .map { File(it, "crates/colophon-law/examples/modules/scribe.json") }.first { it.exists() }.readText()
        val relay = RelayHome("https://modules.test/v1/accounts/kotlin-modules", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            var started = false
            val home = HomeConfiguration("${relay.base}/", request = { account ->
                synchronized(relay) { if (!started) { relay.start(account); started = true } }
                relay.memberRequest(account)
            }, transport = relay.transport())
            // A device, which its home tells who follows the library: an app is not told, so its changes would name the other.
            val owner = Device(homes = listOf(home), createWithoutHome = false, now = clock, memberKind = AccountMemberKind.DEVICE).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            val agent = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }), namespaces = listOf("notes", "notes.tidy"),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            agent.session.restore(); agent.session.stopSync()
            approveByCode(agent.session, owner.session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            settle(owner, relay); settle(agent, relay); settle(agent, relay)
            // It hears from its home which version the agent runs: it asks again a minute after somebody new came in.
            now.addAndGet(60_000)
            settle(owner, relay)

            val id = agent.session.memberId!!
            val modules = owner.session.modules
            assertEquals(mapOf("notes.tidy" to listOf("tidied")), modules.read(scribe).kinds)
            val allDay = mapOf("hours" to mapOf("from" to "0h", "to" to "24h"))
            // Refused before anything is added: an app that doesn't open the library's translations.
            assertTrue("doesn't open library.translations" in "${assertFailsWith<Exception> { modules.install(tidy("a" to "First."), listOf(), into = "notes") }}")
            assertTrue(modules.previewInstall(tidy("a" to "First."), into = "notes").kinds.any { it.namespace == "notes.tidy" }, "nothing was added")
            // The agent no longer suggests changes to notes, which a person agrees to first.
            assertEquals(listOf(ModulePreview.Loss(id, "notes", "propose")), modules.previewInstall(scribe, listOf(id), allDay).endsWriting)
            assertFailsWith<SessionError.InvalidCommand> { modules.install(scribe, listOf(id), allDay) }
            assertFalse(modules.install(scribe, listOf(id), allDay) { false })
            assertTrue(modules.list().isEmpty())
            assertTrue(modules.install(scribe, listOf(id), allDay) { "scribe" in it.text })
            assertEquals(listOf("scribe" to listOf(id)), modules.list().map { m -> m.name to m.keys.map { it.id } })

            suspend fun tidy(record: String) {
                agent.session.perform(DomainCommand("notes.tidy", "tidied",
                    """{"id":"$record","note":{"namespace":"notes","kind":"note.put","id":"a"}}"""), agent.session.observedRevision)
            }
            settle(owner, relay); settle(agent, relay); settle(agent, relay)
            tidy("t1")
            settle(agent, relay)
            modules.upgrade(scribe, settings = mapOf("hours" to mapOf("to" to "0h")))
            settle(owner, relay); settle(agent, relay); settle(agent, relay)
            assertFailsWith<Exception> { tidy("t2") }
            modules.remove("scribe")
            assertTrue(modules.list().isEmpty())
            settle(owner, relay); agent.session.syncNow()
            assertFailsWith<Exception> { tidy("t3") }
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    @Test fun anAppSuggestsItsOwnRecordAndTheOwnersDeviceAcceptsIt() = runBlocking<Unit> {
        val relay = RelayHome("https://suggest.test/v1/accounts/kotlin-suggest", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            var started = false
            val home = HomeConfiguration("${relay.base}/", request = { account ->
                synchronized(relay) { if (!started) { relay.start(account); started = true } }
                relay.memberRequest(account)
            }, transport = relay.transport())
            val spaces = listOf("library", "notes")
            // A device, which its home tells who follows the library: an app is not told, so its changes would name the other.
            val owner = Device(namespaces = spaces, homes = listOf(home), createWithoutHome = false, now = clock, memberKind = AccountMemberKind.DEVICE).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            owner.session.ensureCatalog()
            settle(owner, relay)
            val app = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }), namespaces = spaces,
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            app.session.restore(); app.session.stopSync()
            approveByCode(app.session, owner.session, """{"records":[{"access":"write","namespace":"library"}]}""")
            settle(owner, relay); settle(app, relay); settle(app, relay)

            val mine = LibraryApp("reader", "Reader", "P", "reader://record/{namespace}/{kind}/{id}")
            assertFailsWith<Exception> { app.session.perform(DomainCommand.libraryApp(mine), app.session.observedRevision) }
            for (one in listOf(mine, mine.copy(id = "unwanted"))) app.session.propose(DomainCommand.libraryApp(one), app.session.observedRevision)
            assertNull(app.session.libraryApp("reader"))
            assertFailsWith<Exception> { app.session.resolve(app.session.suggestions("library"), true, app.session.observedRevision) }
            settle(app, relay); settle(owner, relay); settle(owner, relay)

            val found = owner.session.suggestions("library")
            assertEquals<List<Any?>>(listOf("reader", "unwanted").map { Triple("app", app.session.memberId, it) }, found.map { Triple(it.kind, it.proposer, Json.obj(it.payloadJson)!!["id"]) })
            // The no comes first, from a device that has written nothing here yet: it counts like the yes.
            owner.session.resolve(found.drop(1), false, owner.session.observedRevision)
            assertEquals(found.take(1), owner.session.suggestions("library"))
            owner.session.resolve(found.take(1), true, owner.session.observedRevision)
            assertTrue(owner.session.suggestions("library").isEmpty())
            assertEquals(mine, owner.session.libraryApp("reader"))
            assertNull(owner.session.libraryApp("unwanted"))
            settle(owner, relay); settle(app, relay); settle(app, relay)
            assertEquals(mine, app.session.libraryApp("reader"))
            assertTrue(app.session.suggestions("library").isEmpty())
        } finally { devices.forEach { it.close() }; relay.stop() }
    }
}

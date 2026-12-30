package com.luff.colophon.session

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.*

/** A library never lets a removed key in again, so an app that was removed comes back with a new one. */
class ComeBackTest {
    private val base = "https://home-back.test/v1/accounts/kotlin"

    private class Keys(private var held: SoftwareKeys = SoftwareKeys()) : ReplaceableKeyProvider {
        val id: String get() = held.id
        /** The device can't read its key now, as Keystore says it. */
        var unreadable = false
        /** The one before, which the device gives now: its list of keys came back short. */
        var short = false
        private var earlier: SoftwareKeys? = null
        /** The next replacing changes nothing: with that list, the new one's name is one in use. */
        var keepsNext = false
        override suspend fun publicKeys() = when {
            unreadable -> throw IllegalStateException("Keystore operation failed")
            short -> earlier!!.publicKeys()
            else -> held.publicKeys()
        }
        override suspend fun sign(body: ByteArray) = held.sign(body)
        override suspend fun sharedSecret(peer: ByteArray) = held.sharedSecret(peer)
        /** The app is stopped here instead, this many times. */
        var stops = 0
        /** The device would keep a new pair in software. */
        var noHardware = false
        override suspend fun checkReplace() { if (noHardware) throw KeyCustodyException.NoSecureHardware() }
        override suspend fun replace() {
            if (noHardware) throw KeyCustodyException.NoSecureHardware()
            if (stops > 0) { stops--; throw IllegalStateException("stopped") }
            if (keepsNext) { keepsNext = false; return }
            earlier = held
            held = SoftwareKeys()
        }
    }

    private class Closed : Exception()

    private class Phone(private val name: String, private val relay: RelayHome, private val passkey: TestPasskey, private val base: String,
                        private val closes: () -> Boolean = { false }) {
        val dir: File = Files.createTempDirectory("colophon-come-back-").toFile()
        val keys = Keys()
        val medium = MemoryMedium()
        /** The person picks this one instead of the library's. */
        var picks: TestPasskey? = null
        var online = true
        /** The requests that went out to the home. */
        var sent = 0
        /** The passkey's history was read, and the session over the records is about to be made. */
        var onRestored: () -> Unit = {}
        var beforeSend: (com.luff.colophon.HttpRequest) -> Unit = {}
        /** The home's answers are of no use, though it is there. */
        var garbled = false
        private val transport = relay.transport()
        /** The home went back: it has this many entries, with the head it had signed then. */
        var wentBack: Pair<Int, com.luff.colophon.HttpAnswer>? = null
        /** The home gives a key it refuses the page it gave another one before. */
        var replays = false
        private var page: com.luff.colophon.HttpAnswer? = null
        private val line = object : HomeTransport by transport {
            override suspend fun send(request: com.luff.colophon.HttpRequest): com.luff.colophon.HttpAnswer {
                beforeSend(request)
                if (garbled) throw IllegalStateException("garbled")
                if (!online) throw HomeTransportException.Offline("test")
                sent++
                var answer = transport.send(request)
                if ("/authority?after=0&" in request.url) {
                    if (answer.status == 200u) page = answer else if (replays && answer.status == 403u) answer = page ?: answer
                }
                val (count, head) = wentBack?.takeIf { answer.status == 200u } ?: return answer
                if (request.url.endsWith("/head")) return head
                // As a home does: it answers no read at an entry it doesn't hold.
                if (asOf(request).let { it != null && it > count }) return HOLDS_LESS
                if ("/authority?after=0&" !in request.url) return answer
                val page = Json.obj(answer.body.toString(Charsets.UTF_8))!!
                return answer.copy(body = Json.write(mapOf("entries" to (page["entries"] as List<*>).take(count), "more" to false)).toByteArray())
            }
        }
        suspend fun head() = transport.send(com.luff.colophon.HttpRequest(0uL, "", com.luff.colophon.HttpMethod.GET, "$base/head", listOf(), ByteArray(0)))
        /** Something else here writes the note right before it is next replaced. */
        var beforeNextReplace: ((DeviceNoteStore) -> Unit)? = null
        /** The note of a sign-in with the passkey can't be written. */
        var noNotes = false
        /** The app's own files can't be read. */
        var unreadable = false
        private val file = FileDeviceNote(File(dir, "note.json"))
        private val note = object : DeviceNoteStore by file {
            override fun read(): DeviceNote? = if (unreadable) throw StorageException.Unavailable("test") else file.read()
            override fun write(note: DeviceNote) {
                if (note.signsWithPasskey && noNotes) throw java.io.IOException("the disk is full")
                file.write(note)
            }
            override fun replace(expected: DeviceNote, new: DeviceNote?): Boolean {
                beforeNextReplace?.let { beforeNextReplace = null; it(this) }
                return super.replace(expected, new)
            }
        }
        var flow = made(); private set
        /** The app starts again. */
        suspend fun restart() { runCatching { flow.session?.shutdown() }; flow = made(); flow.start() }
        /** The device can't open what seals the app's own copy, and why. */
        var sealed: StorageException? = null
        private fun secrets(): DeviceSecretStore {
            val held = MemoryDeviceSecrets()
            return object : DeviceSecretStore by held {
                override fun key(account: String) = sealed?.let { throw it } ?: held.key(account)
            }
        }
        /** The app as a widget or a push finds it: without its screens. */
        lateinit var device: DeviceApp; private set
        private fun made() = DeviceLibraryFlow(
            DeviceApp(appName = name, deviceLabel = "Test phone", namespaces = listOf("notes"), medium = medium,
                privateDirectory = File(dir, "session"), memberKeys = keys, deviceSecrets = secrets(),
                notes = note, homeTransport = line).also { device = it },
            LibraryFlowSettings(appName = name, relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Test home",
                homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }),
            object : LibraryPasskeys {
                override suspend fun register(account: String, name: String) =
                    RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
                override fun authenticator() = if (closes()) throw Closed() else (picks ?: passkey).authenticator()
                override fun restore(descriptor: ByteArray): AsyncKeyProvider { onRestored(); return passkey }
                override fun isCancellation(error: Throwable) = error is Closed
            }, SoftwareKeys())
        fun open(): ColophonSession = assertIs<LibraryFlowState.Open>(flow.state.value, "${flow.state.value} ${flow.notice.value} ${flow.reason.value?.code}").session
    }

    /** The app ends someone else's access with the key of the library it holds, which first hands in all that the home lacks. */
    private suspend fun World.removesAnother() {
        val other = Phone("Fawn", relay, passkey, base)
        try {
            other.flow.start(); other.flow.signInWithPasskey(address)
            settled(other.open()); settled(asker.open())
            asker.open().revoke(other.keys.id)
            settled(asker.open()); settled(library)
            assertNotNull(member(other.keys.id).revokedAt)
        } finally { runCatching { other.flow.session?.shutdown() }; other.dir.deleteRecursively() }
    }

    private suspend fun settled(session: ColophonSession) {
        repeat(60) {
            if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return
            delay(100)
        }
        fail("${session.phase} ${session.homeIssues} ${session.homeFaults}")
    }

    private class World(base: String) {
        val relay = RelayHome(base)
        val passkey = TestPasskey()
        /** The person closes the next passkey prompts. */
        var closesPrompts = false
        val owner = Phone("Taupe", relay, passkey, base)
        val asker = Phone("Sepia", relay, passkey, base) { closesPrompts }
        lateinit var address: String
        val library: ColophonSession get() = owner.open()

        /** The owner reads the code that [asker] shows, compares the check and lets it in, until [endsMs] if given. */
        suspend fun letIn(endsMs: Long? = null) {
            val waiting = assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
            val asking = assertNotNull(owner.flow.read(waiting.code, RequestSource.RELAYED), "${owner.flow.letInProblem.value}")
            assertEquals(waiting.check, asking.check)
            val check = assertNotNull(waiting.check, "the waiting screen has nothing to compare")
            val shown = assertNotNull(LibraryFlowWords("Sepia", "notes").screen(waiting)).lines
            assertTrue(shown.any { check in it }, "$shown")
            assertTrue(owner.flow.confirmCheck(asking))
            owner.flow.allow(asking.copy(endsMs = endsMs))
            assertNull(owner.flow.notice.value)
        }
        fun member(id: String) = library.state.value.members.single { it.id == id }
        suspend fun close() {
            for (phone in listOf(owner, asker)) { runCatching { phone.flow.session?.shutdown() }; phone.dir.deleteRecursively() }
            relay.stop()
        }
    }

    private fun inWorld(body: suspend World.() -> Unit) = runBlocking<Unit> {
        val world = World(base)
        try {
            world.owner.flow.start()
            world.owner.flow.startNewLibrary()
            world.owner.flow.addPasskey()
            settled(world.library)
            world.address = world.owner.flow.facts(world.library.state.value).libraryAddress!!
            world.asker.flow.start()
            world.asker.flow.askAnotherDevice(world.address)
            world.letIn()
            settled(world.library)
            world.asker.flow.checkAgain()
            assertEquals(world.library.libraryId, world.asker.open().libraryId)
            settled(world.asker.open())
            world.body()
        } finally { world.close() }
    }

    /** The home says so, and the person leaves. */
    @Test(timeout = 300_000)
    fun anAppRemovedElsewhereIsLetInAgain() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        assertTrue(asker.open().state.value.removedAtHome)
        asker.flow.leave()
        assertNotEquals(removed, asker.keys.id)

        asker.flow.askAnotherDevice(address)
        asker.flow.checkAgain()
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "nobody let it in yet")
        asker.flow.stopAsking()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.askAnotherDevice(address)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
        assertNotNull(member(removed).revokedAt)
        note(asker.open(), "after")
        settled(asker.open())
    }

    /** It starts again while it waits beside its records: let in meanwhile, it opens on the return to the app, and unreached before that it goes on waiting. */
    @Test(timeout = 300_000)
    fun anAppLetInWhileItWasAwayOpensOnTheReturn() = inWorld {
        library.revoke(asker.keys.id)
        settled(library)
        asker.open().syncNow()
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.online = false
        asker.restart()
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
        asker.flow.foreground()
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
        asker.online = true
        asker.flow.foreground()
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** Its records are from before its key, as from a backup: unreached at the start, it opens on the return to the app. */
    @Test(timeout = 300_000)
    fun recordsFromBeforeTheKeyOpenOnTheReturn() = inWorld {
        library.revoke(asker.keys.id)
        settled(library)
        asker.open().syncNow()
        asker.flow.askToBeLetInAgain()
        // Over its records it waits to be let in: that screen stays too when a try can't read the app's files.
        asker.restart()
        val asked = assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}").code
        asker.unreadable = true
        for (again in listOf<suspend () -> Unit>({ asker.flow.wake() }, { asker.flow.foreground() })) {
            again()
            assertEquals(asked, assertIs<LibraryFlowState.Waiting>(asker.flow.state.value).code)
        }
        assertIs<DeviceMachine.Trigger.AtOrNetwork>(asker.flow.wakeTrigger.value)
        asker.unreadable = false
        val before = asker.medium.snapshot()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())
        asker.open().shutdown()
        for (path in asker.medium.snapshot().keys - before.keys) asker.medium.forget(path)
        for ((path, bytes) in before) asker.medium.put(path, bytes)
        assertNull(asker.device.notes.read()?.asked)

        asker.online = false
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
        // A record that isn't what it was is no fault of the device: that is said, also when nobody asked for the try.
        asker.sealed = StorageException.Conflict("test")
        asker.flow.wake()
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
        asker.sealed = null
        // The same where the library's own first record is another, or no record.
        val first = "authority/00000001.json"
        val genesis = asker.medium.read(first)
        // One founded with a kind of key that only a later version has isn't damaged.
        val envelope = Json.obj(genesis.toString(Charsets.UTF_8))!!
        val body = java.util.Base64.getDecoder().decode(envelope["body"] as String).toString(Charsets.UTF_8)
        val laterBody = body.replace(Regex("\"form\":\"(raw|webauthn)\""), "\"form\":\"later\"")
        assertTrue(laterBody != body)
        val later = Json.write(envelope + ("body" to java.util.Base64.getEncoder().encodeToString(laterBody.toByteArray())))
        for ((other, why) in listOf("{}" to "copyDamaged", "not a record" to "copyDamaged", later to "updateRequired")) {
            asker.restart()
            assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
            asker.medium.put(first, other.toByteArray())
            asker.flow.wake()
            assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
            assertEquals(why, asker.flow.reason.value?.code)
            asker.medium.put(first, genesis)
        }
        asker.restart()
        val found = assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
        asker.online = true
        // A try that can't read the app's files leaves the screen as it was, and names the next one.
        asker.unreadable = true
        asker.flow.wake()
        assertEquals(found.library, assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value).library)
        assertNull(asker.flow.notice.value)
        assertIs<DeviceMachine.Trigger.AtOrNetwork>(asker.flow.wakeTrigger.value)
        assertNull(asker.flow.reason.value)
        // Whoever comes back to the app hears of it, over the same screen.
        asker.flow.foreground()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        assertNotNull(asker.flow.reason.value)
        asker.unreadable = false
        // Read this far, the library's own copy can't be opened on the device: the same.
        asker.sealed = StorageException.Unavailable("busy")
        asker.flow.wake()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        assertNull(asker.flow.reason.value)
        asker.flow.foreground()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        assertEquals("storageUnavailable", asker.flow.reason.value?.code)
        asker.sealed = null
        asker.device.scheduler.setMode(LibraryMode.BACKGROUND_IDLE)
        asker.device.scheduler.setMode(LibraryMode.FOREGROUND)
        withTimeout(60_000) { while (asker.flow.state.value !is LibraryFlowState.Open) delay(50) }
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** A key that can't be read for a moment is no missing key: what the app asked, and the library it is in, stay. */
    @Test(timeout = 300_000)
    fun anAppThatCannotReadItsKeyForgetsNothing() = inWorld {
        val other = Phone("Fawn", relay, passkey, base)
        try {
            other.flow.start()
            other.flow.askAnotherDevice(address)
            val asked = assertIs<LibraryFlowState.Waiting>(other.flow.state.value, "${other.flow.notice.value}")
            val note = assertNotNull(other.device.notes.read())
            other.keys.unreadable = true
            other.restart()
            assertEquals(note, other.device.notes.read())
            assertIs<LibraryFlowState.Unavailable>(other.flow.state.value)
            // Each return to the app tries again, and says so while it still can't.
            repeat(2) {
                other.flow.foreground()
                assertIs<LibraryFlowState.Unavailable>(other.flow.state.value)
                assertNotNull(other.flow.notice.value)
            }
            other.keys.unreadable = false
            other.flow.foreground()
            assertEquals(asked.code, assertIs<LibraryFlowState.Waiting>(other.flow.state.value, "${other.flow.notice.value}").code)
        } finally { runCatching { other.flow.session?.shutdown() }; other.dir.deleteRecursively() }

        val note = assertNotNull(asker.device.notes.read())
        asker.keys.unreadable = true
        asker.restart()
        assertEquals(note, asker.device.notes.read())
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
        asker.keys.unreadable = false
        asker.flow.start()
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** An app in no library starts while its key can't be read: it makes none, and writes nothing. */
    @Test(timeout = 300_000)
    fun aKeyThatCannotBeReadIsNotReplaced() = inWorld {
        suspend fun same(phone: Phone, screen: suspend () -> Unit) {
            fun files() = phone.dir.walk().filter { it.isFile }.associate { it.path to it.readBytes().toList() }
            val key = phone.keys.id
            val files = files()
            val records = phone.medium.snapshot().mapValues { it.value.toList() }
            phone.keys.unreadable = true
            phone.restart()
            screen()
            phone.flow.foreground()
            screen()
            assertNull(phone.device.notes.read())
            assertEquals(key, phone.keys.id)
            assertEquals(files, files())
            assertEquals(records, phone.medium.snapshot().mapValues { it.value.toList() })
        }
        val fresh = Phone("Fawn", relay, passkey, base)
        try { same(fresh) { assertIs<LibraryFlowState.FirstOpen>(fresh.flow.state.value) } } finally { fresh.dir.deleteRecursively() }
        // With the records it kept when it left.
        asker.flow.leave()
        same(asker) { assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value) }
    }

    /** The device gives an app the key it had before, or no new one: the app goes on with neither, and nothing it noted changes. */
    @Test(timeout = 300_000)
    fun anAppNeverGoesBackToAnEarlierKey() = inWorld {
        val first = asker.keys.id
        library.revoke(first)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.keepsNext = true
        asker.flow.askToBeLetInAgain()
        assertEquals(first, asker.keys.id)
        assertNull(asker.device.notes.read()?.asked, "asked with the removed key")
        assertTrue(File(asker.dir, "session/library-key-removed.json").exists())
        asker.restart()
        val second = asker.keys.id
        assertNotEquals(first, second)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())

        val noted = File(asker.dir, "session/library-earlier-keys.json").readText()
        val note = assertNotNull(asker.device.notes.read())
        asker.keys.short = true
        asker.restart()
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
        assertEquals(note, asker.device.notes.read())
        assertEquals(noted, File(asker.dir, "session/library-earlier-keys.json").readText())
        asker.keys.short = false
        asker.flow.foreground()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertEquals(second, asker.open().memberId)
        assertEquals(listOf(first), asker.flow.earlierMembers)
    }

    /** A library note that is there and can't be read is not taken for none. */
    @Test
    fun aNoteThatCannotBeReadIsNotMissing() {
        val dir = Files.createTempDirectory("colophon-note-").toFile()
        try {
            assertNull(FileDeviceNote(File(dir, "note.json")).read())
            val inTheWay = File(dir, "file").also { it.writeText("x") }
            assertFailsWith<java.io.IOException> { FileDeviceNote(dir).read() }
            assertFailsWith<java.io.IOException> { FileDeviceNote(File(inTheWay, "note.json")).read() }
        } finally { dir.deleteRecursively() }
    }

    /** The app has read its own removal, and asks from that screen. */
    @Test(timeout = 300_000)
    fun anAppThatReadItsRemovalAsksAgain() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        // Another app on the phone, or a shared folder, brings the entry that the home no longer hands this app.
        for ((path, bytes) in owner.medium.snapshot()) if (path.startsWith("authority/")) asker.medium.put(path, bytes)
        asker.open().refresh()
        asker.flow.noticeRemoved()
        assertIs<LibraryFlowState.Removed>(asker.flow.state.value, "${asker.flow.notice.value}")
        asker.flow.askToBeLetInAgain()
        assertNotEquals(removed, asker.keys.id)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
    }

    /** Lets [asker] in anew until [forMs] from now, and waits that long. The key whose time ran out. */
    private suspend fun World.ranOut(forMs: Long = 15_000): String {
        library.revoke(asker.keys.id)
        settled(library)
        asker.open().syncNow()
        asker.flow.askToBeLetInAgain()
        val ends = System.currentTimeMillis() / 1000 * 1000 + forMs
        letIn(ends)
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())
        delay(ends + 1_500 - System.currentTimeMillis())
        val session = asker.open()
        session.syncNow()
        // It is refused, and by nobody's word was it removed.
        assertEquals(SessionPhase.Denied, session.phase)
        assertEquals("refused:expired", (session.state.value.homeIssues.single().problem as? HomeProblem.CallRefused)?.code)
        assertFalse(session.state.value.removedAtHome)
        assertNull(session.state.value.members.first { it.id == session.memberId }.revokedAt)
        return asker.keys.id
    }

    /** It only ran out of time, and the person leaves: the key was not removed, so it stays and may be let in again. */
    @Test(timeout = 300_000)
    fun anAppWhoseTimeRanOutLeavesWithItsKey() = inWorld {
        val key = ranOut()
        asker.flow.leave()
        assertEquals(key, asker.keys.id)
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
    }

    /** An app whose time only ran out was not removed: it keeps its key, and a renewal brings it back. */
    @Test(timeout = 300_000)
    fun anAppWhoseTimeRanOutKeepsItsKey() = inWorld {
        val key = ranOut()
        asker.flow.noticeRemoved()
        assertFalse(asker.flow.state.value is LibraryFlowState.Removed)
        asker.flow.askToBeLetInAgain()
        assertEquals(key, asker.keys.id)
        asker.restart()
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
        asker.flow.askToBeLetInAgain()
        assertEquals(key, asker.keys.id)

        val read = assertNotNull(library.worker.renewalReview(key))
        library.renewAccess(key, System.currentTimeMillis() + 3_600_000, read)
        settled(library)
        asker.restart()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertEquals(key, asker.keys.id)
        settled(asker.open())
        assertEquals(SessionPhase.Ready, asker.open().phase)
        note(asker.open(), "renewed")
        settled(asker.open())
        settled(library)
        assertTrue(owner.medium.listing().any { it.path.startsWith("ops/$key/notes/") }, "what it writes arrives")
    }

    /** One call from the open library, once its home says that this app was removed. */
    @Test(timeout = 300_000)
    fun anAppAsksFromTheOpenLibrary() = inWorld {
        val removed = asker.keys.id
        asker.flow.askToBeLetInAgain()
        assertEquals(library.libraryId, asker.open().libraryId, "an app that wasn't removed has nothing to ask")
        assertEquals(removed, asker.keys.id)
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        assertNotEquals(removed, asker.keys.id)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        note(asker.open(), "after")
        settled(asker.open())
        assertNull(member(asker.keys.id).revokedAt)
        assertNotNull(member(removed).revokedAt)
    }

    /** The home went back since: the passkey signs nothing over less than the app still holds of the history. */
    @Test(timeout = 300_000)
    fun thePasskeySignsNothingOverAShorterHistory() = inWorld {
        fun entries(medium: MemoryMedium) = medium.listing().count { it.path.startsWith("authority/") }
        val back = asker.head()
        val then = entries(owner.medium)
        library.addController(SoftwareKeys(), "Tablet", listOf(com.luff.colophon.ControllerRole.APPROVE, com.luff.colophon.ControllerRole.CONTROL))
        settled(library)
        settled(asker.open())
        val held = entries(asker.medium)
        assertTrue(held > then)
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        val whole = entries(owner.medium)
        asker.flow.askToBeLetInAgain()
        asker.wentBack = then to back
        asker.flow.letIn()
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value)
        val signed = passkey.changeCount
        // As the app noted how far the home had it, and by the records alone where that note is gone.
        for (code in listOf("refused:rollback", "refused:conflict")) {
            val why = assertFailsWith<JoinError.Rejected> { ColophonDevice.letIn(asker.device, passkey.authenticator()) { passkey } }
            assertEquals(code, why.code)
            asker.device.privateDirectory.listFiles()!!.filter { it.name.startsWith("history-") }.forEach { it.delete() }
        }
        assertEquals(signed, passkey.changeCount, "the passkey signed no change")
        assertEquals(held, entries(asker.medium), "nothing is signed here")
        settled(library)
        assertEquals(whole, entries(owner.medium), "nor at the home")
        asker.wentBack = null
        asker.flow.letIn()
        assertEquals(library.libraryId, asker.open().libraryId, "${asker.flow.notice.value}")
        assertTrue(passkey.changeCount > signed, "and the count tells a change")
    }

    /** The home's history is as long as the one here, and ends in another entry: the passkey signs nothing on either. */
    @Test(timeout = 300_000)
    fun thePasskeySignsNothingOverAnotherHistory() = inWorld {
        fun entries(medium: MemoryMedium) = medium.listing().map { it.path }.filter { it.startsWith("authority/") }.sorted()
        asker.open().shutdown()
        asker.online = false
        val here = ColophonSession(asker.device.configuration(assertNotNull(asker.device.notes.read()), passkey))
        here.restore()
        here.addController(SoftwareKeys(), "Tablet", listOf(com.luff.colophon.ControllerRole.APPROVE, com.luff.colophon.ControllerRole.CONTROL))
        here.shutdown()
        library.revoke(asker.keys.id)
        settled(library)
        assertEquals(entries(owner.medium), entries(asker.medium))
        val last = entries(owner.medium).last()
        assertFalse(owner.medium.read(last).contentEquals(asker.medium.read(last)))
        val held = entries(asker.medium).map { asker.medium.read(it).toList() }
        asker.online = true
        asker.flow.leave()
        asker.flow.askAnotherDevice(address)
        val signed = passkey.changeCount
        val why = assertFailsWith<JoinError.Rejected> { ColophonDevice.letIn(asker.device, passkey.authenticator()) { passkey } }
        assertTrue(why.code == "refused:conflict" || why.code == "refused:fork", why.code)
        assertEquals(signed, passkey.changeCount, "the passkey signed no change")
        assertEquals(held, entries(asker.medium).map { asker.medium.read(it).toList() })
        settled(library)
        assertEquals(entries(asker.medium), entries(owner.medium), "nor is one at the home")
    }

    /** Stopped while it asked or gave up: its records are never left without what they are for. */
    @Test(timeout = 300_000)
    fun anAskStoppedHalfwayGoesOnWithItsRecords() = inWorld {
        val key = asker.keys.id
        asker.flow.leave()
        asker.flow.askAnotherDevice(address)
        val note = assertNotNull(asker.device.notes.read())
        // As it is when the app stops before it takes the records up, and before the note of a given up ask is gone.
        val left = ColophonSession(asker.device.configuration(note, SoftwareKeys()))
        left.leave(); left.shutdown()
        asker.restart()
        assertEquals(library.libraryId, asker.open().libraryId, "it was never removed")
        assertEquals(key, asker.keys.id)
    }

    /** Let in at the moment it gives up asking: its records stay in use. */
    @Test(timeout = 300_000)
    fun anAppLetInWhileItStopsAskingStaysIn() = inWorld {
        asker.flow.leave()
        asker.flow.askAnotherDevice(address)
        val asked = assertNotNull(asker.device.notes.read()?.asked)
        asker.beforeNextReplace = { it.write(it.read()!!.copy(asked = null)) }
        assertFalse(ColophonDevice.stopAsking(asker.device, asked.code))
        asker.restart()
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** The person's passkey lets the app in at once, with its new key. */
    @Test(timeout = 300_000)
    fun thePasskeyLetsARemovedAppInAgain() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain(withPasskey = true)
        assertEquals(library.libraryId, asker.open().libraryId)
        val back = asker.keys.id
        assertNotEquals(removed, back)
        settled(asker.open())
        settled(library)
        assertNull(member(back).revokedAt)
        assertNotNull(member(removed).revokedAt)

        // The person closes the prompt: the app has asked, and waits.
        library.revoke(back)
        settled(library)
        assertFalse(asker.open().syncNow())
        closesPrompts = true
        asker.flow.askToBeLetInAgain(withPasskey = true)
        assertEquals(LibraryFlowNotice.PasskeyCancelled, asker.flow.notice.value)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNotEquals(back, asker.keys.id)
    }

    /** The app is stopped before it has its new key, once by itself and once more at the next start: it goes on asking. */
    @Test(timeout = 300_000)
    fun anInterruptedAskGoesOn() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.stops = 2
        asker.flow.askToBeLetInAgain()
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value)
        asker.restart()
        assertIs<LibraryFlowState.Unavailable>(asker.flow.state.value, "no other library is made, and the removed key isn't used")
        assertEquals(removed, asker.keys.id)
        asker.online = false
        asker.restart()
        assertNotEquals(removed, asker.keys.id)
        asker.online = true
        asker.restart()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
        assertEquals(listOf(removed), asker.flow.earlierMembers)
    }

    /** Leaving after a removal owes a new key too, and nothing but that. */
    @Test(timeout = 300_000)
    fun anInterruptedLeaveMakesTheNewKeyLater() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.stops = 1
        asker.flow.leave()
        // It has left, so the library isn't shown as open any more.
        assertEquals<LibraryFlowState>(LibraryFlowState.Unavailable, asker.flow.state.value)
        assertNotNull(asker.flow.notice.value)
        assertEquals(removed, asker.keys.id)
        asker.restart()
        assertNotEquals(removed, asker.keys.id)
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
    }

    /** A device that can't make the new key has left all the same, says why, and never goes on with the removed key. */
    @Test(timeout = 300_000)
    fun aDeviceThatCannotMakeTheNewKeyStillLeaves() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.noHardware = true
        asker.flow.leave()
        repeat(2) {
            assertEquals<LibraryFlowState>(LibraryFlowState.Unavailable, asker.flow.state.value)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.NoSecureHardware, asker.flow.notice.value)
            assertNull(asker.device.notes.read())
            asker.flow.askAnotherDevice(address)
            assertNull(asker.device.notes.read(), "asked with the removed key")
            asker.restart()
        }
        asker.keys.noHardware = false
        asker.restart()
        assertNotEquals(removed, asker.keys.id)
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
    }

    /** A device that can't make the new key gives nothing up for it: the library stays open, and can still be read and left. */
    @Test(timeout = 300_000)
    fun aDeviceThatCannotMakeTheNewKeyKeepsItsLibrary() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.noHardware = true
        repeat(2) {
            for (withPasskey in listOf(false, true)) {
                asker.flow.askToBeLetInAgain(withPasskey)
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.NoSecureHardware, asker.flow.notice.value)
                assertEquals(library.libraryId, asker.open().libraryId)
                assertTrue(asker.open().hasUsableContent)
                assertEquals(library.libraryId, asker.device.notes.read()?.account)
                assertEquals(removed, asker.keys.id)
            }
            asker.restart()
        }
        asker.keys.noHardware = false
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
        assertNotEquals(removed, asker.keys.id)
    }

    /** Asking again was cut short, and the person leaves instead: the new key is still made, and nobody is asked. */
    @Test(timeout = 300_000)
    fun leavingTakesBackAnAskingThatWasCutShort() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.stops = 2
        asker.flow.askToBeLetInAgain()
        assertEquals<LibraryFlowState>(LibraryFlowState.Unavailable, asker.flow.state.value)
        asker.flow.leave()
        assertEquals<LibraryFlowState>(LibraryFlowState.Unavailable, asker.flow.state.value)
        assertNotNull(asker.flow.notice.value)
        assertEquals(removed, asker.keys.id)
        asker.restart()
        assertNotEquals(removed, asker.keys.id)
        assertNull(asker.device.notes.read(), "it asked after the person left")
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value, "${asker.flow.notice.value}")
    }

    /** The home doesn't answer when it is asked once more: the library stays open and the key stays. */
    @Test(timeout = 300_000)
    fun aHomeThatDoesNotAnswerChangesNothing() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.online = false
        asker.flow.askToBeLetInAgain()
        assertEquals(LibraryFlowNotice.HomeNotAnswering, asker.flow.notice.value)
        // Nor does an exchange that breaks off some other way repeat what the home said before.
        asker.online = true
        asker.garbled = true
        asker.flow.askToBeLetInAgain()
        assertNotNull(asker.flow.notice.value)
        assertEquals(library.libraryId, asker.open().libraryId)
        assertTrue(asker.open().hasUsableContent)
        assertEquals(removed, asker.keys.id)
        asker.garbled = false
        asker.flow.askToBeLetInAgain()
        assertNotEquals(removed, asker.keys.id)
    }

    /** Whatever opens the library first after a stop, without the flow too, makes the new key before it uses one. */
    @Test(timeout = 300_000)
    fun everyWayInMakesTheNewKeyFirst() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.stops = 1
        asker.flow.askToBeLetInAgain()
        assertEquals(removed, asker.keys.id)
        assertIs<OwnOpening.NotLetIn>(ColophonDevice.openOwn(asker.device, SoftwareKeys()))
        val new = asker.keys.id
        assertNotEquals(removed, new)
        asker.restart()
        val code = assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}").code

        // Stopped after it asked, before it could note that it was done: the same request stands, and so does the key.
        val library = library.libraryId!!
        File(asker.dir, "session/library-key-removed.json").writeText(
            Json.write(mapOf("member" to removed, "account" to library, "home" to "$base/")))
        asker.restart()
        assertEquals(code, assertIs<LibraryFlowState.Waiting>(asker.flow.state.value).code)
        assertEquals(new, asker.keys.id)
        assertEquals(listOf(removed), asker.flow.earlierMembers)
        letIn()
        settled(this.library)
        asker.flow.checkAgain()
        assertEquals(library, asker.open().libraryId)
    }

    /** The file that says a key is owed can't be read: the app is never stuck, and asks no library with a key that may be removed. */
    @Test(timeout = 300_000)
    fun aNoteThatCannotBeReadKeepsNobodyOut() = inWorld {
        val first = asker.keys.id
        val owed = File(asker.dir, "session/library-key-removed.json")
        owed.writeText("{\"mem")
        asker.restart()
        assertFalse(owed.exists())
        assertEquals(first, asker.keys.id, "nothing says that this key was removed")
        assertEquals(library.libraryId, asker.open().libraryId)

        library.revoke(first)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.keys.stops = 1
        asker.flow.askToBeLetInAgain()
        assertEquals(first, asker.keys.id)
        assertTrue(owed.exists())
        owed.writeText("")
        asker.restart()
        assertFalse(owed.exists())
        val second = asker.keys.id
        assertNotEquals(first, second)
        assertEquals(listOf(first), asker.flow.earlierMembers)

        // In no library: the key may be the removed one, so nothing is asked with it.
        assertEquals(null, asker.device.notes.read())
        owed.writeText("{")
        asker.restart()
        assertNotEquals(second, asker.keys.id)
        assertEquals(listOf(first, second), asker.flow.earlierMembers)
    }

    /** The app holds two libraries, and the other one opens with the key it has now. */
    @Test(timeout = 300_000)
    fun anAppWithTwoLibrariesKeepsItsKey() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        assertFalse(asker.open().syncNow())
        val other = FileDeviceNote(File(asker.dir, "session/Libraries/earlier.json"))
        other.write(DeviceNote("ab".repeat(32), null, "", null))
        asker.flow.askToBeLetInAgain()
        assertEquals(LibraryFlowNotice.LeaveOneLibraryFirst, asker.flow.notice.value)
        assertEquals(library.libraryId, asker.open().libraryId)
        assertEquals(removed, asker.keys.id)
        other.clear()
        asker.flow.askToBeLetInAgain()
        assertNotEquals(removed, asker.keys.id)
    }

    /** What the app wrote after it was removed never reaches the library, stays here, and doesn't hold up what comes next. */
    @Test(timeout = 300_000)
    fun aChangeMadeAfterTheRemovalStaysHere() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        note(asker.open(), "late")
        val late = asker.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") }
        assertTrue(late.isNotEmpty())
        assertFalse(asker.open().syncNow())
        val before = owner.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") }
        assertTrue(before.size < late.size)
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        note(asker.open(), "after")
        settled(asker.open())
        settled(library)
        val there = owner.medium.listing().map { it.path }
        assertTrue(there.any { it.startsWith("ops/${asker.keys.id}/") }, "what the new key wrote arrives")
        assertEquals(before, there.filter { it.startsWith("ops/$removed/") })
        assertEquals(late, asker.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") })
    }

    /** Let in again, the person sees what the app never sent, and what they pick is written once, by the new key. */
    @Test(timeout = 300_000)
    fun whatWasNeverSentIsWrittenAgainOnAYes() = inWorld {
        val removed = asker.keys.id
        note(asker.open(), "shared")
        settled(asker.open())
        settled(library)
        library.revoke(removed)
        settled(library)
        for (id in listOf("one", "two", "three")) note(asker.open(), id)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        val listed = asker.open().unsentChanges()
        assertEquals(listOf("one", "two", "three"), listed.changes.map { Json.obj(it.payload)?.string("id") }, "$listed")
        assertTrue(listed.changes.all { it.refusal == null && it.newer == null && it.namespace == "notes" })
        // Nothing is written by itself, and without the home's word nothing is listed.
        asker.online = false
        assertTrue(runCatching { asker.open().unsentChanges() }.exceptionOrNull() is SessionError.NotReady)
        asker.online = true

        // An earlier yes was cut short after it noted the new ID and before it stored the change.
        AtomicFile.write(File(asker.dir, "session/library-written-again.json"),
            Json.write(mapOf(listed.changes[0].id to "0".repeat(32))).toByteArray())
        assertEquals(listed, asker.open().unsentChanges())
        val today = java.time.Instant.now().toString()

        val left = asker.open().writeUnsent(listed.changes.filter { "two" !in it.payload })
        assertEquals(listOf("two"), left.changes.map { Json.obj(it.payload)?.string("id") })
        // The same yes again, also after the app starts again, writes nothing more.
        asker.restart()
        settled(asker.open())
        assertEquals(left, asker.open().writeUnsent(listed.changes.filter { "two" !in it.payload }))
        settled(asker.open())
        settled(library)
        val there = owner.medium.listing().map { it.path }
        assertEquals(2, there.count { it.startsWith("ops/${asker.keys.id}/notes/") }, "$there")
        // The owner has them as this key's, with today's date.
        val written = Json.rawList(Json.rawObject(Json.rawObject(library.view("notes")).getValue("value").text).getValue("admitted").text)
            .map { Json.obj(it.text)!! }.filter { it.string("author") == asker.keys.id }
        assertEquals(listOf("one", "three"), written.map { (it["payload"] as Map<*, *>)["id"] })
        assertTrue(written.all { it.string("created")!! >= today.take(19) }, "$written")
        // Another app here has no earlier key.
        assertEquals(UnsentChanges(), library.unsentChanges())
    }

    /** The person says no to some: they stay here, apart from the others, until they are wanted after all. Nothing is sent. */
    @Test(timeout = 300_000)
    fun whatThePersonKeepsOutStaysHereAndCanBeAddedLater() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        for (id in listOf("one", "two", "three")) note(asker.open(), id)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())
        val all = asker.open().unsentChanges()
        assertEquals(3, all.changes.size, "$all")
        fun there() = owner.medium.listing().map { it.path }.filter { path -> listOf(removed, asker.keys.id).any { path.startsWith("ops/$it/") } }
        settled(library)
        val before = there()
        val mine = asker.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") }

        val (one, two, three) = all.changes
        val left = asker.open().keepOut(listOf(one, two))
        assertEquals(listOf(three), left.changes)
        assertEquals(listOf(one, two), left.keptOut)
        settled(asker.open())
        settled(library)
        assertEquals(before, there(), "nothing is sent")
        assertEquals(mine, asker.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") }, "nothing is deleted")
        asker.restart()
        settled(asker.open())
        assertEquals(left, asker.open().unsentChanges(), "also after the app starts again")

        assertEquals(listOf(two, three), asker.open().bringBack(listOf(two)).changes)
        // One that is kept out can be added right from there.
        val rest = asker.open().writeUnsent(listOf(one))
        assertEquals(listOf(two, three) to listOf(), rest.changes to rest.keptOut)
        settled(asker.open())
        settled(library)
        assertEquals(1, there().count { it.startsWith("ops/${asker.keys.id}/notes/") })

        // A note that can't be read hides nothing, and the next no starts a new one.
        asker.open().keepOut(listOf(two))
        val note = File(asker.dir, "session/library-kept-out.json")
        for (damaged in listOf("{", "[]", "{}", """{"changes": [1], "unreadable": {}, "unsettled": {}}""", """{"changes": ["${two.id}"]}""")) {
            AtomicFile.write(note, damaged.toByteArray())
            assertEquals(rest, asker.open().unsentChanges(), damaged)
        }
        assertEquals(listOf(two), asker.open().keepOut(listOf(two)).keptOut)
    }

    /** What an earlier key never sent lies in the damaged copy then: it is still listed, kept out as before, and can be added. */
    @Test(timeout = 300_000)
    fun whatWasNeverSentIsStillThereAfterAFreshCopy() = inWorld {
        library.revoke(asker.keys.id)
        settled(library)
        for (id in listOf("one", "two", "three")) note(asker.open(), id)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())
        val left = asker.open().keepOut(listOf(asker.open().unsentChanges().changes.first()))
        assertEquals(1 to 2, left.keptOut.size to left.changes.size)

        asker.open().shutdown()
        val had = asker.medium.listing().map { it.path } - "authority/00000001.json"
        asker.medium.forget("authority/00000001.json")
        asker.restart()
        assertEquals("copyDamaged", asker.flow.reason.value?.code)
        asker.flow.getFreshCopy()
        settled(asker.open())
        val aside = asker.medium.asides().single()
        assertEquals(had, aside.paths())
        assertTrue(asker.medium.listing().size < had.size)
        assertEquals(left, asker.open().unsentChanges())
        asker.restart()
        settled(asker.open())
        assertEquals(left, asker.open().unsentChanges())
        assertEquals(left.changes.drop(1), asker.open().writeUnsent(listOf(left.changes.first(), left.keptOut.single())).changes)
        settled(asker.open())
        settled(library)
        for (id in listOf("one", "two")) assertTrue("\"$id\"" in library.view("notes"), id)
        assertFalse("\"three\"" in library.view("notes"))
        assertEquals(had, aside.paths())
    }

    /** What the person can't pick is said until they don't want to hear it, and again when there is more of it. */
    @Test fun whatCannotBePickedIsSaidUntilThePersonKnows() {
        val dir = Files.createTempDirectory("colophon-kept-out-").toFile()
        val note = KeptOutFile(dir, "one")
        fun found(unreadable: Int, unsettled: Int) = UnsentChanges(unreadable = mapOf("notes" to unreadable), unsettled = mapOf("notes" to unsettled))
        assertFalse(note.sort(found(2, 1)).restIsKnown)
        note.stopTelling(found(2, 1))
        assertTrue(note.sort(found(2, 1)).restIsKnown)
        assertFalse(note.sort(found(3, 1)).restIsKnown || note.sort(found(2, 2)).restIsKnown)
        // Another library in the same app was never spoken of.
        assertFalse(KeptOutFile(dir, "two").sort(found(2, 1)).restIsKnown)
        assertTrue(note.sort(found(2, 1)).restIsKnown)
        // With fewer left, as many as before are others.
        assertTrue(note.sort(found(1, 1)).restIsKnown)
        assertFalse(note.sort(found(2, 1)).restIsKnown)
        note.stopTelling(found(2, 1))
        assertEquals(UnsentChanges(), note.sort(UnsentChanges()))
        assertFalse(note.sort(found(1, 0)).restIsKnown || note.sort(UnsentChanges(unreadable = mapOf("other" to 1))).restIsKnown)
        note.stopTelling(found(2, 1))
        val change = UnsentChange("aa", "notes", "note.put", "{}", false, "2026-12-30T00:00:00Z", listOf(), null, null, holdsBack = true)
        note.keepOut(listOf(change))
        assertEquals(found(2, 1).copy(keptOut = listOf(change), restIsKnown = true), note.sort(found(2, 1).copy(changes = listOf(change))))
        dir.deleteRecursively()

        val words = LibraryFlowWords("Notes", "notes")
        val ask = words.confirmKeepOut(listOf(change, change.copy(id = "bb", holdsBack = false)))
        assertEquals("Keep 2 changes out of your library?", ask.title)
        assertEquals(listOf("They stay only on this phone. You can add them later.",
            "Something you wrote later doesn’t show on your other devices without one of them."), ask.lines)
        assertEquals(listOf("It stays only on this phone. You can add it later."), words.confirmKeepOut(listOf(change.copy(holdsBack = false))).lines)
        assertEquals(listOf(null, "1 change kept out of your library"), listOf(0, 1).map(words::keptOut))
    }

    /** The app signs a change with a key of the library: what it never sent stays here all the same, for its person to pick. */
    @Test(timeout = 300_000)
    fun aChangeWithTheLibrarysKeySendsNothingThatWasNeverSent() = inWorld {
        val removed = asker.keys.id
        library.revoke(removed)
        settled(library)
        for (id in listOf("one", "two")) note(asker.open(), id)
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        settled(asker.open())
        val listed = asker.open().unsentChanges()
        assertEquals(2, listed.changes.size, "$listed")
        val key = SoftwareKeys()
        library.appointHomes(listOf(), AdditionalController(key, "Second key"))
        settled(library)
        settled(asker.open())
        asker.open().worker.useLibraryOwner(key)
        fun there() = owner.medium.listing().map { it.path }.filter { it.startsWith("ops/$removed/") }
        val before = there()
        removesAnother()
        assertEquals(before, there())
        assertEquals(listed, asker.open().unsentChanges())
        asker.open().writeUnsent(listed.changes)
        settled(asker.open())
        assertTrue(asker.open().unsentChanges().changes.isEmpty())
    }

    private suspend fun say(session: ColophonSession, id: String, text: String) =
        session.perform(DomainCommand("notes", "note.put", Json.write(mapOf("id" to id, "text" to text))), session.observedRevision)

    /** What someone wrote meanwhile is shown first, and a yes goes over nothing the person wasn't shown. */
    @Test(timeout = 300_000)
    fun aChangeThatGoesOverSomeonesIsShownFirst() = inWorld {
        note(asker.open(), "shared")
        settled(asker.open())
        settled(library)
        library.revoke(asker.keys.id)
        settled(library)
        say(asker.open(), "shared", "Mine")
        say(library, "shared", "Theirs")
        settled(library)
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        val shown = asker.open().unsentChanges()
        val newer = assertNotNull(shown.changes.single().newer, "$shown")
        assertEquals("Theirs", Json.obj(newer.replaces)?.string("text"))

        say(library, "shared", "Theirs again")
        settled(library)
        val left = asker.open().writeUnsent(shown.changes).changes.single()
        assertEquals(UnsentChange.Reason.NEWER, left.refusal?.reason)
        assertEquals("Theirs again", Json.obj(assertNotNull(left.newer).replaces)?.string("text"))
        assertEquals(listOf(), asker.open().writeUnsent(listOf(left)).changes)
        settled(asker.open())
        settled(library)
        assertTrue(library.view("notes").contains("Mine"))
    }

    /**
     * A device that lost its key goes on with a new one while the library still lets the old one in: what that one never sent
     * is counted, and gets there when this device removes the old one.
     */
    @Test(timeout = 300_000)
    fun whatALostKeyNeverSentIsCountedAndSentWithItsRemoval() = inWorld {
        val lost = asker.keys.id
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        asker.online = false
        for (id in listOf("one", "two", "three")) note(asker.open(), id)
        asker.open().shutdown()
        asker.keys.replace(); asker.device.notes.clear()
        File(asker.dir, "session").deleteRecursively()
        File(asker.dir, "session").mkdirs()
        File(asker.dir, "session/library-earlier-keys.json").writeText("""{"members":[],"current":"$lost"}""")
        asker.online = true
        asker.restart(); asker.flow.signInWithPasskey(address)
        val session = asker.open()
        settled(session); settled(library)
        assertEquals(UnsentChanges(waiting = mapOf(lost to 3)), session.unsentChanges())
        assertFalse("\"one\"" in library.view("notes"))
        asker.flow.removeDevice(asker.flow.facts(session.state.value).devices.single { it.id == lost })
        assertTrue(session.state.value.members.first { it.id == lost }.revokedAt != null, "${asker.flow.notice.value} ${session.lastError}")
        settled(session); settled(library)
        assertEquals(UnsentChanges(), session.unsentChanges())
        for (id in listOf("one", "two", "three")) assertTrue("\"$id\"" in library.view("notes"), id)
    }

    /** No note says whose the records are: what their key never sent stays here, also when the app signs with a library key. */
    @Test(timeout = 300_000)
    fun whatAKeyNobodyNotedNeverSentStays() = inWorld {
        val lost = asker.keys.id
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        asker.online = false
        for (id in listOf("one", "two")) note(asker.open(), id)
        asker.open().shutdown()
        asker.keys.replace(); asker.device.notes.clear()
        File(asker.dir, "session").deleteRecursively()
        File(asker.dir, "session").mkdirs()
        library.revoke(lost); settled(library)
        asker.online = true
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.signInWithPasskey(address)
        val session = asker.open()
        settled(session); settled(library)
        val key = SoftwareKeys()
        library.appointHomes(listOf(), AdditionalController(key, "Second key"))
        settled(library); settled(session)
        session.worker.useLibraryOwner(key)
        fun there() = owner.medium.listing().map { it.path }.filter { it.startsWith("ops/$lost/") }
        val before = there()
        removesAnother()
        assertEquals(before, there())
    }

    /** The app loses its key while its files stay, in the order a person can bring it about: the lost one is named all the same. */
    @Test(timeout = 300_000)
    fun aKeyThatIsLostWhileTheFilesStayIsNamed() = inWorld {
        fun file() = Json.obj(File(asker.dir, "session/library-earlier-keys.json").readText())!!
        val lost = asker.keys.id
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        assertEquals(lost to listOf<Any?>(), file()["current"] to file()["members"])
        asker.online = false
        note(asker.open(), "one")
        asker.open().shutdown()
        asker.keys.replace(); asker.device.notes.clear()
        library.revoke(lost); settled(library)
        asker.online = true
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.signInWithPasskey(address)
        val session = asker.open()
        assertEquals(asker.keys.id to listOf<Any?>(lost), file()["current"] to file()["members"])
        assertTrue(file()["unknown"] != true && session.worker.configuration.knowsEarlierMembers)
        settled(session); settled(library)
        assertEquals(1, session.unsentChanges().changes.size)
    }

    /** A note made before it said which key the app has: found records are of a key nobody noted, though the note is there. */
    @Test(timeout = 300_000)
    fun anOlderNoteDoesNotNameTheKeyThatWasLost() = inWorld {
        val lost = asker.keys.id
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        asker.open().shutdown()
        val before = "0".repeat(32)
        File(asker.dir, "session/library-earlier-keys.json").writeText("""{"members":["$before"]}""")
        asker.keys.replace(); asker.device.notes.clear()
        library.revoke(lost); settled(library)
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.signInWithPasskey(address)
        val made = asker.open().worker.configuration
        assertEquals(false to listOf<String>(before), made.knowsEarlierMembers to made.earlierMembers)
    }

    /** The same while the app's note of its library is still there: it isn't back at the start, and says no more than it knows. */
    @Test(timeout = 300_000)
    fun anOlderNoteDoesNotNameTheKeyThatWasLostInALibraryStillOpen() = inWorld {
        val before = "0".repeat(32)
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        asker.open().shutdown()
        File(asker.dir, "session/library-earlier-keys.json").writeText("""{"members":["$before"]}""")
        asker.keys.replace()
        asker.restart()
        asker.flow.signInWithPasskey(address)
        val made = asker.open().worker.configuration
        assertEquals(false to listOf<String>(before), made.knowsEarlierMembers to made.earlierMembers)
    }

    /** An app from before the note, or one that left with it, still has the key its records are of: nothing is unknown. */
    @Test(timeout = 300_000)
    fun anOlderNoteWithTheKeyStillThereNamesThemAll() = inWorld {
        note(asker.open(), "shared"); settled(asker.open()); settled(library)
        asker.open().shutdown()
        val file = File(asker.dir, "session/library-earlier-keys.json")
        assertTrue(file.delete())
        asker.restart()
        assertTrue(asker.open().worker.configuration.knowsEarlierMembers)
        asker.open().shutdown()
        asker.restart(); asker.flow.leave()
        assertTrue(file.delete())
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.askAnotherDevice(address); asker.flow.checkAgain()
        assertTrue(asker.open().worker.configuration.knowsEarlierMembers)
        assertEquals(asker.keys.id, Json.obj(file.readText())!!["current"])
    }

    /** What the app knows of its keys is there and can't be read: that isn't an app that had no other. */
    @Test(timeout = 300_000)
    fun aKeyNoteThatCannotBeReadIsUnknown() = inWorld {
        val file = File(asker.dir, "session/library-earlier-keys.json"); val aside = File(asker.dir, "aside")
        asker.open().shutdown()
        assertTrue(file.renameTo(aside) && file.mkdir())
        asker.restart()
        val made = asker.open().worker.configuration
        assertEquals(false to null, made.knowsEarlierMembers to made.earlierMembers)
        asker.open().shutdown()
        assertTrue(file.delete() && aside.renameTo(file))
        asker.restart()
        assertTrue(asker.open().worker.configuration.knowsEarlierMembers)
    }

    /** An app that left comes back with the passkey over the records it kept, with the key it still has. */
    @Test(timeout = 300_000)
    fun anAppThatLeftComesBackWithThePasskey() = inWorld {
        val key = asker.keys.id
        note(asker.open(), "before"); settled(asker.open()); settled(library)
        asker.flow.leave()
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        asker.flow.signInWithPasskey(address)
        assertEquals(library.libraryId, asker.open().libraryId, "${asker.flow.notice.value}")
        assertEquals(key, asker.keys.id)
        assertTrue("\"before\"" in asker.open().view("notes"))
        note(asker.open(), "after"); settled(asker.open()); settled(library)
        assertTrue("\"after\"" in library.view("notes"))
        asker.restart()
        assertEquals(library.libraryId, asker.open().libraryId)
        // One that was removed after it left comes back with a new key.
        asker.flow.leave()
        library.revoke(key); settled(library)
        asker.restart()
        asker.flow.signInWithPasskey(address)
        assertEquals(library.libraryId, asker.open().libraryId, "${asker.flow.notice.value}")
        assertNotEquals(key, asker.keys.id)
    }

    /** The sign-in of [phone], which left, failed: the records are those of a library it left, now and at the next start. */
    private suspend fun World.staysOut(phone: Phone, key: String = phone.keys.id) {
        assertIs<LibraryFlowState.FoundRecords>(phone.flow.state.value, "${phone.flow.notice.value}")
        assertNotNull(phone.flow.notice.value)
        assertNull(phone.device.notes.read())
        assertTrue(assertNotNull(SessionJournal.read(SessionJournal.file(phone.device.privateDirectory))).left)
        phone.onRestored = {}; phone.online = true; phone.wentBack = null
        val sent = phone.sent
        delay(3_000)
        assertEquals(sent, phone.sent, "nothing goes on syncing the records")
        phone.restart()
        assertIs<LibraryFlowState.FoundRecords>(phone.flow.state.value, "it doesn't open by itself")
        assertEquals(key, phone.keys.id)
    }

    /** The home can't be reached any more, or went back, once the passkey read the history: for the app that made the library, and one that joined. */
    @Test(timeout = 300_000)
    fun aSignInThatFailsHalfwayLeavesTheRecordsAsTheyWere() = inWorld {
        fun entries(medium: MemoryMedium) = medium.listing().count { it.path.startsWith("authority/") }
        val back = asker.head(); val then = entries(owner.medium)
        library.addController(SoftwareKeys(), "Tablet", listOf(com.luff.colophon.ControllerRole.APPROVE, com.luff.colophon.ControllerRole.CONTROL))
        settled(library); settled(asker.open())
        assertTrue(entries(asker.medium) > then)
        val id = library.libraryId
        for (phone in listOf(asker, owner)) {
            phone.flow.leave()
            phone.restart()
            phone.onRestored = { phone.online = false }
            phone.flow.signInWithPasskey(address)
            staysOut(phone)
            // An older history says nothing of this key that the app would believe.
            phone.wentBack = then to back
            phone.flow.signInWithPasskey(address)
            staysOut(phone)
            phone.flow.signInWithPasskey(address)
            assertEquals(id, phone.open().libraryId, "${phone.flow.notice.value}")
            settled(phone.open())
        }
    }

    /** Its time ran out, and it wasn't removed: the passkey doesn't renew it, and the records stay as they were. */
    @Test(timeout = 300_000)
    fun aSignInOfAnAppWhoseTimeRanOutLeavesTheRecordsAsTheyWere() = inWorld {
        val key = ranOut()
        asker.flow.leave()
        asker.flow.signInWithPasskey(address)
        staysOut(asker, key)
        // The home's word alone doesn't let it in.
        asker.replays = true
        asker.flow.signInWithPasskey(address)
        staysOut(asker, key)
    }

    /**
     * The library's changes wait: so does letting an app in, also by the passkey. The app hears until when, signs it only
     * once, and is let in by the first sign-in after the wait.
     */
    @Test(timeout = 300_000)
    fun whereChangesWaitASignInAfterTheWaitLetsTheAppIn() = inWorld {
        library.performAct("delay.set", """{"seconds":20,"veto":{"key":"${library.libraryKeys.first().id}"}}""")
        settled(library)
        val fawn = Phone("Fawn", relay, passkey, base)
        try {
            fawn.flow.start()
            fawn.flow.signInWithPasskey(address)
            val until = assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs)
            assertTrue(until > System.currentTimeMillis())
            assertIs<LibraryFlowState.FirstOpen>(fawn.flow.state.value)
            settled(library)
            assertEquals(listOf(fawn.keys.id), library.notices.waiting.single().admits.map { it.id })
            // Again too early, also after a relaunch: nothing more is signed.
            val signed = passkey.changeCount
            fawn.restart()
            assertIs<LibraryFlowState.FoundRecords>(fawn.flow.state.value)
            assertTrue(assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs) in until..until + 5_000)
            // A try that can't open the library's own copy says nothing else.
            fawn.sealed = StorageException.Unavailable("busy")
            fawn.flow.wake()
            assertIs<LibraryFlowState.FoundRecords>(fawn.flow.state.value)
            assertTrue(assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs) in until..until + 5_000)
            fawn.sealed = null
            fawn.flow.signInWithPasskey(address)
            // The home's own time by now: it recorded the change a moment later.
            assertTrue(assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs) in until..until + 5_000)
            settled(library)
            assertEquals(1, library.notices.waiting.size)
            assertEquals(signed, passkey.changeCount)

            delay(until + 1_500 - System.currentTimeMillis())
            fawn.flow.signInWithPasskey(address)
            // It is in, and a passkey hands out none of the library's keys: a device with its own key does.
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(), fawn.flow.notice.value)
            fawn.restart()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(), fawn.flow.notice.value)
            settled(library); settled(library)
            fawn.restart()
            assertEquals(library.libraryId, fawn.open().libraryId)
            assertNull(fawn.flow.notice.value)
            settled(library)
            assertFalse(member(fawn.keys.id).provisional)
            assertTrue(library.notices.waiting.isEmpty())
            note(fawn.open(), "after the wait")
            settled(fawn.open())
            settled(library)
            assertTrue(owner.medium.listing().any { it.path.startsWith("ops/${fawn.keys.id}/notes/") }, "what it writes arrives")
        } finally { runCatching { fawn.flow.session?.shutdown() }; fawn.dir.deleteRecursively() }
    }

    /** While it waits it also asks another device, and its request is made anew: the change that waits is still its own. */
    @Test(timeout = 300_000)
    fun aRequestMadeAnewWhileItWaitsStartsNoSecondWait() = inWorld {
        library.performAct("delay.set", """{"seconds":20,"veto":{"key":"${library.libraryKeys.first().id}"}}""")
        settled(library)
        val fawn = Phone("Fawn", relay, passkey, base)
        try {
            fawn.flow.start()
            fawn.flow.signInWithPasskey(address)
            val until = assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs)
            val path = OwnRequest.path(fawn.keys.id)
            val first = fawn.medium.read(path)
            // The passkey read the library at one home: asking at another would wait in the wrong place.
            val noted = assertNotNull(fawn.device.notes.read())
            fawn.flow.askAnotherDevice(LibraryAddress(library.libraryId!!, "https://elsewhere.test/v1").toString())
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.CouldNotFinish, fawn.flow.notice.value)
            assertEquals(noted, fawn.device.notes.read())
            // The same home, written another way, is the one it read.
            val spelled = noted.copy(home = noted.home!!.let { if (it.endsWith("/")) it.trimEnd('/') else "$it/" })
            fawn.device.notes.write(spelled)
            fawn.flow.askAnotherDevice(address)
            assertEquals(spelled, fawn.device.notes.read()?.copy(asked = null))
            val code = assertIs<LibraryFlowState.Waiting>(fawn.flow.state.value, "${fawn.flow.notice.value}").code
            delay(1_100)
            assertTrue(ColophonDevice.askAgain(fawn.device, code))
            assertFalse(first.contentEquals(fawn.medium.read(path)))
            fawn.restart()
            // The passkey is the other way in once the person stops asking.
            fawn.flow.stopAsking()
            assertIs<LibraryFlowState.FoundRecords>(fawn.flow.state.value)
            // What the passkey signed still waits, and the app still says so.
            assertTrue(assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs) in until..until + 5_000)
            val signed = passkey.changeCount
            fawn.flow.signInWithPasskey(address)
            assertTrue(assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs) in until..until + 5_000)
            assertEquals(signed, passkey.changeCount)
            settled(library)
            assertEquals(1, library.notices.waiting.size)

            delay(until + 1_500 - System.currentTimeMillis())
            fawn.flow.signInWithPasskey(address)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(), fawn.flow.notice.value)
            assertTrue(first.contentEquals(fawn.medium.read(path)), "the request the library knows is the one that stays")
            settled(library); settled(library)
            assertTrue(library.notices.waiting.isEmpty())
            // The library's keys are at the home by now. Over a slow line they come after the time an open library's sync gets.
            fawn.beforeSend = { Thread.sleep(400) }
            fawn.restart()
            assertEquals(library.libraryId, fawn.open().libraryId)
        } finally { runCatching { fawn.flow.session?.shutdown() }; fawn.dir.deleteRecursively() }
    }

    /** Let in and without the library's keys, an app opens once they are at its home and it reaches that: nobody presses anything. */
    @Test(timeout = 300_000)
    fun anAppThatIsOwedItsKeysOpensByItself() = inWorld {
        library.performAct("delay.set", """{"seconds":10,"veto":{"key":"${library.libraryKeys.first().id}"}}""")
        settled(library)
        for (name in listOf("Fawn", "Olive")) {
            val phone = Phone(name, relay, passkey, base)
            try {
                phone.flow.start()
                phone.flow.signInWithPasskey(address)
                val until = assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(phone.flow.notice.value).untilMs)
                delay(until + 1_500 - System.currentTimeMillis())
                phone.flow.signInWithPasskey(address)
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(), phone.flow.notice.value)
                phone.restart()
                assertIs<LibraryFlowState.Unavailable>(phone.flow.state.value)
                // It looks again by itself, also while the app stays open.
                assertIs<DeviceMachine.Trigger.AtOrNetwork>(phone.flow.wakeTrigger.value)
                // One of them has no network at its next start.
                if (name == "Olive") {
                    phone.online = false
                    phone.restart()
                    assertEquals("offline", phone.flow.reason.value?.code)
                    assertIs<DeviceMachine.Trigger.AtOrNetwork>(phone.flow.wakeTrigger.value)
                    phone.online = true
                }
                // Another device hands them on.
                settled(library); settled(library)
                if (name == "Olive") phone.flow.wake() else phone.flow.foreground()
                assertEquals(library.libraryId, phone.open().libraryId)
            } finally { runCatching { phone.flow.session?.shutdown() }; phone.dir.deleteRecursively() }
        }
    }

    /** An app that let itself in with the passkey left, and was removed: the passkey lets its new key in at once, however often that goes. */
    @Test(timeout = 300_000)
    fun leavingNeverKeepsThePasskeyFromLettingTheAppIn() = inWorld {
        val fawn = Phone("Fawn", relay, passkey, base)
        try {
            fawn.flow.start()
            fawn.flow.signInWithPasskey(address)
            settled(fawn.open()); settled(library)
            repeat(2) {
                val key = fawn.keys.id
                fawn.flow.leave()
                library.revoke(key); settled(library)
                fawn.restart()
                fawn.flow.signInWithPasskey(address)
                assertEquals(library.libraryId, fawn.open().libraryId, "${fawn.flow.notice.value}")
                assertNotEquals(key, fawn.keys.id)
                settled(fawn.open()); settled(library)
            }
        } finally { runCatching { fawn.flow.session?.shutdown() }; fawn.dir.deleteRecursively() }
    }

    /** An app that let others in, left and came back lets the next one in at once: the count of its pairings went with it. */
    @Test(timeout = 300_000)
    fun anAppThatCameBackLetsOthersInAtOnce() = inWorld {
        val others = ArrayList<Phone>()
        suspend fun letsIn(name: String) {
            val other = Phone(name, relay, passkey, base).also(others::add)
            other.flow.start(); other.flow.askAnotherDevice(address)
            val code = assertIs<LibraryFlowState.Waiting>(other.flow.state.value, "${other.flow.notice.value}").code
            val asking = assertNotNull(owner.flow.read(code, RequestSource.RELAYED), "$name: ${owner.flow.letInProblem.value}")
            assertTrue(owner.flow.confirmCheck(asking))
            owner.flow.allow(asking)
            assertNull(owner.flow.notice.value)
        }
        try {
            letsIn("Fawn")
            settled(library)
            // Also when the hour was closed: whoever closed it can't make the app leave.
            repeat(5) { library.abandonApproval(library.beginApproval(ByteArray(32)).pairing) }
            assertEquals("pairing:limit", assertFailsWith<com.luff.colophon.AccountException.Refused> { library.beginApproval(ByteArray(32)) }.code)
            val counts = listOf("bin", "generation").map { File(owner.dir, "session/pairing-ledger-${library.libraryId}.$it") }
            assertTrue(counts.all { it.exists() }, "$counts")
            owner.flow.leave()
            assertTrue(counts.none { it.exists() }, "$counts")
            owner.restart()
            owner.flow.signInWithPasskey(address)
            assertEquals(address.substringBefore(' '), owner.open().libraryId, "${owner.flow.notice.value}")
            settled(library)
            letsIn("Tawny")
        } finally { others.forEach { runCatching { it.flow.session?.shutdown() }; it.dir.deleteRecursively() } }
    }

    /** A request is another one's when only the time differs, and nothing else. */
    @Test
    fun aRequestSaysTheSameOnlyWithTheSameTermsAndKeys() {
        fun envelope(body: String) = """{"body":"${java.util.Base64.getEncoder().encodeToString(body.toByteArray())}","signature":"x"}""".toByteArray()
        val one = envelope("""{"created":"a","terms":{"records":["notes"]},"n":1}""")
        assertTrue(OwnRequest.saysTheSame(one, envelope("""{"terms":{"records":["notes"]},"n":1,"created":"b"}""")))
        for (body in listOf("""{"created":"b","terms":{"records":["notes","links"]},"n":1}""", """{"created":"b","terms":{"records":["notes"]},"n":true}""",
            """{"created":"b","terms":{"records":["notes"]},"n":1.0}""", """{"created":"b","terms":{"records":["notes"],"created":"b"},"n":1}""", """{"created":1,"terms":{"records":["notes"]},"n":1}""",
            """{"created":"b","terms":{"records":["notes"]},"n":1,"new":0}""", """{"created":"b","terms":{"records":["notes"]}}""", """{"terms":{"records":["notes"]},"n":1}"""))
            assertFalse(OwnRequest.saysTheSame(one, envelope(body)) || OwnRequest.saysTheSame(envelope(body), one), body)
    }

    /** Only the passkey opens the library: nobody can hand its keys on, and the app doesn't promise that another device will. */
    @Test(timeout = 300_000)
    fun whereOnlyThePasskeyIsLeftItSaysThatNobodyCanOpenIt() = inWorld {
        val own = library.libraryKeys.single { it.form != com.luff.colophon.SignForm.WEBAUTHN }.id
        val sepia = Phone("Sepia", relay, passkey, base)
        try {
            sepia.flow.start()
            sepia.flow.signInWithPasskey(address)
            val open = sepia.open()
            open.removeLibraryKey(own, listOf(passkey))
            settled(open)
            assertTrue(open.libraryKeys.none { it.id == own }, "the last key of a device is gone")
            open.performAct("delay.set", """{"seconds":10,"veto":{"key":"${open.libraryKeys.single().id}"}}""")
            settled(open)
        } finally { runCatching { sepia.flow.session?.shutdown() }; sepia.dir.deleteRecursively() }
        val fawn = Phone("Fawn", relay, passkey, base)
        try {
            fawn.flow.start()
            fawn.flow.signInWithPasskey(address)
            val until = assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs)
            delay(until + 1_500 - System.currentTimeMillis())
            fawn.flow.signInWithPasskey(address)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(exists = false), fawn.flow.notice.value)
            fawn.restart()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(exists = false), fawn.flow.notice.value)
            // A device can have become a key since: without the home the app says only that it can't reach it.
            fawn.online = false
            fawn.restart()
            assertIs<LibraryFlowState.Unreachable>(fawn.flow.state.value)
            assertNull(fawn.flow.notice.value)
            fawn.online = true
            fawn.flow.foreground()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.OpensWithAnotherDevice(exists = false), fawn.flow.notice.value)
        } finally { runCatching { fawn.flow.session?.shutdown() }; fawn.dir.deleteRecursively() }
    }

    /** Another device stops it while it waits: the app isn't in after the wait, and asks anew. */
    @Test(timeout = 300_000)
    fun aSignInStoppedWhileItWaitsLetsNobodyIn() = inWorld {
        library.performAct("delay.set", """{"seconds":20,"veto":{"key":"${library.libraryKeys.first().id}"}}""")
        settled(library)
        val fawn = Phone("Fawn", relay, passkey, base)
        try {
            fawn.flow.start()
            fawn.flow.signInWithPasskey(address)
            val until = assertNotNull(assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value).untilMs)
            settled(library)
            library.cancelChanges()
            settled(library)
            delay(until + 1_500 - System.currentTimeMillis())
            fawn.flow.signInWithPasskey(address)
            val anew = assertIs<LibraryFlowNotice.WaitsToBeLetIn>(fawn.flow.notice.value)
            assertTrue(anew.again && assertNotNull(anew.untilMs) > until)
            settled(library)
            assertTrue(library.state.value.members.none { it.id == fawn.keys.id && !it.provisional })
        } finally { runCatching { fawn.flow.session?.shutdown() }; fawn.dir.deleteRecursively() }
    }

    /** Removed after it left, on a device that can't make a new key: it stays as it was. */
    @Test(timeout = 300_000)
    fun aRemovedAppThatCantMakeAKeyStaysAsItWas() = inWorld {
        val key = asker.keys.id
        asker.flow.leave()
        library.revoke(key); settled(library)
        asker.restart()
        asker.keys.noHardware = true
        asker.flow.signInWithPasskey(address)
        assertEquals(LibraryFlowNotice.NoSecureHardware, asker.flow.notice.value)
        staysOut(asker, key)
    }

    /** Removed after it left, and the person closes the prompt that would let the new key in: the app waits, and says so. */
    @Test(timeout = 300_000)
    fun aRemovedAppWhosePromptIsClosedWaits() = inWorld {
        val key = asker.keys.id
        asker.flow.leave()
        library.revoke(key); settled(library)
        asker.restart()
        asker.onRestored = { closesPrompts = true }
        asker.flow.signInWithPasskey(address)
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value)
        assertEquals(LibraryFlowNotice.PasskeyCancelled, asker.flow.notice.value)
        assertNotEquals(key, asker.keys.id)
        letIn(); settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** The passkey let the app's new key in, and the home can't be told: the library opens, and tells it later. */
    @Test(timeout = 300_000)
    fun anAppLetInWhileItsHomeIsGoneOpens() = letInWhileItsHomeIsGone(noNotes = false)
    /** The same, and this device can't write that down either: its note names the library and its home all the same. */
    @Test(timeout = 300_000)
    fun anAppLetInWhileItsHomeIsGoneOpensWithTheNoteItHas() = letInWhileItsHomeIsGone(noNotes = true)
    private fun letInWhileItsHomeIsGone(noNotes: Boolean) = inWorld {
        asker.noNotes = noNotes
        library.revoke(asker.keys.id); settled(library)
        assertFalse(asker.open().syncNow())
        asker.flow.leave()
        asker.restart()
        assertIs<LibraryFlowState.FoundRecords>(asker.flow.state.value)
        var tried = 0
        asker.onRestored = { asker.beforeSend = { if (it.method != com.luff.colophon.HttpMethod.GET && "/authority" in it.url) { tried++; asker.online = false } } }
        asker.flow.signInWithPasskey(address)
        assertTrue(tried > 0)
        assertEquals(library.libraryId, asker.open().libraryId, "${asker.flow.notice.value}")
        val note = assertNotNull(asker.device.notes.read())
        assertTrue(noNotes || note.passkey != null && note.signsWithPasskey, "as after any other sign-in with it")
        assertNotNull(note.home)
        asker.onRestored = {}; asker.beforeSend = {}; asker.online = true
        // Nobody asks it to sync.
        withTimeout(120_000) { while (library.state.value.members.none { it.id == asker.keys.id }) { delay(500); library.syncNow() } }
        assertNull(member(asker.keys.id).revokedAt)
        asker.restart()
        assertEquals(library.libraryId, asker.open().libraryId)
        settled(asker.open())
    }

    /** Another library's passkey doesn't let the app in: it goes on asking. */
    @Test(timeout = 300_000)
    fun aForeignPasskeyLeavesTheAppAsking() = inWorld {
        library.revoke(asker.keys.id)
        settled(library)
        assertFalse(asker.open().syncNow())
        asker.picks = TestPasskey(credential = byteArrayOf(7, 8, 9))
        asker.flow.askToBeLetInAgain(withPasskey = true)
        assertNotNull(asker.flow.notice.value)
        assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
        settled(library)
        assertTrue(library.state.value.members.none { it.id == asker.keys.id }, "it was let in")
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
    }

    /** Leaving is this app's own choice: the library still lists the device, so it comes back with nobody's yes. */
    @Test(timeout = 300_000)
    fun anAppThatLeftComesBackAsItIs() = inWorld {
        val key = asker.keys.id
        asker.flow.leave()
        assertEquals(key, asker.keys.id)
        assertNull(member(key).revokedAt)
        asker.flow.askAnotherDevice(address)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        // One that was removed after it left doesn't.
        asker.flow.leave()
        library.revoke(key)
        settled(library)
        asker.flow.askAnotherDevice(address)
        asker.flow.checkAgain()
        assertTrue(asker.open().state.value.removedAtHome, "what it kept opens, and its home lets it no further")
        assertFalse(asker.open().syncNow())
        asker.flow.askToBeLetInAgain()
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
        assertNotEquals(key, asker.keys.id)
    }
}


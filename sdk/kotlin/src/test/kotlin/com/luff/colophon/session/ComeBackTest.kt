package com.luff.colophon.session

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.*

/** A library never lets a removed key in again, so an app that was removed comes back with a new one. */
class ComeBackTest {
    private val base = "https://home-back.test/v1/accounts/kotlin"

    private class Keys(private var held: SoftwareKeys = SoftwareKeys()) : ReplaceableKeyProvider {
        val id: String get() = held.id
        override suspend fun publicKeys() = held.publicKeys()
        override suspend fun sign(body: ByteArray) = held.sign(body)
        override suspend fun sharedSecret(peer: ByteArray) = held.sharedSecret(peer)
        override suspend fun replace() { held = SoftwareKeys() }
    }

    private class Phone(name: String, relay: RelayHome, passkey: TestPasskey, base: String) {
        val dir: File = Files.createTempDirectory("colophon-come-back-").toFile()
        val keys = Keys()
        val medium = MemoryMedium()
        val flow = DeviceLibraryFlow(
            DeviceApp(appName = name, deviceLabel = "Test phone", namespaces = listOf("notes"), medium = medium,
                privateDirectory = File(dir, "session"), memberKeys = keys, deviceSecrets = MemoryDeviceSecrets(),
                notes = FileDeviceNote(File(dir, "note.json")), homeTransport = relay.transport()),
            LibraryFlowSettings(appName = name, relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Test home",
                homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }),
            object : LibraryPasskeys {
                override suspend fun register(account: String, name: String) =
                    RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
                override fun authenticator() = passkey.authenticator()
                override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
                override fun isCancellation(error: Throwable) = false
            }, SoftwareKeys())
        fun open(): ColophonSession = assertIs<LibraryFlowState.Open>(flow.state.value, "${flow.state.value} ${flow.notice.value}").session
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
        private val passkey = TestPasskey()
        val owner = Phone("Taupe", relay, passkey, base)
        val asker = Phone("Sepia", relay, passkey, base)
        lateinit var address: String
        val library: ColophonSession get() = owner.open()

        /** The owner reads the code that [asker] shows, compares the check and lets it in. */
        suspend fun letIn() {
            val waiting = assertIs<LibraryFlowState.Waiting>(asker.flow.state.value, "${asker.flow.notice.value}")
            val asking = assertNotNull(owner.flow.read(waiting.code, RequestSource.RELAYED), "${owner.flow.letInProblem.value}")
            assertEquals(waiting.check, asking.check)
            assertTrue(owner.flow.confirmCheck(asking))
            owner.flow.allow(asking)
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
        asker.flow.askAgain()
        assertNotEquals(removed, asker.keys.id)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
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
        asker.flow.leave()
        asker.flow.askAnotherDevice(address)
        letIn()
        settled(library)
        asker.flow.checkAgain()
        assertEquals(library.libraryId, asker.open().libraryId)
        assertNull(member(asker.keys.id).revokedAt)
        assertNotEquals(key, asker.keys.id)
    }
}

package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Ask to Be Let Back In at the REAL relay: a phone removed from its library asks with a new key and opens it again, with what it held. */
class ComeBackTest {
    @Test(timeout = 300_000) fun aRemovedPhoneIsLetBackIn() = runBlocking<Unit> {
        val base = "https://home-comeback.test/v1/accounts/kotlin"
        val relay = RelayHome(base)
        val passkey = TestPasskey()
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
            override fun authenticator(): PasskeyAuthenticator = passkey.authenticator()
            override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
            override fun isCancellation(error: Throwable) = false
        }
        class Phone(val name: String) {
            val dir: File = Files.createTempDirectory("colophon-comeback-").toFile()
            val medium = FolderMedium(File(dir, "records"))
            var key: AsyncKeyProvider = SoftwareKeys()
            val secrets = MemoryDeviceSecrets()
            val owner = SoftwareKeys()
            /** The flow of a fresh launch: the app reads its key again. */
            fun flow() = DeviceLibraryFlow(DeviceApp(appName = "Taupe", deviceLabel = name, namespaces = listOf("notes"), medium = medium,
                privateDirectory = File(dir, "session"), memberKeys = key, deviceSecrets = secrets,
                notes = FileDeviceNote(File(dir, "note.json")), homeTransport = relay.transport(), newMemberKeys = { SoftwareKeys().also { key = it } }),
                LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "$base/" }, homeLabel = "Home",
                    homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }), passkeys, owner)
        }
        val a = Phone("Old phone"); val b = Phone("New phone")
        val old = a.flow()
        var new = b.flow()
        suspend fun put(session: ColophonSession, id: String) =
            session.perform(DomainCommand("notes", "note.put", Json.write(mapOf("id" to id, "text" to id))), session.observedRevision)
        suspend fun settle(session: ColophonSession) {
            repeat(40) { if (session.syncNow() && session.homeIssues.isEmpty() && session.homeFaults.isEmpty()) return; delay(150) }
            error("did not settle: ${session.phase} ${session.lastError} ${session.homeIssues}")
        }
        suspend fun letIn() {
            old.refreshRequests()
            old.allow(assertNotNull(old.read(old.joinRequests.value.single().code), "${old.letInProblem.value}"))
            assertNull(old.notice.value)
        }
        try {
            old.start(); old.startNewLibrary(); old.addPasskey()
            val owner = assertNotNull(old.session, "${old.notice.value}")
            owner.ensureCatalog()
            settle(owner)
            new.start()
            new.askAnotherDevice(LibraryAddress(owner.libraryId!!, "$base/").toString())
            letIn()
            new.checkAgain()
            val joined = assertIs<LibraryFlowState.Open>(new.state.value, "${new.notice.value}").session
            put(joined, "sent"); settle(joined); settle(owner)
            val removedId = assertNotNull(joined.memberId)

            // The phone is removed while it holds a note that never reached the home.
            joined.stopSync()
            put(joined, "unsent")
            old.removeDevice(removedId)
            assertNull(old.notice.value)
            settle(owner)
            joined.shutdown()
            // The home answers a removed key nothing; the removal reaches the phone with the history (public, or another app).
            DeviceAuthority.import(DeviceAuthority.files(a.medium, owner.libraryId!!, System.currentTimeMillis()), b.medium, owner.libraryId!!, System.currentTimeMillis())
            new = b.flow()
            new.start()
            assertIs<LibraryFlowState.Removed>(new.state.value, "${new.notice.value} ${new.reason.value?.code}")
            val held = b.medium.listing().associate { it.path to b.medium.read(it.path) }

            new.askAgain()
            val waiting = assertIs<LibraryFlowState.Waiting>(new.state.value, "${new.notice.value}")
            assertTrue(waiting.atHome)
            // Not let in yet, also after a relaunch: it waits with the same request.
            new.checkAgain()
            assertIs<LibraryFlowState.Waiting>(new.state.value, "${new.notice.value}")
            new = b.flow()
            new.start()
            assertEquals(waiting.code, assertIs<LibraryFlowState.Waiting>(new.state.value, "${new.notice.value}").code)

            letIn()
            new.checkAgain()
            val back = assertIs<LibraryFlowState.Open>(new.state.value, "${new.notice.value}").session
            assertEquals(owner.libraryId, back.libraryId)
            assertNotEquals(removedId, back.memberId)
            for ((path, bytes) in held) if (path.startsWith("ops/")) assertContentEquals(bytes, b.medium.read(path), path)
            settle(back)
            // The unsent note is still here, held: the library takes nothing more signed by the removed key.
            val notes = assertNotNull(Json.obj(back.view("notes"))?.obj("value"))
            assertEquals(1, notes.list("admitted")?.size)
            assertEquals(listOf("revokedBackdated"), notes.list("held")?.map { (it as Map<*, *>)["reason"] })
            put(back, "again"); settle(back); settle(owner)
            assertTrue("again" in owner.view("notes"))
            assertEquals(2, owner.state.value.members.count { it.kind == AccountMemberKind.DEVICE && it.revokedAt == null })
        } finally {
            old.session?.shutdown(); new.session?.shutdown()
            relay.stop()
            a.dir.deleteRecursively(); b.dir.deleteRecursively()
        }
    }
}

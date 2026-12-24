package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Leave Library ends at the first choice, with the records moved aside; a new library then opens. No home. */
class LeaveTest {
    private val noPasskeys = object : LibraryPasskeys {
        override suspend fun register(account: String, name: String): RegisteredPasskey = error("no passkey here")
        override fun authenticator(): PasskeyAuthenticator = error("no passkey here")
        override fun restore(descriptor: ByteArray): AsyncKeyProvider = error("no passkey here")
        override fun isCancellation(error: Throwable) = false
    }

    @Test(timeout = 60_000) fun leavingMakesRoomForANewLibraryAndTheNudgeKeepsItsPace() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-leave-").toFile()
        var now = System.currentTimeMillis()
        val flow = DeviceLibraryFlow(DeviceApp(appName = "Taupe", deviceLabel = "Phone", namespaces = listOf("notes"),
            medium = FolderMedium(File(dir, "records")), privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(),
            deviceSecrets = MemoryDeviceSecrets(), notes = FileDeviceNote(File(dir, "note.json"))),
            LibraryFlowSettings(appName = "Taupe", relyingParty = "rp.test", homeFor = { "https://home.test/$it" }, homeLabel = "Home",
                homeRequest = { _, _ -> error("no home here") }, now = { now }), noPasskeys, SoftwareKeys())
        try {
            flow.start(); flow.startNewLibrary()
            val first = assertNotNull(flow.session, "${flow.notice.value}")
            first.perform(DomainCommand("notes", "note.put", Json.write(mapOf("id" to "a", "text" to "a"))), first.observedRevision)
            val id = first.libraryId

            fun due() = flow.passkeyNudgeDue(flow.facts(first.state.value))
            assertFalse(due(), "a new library is not nudged at once")
            now += 8L * 86_400_000
            assertTrue(due())
            flow.passkeyNudgeShown()
            assertFalse(due())
            now += 32L * 86_400_000
            assertTrue(due())

            flow.leave()
            assertIs<LibraryFlowState.FirstOpen>(flow.state.value, "${flow.notice.value} ${flow.reason.value?.code}")
            val aside = dir.listFiles().orEmpty().single { it.name.startsWith("records set aside ") }
            assertTrue(File(aside, "ops").walk().any { it.isFile }, "the note stays on the phone")

            flow.startNewLibrary()
            val second = assertNotNull(flow.session, "${flow.notice.value}")
            assertNotEquals(id, second.libraryId)
            assertFalse("\"a\"" in second.view("notes"))
        } finally { flow.session?.shutdown(); dir.deleteRecursively() }
    }

    @Test fun aHomeIsAskedAsTheAppleAppsAskIt() = runBlocking<Unit> {
        val sent = ArrayList<HttpRequest>()
        var status = 200
        val transport = object : HomeTransport {
            override suspend fun send(request: HttpRequest): HttpAnswer {
                sent.add(request)
                return if (status == 200) HttpAnswer(200u, listOf(), "signed".toByteArray())
                else HttpAnswer(status.toUInt(), listOf(Header("Retry-After", "30")), """{"result":"refused:notSubscribed"}""".toByteArray())
            }
        }
        val home = HomeProvisioning("https://home.test/", bearerToken = { "t" }, entitlement = { "jws~renewal" }, transport = transport)
        val account = "a".repeat(64)
        assertEquals("https://home.test/v1/libraries/$account", home.libraryAddress(account))
        assertEquals("signed", home.request(account, home.libraryAddress(account) + "/").toString(Charsets.UTF_8))
        val request = sent.single()
        assertEquals("https://home.test/v1/provision", request.url)
        assertEquals("jws~renewal", request.headers.single { it.name == "X-Colophon-Entitlement" }.value)
        assertEquals("Bearer t", request.headers.single { it.name == "Authorization" }.value)
        assertEquals(account, Json.obj(request.body.toString(Charsets.UTF_8))!!.string("slot"))
        assertFailsWith<SessionError.InvalidCommand> { home.request(account, "https://other.test/v1/libraries/$account") }
        status = 402
        val refused = assertFailsWith<ProvisionRefusal> { home.request(account, home.libraryAddress(account)) }
        assertEquals("refused:notSubscribed", refused.code)
        assertEquals(30, refused.retryAfterSeconds)
    }
}

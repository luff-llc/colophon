package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** [answer] with the push services the home sends to in its base, for a relay that doesn't name them itself yet. */
internal fun namingServices(request: HttpRequest, answer: HttpAnswer): HttpAnswer {
    val fields = Json.obj(answer.body.toString(Charsets.UTF_8))
    val push = fields?.obj("push")
    if (push?.string("web") == null || "services" in push) return answer
    val named = fields + ("push" to push + ("services" to listOf("fcm.googleapis.com", "*.push.services.mozilla.com")))
    return HttpAnswer(answer.status, answer.headers, Json.write(named).toByteArray())
}

/** An address a push service gave the app, at the real relay: registered with the key it was made for, and deleted when the person turns pushes off or leaves. */
class PushTest {
    private fun phones(name: String, pushes: Boolean = true, body: suspend (PhonesAtAHome, PhonesAtAHome.Phone, Library) -> Unit) = runBlocking<Unit> {
        val test = PhonesAtAHome(name)
        val file = Files.createTempFile("colophon-push", ".pem").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair().private
            file.writeText("-----BEGIN PRIVATE KEY-----\n${Base64.getMimeEncoder().encodeToString(key.encoded)}\n-----END PRIVATE KEY-----\n")
            if (pushes) test.relay.settings = mapOf("push" to mapOf("web" to mapOf("keyFile" to file.path, "contact" to "mailto:home@example.org")))
            val phone = test.Phone("Phone")
            phone.answered = ::namingServices
            test.library(phone)
            phone.session.stopSync()
            body(test, phone, Library(phone.flow.app, phone.flow, scope))
        } finally { scope.cancel(); test.close(); file.delete() }
    }

    /** The labels of the addresses the home holds. */
    private suspend fun held(test: PhonesAtAHome, session: ColophonSession): List<String?> {
        val home = checkNotNull(session.worker.pushHomes()).single()
        val call = P256.base64url(session.worker.homeCall(home.configured, "GET", "/routes", ByteArray(0)))
        val answer: HttpAnswer = test.relay.transport().send(com.luff.colophon.HttpRequest(0uL, "", com.luff.colophon.HttpMethod.GET, "${test.base}/routes",
            listOf(com.luff.colophon.Header("Authorization", "Colophon $call")), ByteArray(0)))
        return checkNotNull(Json.obj(answer.body.toString(Charsets.UTF_8))?.list("routes")).map { (it as Map<*, *>)["reaches"] as String? }
    }
    private suspend fun until(what: String, check: suspend () -> Boolean) = withTimeout(20_000) { while (!check()) delay(20); what }
    private fun PhonesAtAHome.Phone.asked() = sent.filter { "/routes" in it }.map { it.substringBefore("/v1/") + it.substringAfterLast("/routes", "").take(1) }

    @Test(timeout = 300_000)
    fun anAddressIsRegisteredReplacedAndDeleted() = phones("push") { test, phone, library ->
        val key = assertNotNull(library.pushKey())
        assertEquals(PushState.OFF, library.pushState.value)
        assertEquals(65, Base64.getUrlDecoder().decode(key).size)
        assertTrue(phone.asked().isEmpty())
        library.registerForPush("https://fcm.googleapis.com/fcm/send/one", key)
        until("registered") { held(test, phone.session) == listOf("Taupe") }
        until("settled") { phone.asked().size == 2 && library.pushState.value == PushState.ON }
        // Once in a run.
        phone.session.syncNow(); phone.session.syncNow(); delay(300)
        assertEquals(listOf("POST ", "GET "), phone.asked())
        // Another address takes its place.
        library.registerForPush("https://fcm.googleapis.com/fcm/send/two", key)
        until("the first is deleted") { phone.asked().lastOrNull() == "DELETE /" }
        assertEquals(1, held(test, phone.session).size)
        assertTrue(library.turnOffPush())
        assertTrue(held(test, phone.session).isEmpty())
        until("off") { library.pushState.value == PushState.OFF }
    }

    /** The home isn't told of an address it can't send to, deletes the one it has, and the app hears why. */
    @Test(timeout = 300_000)
    fun anAddressTheHomeCannotSendToIsNotOn() = phones("push-cannot") { test, phone, library ->
        val key = assertNotNull(library.pushKey())
        suspend fun instead(endpoint: String, key: String, state: PushState) {
            library.registerForPush("https://fcm.googleapis.com/fcm/send/one", assertNotNull(library.pushKey()))
            until("on") { library.pushState.value == PushState.ON }
            val before = phone.asked().size
            library.registerForPush(endpoint, key)
            until("$state") { library.pushState.value == state }
            assertEquals(listOf("GET ", "DELETE /"), phone.asked().drop(before))
            assertTrue(held(test, phone.session).isEmpty())
        }
        instead("https://fcm.googleapis.com/fcm/send/two", "B" + "A".repeat(86), PushState.OTHER_KEY)
        instead("https://push.example.org/two", key, PushState.NO_SERVICE)
    }

    @Test
    fun aHomeSendsOnlyToTheServicesItNames() {
        val services = listOf("fcm.googleapis.com", "*.push.example.org", 7L)
        fun at(endpoint: String) = PushRequest("Taupe", endpoint, "key").isAt(services)
        for (yes in listOf("https://fcm.googleapis.com/a", "https://FCM.googleapis.com:443/a", "https://a.push.example.org/b?c=d")) assertTrue(at(yes), yes)
        for (no in listOf("https://push.example.org/a", "https://apush.example.org/a", "https://fcm.googleapis.com.example.net/a", "http://fcm.googleapis.com/a",
            "https://fcm.googleapis.com:8443/a", "https://me@fcm.googleapis.com/a", "https://fcm.googleapis.com/a#b", "not a URL", "")) assertFalse(at(no), no)
        assertFalse(PushRequest("Taupe", "https://fcm.googleapis.com/a", "key").isAt(listOf()))
    }

    @Test
    fun aLongNameIsCutBetweenCharacters() {
        assertEquals("a".repeat(31) + "\uD83D\uDCDA", PushRequest("a".repeat(31) + "\uD83D\uDCDA and more", null, null).reaches)
        assertEquals("app", PushRequest(" ", null, null).reaches)
    }

    @Test(timeout = 300_000)
    fun anOfflineHomeIsToldAfterTheNextSync() = phones("push-offline") { test, phone, library ->
        val key = assertNotNull(library.pushKey())
        phone.online = false
        assertFalse(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", key)))
        assertFalse(phone.session.syncNow())
        phone.online = true
        assertTrue(phone.session.syncNow())
        until("registered") { held(test, phone.session).size == 1 }
        phone.online = false
        assertFalse(library.turnOffPush())
        phone.online = true
        assertTrue(phone.session.syncNow())
        until("deleted") { held(test, phone.session).isEmpty() }
    }

    @Test(timeout = 300_000)
    fun leavingDeletesTheAddress() = phones("push-leave") { _, phone, library ->
        assertTrue(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", assertNotNull(library.pushKey()))))
        phone.flow.leave()
        assertEquals("DELETE /", phone.asked().last())
        assertNotEquals(true, phone.flow.session?.hasUsableContent)
    }

    /** The app starts anew and the person leaves before it registered anything in this process. */
    @Test(timeout = 300_000)
    fun leavingAfterARelaunchDeletesTheAddress() = phones("push-relaunch") { _, phone, library ->
        assertTrue(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", assertNotNull(library.pushKey()))))
        phone.session.shutdown()
        phone.launch().start()
        assertTrue(phone.session.hasUsableContent)
        val before = phone.asked().size
        phone.flow.leave()
        assertEquals(listOf("GET ", "DELETE /"), phone.asked().drop(before))
        assertNotEquals(true, phone.flow.session?.hasUsableContent)
    }

    /** A home that can't be reached, or takes the request and never answers it, keeps nobody in. */
    @Test(timeout = 300_000)
    fun leavingEndsWithoutTheHome() {
        for (silent in listOf(false, true)) phones("push-left-$silent") { _, phone, library ->
            assertTrue(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", assertNotNull(library.pushKey()))))
            phone.session.shutdown()
            phone.launch().start()
            assertTrue(phone.session.hasUsableContent)
            ServerSocket(0, 5, InetAddress.getLoopbackAddress()).use { mute ->
                if (silent) phone.before = { HttpHomeTransport(allowingLoopbackHttp = true).send(HttpRequest(0uL, "", it.method, "http://127.0.0.1:${mute.localPort}/", it.headers, it.body)) }
                else phone.online = false
                val started = System.nanoTime()
                phone.flow.leave()
                val took = (System.nanoTime() - started) / 1_000_000
                assertTrue(if (silent) took in 5_000..15_000 else took < 5_000, "$took ms")
            }
            assertNotEquals(true, phone.flow.session?.hasUsableContent)
        }
    }

    @Test(timeout = 300_000)
    fun aHomeThatDoesNotPushIsToldNothing() = phones("push-none", pushes = false) { _, phone, library ->
        assertNull(library.pushKey())
        library.registerForPush("https://fcm.googleapis.com/fcm/send/one", "B" + "A".repeat(86))
        until("no home") { library.pushState.value == PushState.NO_HOME }
        assertTrue(phone.asked().isEmpty())
    }
}

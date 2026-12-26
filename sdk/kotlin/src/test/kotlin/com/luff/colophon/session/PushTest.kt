package com.luff.colophon.session

import com.luff.colophon.HttpAnswer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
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
        assertEquals(65, Base64.getUrlDecoder().decode(key).size)
        assertTrue(phone.asked().isEmpty())
        library.registerForPush("https://fcm.googleapis.com/fcm/send/one", key)
        until("registered") { held(test, phone.session) == listOf("Taupe") }
        until("settled") { phone.asked().size == 2 }
        // Once in a run.
        phone.session.syncNow(); phone.session.syncNow(); delay(300)
        assertEquals(listOf("POST ", "GET "), phone.asked())
        // Another address takes its place.
        library.registerForPush("https://fcm.googleapis.com/fcm/send/two", key)
        until("the first is deleted") { phone.asked().lastOrNull() == "DELETE /" }
        assertEquals(1, held(test, phone.session).size)
        // One made for another key would only be refused: the home isn't told of it.
        val told = phone.asked().size
        assertFalse(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/three", "B" + "A".repeat(86))))
        assertEquals(told, phone.asked().size)
        assertTrue(library.turnOffPush())
        assertTrue(held(test, phone.session).isEmpty())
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

    @Test(timeout = 300_000)
    fun aHomeThatDoesNotPushIsToldNothing() = phones("push-none", pushes = false) { _, phone, library ->
        assertNull(library.pushKey())
        assertFalse(phone.session.setPush(PushRequest("Taupe", "https://fcm.googleapis.com/fcm/send/one", "B" + "A".repeat(86))))
        assertTrue(phone.asked().isEmpty())
    }
}

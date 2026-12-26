package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Let a Device In says why a code can't let a device in, each reason in a sentence of its own. */
class LetInReasonsTest {
    @Test(timeout = 300_000) fun eachCodeThatCannotLetADeviceInSaysWhy() = runBlocking<Unit> {
        val phones = PhonesAtAHome("reasons")
        try {
            val old = phones.Phone("Old phone")
            val address = phones.library(old)
            val new = phones.Phone("New phone")
            new.flow.start()
            new.flow.askAnotherDevice("${"cd".repeat(32)} https://phones.test/v1/accounts/reasons/")
            val elsewhere = new.waiting.code
            new.flow.stopAsking()
            new.flow.askAnotherDevice(address)

            val words = LibraryFlowWords("Taupe", "books")
            val controller = mapOf("keyRequest" to 1, "account" to old.session.libraryId, "controller" to mapOf("label" to "New phone"))
            val codes = listOf(
                "https://example.org" to LetInProblem.NotARequest,
                P256.base64url(Json.write(controller).toByteArray()) to LetInProblem.KeyRequest,
                elsewhere to LetInProblem.OtherLibrary,
                P256.base64url(old.session.exportRequest()) to LetInProblem.ThisDevice)
            // More often than requests may be reviewed in an hour: a code that is refused here is not one of them.
            repeat(6) {
                for ((code, problem) in codes) {
                    assertNull(old.flow.read(code, RequestSource.RELAYED))
                    assertEquals(problem, old.flow.letInProblem.value)
                }
            }
            assertEquals(codes.size, codes.map { words.letInProblem(it.second) }.toSet().size)
            assertTrue("colophon keys add" in words.letInProblem(LetInProblem.KeyRequest))
            assertNotNull(old.flow.read(new.waiting.code, RequestSource.RELAYED), "${old.flow.letInProblem.value}")
            assertNull(old.flow.letInProblem.value)
        } finally { phones.close() }
    }
}

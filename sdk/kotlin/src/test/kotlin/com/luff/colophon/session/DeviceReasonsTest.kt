package com.luff.colophon.session

import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Concordance foundation.reasons#1 on Kotlin: every reason in `conformance/device/reasons.json` has words here, the
 * core's answer for it matches the vector, and the button follows the way on.
 */
class DeviceReasonsTest {
    private val words = LibraryFlowWords(appName = "Taupe", items = "episodes", device = "phone")

    @Test
    fun everyVectorHasWords() {
        val repo = System.getProperty("colophon.repo") ?: "../.."
        @Suppress("UNCHECKED_CAST")
        val vectors = Json.parse(File(repo, "conformance/device/reasons.json").readText()) as List<Map<String, Any?>>
        assertTrue(vectors.isNotEmpty())
        for (vector in vectors) {
            @Suppress("UNCHECKED_CAST")
            val reason = LibraryReason(vector["reason"] as Map<String, Any?>)
            @Suppress("UNCHECKED_CAST")
            val way = (vector["wayOn"] as Map<String, Any?>)["kind"] as String
            val info = reason.info
            assertEquals(vector["stillWorks"], info.stillWorks, reason.code)
            assertEquals(way, info.wayOn, reason.code)
            assertEquals(vector["quiet"], info.quiet, reason.code)
            assertEquals(vector["bug"], info.bug, reason.code)
            val said = words.reason(reason)
            assertTrue(said.title.isNotEmpty(), reason.code)
            assertTrue(said.line.isNotEmpty(), reason.code)
            val needsButton = way !in setOf("waitsByItself", "askKeyHolder", "nothing")
            assertEquals(needsButton, said.action != null, reason.code)
            (reason.fields["typeName"] as? String)?.let { assertFalse(said.title.contains(it) || said.line.contains(it)) }
        }
    }

    @Test
    fun theWordsAreTheCoresWithThisPersonsTimes() {
        val now = 1_797_000_000_000L
        val full = words.reason(LibraryReason(mapOf("code" to "deviceFull")), now)
        assertEquals("This phone is full", full.title)
        assertTrue("Settings > Storage" in full.line, full.line)
        val ended = words.reason(LibraryReason(mapOf("code" to "testLibraryEnded", "endedMs" to now - 86_400_000)), now)
        assertEquals("This test library ended yesterday", ended.title)
        val busy = words.reason(LibraryReason(mapOf("code" to "homeBusy", "retryAtMs" to now + 60_000)), now)
        assertTrue("Taupe tries again by itself at " in busy.line, busy.line)
    }

    /** Only storage that can't answer is the device's fault, never a record that isn't what it was. */
    @Test
    fun aChangedRecordIsNoFaultOfTheDevice() {
        assertEquals<DeviceMachine.Fault>(DeviceMachine.Fault.StorageUnavailable, DeviceMachine.fault(StorageException.Unavailable("busy")))
        for (error in listOf(StorageException.Conflict("a"), StorageException.InvalidPath("a"), StorageException.LimitExceeded())) {
            assertTrue(DeviceMachine.fault(error) is DeviceMachine.Fault.Unexpected, "$error")
            // A change it holds up says so.
            assertEquals("unexpected", LibraryOutbox.waitingReason(error)?.code, "$error")
        }
        assertEquals("storageUnavailable", LibraryOutbox.waitingReason(StorageException.Unavailable("busy"))?.code)
        assertEquals(null, LibraryOutbox.waitingReason(java.net.ConnectException("offline")))
    }

    @Test
    fun theWriteReasonsHaveWordsToo() {
        for (code in listOf("writeRefused", "changedSinceSeen", "forAnotherLibrary", "invalidChange", "tooManyWaiting")) {
            val reason = LibraryReason(mapOf("code" to code))
            assertFalse(words.reason(reason).title == "That didn’t finish", code)
        }
    }
}

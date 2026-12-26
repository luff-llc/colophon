package com.luff.colophon.session

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.*

/** A device removed elsewhere can't fetch the entry that removed it: its home only refuses its calls. */
class RemovedAtHomeTest {
    private suspend fun settled(device: Device) {
        repeat(40) {
            if (device.session.syncNow() && device.session.homeIssues.isEmpty() && device.session.homeFaults.isEmpty()) return
            delay(150)
        }
        fail(device.describe())
    }

    @Test fun aDeviceRemovedElsewhereIsToldThatItsHomeSaysSo() = runBlocking<Unit> {
        val relay = RelayHome("https://removed.test/v1/accounts/kotlin")
        val first = Device(homes = listOf(HomeConfiguration("${relay.base}/", request = { account ->
            relay.start(account); relay.memberRequest(account)
        }, transport = relay.transport())))
        var second: Device? = null
        try {
            first.session.create()
            first.session.stopSync()
            note(first.session, "kept")
            settled(first)
            val joined = Device(medium = MemoryMedium(first.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())))
            second = joined
            joined.session.restore()
            joined.session.stopSync()
            joined.session.syncNow()
            assertFalse(joined.session.state.value.removedAtHome, "asked, not yet let in")
            approveByScan(joined.session, first.session)
            settled(first)
            settled(joined)
            assertEquals(SessionPhase.Ready, joined.settledPhase())
            assertFalse(joined.session.state.value.removedAtHome)
            assertNull(joined.session.state.value.sendingReason(0))

            first.session.revoke(assertNotNull(joined.session.memberId))
            settled(first)
            assertFalse(joined.session.syncNow())
            val state = joined.session.state.value
            assertTrue(state.removedAtHome, joined.describe())
            val why = assertNotNull(state.sendingReason(0))
            assertEquals("removed", why.code)
            assertEquals("readingOnDevice", why.info.stillWorks)
            assertEquals(SessionPhase.Ready, joined.settledPhase())
            assertEquals(1, admitted(joined.session))
            assertFalse(first.session.state.value.removedAtHome)
        } finally { second?.close(); first.close(); relay.stop() }
    }
}

package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Keys and access under rules that make changes wait: each says until when, one can be stopped, and one can be finished later. */
class WaitingKeysTest {
    private fun PhonesAtAHome.Phone.facts() = flow.facts(session.state.value)
    private fun PhonesAtAHome.Phone.key(kind: LibraryKey.Kind) = facts().keys.singleOrNull { it.kind == kind }
    private suspend fun PhonesAtAHome.changesWait(phone: PhonesAtAHome.Phone, seconds: Int) {
        val own = phone.key(LibraryKey.Kind.THIS_DEVICE)!!.id
        phone.session.performAct("delay.set", """{"seconds":$seconds,"veto":{"key":"$own"}}""")
        sync(phone)
    }
    private suspend fun PhonesAtAHome.sync(phone: PhonesAtAHome.Phone) = repeat(3) { pass(1000); phone.session.syncNow(); relay.tick() }

    @Test(timeout = 300_000)
    fun aKeyThatWaitsShowsItsDateIsStoppedAndIsFinishedAfterARelaunch() = runBlocking<Unit> {
        val test = PhonesAtAHome("waiting-key")
        try {
            val phone = test.Phone("Phone")
            test.library(phone)
            test.changesWait(phone, 3600)

            // Closed prompt: nothing was signed, so nothing is being added.
            test.closesPrompt = true
            phone.flow.addSecurityKey("Blue key")
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.PasskeyCancelled, phone.flow.notice.value)
            assertNull(phone.key(LibraryKey.Kind.SECURITY_KEY))

            phone.flow.addSecurityKey("Blue key")
            val due = assertNotNull(assertIs<LibraryFlowNotice.KeyWaiting>(phone.flow.notice.value).untilMs)
            assertTrue(due > test.now.get() + 3_500_000)
            val row = assertNotNull(phone.key(LibraryKey.Kind.SECURITY_KEY))
            assertEquals(listOf<Any?>("Blue key", true, due, false, false), listOf(row.name, row.isWaiting, row.waitingUntilMs, row.canFinish, row.changesKeys))
            assertTrue("becomes a key on" in LibraryFlowWords("Taupe", "notes").key(row, test.now.get()))
            // One key at a time: another would take the place of the step kept for this one.
            phone.flow.addPasskey()
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.KeyPending, phone.flow.notice.value)
            assertEquals(row.id, phone.key(LibraryKey.Kind.SECURITY_KEY)?.id)

            phone.flow.stopChanges()
            assertNull(phone.key(LibraryKey.Kind.SECURITY_KEY))
            assertTrue(phone.facts().waitingChanges.isEmpty())

            phone.flow.addSecurityKey("Blue key")
            assertIs<LibraryFlowNotice.KeyWaiting>(phone.flow.notice.value)
            test.sync(phone)
            phone.session.shutdown()
            test.pass(3_700_000)
            phone.launch().start()
            test.sync(phone)
            val ready = assertNotNull(phone.key(LibraryKey.Kind.SECURITY_KEY))
            assertTrue(ready.isWaiting && ready.canFinish, "$ready")
            val asked = test.securityKey.assertCount
            phone.flow.finishWaitingKey()
            test.sync(phone)
            assertTrue(phone.session.syncNow() && phone.session.homeIssues.isEmpty(), "${phone.session.homeIssues} ${phone.session.homeFaults}")
            val done = assertNotNull(phone.key(LibraryKey.Kind.SECURITY_KEY))
            assertTrue(!done.isWaiting && !done.canFinish && done.changesKeys && done.madeMs != null, "$done")
            assertEquals(1, test.securityKey.assertCount - asked)
            assertEquals(1, phone.registered, "one key, however often it was tried")
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun aRemovalAndMoreAccessSayWhen() = runBlocking<Unit> {
        val test = PhonesAtAHome("held-dates")
        try {
            val phone = test.Phone("Phone"); val tablet = test.Phone("Tablet")
            val address = test.library(phone)
            phone.flow.addSecurityKey("Blue key")
            val blue = assertNotNull(phone.key(LibraryKey.Kind.SECURITY_KEY))
            assertTrue(blue.changesKeys && blue.madeMs != null)
            tablet.flow.start(); tablet.flow.askAnotherDevice(address)
            val asking = assertNotNull(phone.flow.read(tablet.waiting.code, RequestSource.CAMERA))
            val ends = test.now.get() + 86_400_000
            phone.flow.allow(asking.copy(endsMs = ends))
            test.sync(phone)
            val member = phone.facts().devices.single { !it.isThisDevice }
            test.changesWait(phone, 3600)

            phone.flow.changeAccess(member.id, listOf(), listOf(), listOf("notes"), ends + 86_400_000)
            val more = assertIs<LibraryFlowNotice.AccessWaiting>(phone.flow.notice.value)
            assertTrue(assertNotNull(more.untilMs) > test.now.get() + 3_500_000)
            assertEquals(ends / 1000, phone.facts().devices.single { it.id == member.id }.endsMs!! / 1000, "not before its time")

            phone.flow.removeKey(blue.id)
            val held = when (val notice = phone.flow.notice.value) {
                is LibraryFlowNotice.KeyRemovalWaiting -> notice.untilMs
                is LibraryFlowNotice.ChangeNeedsProposal -> notice.untilMs
                else -> error("$notice")
            }
            assertTrue(assertNotNull(held) > test.now.get() + 3_500_000)
            assertNotNull(phone.key(LibraryKey.Kind.SECURITY_KEY), "still a key")
            phone.flow.stopChanges()
            assertFalse(phone.key(LibraryKey.Kind.SECURITY_KEY)!!.isBeingRemoved)
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun keysAreListedWithTheirDatesAndRemovedButNotTheLast() = runBlocking<Unit> {
        val test = PhonesAtAHome("list-remove")
        try {
            val phone = test.Phone("Phone")
            test.library(phone)
            phone.flow.addSecurityKey("Blue key")
            assertEquals(setOf(LibraryKey.Kind.THIS_DEVICE, LibraryKey.Kind.PASSKEY, LibraryKey.Kind.SECURITY_KEY), phone.facts().keys.map { it.kind }.toSet())
            assertTrue(phone.facts().keys.all { it.changesKeys && it.madeMs != null }, "${phone.facts().keys}")
            for (kind in listOf(LibraryKey.Kind.SECURITY_KEY, LibraryKey.Kind.THIS_DEVICE)) {
                phone.flow.removeKey(phone.key(kind)!!.id)
                assertNull(phone.key(kind), "${phone.flow.notice.value}")
            }
            val last = phone.facts().keys.single()
            assertTrue(last.isLastOwner)
            phone.flow.removeKey(last.id)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.LastKey, phone.flow.notice.value)
            assertEquals(last.id, phone.facts().keys.single().id)
        } finally { test.close() }
    }
}

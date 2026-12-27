package com.luff.colophon.session

import com.luff.colophon.ControllerRole
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail

/** Changes that wait out the library's delay: when one takes effect it leaves nothing owed. On a clock the test moves. */
class WaitingChangesTest {
    private val now = AtomicLong(Instant.parse("2026-11-20T09:00:00Z").toEpochMilli())
    private val clock = { now.get() }

    private fun home(relay: RelayHome, transport: HomeTransport = relay.transport()): HomeConfiguration {
        var started = false
        return HomeConfiguration("${relay.base}/", request = { account ->
            synchronized(relay) { if (!started) { relay.start(account); started = true } }
            relay.memberRequest(account)
        }, transport = transport)
    }
    private suspend fun settle(device: Device, relay: RelayHome) {
        repeat(8) {
            now.addAndGet(1000)
            val ok = device.session.syncNow()
            relay.tick()
            if (ok && device.session.homeIssues.isEmpty() && device.session.homeFaults.isEmpty()) return
        }
        fail("did not settle: ${device.describe()}")
    }
    private suspend fun waitAnHour(device: Device) =
        device.session.performAct("delay.set", """{"seconds":3600,"veto":{"key":"${KeyCustody.keyId(device.owner)}"}}""")

    @Test fun aMemberGivenMoreHasTheKeysOnceTheChangeTakesEffectByItself() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-access", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            val names = listOf("notes", "tasks")
            val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, namespaces = names, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            owner.session.perform(DomainCommand("tasks", "note.put", """{"id":"a","text":"a"}"""), owner.session.observedRevision)
            val reader = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }), namespaces = names,
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            reader.session.restore(); reader.session.stopSync()
            approveByCode(reader.session, owner.session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            settle(owner, relay); settle(reader, relay); settle(reader, relay)
            assertFailsWith<Exception> { admitted(reader.session, "tasks") }

            waitAnHour(owner)
            owner.session.performAct("member.access", """{"member":"${reader.session.memberId}","records":[{"namespace":"tasks","access":"read"}]}""")
            assertEquals(1, owner.session.notices.waiting.size)
            settle(owner, relay)
            assertEquals(1, owner.session.worker.recordDue().notices.waiting.size, "not before its time")
            // Whatever a change does, what was written while it waited comes in from every home first.
            assertFalse(owner.session.notices.waiting.single().endsWriting)
            settle(reader, relay)
            note(reader.session, "late")
            settle(reader, relay)
            assertEquals(0, admitted(owner.session, "notes"))
            now.addAndGet(3_700_000)
            val after = owner.session.worker.recordDue()
            assertTrue(after.notices.waiting.isEmpty(), "in force without a tap")
            assertTrue(after.notices.notices.owed.isEmpty(), "and nothing is owed")
            assertEquals(1, admitted(owner.session, "notes"), "what the member wrote came in first")
            settle(owner, relay); settle(reader, relay); settle(reader, relay)
            assertEquals(1, admitted(reader.session, "tasks"), "the reader opens what was written before")
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** Access that ran out leaves a new key owed, and nobody acts then: the owner's next sync makes it, once. */
    @Test fun aSyncMakesTheKeyThatIsOwedOnceAccessRanOut() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-owed", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            val guest = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            guest.session.restore(); guest.session.stopSync()
            val ends = Instant.ofEpochMilli(now.get() + 3_600_000)
            approveByCode(guest.session, owner.session, """{"expires":"$ends","records":[{"access":"read","namespace":"notes"}]}""")
            settle(owner, relay); settle(guest, relay)
            fun entries() = owner.medium.snapshot().keys.count { it.startsWith("authority/") }
            val before = entries()
            settle(owner, relay)
            assertEquals(before, entries(), "nothing is owed while the access lasts")
            now.addAndGet(3_700_000)
            settle(owner, relay)
            assertEquals(before + 1, entries(), "one new key")
            assertFalse(owner.session.worker.keepUp(), "and nothing more is owed")
            note(owner.session, "after")
            settle(owner, relay)
            assertEquals(before + 1, entries(), "still one")
            assertEquals(null, owner.session.lastError)
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** Of the owner's devices only the one that made the latest change makes the owed key, so two never record it at once. */
    @Test fun aHomeThatRefusesTheKeyThatIsOwedGetsItOnce() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-refused", clockSource = clock)
        val devices = ArrayList<Device>()
        var refusing = false
        var sent = 0
        try {
            val transport = HomeTransport { r ->
                if (!refusing || r.method != HttpMethod.POST || !r.url.endsWith("/authority")) relay.transport().send(r)
                else { sent++; HttpAnswer(422u, listOf(), "{\"result\":\"malformed\"}".toByteArray()) }
            }
            val owner = Device(homes = listOf(home(relay, transport)), createWithoutHome = false, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            val guest = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            guest.session.restore(); guest.session.stopSync()
            val ends = Instant.ofEpochSecond(now.get() / 1000 + 3600)
            approveByCode(guest.session, owner.session, """{"expires":"$ends","records":[{"access":"read","namespace":"notes"}]}""")
            settle(owner, relay)
            now.addAndGet(3_700_000)
            refusing = true
            repeat(3) { settle(owner, relay) }
            assertEquals(1, sent, "signed and sent once")
            assertEquals("malformed", owner.session.state.value.notices.heldOff)
            owner.session.retryHeldOff()
            assertEquals(null, owner.session.state.value.notices.heldOff)
            repeat(2) { settle(owner, relay) }
            assertEquals(2, sent, "the person asked for it now")
            now.addAndGet(86_500_000)
            repeat(2) { settle(owner, relay) }
            assertEquals(3, sent, "and once more a day later")
            refusing = false
            now.addAndGet(86_500_000)
            repeat(2) { settle(owner, relay) }
            assertEquals(null, owner.session.state.value.notices.heldOff)
            assertEquals(listOf(), owner.session.state.value.notices.madeAfterAll)
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** A due change that the home refuses is sent once, and again when the person asks. */
    @Test fun aDueChangeTheHomeRefusesIsTriedWhenThePersonAsks() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-due-refused", clockSource = clock)
        val devices = ArrayList<Device>()
        var refusing = false
        var sent = 0
        var requests = 0
        try {
            val transport = HomeTransport { r ->
                requests++
                if (!refusing || r.method != HttpMethod.POST || !r.url.endsWith("/authority")) relay.transport().send(r)
                else { sent++; HttpAnswer(422u, listOf(), "{\"result\":\"malformed\"}".toByteArray()) }
            }
            val owner = Device(homes = listOf(home(relay, transport)), createWithoutHome = false, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            waitAnHour(owner)
            owner.session.addController(SoftwareKeys(), "Tablet", listOf(ControllerRole.APPROVE))
            settle(owner, relay)
            now.addAndGet(3_700_000)
            refusing = true
            repeat(3) { owner.session.worker.recordDue() }
            assertEquals(1, sent, "signed and sent once")
            owner.session.refresh()
            assertEquals("malformed", owner.session.notices.heldOff)
            refusing = false
            assertEquals(1, owner.session.worker.recordDue().notices.waiting.size, "and not tried by itself")
            owner.session.retryHeldOff()
            assertEquals(null, owner.session.notices.heldOff)
            assertEquals(0, owner.session.worker.recordDue().notices.waiting.size, "the person asked, so it is in force")
            val before = requests
            assertEquals(null, owner.session.worker.retryHeldOff(), "nothing is left to try")
            repeat(3) { owner.session.retryHeldOff() }
            assertEquals(before, requests, "so nothing is sent")
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    @Test fun oneOfTheOwnersDevicesMakesTheKeyThatIsOwed() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-race", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            val tabletKey = SoftwareKeys()
            val phone = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock,
                additional = listOf(AdditionalController(tabletKey, "Tablet"))).also { devices.add(it) }
            phone.session.create(); phone.session.stopSync()
            settle(phone, relay)
            fun joining(owner: SoftwareKeys) = Device(medium = MemoryMedium(phone.medium.snapshot().filterKeys { it.startsWith("authority/") }), owner = owner,
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            val tablet = joining(tabletKey)
            tablet.session.restore(); tablet.session.stopSync()
            approveByCode(tablet.session, phone.session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            settle(phone, relay); settle(tablet, relay)
            val guest = joining(SoftwareKeys())
            guest.session.restore(); guest.session.stopSync()
            val ends = Instant.ofEpochMilli(now.get() + 3_600_000)
            approveByCode(guest.session, phone.session, """{"expires":"$ends","records":[{"access":"read","namespace":"notes"}]}""")
            settle(phone, relay); settle(guest, relay); settle(tablet, relay)

            // The two take turns of five minutes by the clock.
            now.set((now.get() / 300_000 + 13) * 300_000)
            phone.session.refresh(); tablet.session.refresh()
            val made = listOf(phone, tablet).map { it.session.worker.keepUp() }
            assertEquals(1, made.count { it }, "$made")
            settle(phone, relay); settle(tablet, relay)
            note(phone.session, "phone"); note(tablet.session, "tablet")
            settle(phone, relay); settle(tablet, relay); settle(phone, relay)
            for (device in listOf(phone, tablet)) {
                assertEquals(SessionPhase.Ready, device.settledPhase(), device.describe())
                assertFalse(device.session.worker.keepUp(), "nothing more is owed")
                assertEquals(2, admitted(device.session), "what each wrote is there")
            }
            assertEquals(phone.session.worker.requireEngine().run { it.headDigest() }, tablet.session.worker.requireEngine().run { it.headDigest() })
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** A removal takes in what the homes hold first. It waits while it would lose something, unless the owner says so. */
    @Test fun aRemovalLosesNothingTheHomesHoldUnlessTheOwnerSaysSo() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-removal", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            val phone = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            phone.session.restore(); phone.session.stopSync()
            approveByCode(phone.session, owner.session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            settle(owner, relay); settle(phone, relay)
            waitAnHour(owner)
            owner.session.performAct("device.remove", """{"key":"${phone.session.memberId}"}""")
            assertTrue(owner.session.notices.waiting.single().endsWriting)
            settle(owner, relay); settle(phone, relay)
            // The home has this, and the owner's device does not yet.
            note(phone.session, "late")
            settle(phone, relay)
            now.addAndGet(3_700_000)
            assertEquals(1, owner.session.worker.recordDue().notices.waiting.size, "the removal would lose it")
            owner.session.refresh()
            assertEquals(1, admitted(owner.session, "notes"), "the owner has it now")
            // Tried again in the background with nothing new: still waiting, and the session is none the worse.
            assertEquals(1, owner.session.worker.recordDue().notices.waiting.size)
            owner.session.refresh()
            assertEquals(null, owner.session.lastError)
            val id = owner.session.notices.waiting.single().id
            assertFailsWith<SessionError.WouldTakeBack> { owner.session.enactChange(id) }
            assertEquals(SessionPhase.Ready, owner.session.phase, "a refusal is an answer, not a fault")
            assertEquals(1, admitted(owner.session, "notes"))
            owner.session.enactChange(id, asSigned = true)
            assertTrue(owner.session.notices.waiting.isEmpty(), "in force as it was signed")
            assertEquals(0, admitted(owner.session, "notes"), "without what came late")
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** A removal nobody wrote after takes effect in the background. */
    @Test fun aRemovalThatLosesNothingTakesEffectByItself() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-removal-alone", clockSource = clock)
        val devices = ArrayList<Device>()
        try {
            val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            val phone = Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }),
                homes = listOf(HomeConfiguration("${relay.base}/", transport = relay.transport())), createWithoutHome = false, now = clock).also { devices.add(it) }
            phone.session.restore(); phone.session.stopSync()
            approveByCode(phone.session, owner.session, """{"records":[{"access":"write","namespace":"notes"}]}""")
            settle(owner, relay); settle(phone, relay)
            waitAnHour(owner)
            owner.session.performAct("device.remove", """{"key":"${phone.session.memberId}"}""")
            settle(owner, relay); settle(phone, relay)
            now.addAndGet(3_700_000)
            assertTrue(owner.session.worker.recordDue().notices.waiting.isEmpty())
            owner.session.refresh()
            assertTrue(owner.session.state.value.members.single { it.id == phone.session.memberId }.revokedAt != null)
        } finally { devices.forEach { it.close() }; relay.stop() }
    }

    /** What the core refuses while an act is planned was never signed: the library stays open and usable. */
    @Test fun aRefusedActLeavesTheSessionAsItWas() = runBlocking<Unit> {
        val owner = Device(now = clock)
        try {
            owner.session.create()
            val nobody = """{"member":"${"0".repeat(64)}","records":[{"namespace":"notes","access":"read"}]}"""
            for (ask in listOf<suspend () -> Unit>({ owner.session.performAct("member.access", nobody) }, { owner.session.previewAct("member.access", nobody) },
                { owner.session.performAct("no.such.act", "{}") })) {
                val refused = assertFailsWith<SessionError.InvalidCommand> { ask() }
                assertTrue(refused.byCore)
                assertTrue(!refused.message.isNullOrEmpty() && refused.message != SessionError.InvalidCommand().message, "in the core's words")
                assertEquals(SessionPhase.Ready, owner.settledPhase())
            }
            note(owner.session, "after")
            assertEquals(1, admitted(owner.session))
        } finally { owner.close() }
    }

    /** A removed key's lock is replaced for every key that stays. Where one of those is a passkey, a person confirms it. */
    @Test fun aRemovedKeyTakesItsLockWithIt() = runBlocking<Unit> {
        for (withPasskey in listOf(false, true)) {
            val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-key-$withPasskey", clockSource = clock)
            val tablet = SoftwareKeys()
            val passkey = TestPasskey()
            val roles = listOf(ControllerRole.APPROVE, ControllerRole.CONTROL)
            val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock)
            try {
                owner.session.create(); owner.session.stopSync()
                settle(owner, relay)
                assertEquals(HomesAppointment.Done, owner.session.appointHomes(listOf(), AdditionalController(tablet, "Tablet", roles)))
                if (withPasskey) assertEquals(HomesAppointment.Done, owner.session.appointHomes(listOf(), AdditionalController(passkey, "Passkey", roles)))
                owner.session.stopSync()
                settle(owner, relay)
                waitAnHour(owner)
                val id = KeyCustody.keyId(tablet)
                owner.session.removeLibraryKey(id)
                assertEquals(listOf(id), owner.session.notices.waiting.single().dropsKeys)
                settle(owner, relay)
                now.addAndGet(3_700_000)
                val asked = passkey.assertCount
                val due = owner.session.worker.recordDue()
                assertEquals(asked, passkey.assertCount, "no passkey is asked in the background")
                assertEquals(if (withPasskey) 1 else 0, due.notices.waiting.size)
                if (withPasskey) {
                    // Without the passkey nothing is half done; with it, removing the key again finishes it.
                    val removal = owner.session.notices.waiting.single().id
                    assertFailsWith<SessionError.InvalidCommand> { owner.session.enactChange(removal) }
                    assertTrue(owner.session.notices.waiting.single().removesKeyOnly, "the change that waits does nothing more")
                    owner.session.removeLibraryKey(id, listOf(passkey))
                }
                owner.session.refresh()
                assertTrue(owner.session.notices.waiting.isEmpty())
                assertTrue(!owner.session.notices.notices.vaultRetiring, "the lock it opened is replaced")
                assertTrue(owner.session.libraryKeys.none { it.id == id })
                assertEquals(if (withPasskey) 2 else 1, owner.session.libraryOwnerSlots.size, "every key that stays has its own")
                note(owner.session, "after")
                settle(owner, relay)
            } finally { owner.close(); relay.stop() }
        }
    }

    /** While a key waits, asking for it again with another standing is refused; asking for the same is the same change. */
    @Test fun aRetryCannotChangeWhatAWaitingKeyMayDo() = runBlocking<Unit> {
        val relay = RelayHome("https://waiting.test/v1/accounts/kotlin-standing", clockSource = clock)
        val owner = Device(homes = listOf(home(relay)), createWithoutHome = false, now = clock)
        try {
            owner.session.create(); owner.session.stopSync()
            settle(owner, relay)
            waitAnHour(owner)
            val tablet = SoftwareKeys()
            val lets = AdditionalController(tablet, "Tablet", listOf(ControllerRole.APPROVE))
            val pending = assertIs<HomesAppointment.Pending>(owner.session.appointHomes(listOf(), lets))
            assertTrue(owner.session.notices.waiting.single().addsOwners.isEmpty())
            assertFailsWith<SessionError.InvalidCommand> {
                owner.session.appointHomes(listOf(), AdditionalController(tablet, "Tablet", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL)))
            }
            assertEquals(pending, owner.session.appointHomes(listOf(), lets))
            // Nor once it is due: nothing is put in force for another request.
            settle(owner, relay)
            now.addAndGet(3_700_000)
            assertFailsWith<SessionError.InvalidCommand> {
                owner.session.appointHomes(listOf(), AdditionalController(tablet, "Tablet", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL)))
            }
            assertEquals(1, owner.session.notices.waiting.size)
        } finally { owner.close(); relay.stop() }
    }
}

package com.luff.colophon.session

import com.luff.colophon.ControllerRole
import com.luff.colophon.HttpRequest
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.fail

/**
 * A history read with a passkey before admission, and recovery and self-approval built on it (0.5.7), against the REAL
 * relay as the home (`relay/server.js` with the Rust home module, history for members only). A device that holds only
 * the account ID, the home's base and the person's passkey reads and verifies the history, then enrols itself with the
 * passkey and opens a session the owner's other device sees through the home. Refused: a passkey that is no controller
 * (the home's `refused:revoked`), a passkey of another relying party, an assertion from an origin that is no authority
 * origin of the descriptor (the home's `refused:origin`), a `recover`-only passkey asked to approve. The same journeys
 * run in Swift (`PasskeyRecoveryTests.swift`).
 */
class PasskeyRecoveryTest {
    private val base = "https://home-passkey.test/v1/accounts/kotlin"

    private suspend fun settle(device: Device) {
        repeat(40) { if (device.session.syncNow() && device.session.homeIssues.isEmpty() && device.session.homeFaults.isEmpty()) return; delay(150) }
        fail("the device did not settle: ${device.describe()}")
    }
    private suspend fun refusedByHome(code: String, block: suspend () -> Unit) {
        try { block(); fail("expected the home to refuse with $code") } catch (e: JoinError.Refused) { assertEquals(403, e.status); assertEquals(code, e.code) }
    }
    private suspend fun rejected(code: String, block: suspend () -> Unit) {
        try { block(); fail("expected $code") } catch (e: JoinError.Rejected) { assertEquals(code, e.code, e.message) }
    }
    private fun owner(relay: RelayHome, passkey: TestPasskey, roles: List<ControllerRole>) =
        Device(homes = listOf(HomeConfiguration("$base/", request = { a -> relay.start(a); relay.memberRequest(a) }, transport = relay.transport())),
            createWithoutHome = false, history = HistoryAccess.MEMBERS, additional = listOf(AdditionalController(passkey, "Passkey", roles)))

    @Test fun aMissingOrUnreadableRequestCannotResumeAJoin() = runBlocking<Unit> {
        val medium = MemoryMedium()
        var visible = true
        var readable = true
        val storage = object : RecordMedium by medium {
            override fun listing() = if (visible) medium.listing() else emptyList()
            override fun read(path: String): ByteArray = if (readable) medium.read(path) else throw StorageException.Unavailable("offline")
        }
        val device = Device(medium = medium, storage = storage)
        try {
            val join = ColophonJoin.recovery(device.configuration, "ab".repeat(32), base)
            val member = join.memberId()
            assertEquals(null, join.existingRequest(member))
            val raw = join.request()
            assertContentEquals(raw, join.existingRequest(member))
            readable = false
            assertFailsWith<StorageException.Unavailable> { join.existingRequest(member) }
            assertFailsWith<StorageException.Unavailable> { join.request() }
            visible = false
            val passkey = TestPasskey()
            assertFailsWith<JoinError.MissingRequest> { join.approveOwnJoinWithPasskey(passkey.authenticator(), accept = { fail("reviewed a missing request") }) { fail("opened") } }
            assertFailsWith<JoinError.MissingRequest> { join.fetchHistory() }
            assertEquals(0, passkey.assertCount)
            assertContentEquals(raw, medium.read(OwnRequest.path(member)))
        } finally { device.close() }
    }

    @Test fun publicSelfApprovalStartsAFolderJoin() = runBlocking<Unit> {
        val owner = Device()
        try {
            owner.session.create()
            val device = Device(medium = owner.medium.copy(), owner = owner.owner)
            try {
                val path = OwnRequest.path(KeyCustody.keyId(device.member))
                val resume = ColophonSession(device.configuration)
                try {
                    val account = requireNotNull(owner.session.libraryId)
                    assertFailsWith<JoinError.MissingRequest> { resume.approveOwnRequest(byteArrayOf(1), account) }
                    assertTrue(path !in device.medium.snapshot())
                } finally { resume.shutdown() }
                device.session.approveOwnRequest()
                assertEquals(SessionPhase.Ready, device.session.phase)
                assertTrue(path in device.medium.snapshot())
            } finally { device.close() }
        } finally { owner.close() }
    }

    @Test fun restoringAWaitingSessionKeepsAMissingRequestAbsent() = runBlocking<Unit> {
        val owner = Device()
        try {
            owner.session.create()
            val device = Device(medium = owner.medium.copy())
            try {
                device.session.restore()
                val request = device.session.exportRequest()
                val path = OwnRequest.path(requireNotNull(device.session.memberId))
                device.session.shutdown()
                val remaining = MemoryMedium(device.medium.snapshot() - path)
                val resumed = Device(medium = remaining, member = device.member, owner = device.owner,
                    secrets = device.secrets, dir = device.dir).session
                try {
                    resumed.restore()
                    assertFailsWith<SessionError.InvalidCommand> { resumed.approveOwnRequest(request) }
                    assertTrue(path !in remaining.snapshot())
                } finally { resumed.shutdown() }
            } finally { device.close() }
        } finally { owner.close() }
    }

    @Test(timeout = 600_000)
    fun recoverFromTheHomeWithAPasskey() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val devices = ArrayList<Device>()
        try {
            val passkey = TestPasskey()
            val owner = owner(relay, passkey, listOf(ControllerRole.APPROVE, ControllerRole.CONTROL)).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            note(owner.session, "before")
            settle(owner)
            val account = owner.session.libraryId!!
            val passkeyId = KeyCustody.keyId(passkey)

            // A new device: the account ID, the home's base and the passkey. Nothing else.
            val fresh = Device(homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false).also { devices.add(it) }
            val recovery = ColophonJoin.recovery(fresh.configuration, account, "$base/")

            // Without the key ID: one get to identify the passkey, then one per page (and one more when the first
            // candidate point was the other one).
            var before = passkey.assertCount
            val read = recovery.readHistoryWithPasskey(passkey.authenticator())
            assertTrue(passkey.assertCount - before in 2..3, "gets: ${passkey.assertCount - before}")
            assertEquals(passkeyId, read.signerController.id)
            assertTrue(read.signerController.ownSlot)
            assertContentEquals(passkey.publicKeys().signing, read.signer.view.signing)
            assertEquals(listOf(passkeyId), read.controllers.map { it.id }, "the one current passkey controller")
            assertTrue(read.files.isNotEmpty() && read.files.keys.all { it.startsWith("authority/") })
            assertEquals(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }.keys, read.files.keys)
            // With the key ID (an invite names it): exactly two gets.
            before = passkey.assertCount
            recovery.readHistoryWithPasskey(passkey.authenticator(), passkeyId)
            assertEquals(2, passkey.assertCount - before)
            assertTrue(fresh.medium.snapshot().keys.none { it.startsWith("authority/") }, "a read stores nothing")

            // Refused: a passkey that is no controller of this account, by the home, with the answer a key no grant names gets.
            refusedByHome("refused:revoked") { recovery.readHistoryWithPasskey(TestPasskey().authenticator()) }
            // An assertion for another relying party than the one asked for: no point is recovered from it.
            rejected("badSignature") { recovery.readHistoryWithPasskey(TestPasskey(rp = "other.example").authenticator(claimedRp = passkey.rp)) }
            // An origin the descriptor does not allow for authority signatures (a subdomain of the rp): the home refuses.
            refusedByHome("refused:origin") { recovery.readHistoryWithPasskey(passkey.authenticator(origin = "https://keys.${passkey.rp}"), passkeyId) }
            // The invite's key ID of another passkey.
            rejected("badSignature") { recovery.readHistoryWithPasskey(passkey.authenticator(), "00".repeat(16)) }

            // Recover: the history stored, this device's member approved by the passkey, the session opened.
            var restoredOwner: OwnerPasskey? = null
            val getsBeforeRecovery = passkey.assertCount
            val session = ColophonJoin.recoverWithPasskey(fresh.configuration, account, "$base/", passkey.authenticator(),
                passkeyId, accept = { history ->
                    assertTrue(fresh.medium.snapshot().isEmpty())
                    history.accountId == account
                }) { ownerPasskey ->
                assertEquals(getsBeforeRecovery + 2, passkey.assertCount, "one identification and one page")
                restoredOwner = ownerPasskey
                Device(member = fresh.member, medium = fresh.medium, ownerKey = passkey,
                    homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false).also { devices.add(it) }.session
            }
            session.stopSync()
            assertContentEquals(passkey.publicKeys().signing, restoredOwner?.view?.signing)
            repeat(20) { if (session.phase != SessionPhase.Ready) { session.syncNow(); session.refresh(); delay(100) } }
            assertEquals(SessionPhase.Ready, session.phase)
            assertEquals(KeyCustody.keyId(fresh.member), session.memberId)
            assertEquals(1, admitted(session), "the recovered device reads what was written before")
            note(session, "after")
            assertTrue(session.syncNow())

            // The owner's device learns the new member and its write through the home.
            var seen = false
            repeat(40) { if (!seen) { owner.session.syncNow(); owner.session.refresh(); seen = admitted(owner.session) == 2; if (!seen) delay(150) } }
            assertTrue(seen, "the owner reads the recovered device's write: ${owner.describe()}")
            // The member is now admitted: its own key reads the history as any member does.
            val admittedHistory = ColophonJoin.recovery(fresh.configuration, account, "$base/").fetchHistory()
            assertTrue(admittedHistory is JoinHistory.Admitted, "the recovered member is admitted")
        } finally {
            devices.forEach { it.close() }
            relay.stop()
        }
    }

    @Test(timeout = 600_000)
    fun approveOwnJoinWithAPasskey() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val devices = ArrayList<Device>()
        try {
            val passkey = TestPasskey()
            val owner = owner(relay, passkey, listOf(ControllerRole.APPROVE, ControllerRole.CONTROL)).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner)
            val account = owner.session.libraryId!!
            val files = owner.medium.snapshot().filterKeys { it.startsWith("authority/") }.toSortedMap()
            val seq = files.size.toLong()
            val head = com.luff.colophon.accountVerifyHistory(com.luff.colophon.AuthorityObjects(files.values.map { com.luff.colophon.ByteString(it) }, listOf(), listOf(), listOf()), System.currentTimeMillis()).branch.last()

            // A short invite's join: the joiner waits, then approves itself with the owner's passkey (named by key ID).
            val memberKeys = CountingKeys()
            val joiner = Device(homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false,
                keys = memberKeys, ownerKey = passkey).also { devices.add(it) }
            val join = ColophonJoin(joiner.configuration, account, "$base/", seq, head)
            val auth = passkey.authenticator()
            val unlocks = passkey.prfRequests
            val signatures = passkey.ownerSignatures
            val failures = listOf(null, IllegalStateException("review failed"), CancellationException("review cancelled"))
            for (failure in failures) {
                val error = assertFailsWith<Exception> {
                    ColophonJoin.recoverWithPasskey(joiner.configuration, account, "$base/", auth, accept = { history ->
                        assertEquals(account, history.accountId)
                        assertTrue(joiner.medium.snapshot().isEmpty())
                        assertEquals(0, memberKeys.signs.get())
                        if (failure != null) throw failure
                        false
                    }) { fail("opened after refusal") }
                }
                if (failure == null) assertIs<JoinError.NotAccepted>(error) else assertSame(failure, error)
                assertTrue(joiner.medium.snapshot().isEmpty())
                assertEquals(0, memberKeys.signs.get())
                assertEquals(unlocks, passkey.prfRequests)
                assertEquals(signatures, passkey.ownerSignatures)
            }
            val request = join.request()
            val memberId = join.memberId()
            assertEquals(JoinHistory.NotAdmitted, join.fetchHistory())
            val id = KeyCustody.keyId(passkey)
            val (body, challenge) = PasskeyIdentification.localChallenge()
            val assertion = auth.get(challenge, null)
            val otherAccount = "f".repeat(64).toByteArray()
            val selected = PasskeyPresence.Credential(PasskeyIdentification(body, assertion, userHandle = otherAccount))
            val before = passkey.assertCount
            assertFailsWith<JoinError.IdentificationNotCompleted> {
                join.readHistoryWithPasskey(auth, identification = PasskeyPresence.NotCompleted(PasskeyPresence.Reason.NO_RESPONSE))
            }
            val read = join.readHistoryWithPasskey(auth, id, selected)
            assertEquals(before + 1, passkey.assertCount)
            assertEquals(account, read.accountId)
            assertEquals(id, read.signerController.id)
            assertEquals("single", read.policy.memberRule)
            assertEquals(1uL, read.policy.threshold)
            assertEquals(listOf(relay.id), read.homes.map { it.id })
            assertEquals(owner.configuration.libraryNamespaces, read.namespaces)
            val other = TestPasskey(credential = byteArrayOf(9))
            val wrongPoint = PasskeyIdentification(passkey.credential, other.publicKeys().signing)
            rejected("badSignature") {
                join.readHistoryWithPasskey(auth, identification = PasskeyPresence.Credential(wrongPoint))
            }
            val wrongId = PasskeyIdentification(other.credential, passkey.publicKeys().signing)
            val relabeled = passkey.authenticator(reportedCredential = other.credential)
            rejected("badSignature") {
                join.readHistoryWithPasskey(relabeled, identification = PasskeyPresence.Credential(wrongId))
            }
            val forged = PasskeyGet(assertion.credential, byteArrayOf(0), assertion.authenticatorData, assertion.clientData)
            for (evidence in listOf(PasskeyIdentification(body, forged), PasskeyIdentification(body + byteArrayOf(0), assertion))) {
                rejected("badSignature") {
                    join.readHistoryWithPasskey(auth, identification = PasskeyPresence.Credential(evidence))
                }
            }
            val hinted = PasskeyIdentification(body, assertion, userHandle = KeyCustody.keyId(other).toByteArray())
            val verifiedWithoutOwnerId = join.readHistoryWithPasskey(auth, identification = PasskeyPresence.Credential(hinted))
            assertEquals(account, verifiedWithoutOwnerId.accountId)
            assertEquals(id, verifiedWithoutOwnerId.signerController.id)
            val memberSigns = memberKeys.signs.get()
            for (failure in failures) {
                val gets = passkey.assertCount
                var reviewed = false
                val error = assertFailsWith<Exception> {
                    join.approveOwnJoinWithPasskey(auth, id, selected, accept = { verified ->
                        reviewed = true
                        assertEquals(read.policy, verified.policy)
                        assertEquals(read.homes, verified.homes)
                        assertEquals(read.namespaces, verified.namespaces)
                        assertEquals(account, verified.accountId)
                        assertEquals(read.signerController.roles, verified.signerController.roles)
                        assertEquals(id, verified.signerController.id)
                        if (failure != null) throw failure
                        false
                    }) { fail("opened after refusal") }
                }
                if (failure == null) assertIs<JoinError.NotAccepted>(error) else assertSame(failure, error)
                assertTrue(reviewed)
                assertEquals(unlocks, passkey.prfRequests)
                assertEquals(signatures, passkey.ownerSignatures)
                assertEquals(memberSigns, memberKeys.signs.get())
                assertContentEquals(request, join.existingRequest(memberId))
                assertEquals(gets + 1, passkey.assertCount)
                assertTrue(joiner.medium.snapshot().keys.none { it.startsWith("authority/") })
            }
            // The wrong session: one whose owner is not the passkey that read the history.
            rejected("refused:conflict") {
                join.approveOwnJoinWithPasskey(passkey.authenticator(), id, accept = { it.accountId == account }) { _ ->
                    Device(keys = memberKeys, medium = joiner.medium, homes = listOf(HomeConfiguration("$base/", transport = relay.transport())),
                        createWithoutHome = false).also { devices.add(it) }.session
                }
            }
            // Deliver another device's signed entry during restore, after the opened store passed its file check.
            val writer = Device(medium = owner.medium.copy(), member = owner.member, owner = owner.owner).also { devices.add(it) }
            val recovering = Device(homes = listOf(HomeConfiguration("$base/", transport = relay.transport())),
                createWithoutHome = false).also { devices.add(it) }
            val receiving = recovering.medium
            val recovery = ColophonJoin.recovery(recovering.configuration, account, base)
            val requestPath = OwnRequest.path(recovery.memberId())
            assertFailsWith<JoinError.HistoryChanged> {
                ColophonJoin.recoverWithPasskey(recovering.configuration, account, base, auth, id, accept = { it.accountId == account }) {
                    writer.session.addController(SoftwareKeys(), "Another controller")
                    val added = writer.medium.snapshot().filterKeys { it.startsWith("authority/") && it !in read.files }.entries.single()
                    val pending = AtomicBoolean(true)
                    val storage = object : RecordMedium by receiving {
                        override fun read(path: String): ByteArray {
                            if (path == requestPath && pending.getAndSet(false)) receiving.put(added.key, added.value)
                            return receiving.read(path)
                        }
                    }
                    Device(medium = receiving, storage = storage, member = recovering.member, ownerKey = passkey).also { devices.add(it) }.session
                }
            }
            assertEquals(unlocks, passkey.prfRequests)
            assertEquals(signatures, passkey.ownerSignatures)
            val authority = writer.medium.snapshot().filterKeys { it.startsWith("authority/") }
            assertEquals(authority.keys, receiving.snapshot().keys.filter { it.startsWith("authority/") }.toSet())
            for ((path, bytes) in authority) assertContentEquals(bytes, receiving.read(path))
            assertEquals(JoinHistory.NotAdmitted, recovery.fetchHistory())

            val known = PasskeyPresence.Credential(PasskeyIdentification(passkey.credential, passkey.publicKeys().signing))
            val session = join.approveOwnJoinWithPasskey(auth, id, known, accept = { it.accountId == account }) { _ ->
                Device(keys = memberKeys, medium = joiner.medium, ownerKey = passkey,
                    homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false).also { devices.add(it) }.session
            }
            session.stopSync()
            repeat(20) { if (session.phase != SessionPhase.Ready) { session.syncNow(); session.refresh(); delay(100) } }
            assertEquals(SessionPhase.Ready, session.phase)
            assertTrue(passkey.prfRequests > unlocks && passkey.ownerSignatures > signatures)
            assertTrue(join.fetchHistory() is JoinHistory.Admitted, "the home holds the grant")
        } finally {
            devices.forEach { it.close() }
            relay.stop()
        }
    }

    @Test(timeout = 600_000)
    fun aRecoverOnlyPasskeyReadsButDoesNotApprove() = runBlocking<Unit> {
        val relay = RelayHome(base)
        val devices = ArrayList<Device>()
        try {
            val passkey = TestPasskey()
            val owner = owner(relay, passkey, listOf(ControllerRole.RECOVER)).also { devices.add(it) }
            owner.session.create(); owner.session.stopSync()
            settle(owner)
            val account = owner.session.libraryId!!
            val fresh = Device(homes = listOf(HomeConfiguration("$base/", transport = relay.transport())), createWithoutHome = false).also { devices.add(it) }
            val recovery = ColophonJoin.recovery(fresh.configuration, account, "$base/")
            // §13.4: a recover controller reads the history.
            val read = recovery.readHistoryWithPasskey(passkey.authenticator(), KeyCustody.keyId(passkey))
            assertEquals(listOf(ControllerRole.RECOVER), read.signerController.roles)
            recovery.request()
            // It cannot grant at once: refused before anything is stored or signed.
            val gets = passkey.assertCount
            rejected("refused:outOfScope") {
                recovery.approveOwnJoinWithPasskey(passkey.authenticator(), KeyCustody.keyId(passkey),
                    accept = { fail("reviewed an ineligible signer") }) { fail("no session is opened") }
            }
            assertEquals(2, passkey.assertCount - gets, "only the read's gets")
            assertTrue(fresh.medium.snapshot().keys.none { it.startsWith("authority/") }, "nothing stored")
        } finally {
            devices.forEach { it.close() }
            relay.stop()
        }
    }
}

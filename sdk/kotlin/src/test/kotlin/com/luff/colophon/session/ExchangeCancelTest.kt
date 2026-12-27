package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountRequest
import com.luff.colophon.ExchangeStep
import com.luff.colophon.ExchangeStepKind
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.RequestSpec
import com.luff.colophon.Signature
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountKeyId
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A pass cancelled while a request is in flight (the app stops syncing, a scope ends) must not leave the engine with
 * an outstanding request: the next pass starts again from the head. Before the fix the cancelled caller skipped
 * `exchange_abort`, every later pass got `Waiting`, and the session reported a clean sync that moved nothing.
 */
class ExchangeCancelTest {
    @Test(timeout = 60_000) fun aCancelledPassIsAbandonedAndTheNextOneStartsClean() = runBlocking<Unit> {
        val endpoint = "https://fake-home.test/v1/accounts/k/"
        val homeKeys = SoftwareKeys()
        val seen = Collections.synchronizedList(ArrayList<String>())
        val firstRequest = CompletableDeferred<Unit>()
        var asked = false
        val transport = HomeTransport { request ->
            if (!asked) return@HomeTransport emptyNewHome()
            seen.add("${request.method} ${request.url}")
            if (seen.size == 1) { firstRequest.complete(Unit); awaitCancellation() }
            HttpAnswer(503u, listOf(), ByteArray(0))
        }
        val home = HomeConfiguration(endpoint, request = { account ->
            asked = true
            val p = homeKeys.publicKeys()
            val spec = RequestSpec(account, p.signing, p.agreement, "Fake home", AccountMemberKind.SERVER, "{\"serves\":[\"home\"]}",
                accountFormatDate(System.currentTimeMillis() - 5_000), null, null, listOf(endpoint))
            AccountRequest.prepare(spec).use { r -> r.finish(Signature(homeKeys.sign(r.step().body), null, null)).raw }
        }, transport = transport)
        val d = Device(homes = listOf(home), createWithoutHome = false)
        try {
            d.session.create()
            assertEquals(SessionPhase.Ready, d.session.phase, d.describe())
            assertEquals(1, d.session.homes.size)
            // The background loop's first pass is now waiting on the home; stopping the loop cancels it mid-request.
            withTimeout(20_000) { firstRequest.await() }
            d.session.stopSync()
            val ok = d.session.syncNow()
            assertFalse(ok && seen.size == 1, "the next pass sent nothing: the engine still held the cancelled request")
            assertTrue(seen.size >= 2, "the next pass reached the home: $seen")
            assertTrue(seen[1] == "${HttpMethod.GET} ${endpoint}head", "the next pass starts again from the head: $seen")
        } finally {
            d.close()
        }
    }

    /**
     * An engine that answers `Waiting` again after the one recovery: the pass cannot finish. Before the fix the loop ended
     * on the second `Waiting` with no fault, `syncNow()` returned true and an app called it a complete sync.
     */
    @Test(timeout = 60_000) fun aPassThatStillWaitsAfterItsRecoveryFails() = runBlocking<Unit> {
        val endpoint = "https://waiting-home.test/v1/accounts/w/"
        val homeKeys = SoftwareKeys()
        val home = HomeConfiguration(endpoint, request = { account ->
            val p = homeKeys.publicKeys()
            val spec = RequestSpec(account, p.signing, p.agreement, "Fake home", AccountMemberKind.SERVER, "{\"serves\":[\"home\"]}",
                accountFormatDate(System.currentTimeMillis() - 5_000), null, null, listOf(endpoint))
            AccountRequest.prepare(spec).use { r -> r.finish(Signature(homeKeys.sign(r.step().body), null, null)).raw }
        }, transport = HomeTransport { emptyNewHome().copy(status = 503u) })
        val d = Device(homes = listOf(home), createWithoutHome = false)
        try {
            d.session.create()
            d.session.stopSync()
            // The pass that `create` began may still be refreshing.
            withTimeout(20_000) { d.session.state.first { it.phase == SessionPhase.Ready } }
            d.session.worker.nextStepOverride = { ExchangeStep(ExchangeStepKind.WAITING, null, null) }
            val ok = d.session.syncNow()
            assertFalse(ok, "a pass that still waits is a failed sync")
            assertTrue(d.session.homeIssues.any { it.problem == HomeProblem.StillWaiting }, "named: ${d.session.homeIssues}")
            assertTrue(d.session.state.value.syncState is HomeSyncState.Error, "sync state ${d.session.state.value.syncState}")
        } finally {
            d.session.worker.nextStepOverride = null
            d.close()
        }
    }

    /** Nothing is sent to a home whose history the engine can't take. The pass was called a complete sync before. Only an entry of a later version asks for an update. */
    @Test(timeout = 60_000) fun aSyncThatStopsAtHistoryItCannotTakeIsNoSync() = runBlocking<Unit> {
        val relay = RelayHome("https://later.test/v1/accounts/kotlin-${UUID.randomUUID().toString().take(8)}")
        var page: String? = null
        val real = relay.transport()
        val home = HomeConfiguration("${relay.base}/", request = { account -> relay.start(account); relay.memberRequest(account) }, transport = HomeTransport { request ->
            val served = page
            when {
                served != null && request.url.endsWith("/head") -> HttpAnswer(404u, listOf(), ByteArray(0))
                served != null && request.url.contains("/authority?") -> HttpAnswer(200u, listOf(), served.toByteArray())
                else -> real.send(request)
            }
        })
        val d = Device(homes = listOf(home), createWithoutHome = false)
        suspend fun synced(): Boolean = d.session.syncNow() && d.session.homeIssues.isEmpty() && d.session.homeFaults.isEmpty()
        suspend fun settle() { repeat(40) { if (synced()) return; delay(100) }; error(d.describe()) }
        try {
            d.session.create()
            d.session.stopSync()
            settle()
            assertEquals(SessionPhase.Ready, d.session.phase, d.describe())
            val last = assertNotNull(d.session.state.value.lastSyncedMs)
            delay(5)
            for ((served, error) in listOf(
                """{"entries":[],"receipts":[],"more":true}""" to "A home exchange could not finish.",
                """{"entries":[${laterEntry(d)}],"receipts":[],"more":false}""" to HomeWords.CANNOT_READ)) {
                page = served
                assertFalse(d.session.syncNow(), "nothing was sent, so this is no sync")
                assertTrue(d.session.homeFaults.any { it.stopsAtHistory }, d.describe())
                assertEquals(HomeSyncState.Error(error), d.session.state.value.syncState)
                assertEquals(last, d.session.state.value.lastSyncedMs, "the last sync stays when it was")
            }
            page = null
            settle()
            assertTrue(assertNotNull(d.session.state.value.lastSyncedMs) > last)
        } finally { d.close(); relay.stop() }
    }

    /** The entry after the device's own last one, as the owner's key signs it on a later version. */
    private suspend fun laterEntry(device: Device): String {
        val path = device.medium.listing().map { it.path }.filter { it.startsWith("authority/") }.max()
        val envelope = assertNotNull(Json.obj(device.medium.read(path).toString(Charsets.UTF_8)))
        val bytes = Base64.getDecoder().decode(assertNotNull(envelope.string("body")))
        val last = assertNotNull(Json.obj(bytes.toString(Charsets.UTF_8)))
        val seq = path.removePrefix("authority/").take(8).toInt()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val owner = accountKeyId(device.owner.publicKeys().signing)
        val account = last.string("account")?.let { "\"account\":\"$it\"," }.orEmpty()
        val body = ("{$account\"by\":\"$owner\",\"issued\":\"${accountFormatDate(System.currentTimeMillis())}\",\"kind\":\"law\",\"operation\":\"later\"," +
            "\"previous\":\"$digest\",\"protocol\":\"${last.string("protocol")}\",\"seq\":${seq + 1}}").toByteArray()
        val b64 = Base64.getEncoder()
        return "{\"body\":\"${b64.encodeToString(body)}\",\"signature\":\"${b64.encodeToString(device.owner.sign(body))}\"}"
    }
}

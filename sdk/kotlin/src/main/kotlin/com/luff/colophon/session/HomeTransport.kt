package com.luff.colophon.session

import com.luff.colophon.ExchangeFault
import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import com.luff.colophon.accountReadsOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

/**
 * Performs the HTTP requests the engine returns for a home (`ExchangeStep.request`). The engine owns every decision:
 * this only moves bytes. Implement it to test with an in-process home.
 */
fun interface HomeTransport {
    suspend fun send(request: HttpRequest): HttpAnswer
    /** A `DELETE`, which the engine never asks for: only turning pushes off does. A transport without it leaves the address at the home. */
    suspend fun delete(url: String, headers: List<Header>): HttpAnswer = throw HomeTransportException.InvalidRequest("this transport sends no DELETE")
}

sealed class HomeTransportException(message: String) : IOException(message) {
    class Offline(val reason: String) : HomeTransportException(reason)
    class InvalidRequest(val reason: String) : HomeTransportException(reason)
    /** The response passed the bound for its kind of request ([HomeLimits.responseBytes]); it was refused unread. */
    class ResponseTooLarge(val limit: Int) : HomeTransportException("response over $limit bytes")
    /** The endpoint is not `https` (plain `http` only to a loopback address with the testing option). */
    class InsecureEndpoint(val url: String) : HomeTransportException("not https: $url")
}

/** The bounds a session holds a home to, so that a hostile or broken home cannot take memory or hold a pass. */
object HomeLimits {
    /** The most bytes of one response: the signed head 64 KiB, a blob chunk 1 MiB, a record 41 MiB, anything else 32 MiB. */
    fun responseBytes(url: String): Int {
        val path = try { URI(url).path ?: url } catch (_: Exception) { url }
        return when {
            path.endsWith("/head") || path.contains("/records/heads/") -> 64 * 1024
            path.contains("/records/blobs/") -> 1024 * 1024
            path.contains("/records/") -> 41 * 1024 * 1024
            else -> 32 * 1024 * 1024
        }
    }
    /** Steps (requests and calls) in one pass with one home, and passes in one exchange. */
    const val STEPS_PER_PASS = 20_000
    const val PASSES = 4
    /** Rounds with every home before a change that ends someone's writing: it needs one in which nothing moved. */
    const val FINAL_PASSES = 16
    /** The longest one exchange with one home may take. */
    const val EXCHANGE_TIME_MS = 180_000L
    /**
     * The longest a busy home that asked for [asked] seconds is left alone. The engine names the time within it: the seconds
     * asked for (5 without any, an hour at most), and up to a quarter more, a minute at most.
     */
    fun longestWaitMs(asked: Int?): Long {
        val seconds = minOf(asked ?: BUSY_DEFAULT_SECONDS, RETRY_AFTER_CAP_SECONDS)
        return seconds * 1000L + minOf(seconds * 250L, 60_000L)
    }
    /** The longest any `Retry-After` is honoured, whichever answer carries it. The engine keeps to the same. */
    const val RETRY_AFTER_CAP_SECONDS = 3_600
    /** How long a busy home is left alone that names no whole seconds. */
    const val BUSY_DEFAULT_SECONDS = 5
    /** The longest a change of the library waits for the homes to take it before it is kept here and sent later. */
    const val OFFER_TIME_MS = 15_000L
    /** How long what this device does by itself is not done again after the homes refused it, if the library stays as it is. */
    const val HOLD_OFF_MS = 86_400_000L
    /** How long a refusal because another device's change came first is given to settle before the person is told. */
    const val FORK_SETTLES_MS = 3_600_000L

    /**
     * `https`, or `http` to a loopback address when `allowingLoopbackHttp` (tests): `localhost`, a literal IPv4 address
     * in `127.0.0.0/8` (four decimal octets) or the literal `::1`. Parsed, never matched by prefix: a name such as
     * `127.attacker.example` is a remote host.
     */
    fun isAllowed(endpoint: String, allowingLoopbackHttp: Boolean): Boolean {
        val uri = try { URI(endpoint) } catch (_: Exception) { return false }
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
        if (scheme == "https") return true
        if (scheme != "http" || !allowingLoopbackHttp) return false
        return isLoopbackLiteral(host)
    }
    internal fun isLoopbackLiteral(host: String): Boolean {
        if (host == "localhost") return true
        val h = host.removePrefix("[").removeSuffix("]")
        if (h == "::1" || h == "0:0:0:0:0:0:0:1") return true
        val parts = h.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { p ->
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' } || (p.length > 1 && p[0] == '0')) return false
            p.toInt()
        }
        return octets.all { it in 0..255 } && octets[0] == 127
    }
}

/**
 * `HttpURLConnection` (no cookies, no cache, no redirects: a redirect is a fault the engine reports), available on
 * the JVM and on Android. Only `https` is sent unless `allowingLoopbackHttp` permits plain `http` to a loopback
 * address. A response is read in pieces and refused as soon as it passes [HomeLimits.responseBytes]. Blocking I/O runs
 * on `Dispatchers.IO` and is interrupted when the caller is cancelled.
 */
class HttpHomeTransport(
    private val allowingLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = 30_000,
    private val readTimeoutMs: Int = 60_000,
) : HomeTransport {
    override suspend fun send(request: HttpRequest): HttpAnswer =
        exchange(request, when (request.method) { HttpMethod.GET -> "GET"; HttpMethod.POST -> "POST"; HttpMethod.PUT -> "PUT" })
    override suspend fun delete(url: String, headers: List<Header>): HttpAnswer =
        exchange(HttpRequest(0uL, "", HttpMethod.GET, url, headers, ByteArray(0)), "DELETE")

    /** [method] in place of the request's own, which has no DELETE. */
    private suspend fun exchange(request: HttpRequest, method: String): HttpAnswer = runInterruptible(Dispatchers.IO) {
        if (!HomeLimits.isAllowed(request.url, allowingLoopbackHttp)) throw HomeTransportException.InsecureEndpoint(request.url)
        val url = try { URL(request.url) } catch (_: Exception) { throw HomeTransportException.InvalidRequest("not a URL") }
        val limit = HomeLimits.responseBytes(request.url)
        val connection = try { url.openConnection() as HttpURLConnection } catch (e: IOException) { throw HomeTransportException.Offline(e.message ?: "offline") }
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = connectTimeoutMs
            connection.readTimeout = readTimeoutMs
            connection.requestMethod = method
            for (h in request.headers) connection.setRequestProperty(h.name, h.value)
            if (request.method != HttpMethod.GET) {
                connection.doOutput = true
                connection.setFixedLengthStreamingMode(request.body.size)
                connection.outputStream.use { it.write(request.body) }
            }
            val status = connection.responseCode
            if (connection.contentLengthLong > limit) throw HomeTransportException.ResponseTooLarge(limit)
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            val body = ByteArrayOutputStream()
            stream?.use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (body.size() + n > limit) throw HomeTransportException.ResponseTooLarge(limit)
                    body.write(buffer, 0, n)
                }
            }
            val headers = connection.headerFields.flatMap { (name, values) -> if (name == null) listOf() else values.map { Header(name, it) } }
            HttpAnswer(status.toUInt(), headers, body.toByteArray())
        } catch (e: HomeTransportException) {
            throw e
        } catch (e: IOException) {
            throw HomeTransportException.Offline(e.message ?: e.javaClass.simpleName)
        } finally {
            connection.disconnect()
        }
    }
}

/** Asks a home how much of a library's history it reads, before a library is made there or it is added to one. */
internal object HomeReads {
    /** Stands in for a library that has no ID yet: a home says what it reads under any library's address. */
    val NO_LIBRARY = "0".repeat(64)
    /** A home silent for this long counts as one that doesn't answer. */
    private const val WAIT_MS = 10_000L

    /**
     * Throws [SessionError.HomeNeedsUpdate] when [home] answers that it reads less than [need], or doesn't say. One that
     * doesn't answer passes, or only what is in front of it does (429, 5xx): what follows meets the same. [library]: the library's address there.
     */
    suspend fun check(home: HomeConfiguration, need: UInt, library: String = home.endpoint) {
        if (need == 0u) return
        val answer = try {
            withTimeoutOrNull(WAIT_MS) {
                home.transport.send(HttpRequest(0uL, "", HttpMethod.GET, library.trimEnd('/') + "/head", listOf(), ByteArray(0)))
            } ?: return
        } catch (_: HomeTransportException.Offline) { return }
        val says = answer.headers.firstOrNull { it.name.equals("colophon-reads", ignoreCase = true) }?.let { accountReadsOf(it.value) } ?: 0u
        // Something in front of the home answered, not the home.
        if (says == 0u && (answer.status == 429.toUInt() || answer.status >= 500u)) return
        if (says < need) throw SessionError.HomeNeedsUpdate(home.label.ifEmpty { try { URI(library).host } catch (_: Exception) { null } ?: library })
    }
}

/** Something this host refused about a home on its own account (beside the engine's `ExchangeFault`s). */
sealed class HomeProblem {
    /** The configured endpoint is not `https`; the home is not contacted. */
    data class InsecureEndpoint(val url: String) : HomeProblem()
    /** A response passed its bound and was refused unread. */
    data class ResponseTooLarge(val limit: Int) : HomeProblem()
    /** A pass with this home took more than [HomeLimits.STEPS_PER_PASS] steps; it was stopped. */
    data class TooManySteps(val steps: Int) : HomeProblem()
    /** An exchange with this home took longer than [HomeLimits.EXCHANGE_TIME_MS]; it was stopped. */
    data class TooSlow(val seconds: Int) : HomeProblem()
    /** A request needed a call this host cannot bind to its exact request. No call was sent. */
    data class CallNotBound(val why: String) : HomeProblem()
    /** This device's own check of the call refused it, by the home's rule over what the device holds. No call was sent. */
    data class CallRefused(val code: String) : HomeProblem()
    /** The engine still had a request outstanding after the pass was abandoned and run again once: the pass could not finish, and the exchange failed. */
    object StillWaiting : HomeProblem() { override fun toString() = "StillWaiting" }
    /**
     * A home refused a request of this device with a `refused:<reason>` result (spec §14, §19). [code] is the result as
     * the home gave it, validated against the result grammar and bounded ([HomeRefusal]); a name this session does not
     * know, the reserved `refused:overQuota`, `refused:noEntitlement`, `refused:closed`, `refused:notProvisioned` and
     * `refused:subscriptionLapsed`
     * included, is shown as received. It refuses only that request: an unverified remote claim, never a verified state of
     * the account (`refused:closed` is not evidence that anything was deleted; `refused:revoked` is not proof of
     * revocation). The engine distinguishes denial of a signed call from a refused upload or batch. [retryAfterSeconds] is the
     * home's `Retry-After`, honoured: the home is not contacted again before then.
     */
    data class RemoteCallRefused(val code: String, val retryAfterSeconds: Int? = null) : HomeProblem()
    /** The home needs an upgrade to take this authority entry. The rest of sync continues. */
    data class AuthorityDeferred(val warning: String) : HomeProblem()
    /** A connection failed while contacting this home, possibly for its public head during another home's pass. */
    object Offline : HomeProblem() { override fun toString() = "Offline" }
    /** The home reported unavailability or sent a retry delay without a named refusal. */
    data class HomeUnavailable(val retryAfterSeconds: Int?) : HomeProblem()
    /**
     * This device asked to join and holds no grant for itself, and a home (or its own check) answered `refused:revoked`:
     * in 0.5 that is the result for a member no grant names (`refused:notGranted` is reserved), so the device is waiting
     * for approval, not revoked. A device that holds its own verified revocation is [SessionPhase.Denied].
     */
    object WaitingForApproval : HomeProblem() { override fun toString() = "WaitingForApproval" }
}

/**
 * The one thing a session reads from a home's error answer: its `result`, only when it is a result the spec's §1 grammar
 * allows (`ok`, `malformed`, `badSignature`, `newerFormat`, `unavailable`, or `refused:<reason>` with a reason of a
 * lower-case letter then letters and digits, at most 48 characters), from a JSON body of at most 64 KiB. Every other byte
 * of the body is dropped, never echoed. With it, `Retry-After` in whole seconds (from 1 to an hour).
 */
data class HomeRefusal(val status: Int, val code: String?, val retryAfterSeconds: Int?) {
    /** `503` with `{"result":"unavailable"}`: the home is not available. */
    val isHomeUnavailable: Boolean get() = status == 503 && code == "unavailable"

    companion object {
        val NAMED = setOf("ok", "malformed", "badSignature", "newerFormat", "unavailable")
        /** Null for a success, or an answer that carries neither a valid result nor a `Retry-After`. */
        fun of(status: Int, headers: List<Header>, body: ByteArray): HomeRefusal? {
            if (status < 400) return null
            val code = result(body)
            val retry = headers.firstOrNull { it.name.equals("retry-after", ignoreCase = true) }?.let { seconds(it.value, status) }
            if (code == null && retry == null) return null
            return HomeRefusal(status, code, retry)
        }
        fun isValid(text: String): Boolean {
            if (text in NAMED) return true
            if (!text.startsWith("refused:") || text.length > 8 + 48) return false
            val reason = text.substring(8)
            if (reason.isEmpty() || reason[0] !in 'a'..'z') return false
            return reason.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' }
        }
        internal fun result(body: ByteArray): String? {
            if (body.size > 64 * 1024) return null
            val text = Json.obj(body.toString(Charsets.UTF_8))?.string("result") ?: return null
            return if (isValid(text)) text else null
        }
        /** One that isn't whole seconds (a date) counts on a busy answer (429 or 503) as five, and on any other as none. */
        internal fun seconds(text: String, status: Int): Int? {
            val t = text.trim()
            if (t.isEmpty() || !t.all { it in '0'..'9' }) return HomeLimits.BUSY_DEFAULT_SECONDS.takeIf { status == 429 || status == 503 }
            return (t.toIntOrNull() ?: HomeLimits.RETRY_AFTER_CAP_SECONDS).coerceIn(1, HomeLimits.RETRY_AFTER_CAP_SECONDS)
        }
    }
}

/** Words a host may show for a home's state. */
object HomeWords {
    /** A connection failed or the home asked the session to retry later. */
    const val UNAVAILABLE = "The home is not available right now. This app will try again."
    /** The home has a change to the library that this version can't read, so nothing is sent. */
    const val CANNOT_READ = "This app can’t read the library’s latest changes, so it sends nothing. Update the app."
}

internal class HomeProblemException(val problem: HomeProblem) : Exception(problem.toString())

data class HomeIssue(val home: String, val problem: HomeProblem)

/** A fault a home raised that the engine did not follow, for the person (or the log) to see. */
data class HomeFault(val home: String, val fault: ExchangeFault) {
    /** The home's history has more, and the engine could take none of it. It sends that home nothing until it can. */
    internal val stopsAtHistory: Boolean get() = fault.kind == ExchangeFaultKind.NO_PROGRESS && fault.feed == "authority"
    /** It stops there because this version can't read an entry that the library's own keys signed: an update may. */
    internal val cannotReadHistory: Boolean get() = stopsAtHistory && fault.code == "newerFormat"
    /** What the fault says of the sync it came up in. Every kind is named, so a new one has to be placed before it builds. */
    internal val bearing: SyncBearing get() = when (fault.kind) {
        // These two codes are about one record, which is left out while the rest goes on. Any other is about the home's
        // signed head, and nothing after that was exchanged.
        ExchangeFaultKind.BAD_OBJECT -> if (fault.code == "notARecord" || fault.code == "notALiveValue") SyncBearing.NONE else SyncBearing.FAILS
        ExchangeFaultKind.ROLLBACK, ExchangeFaultKind.FORK, ExchangeFaultKind.FOREIGN_ACCOUNT, ExchangeFaultKind.NO_PROGRESS,
        ExchangeFaultKind.MISMATCH, ExchangeFaultKind.REDIRECT, ExchangeFaultKind.MALFORMED -> SyncBearing.FAILS
        // Lists again at once, and that is all it takes. Twice in one pass gets nowhere (`ExchangeResult.failed`).
        ExchangeFaultKind.CURSOR_RESET -> SyncBearing.NONE
        // The rest is for the next pass; or the home holds something else there, and this device's is not in it.
        ExchangeFaultKind.MORE, ExchangeFaultKind.HEAD_AHEAD, ExchangeFaultKind.CONFLICT, ExchangeFaultKind.RACE -> SyncBearing.LEAVES_OPEN
        ExchangeFaultKind.UNAUTHORIZED -> SyncBearing.UNAUTHORIZED
        ExchangeFaultKind.REFUSED -> SyncBearing.REFUSED
        ExchangeFaultKind.STATUS -> when (val status = fault.status?.toInt() ?: 0) {
            408, 429 -> SyncBearing.UNAVAILABLE
            // A home without room said no, and one that fails will answer later.
            507, in 400..499 -> SyncBearing.REFUSED
            else -> if (status >= 500) SyncBearing.UNAVAILABLE else SyncBearing.FAILS
        }
    }
}

/** What a fault or an issue says of the sync it came up in. A sync counts only when nothing says otherwise. */
internal enum class SyncBearing {
    /** Everything else was exchanged. */
    NONE,
    /** What the home has could not be read or trusted, or nothing was sent: no sync, whatever a later pass did. */
    FAILS,
    /** Something is left when it stands in the last pass with a home. */
    LEAVES_OPEN,
    /** The home said no, and asking again won't change that. */
    REFUSED,
    /** The home will answer later. */
    UNAVAILABLE,
    /** The home wants a call it accepts. */
    UNAUTHORIZED,
}

internal val HomeProblem.bearing: SyncBearing get() = when (this) {
    is HomeProblem.InsecureEndpoint, is HomeProblem.ResponseTooLarge, is HomeProblem.TooManySteps, is HomeProblem.CallNotBound,
    is HomeProblem.CallRefused, HomeProblem.StillWaiting -> SyncBearing.FAILS
    is HomeProblem.TooSlow, HomeProblem.Offline, is HomeProblem.HomeUnavailable -> SyncBearing.UNAVAILABLE
    is HomeProblem.RemoteCallRefused -> if (retryAfterSeconds == null) SyncBearing.REFUSED else SyncBearing.UNAVAILABLE
    // The home can't read a change to the library yet; or nobody let this device in yet, and it asks again.
    is HomeProblem.AuthorityDeferred, HomeProblem.WaitingForApproval -> SyncBearing.LEAVES_OPEN
}

sealed class HomeSyncState {
    object Disabled : HomeSyncState() { override fun toString() = "Disabled" }
    object Idle : HomeSyncState() { override fun toString() = "Idle" }
    object Syncing : HomeSyncState() { override fun toString() = "Syncing" }
    object Unauthorized : HomeSyncState() { override fun toString() = "Unauthorized" }
    data class Offline(val reason: String) : HomeSyncState()
    data class Error(val reason: String) : HomeSyncState()
}

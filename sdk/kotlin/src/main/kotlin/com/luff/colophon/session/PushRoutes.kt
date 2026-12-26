package com.luff.colophon.session

import com.luff.colophon.AccountException
import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * What this app last asked of pushes in this process: the address a push service gave it ([endpoint], made for the home's
 * [key]), or none (turned off). In memory only: the app hands it over at every start.
 */
internal class PushRequest(app: String, val endpoint: String?, val key: String?) {
    /** The label of this app's address, which a home lists without the address. A home takes at most 128 bytes. */
    val reaches = app.take(32).ifBlank { "app" }
}

/** A home the session may reach, the one that orders the library's changes first. [paused]: it asked for time. */
internal class PushHome(val id: String, val configured: HomeConfiguration, val paused: Boolean)

/**
 * The address for pushes of changes that wait, at the library's homes (docs/colophon-0.6-stream.md §6), as Swift's
 * `Library.registerForPush` has it. A home first says, to an unsigned request, which key it pushes with; only then is
 * anything signed. A home that can't be asked is asked after the next sync, and one that refuses twice is left alone.
 */
internal class PushRoutes private constructor(private val worker: SessionWorker) {
    private enum class Answer { REGISTERED, ABSENT, REFUSED }
    private class Refused(status: Int) : Exception("the home answered $status")
    private class Asked(val push: PushRequest) {
        val answers = HashMap<String, Answer>()
        /** Before a sync a home may not know this device yet, so each is asked once more. */
        val refusals = HashSet<String>()
    }
    @Volatile private var asked: Asked? = null
    @Volatile private var running: Deferred<Unit>? = null
    /** One round at a time, so turning off always comes after a registration under way. */
    private val turn = Mutex()

    /** Whether each home did it. */
    suspend fun set(push: PushRequest): Boolean {
        val mine = Asked(push)
        asked = mine
        running?.cancel()
        round()
        val homes = worker.pushHomes() ?: return false
        val wanted = if (push.endpoint == null) Answer.ABSENT else Answer.REGISTERED
        return asked === mine && homes.all { mine.answers[it.id] == wanted }
    }

    /** Asks the homes that haven't answered yet. */
    suspend fun round() = turn.withLock {
        val now = asked ?: return@withLock
        try {
            coroutineScope { async { ask(now) }.also { running = it }.await() }
        } catch (e: CancellationException) {
            // Something else was asked meanwhile, which ends this round alone.
            currentCoroutineContext().ensureActive()
        } finally { running = null }
    }

    /** What this app asked for, when a home may hold its address. */
    val registered: PushRequest? get() = asked?.push?.takeIf { it.endpoint != null }

    private suspend fun ask(now: Asked) {
        for (home in worker.pushHomes() ?: return) {
            if (home.paused || home.id in now.answers) continue
            try { now.answers[home.id] = settle(now.push, home) } catch (e: CancellationException) { throw e } catch (e: Exception) {
                val refused = e is Refused || e is AccountException.Refused || e is AccountException.Denied
                if (refused && !now.refusals.add(home.id)) now.answers[home.id] = Answer.REFUSED
            }
        }
    }

    /** Makes one home hold exactly this address for this app, or none. What an earlier start registered is deleted. */
    private suspend fun settle(push: PushRequest, home: PushHome): Answer {
        val kept = push.endpoint?.let { endpoint ->
            if (key(home) != push.key) return Answer.ABSENT
            val body = Json.write(mapOf("kind" to "push", "address" to "web:$endpoint", "reaches" to push.reaches)).toByteArray()
            fields(send(home, "POST", "/routes", body)).string("id")?.takeIf(ID::matches) ?: throw Refused(200)
        }
        val by = "member:${worker.memberId ?: throw SessionError.NotReady()}"
        // Anything but a list is a failed read, never "none".
        val routes = fields(send(home, "GET", "/routes")).list("routes") ?: throw Refused(200)
        for (row in routes) {
            @Suppress("UNCHECKED_CAST") val route = row as? Map<String, Any?> ?: continue
            val id = route.string("id")?.takeIf(ID::matches) ?: continue
            if (id != kept && route.string("kind") == "push" && route.string("by") == by && route.string("reaches") == push.reaches) send(home, "DELETE", "/routes/$id")
        }
        return if (kept == null) Answer.ABSENT else Answer.REGISTERED
    }

    /** The key [home] pushes with by the Web Push standard; null when it doesn't. */
    private suspend fun key(home: PushHome): String? = fields(send(home, "GET", "")).obj("push")?.string("web")?.takeIf(KEY::matches)

    /** The key an address is to be made with: that of the first home that has one. Throws when a home before it couldn't be asked. */
    suspend fun key(): String? {
        for (home in worker.pushHomes() ?: throw SessionError.NotReady()) key(home)?.let { return it }
        return null
    }

    private fun fields(answer: HttpAnswer): Map<String, Any?> = Json.obj(answer.body.toString(Charsets.UTF_8)) ?: mapOf()

    /** One request of this app's own. Only the base is asked unsigned. Throws for anything but a success; a DELETE of what is gone is one. */
    private suspend fun send(home: PushHome, method: String, path: String, body: ByteArray = ByteArray(0)): HttpAnswer {
        val url = home.configured.endpoint.trimEnd('/') + path
        val headers = listOfNotNull(if (method == "POST") Header("Content-Type", "application/json") else null,
            if (path.isEmpty()) null else Header("Authorization", "Colophon " + P256.base64url(worker.homeCall(home.configured, method, path, body))))
        val transport = home.configured.transport
        val answer = if (method == "DELETE") transport.delete(url, headers)
            else transport.send(HttpRequest(0uL, home.id, if (method == "POST") HttpMethod.POST else HttpMethod.GET, url, headers, body))
        val limit = HomeLimits.responseBytes(url)
        if (answer.body.size > limit) throw HomeTransportException.ResponseTooLarge(limit)
        val status = answer.status.toInt()
        if (status in 200..299 || (method == "DELETE" && status == 404)) return answer
        val wait = HomeRefusal.of(status, answer.headers, answer.body)?.retryAfterSeconds
        if (wait != null) worker.pauseHome(home.id, wait)
        // 507 is the home's cap on routes: a refusal, not a home that is unavailable.
        if (wait != null || status == 429 || (status >= 500 && status != 507)) throw HomeTransportException.Offline("the home answered $status")
        throw Refused(status)
    }

    companion object {
        /** Synthetic, so Java code can't reach the worker through it. */
        @JvmSynthetic internal fun over(worker: SessionWorker) = PushRoutes(worker)
        private val ID = Regex("[0-9a-f]{64}")
        /** An uncompressed P-256 point in unpadded base64url. */
        private val KEY = Regex("B[A-Za-z0-9_-]{86}")
    }
}

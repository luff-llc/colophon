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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.URI

/** How pushes of changes that wait stand in this app ([Library.pushState]). */
enum class PushState {
    /** The app registered no address in this process, or turned pushes off. */
    OFF,
    /** Registered, but no home could be told yet: it goes on once the library is open, or after the next sync. */
    WAITING,
    /** A home has the address and sends to its push service. */
    ON,
    /** No home of the library sends such pushes, or none took this address. */
    NO_HOME,
    /** The home pushes with another key than the address was made with: ask the push service for one with [Library.pushKey]. */
    OTHER_KEY,
    /** The home doesn't send to the address's push service. Whoever runs the home can add it. */
    NO_SERVICE,
}

/**
 * What this app last asked of pushes in this process: the address a push service gave it ([endpoint], made for the home's
 * [key]), or none (turned off). In memory only: the app hands it over at every start. Without an [app], every address
 * this app's member has at a home is meant.
 */
internal class PushRequest(app: String?, val endpoint: String?, val key: String?) {
    /** The label of this app's address, which a home lists without the address: at most 32 characters, as a home takes 128 bytes. */
    val reaches = app?.run { substring(0, offsetByCodePoints(0, minOf(32, codePointCount(0, length)))).ifBlank { "app" } }
    /** The push service's host, null for an address no home sends to: homes take only `https` at its own port. */
    private val host = endpoint?.let { try { URI(it) } catch (_: Exception) { null } }
        ?.takeIf { it.scheme.equals("https", ignoreCase = true) && it.port in setOf(-1, 443) && it.rawUserInfo == null && it.rawFragment == null }?.host?.lowercase()
    /** Whether [services], hosts or `*.` and the end of one, has this address's. */
    fun isAt(services: List<Any?>) = host != null && services.any { it is String && if (it.startsWith("*.")) host.endsWith(it.drop(1)) else host == it }
}

/** A home the session may reach, the one that orders the library's changes first. [paused]: it asked for time. */
internal class PushHome(val id: String, val configured: HomeConfiguration, val paused: Boolean)

/**
 * The address for pushes of changes that wait, at the library's homes (docs/colophon-0.6-stream.md §6), as Swift's
 * `Library.registerForPush` has it. A home first says, to an unsigned request, which key it pushes with; only then is
 * anything signed. A home that can't be asked is asked after the next sync, and one that refuses twice is left alone.
 * It gets only an address made with its key at a push service it sends to.
 *
 * A home may drop the address later: it does when a push fails for good, and when this app's access ends. So each is asked
 * again after the first sync an hour later (a return to the foreground syncs), and once access that had ended is back.
 */
internal class PushRoutes private constructor(private val worker: SessionWorker) {
    private enum class Answer { REGISTERED, ABSENT, REFUSED, OTHER_KEY, NO_SERVICE }
    private class Refused(status: Int) : Exception("the home answered $status")
    private class Asked(val push: PushRequest, var at: Long) {
        val answers = HashMap<String, Answer>()
        /** What the homes answered the time before: it stands until they answer again. */
        val earlier = HashMap<String, Answer>()
        /** Before a sync a home may not know this device yet, so each is asked once more. */
        val refusals = HashSet<String>()
        fun again(now: Long) { at = now; earlier.putAll(answers); answers.clear(); refusals.clear() }
    }
    /** This app's access ended: no home holds its address any more. The next round asks them all, once the library is open. */
    @Volatile var accessEnded = false
    /** The homes that said so at the last sync, whatever this device knows: none holds the address, or takes it. */
    @Volatile private var refusing = setOf<String>()
    @Volatile private var asked: Asked? = null
    @Volatile private var running: Deferred<Unit>? = null
    /** One round at a time, so turning off always comes after a registration under way. */
    private val turn = Mutex()
    private val _state = MutableStateFlow<PushState?>(null)
    /** Null until something is asked. */
    val state: StateFlow<PushState?> = _state.asStateFlow()

    /** Whether each home did it. */
    suspend fun set(push: PushRequest): Boolean {
        val mine = Asked(push, worker.configuration.now())
        asked = mine
        _state.value = if (push.endpoint == null) PushState.OFF else PushState.WAITING
        running?.cancel()
        round()
        val homes = worker.pushHomes() ?: return false
        val wanted = if (push.endpoint == null) Answer.ABSENT else Answer.REGISTERED
        return asked === mine && homes.all { mine.answers[it.id] == wanted }
    }

    /** After a sync, which left [state]. */
    suspend fun afterSync(state: SessionState) {
        refusing = state.homeIssues.filter { (it.problem as? HomeProblem.RemoteCallRefused)?.code in ENDED || (it.problem as? HomeProblem.CallRefused)?.code in ENDED }
            .mapTo(HashSet()) { it.home }
        round()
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
        val time = worker.configuration.now()
        if (now.push.endpoint != null && time - now.at !in 0 until AGAIN_MS) now.again(time)
        val refusing = refusing
        val all = accessEnded.also { accessEnded = false }
        for (ids in listOf(now.answers.keys, now.earlier.keys, now.refusals)) if (all) ids.clear() else ids.removeAll(refusing)
        val homes = worker.pushHomes()
        for (home in homes.orEmpty()) {
            if (home.paused || home.id in refusing || home.id in now.answers) continue
            try { now.answers[home.id] = settle(now.push, home) } catch (e: CancellationException) { throw e } catch (e: Exception) {
                val refused = e is Refused || e is AccountException.Refused || e is AccountException.Denied
                if (refused && !now.refusals.add(home.id)) now.answers[home.id] = Answer.REFUSED
            }
        }
        if (now.push.endpoint != null && asked === now) {
            if (homes != null) _state.value = standing(homes.map { now.answers[it.id] ?: now.earlier[it.id] })
            else if (now.answers.isEmpty() && now.earlier.isEmpty()) _state.value = PushState.WAITING
        }
    }
    /** [answers] in the order of the homes; null for one that hasn't answered. */
    private fun standing(answers: List<Answer?>): PushState = when {
        Answer.REGISTERED in answers -> PushState.ON
        null in answers -> PushState.WAITING
        else -> when (answers.firstOrNull { it == Answer.OTHER_KEY || it == Answer.NO_SERVICE }) {
            Answer.OTHER_KEY -> PushState.OTHER_KEY
            Answer.NO_SERVICE -> PushState.NO_SERVICE
            else -> PushState.NO_HOME
        }
    }

    /** Makes one home hold exactly this address for this app, or none where it can't send to it. What an earlier start registered is deleted. */
    private suspend fun settle(push: PushRequest, home: PushHome): Answer {
        var answer = Answer.ABSENT
        if (push.endpoint != null) {
            val offer = offer(home) ?: return Answer.ABSENT
            answer = if (offer.key != push.key) Answer.OTHER_KEY else if (!push.isAt(offer.services)) Answer.NO_SERVICE else Answer.REGISTERED
        }
        val kept = if (answer != Answer.REGISTERED) null else {
            val body = Json.write(mapOf("kind" to "push", "address" to "web:${push.endpoint}", "reaches" to push.reaches)).toByteArray()
            fields(send(home, "POST", "/routes", body)).string("id")?.takeIf(ID::matches) ?: throw Refused(200)
        }
        val by = "member:${worker.memberId ?: throw SessionError.NotReady()}"
        // Anything but a list is a failed read, never "none".
        val routes = fields(send(home, "GET", "/routes")).list("routes") ?: throw Refused(200)
        for (row in routes) {
            @Suppress("UNCHECKED_CAST") val route = row as? Map<String, Any?> ?: continue
            val id = route.string("id")?.takeIf(ID::matches) ?: continue
            if (id != kept && route.string("kind") == "push" && route.string("by") == by && (push.reaches == null || route.string("reaches") == push.reaches))
                send(home, "DELETE", "/routes/$id")
        }
        return answer
    }

    private class Offer(val key: String, val services: List<Any?>)
    /** The key [home] pushes with by the Web Push standard and the push services it sends to; null when it doesn't push. */
    private suspend fun offer(home: PushHome): Offer? = fields(send(home, "GET", "")).obj("push")?.let { push ->
        push.string("web")?.takeIf(KEY::matches)?.let { Offer(it, push.list("services").orEmpty()) }
    }

    /** The key an address is to be made with: that of the first home that has one. Throws when a home before it couldn't be asked. */
    suspend fun key(): String? {
        for (home in worker.pushHomes() ?: throw SessionError.NotReady()) offer(home)?.let { return it.key }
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
        private const val AGAIN_MS = 3_600_000L
        private val ENDED = setOf("refused:revoked", "refused:expired")
        private val ID = Regex("[0-9a-f]{64}")
        /** An uncompressed P-256 point in unpadded base64url. */
        private val KEY = Regex("B[A-Za-z0-9_-]{86}")
    }
}

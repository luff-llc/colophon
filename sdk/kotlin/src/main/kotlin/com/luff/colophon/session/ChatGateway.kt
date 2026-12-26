package com.luff.colophon.session

import com.luff.colophon.GatewayAccessState
import com.luff.colophon.GatewayEntry
import com.luff.colophon.GatewayNotice
import com.luff.colophon.GatewayNoticeKind
import com.luff.colophon.LibraryGateway
import com.luff.colophon.hosts.ColophonWebSocketFactory
import com.luff.colophon.hosts.HostSocket
import com.luff.colophon.HttpAnswer
import com.luff.colophon.hosts.SocketHandlers
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.security.SecureRandom
import java.util.Base64

/**
 * Lets chat apps reach the library through a relay (Ligature), with pairings the person approves on this device: the
 * Kotlin twin of the Swift SDK's `ChatGateway`. The protocol is the core's (`LibraryGateway`, the same code
 * `colophon mcp --relay` runs); this class only carries frames over the core's WebSocket client
 * ([ColophonWebSocketFactory], `wss` only), keeps the gateway's small store in a file, and asks the app to answer each
 * tool call.
 *
 * The app answers tool calls from its own session, so a chat app reads only what this device's key reads: [answer] gets
 * the JSON-RPC message, the pairing, and whether that pairing may suggest changes, and returns the JSON-RPC response
 * (null for a notification). When this device's own access changes, call [endPairings] so no pairing outlives it.
 *
 * Own one per relay for the life of the process. [start] connects and reconnects with backoff until [stop].
 *
 * @param relay the relay's https origin.
 * @param app names this app on the relay's paths (`taupe` → `/taupe/mcp`).
 * @param store a file only this app reads (on Android under `noBackupFilesDir`): made on first use, with the device's
 *   relay identity, a credential. A store made for another relay is refused.
 * @param library the library's ID, sent as `X-Colophon-Library` on connect so a paid relay can check that the
 *   library's purchase covers what this app serves.
 */
class ChatGateway @JvmOverloads constructor(
    relay: String,
    app: String,
    private val store: File,
    private val scope: CoroutineScope,
    private val platform: String = "Android",
    private val library: String? = null,
    private val answer: suspend (body: ByteArray, from: Caller) -> ByteArray?,
) {
    /** What the app shows. */
    sealed interface Notice {
        /** The selection code a chat app uses to find this device. */
        data class SelectionCode(val code: String) : Notice
        /** A chat app asks to pair: the person compares [code] with the one the chat app shows. */
        data class PairingRequested(val name: String, val client: String, val returnsTo: String, val code: String) : Notice
        /** A pairing read the library. */
        data class Used(val pairing: String) : Notice
        /** True once the relay answered on a new connection; false when it closed. */
        data class Connected(val connected: Boolean) : Notice
        /** The relay could not give a selection code yet; the gateway asks again by itself. */
        data object CodeUnavailable : Notice
        /** The relay could not be reached; the gateway tries again at [retryAtMs] (or at once after [retryNow]). */
        data class Unreachable(val retryAtMs: Long) : Notice
        /** The relay's word on paid access for this library, sent after every connect and every proof. */
        data class Access(val access: ChatAccess) : Notice
    }

    /** Whether the relay serves chat apps for this library, as it said last. */
    data class ChatAccess(
        val state: State,
        /** What pays: "app" (a purchase) or "home" (a rented home); null when unknown or unpaid. */
        val paidBy: String?,
        /** Until when it is paid (ms), when known. */
        val untilMs: Long?,
        /** The kinds of data paid for (`podcasts`, `books`, `saved`, `notes`). */
        val kinds: List<String>,
    ) {
        enum class State {
            /** Paid access covers what this app serves. */
            COVERED,
            /** Nothing pays for chat apps in this library. */
            NOT_COVERED,
            /** Paid access covers other kinds of data ([kinds]), not this app's. */
            OTHER_KIND,
            /** The relay could not check paid access now; chat apps may be refused until it can. */
            UNCHECKED,
            /** The relay could not tie this device to its library. */
            UNCONFIRMED,
            /** The relay does not charge (a development relay). */
            FREE,
        }
        /** Whether chat apps can read now. */
        val serves: Boolean get() = state == State.COVERED || state == State.FREE
    }

    /**
     * What the person lets a chat app do beside reading: nothing, unless they say so. With [propose] it may suggest
     * changes, which a person accepts. In the namespaces of [save], what the person asked for in that chat is done at
     * once, with Undo. The library has only the chat app's word for what was asked. Decide with `agentRule`; everything
     * the person did not ask for stays a suggestion.
     */
    data class Allowed(val propose: Boolean = false, val save: Set<String> = emptySet())

    /** The chat app that sent a message: its pairing, the name it gave, and what the person lets it do. */
    data class Caller(val pairing: String, val name: String, val allowed: Allowed)

    /** A pairing as the device keeps it. */
    data class Pairing(
        val id: String,
        val name: String,
        /** What the relay says to the person beside the name: show it before they approve. */
        val client: String,
        /** The OAuth client ID. Null for one approved by an earlier version. */
        val clientId: String?,
        /** "pending" or "approved". */
        val state: String,
        /** Shown while pending, for the person to match. This device makes it from the sign-in's own details. */
        val code: String?,
        /** While pending, the site (or the app's own scheme) the sign-in returns to. Show it with the name, which is
         * only what the chat app calls itself. It ends with a colon when it is an app's own scheme: say so, since
         * `chat.example:` reads like a site. Make it as prominent as the code: a sign-in that someone else started
         * has a matching code too. Say as well that the relay can read what passes through it. */
        val returnsTo: String?,
        /** When a pending request lapses, as the core formats it (ISO 8601). */
        val expires: String? = null,
        val allowed: Allowed,
        /** The end, as the core formats it (ISO 8601), while approved. */
        val ends: String?,
        val lastUsed: String?,
    )

    private val gateway: LibraryGateway
    /** Every call into [gateway] holds this: the core refuses a second caller rather than queueing it. */
    private val lock = Any()
    private var sockets: ColophonWebSocketFactory = ColophonWebSocketFactory()
    internal var now: () -> Long = System::currentTimeMillis
    private val notices = MutableSharedFlow<Notice>(extraBufferCapacity = 64)
    /** Notices, in order. */
    val noticeFlow: SharedFlow<Notice> = notices.asSharedFlow()

    @Volatile private var job: Job? = null
    /** Set by [retryNow]: the wait between attempts ends early. */
    @Volatile private var retryRequested = false
    @Volatile private var socket: HostSocket? = null
    /** Signs a fresh membership proof for a tunnel, sent after every connect ([proveMembership]). */
    @Volatile private var membership: (suspend (tunnel: String) -> String?)? = null

    init {
        val saved = Store.decode(store)
        gateway = LibraryGateway(relay, app, saved, Store.random())
        save()
    }

    /** Tests only: the loopback socket factory. */
    internal constructor(
        relay: String, app: String, store: File, scope: CoroutineScope, sockets: ColophonWebSocketFactory,
        library: String?, answer: suspend (ByteArray, Caller) -> ByteArray?,
    ) : this(relay, app, store, scope, "Android", library, answer) {
        this.sockets = sockets
    }

    private fun <T> g(body: LibraryGateway.() -> T): T = synchronized(lock) { gateway.body() }

    /** Where chat apps find this device on the relay (the tunnel's ID). */
    fun tunnel(): String = g { tunnel() }

    // Pairings

    /** Pending and approved pairings. */
    fun pairings(): List<Pairing> {
        val list = Json.parse(g { pairingsJson(now()) }) as? List<*> ?: return emptyList()
        return list.mapNotNull { it as? Map<*, *> }.map {
            Pairing(
                id = it["id"] as? String ?: "", name = it["name"] as? String ?: "",
                client = it["client"] as? String ?: "", clientId = it["clientId"] as? String, state = it["state"] as? String ?: "",
                code = it["code"] as? String, returnsTo = it["returnsTo"] as? String, expires = it["expires"] as? String, 
                allowed = Allowed(it["propose"] as? Boolean ?: false, (it["save"] as? List<*>).orEmpty().filterIsInstance<String>().toSet()),
                ends = it["ends"] as? String, lastUsed = it["lastUsed"] as? String,
            )
        }
    }

    /**
     * Approves the pending pairing showing [code] until [endsMs] (never later than this device's own access: the app
     * passes the earlier of the two). [allowed] is what the person chose: name only sections this
     * device writes, one by one, and say that the chat app's word on what they asked is trusted there.
     */
    fun approve(code: String, allowed: Allowed, endsMs: Long) {
        g { decide(code, true, allowed.propose, allowed.save.sorted(), endsMs, now()) }
        save()
    }

    /** Denies the pending pairing showing [code]. */
    fun deny(code: String) {
        g { decide(code, false, false, emptyList(), 0, now()) }
        save()
    }

    /**
     * Moves an approved pairing's end to [endsMs] (the person keeps it longer). Never later than this device's own
     * access: the app passes the earlier of the two.
     */
    fun extend(pairing: String, endsMs: Long) {
        g { extend(pairing, endsMs, now()) }
        save()
    }

    /** Ends an approved pairing now. */
    fun remove(pairing: String) {
        g { revoke(pairing, now()) }
        save()
    }

    /**
     * This device's own access changed: pairings that would outlive it end now (all of them when [endsMs] is null
     * because the device lost access). Returns how many ended.
     */
    fun endPairings(endsMs: Long?): Int {
        val n = g { clamp(endsMs, now()) }
        save()
        return n.toInt()
    }

    /** Asks the relay for a new selection code. */
    fun newSelectionCode() {
        send(try { g { askCode(now()) } } catch (_: Exception) { return })
    }

    /**
     * Sets the proof of purchase the relay asks of chat apps (on Android, what the relay accepts from Play Billing).
     * Colophon passes it through unread. It is kept and sent after every connect, and at once when connected; null
     * stops sending it.
     */
    fun entitlement(proof: String?) {
        send(try { g { entitlement(proof) } } catch (_: Exception) { return })
    }

    // Membership (a library at a rented home)

    /**
     * A membership proof: a call signed by this device's member key, with the reserved purpose `colophon.membership`,
     * for the checker's `POST /api/paid/v1/membership` with exactly [body], `{"library","tunnel"}`. It asks for no
     * service grant: being a current member of the library is the whole claim. [authorization] is the header's value.
     */
    data class MembershipCall(val authorization: String, val body: String)

    /**
     * For a library kept at a rented home (no app purchase to show): after every connect, and now if connected, sign a
     * fresh membership proof with [session] for this gateway's library and tunnel, and send it to the relay in the
     * `entitlement` frame as `membership: {headers, body}`. A null [session] stops sending it.
     */
    suspend fun proveMembership(session: ColophonSession?, checker: String) {
        val lib = library?.takeIf { it.isNotEmpty() }
        if (session == null || lib == null) { membership = null; return }
        membership = { tunnel ->
            try {
                val call = membershipCall(session, lib, tunnel, checker)
                Json.write(mapOf("type" to "entitlement",
                    "membership" to mapOf("headers" to mapOf("authorization" to call.authorization), "body" to call.body)))
            } catch (_: Exception) { null }
        }
        if (socket != null) sendMembership()
    }

    private suspend fun sendMembership() {
        val sign = membership ?: return
        val tunnel = try { g { tunnel() } } catch (_: Exception) { return }
        sign(tunnel)?.let { send(listOf(it)) }
    }

    companion object {
        /** The reserved purpose of a membership proof (Colophon `colophon.membership`). */
        const val MEMBERSHIP_PURPOSE = "colophon.membership"
        /** Where a checker takes a membership proof, relative to its origin. */
        const val MEMBERSHIP_PATH = "/api/paid/v1/membership"

        /**
         * Signs a fresh membership proof for [library] on [tunnel], for [checker] (its https origin). The relay passes
         * it to the checker, which verifies it with `CallVerifier.verifyMembership`. Sign one for each connect: the
         * checker refuses a replay.
         */
        suspend fun membershipCall(session: ColophonSession, library: String, tunnel: String, checker: String): MembershipCall {
            val url = java.net.URI(checker)
            require(url.scheme == "https" && !url.host.isNullOrEmpty()) { "the checker must be an https origin" }
            val origin = "https://" + url.host + (if (url.port >= 0) ":" + url.port else "")
            val body = Json.write(sortedMapOf("library" to library, "tunnel" to tunnel))
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(body.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            val args = Json.write(sortedMapOf("body" to digest, "method" to "POST", "path" to MEMBERSHIP_PATH))
            val call = session.signCall(origin, MEMBERSHIP_PURPOSE, args)
            return MembershipCall("Colophon $call", body)
        }
    }

    // Connection

    /** Connects, and reconnects with backoff (1 s doubling to 60 s), until [stop]. */
    @Synchronized fun start() {
        if (job?.isActive == true) return
        job = scope.launch {
            var backoff = 1_000L
            while (isActive) {
                val answered = connectOnce()
                if (answered) backoff = 1_000L
                if (!isActive) break
                if (!answered) notices.tryEmit(Notice.Unreachable(now() + backoff))
                retryRequested = false
                var waited = 0L
                while (waited < backoff && isActive && !retryRequested) { delay(250); waited += 250 }
                backoff = minOf(backoff * 2, 60_000L)
            }
        }
    }

    /** Ends the wait after a failed attempt and tries again now. */
    fun retryNow() { retryRequested = true }

    @Synchronized fun stop() {
        job?.cancel()
        job = null
        socket?.close(1000)
        socket = null
    }

    private sealed interface Event {
        data object Open : Event
        data class Message(val text: String) : Event
        data object Tick : Event
        data object Ended : Event
    }

    /** One connection, until it closes. True when the relay answered on it. */
    private suspend fun connectOnce(): Boolean {
        val events = Channel<Event>(Channel.UNLIMITED)
        val headers = try {
            g { connectHeaders(platform) }.map { it.name to it.value } +
                listOfNotNull(library?.takeIf { it.isNotEmpty() }?.let { "X-Colophon-Library" to it })
        } catch (_: Exception) { return false }
        val url = try { g { connectUrl() } } catch (_: Exception) { return false }
        val opened = try {
            sockets.open(url, headers, object : SocketHandlers {
                override fun open() { events.trySend(Event.Open) }
                override fun message(text: String) { events.trySend(Event.Message(text)) }
                override fun refused(answer: HttpAnswer) { events.trySend(Event.Ended) }
                override fun closed(code: Int?) { events.trySend(Event.Ended) }
            })
        } catch (_: Exception) { return false }
        socket = opened
        if (events.receive() != Event.Open) { opened.close(1000); socket = null; return false }
        val ticker = scope.launch { while (isActive) { delay(1_000); events.trySend(Event.Tick) } }
        var answered = false
        try {
            send(g { opened(now()) })
            sendMembership()
            while (true) {
                when (val e = events.receive()) {
                    is Event.Message -> {
                        if (!answered) { answered = true; notices.tryEmit(Notice.Connected(true)) }
                        handle(e.text)
                    }
                    Event.Tick -> try { send(g { tick(now()) }) } catch (_: Exception) { break }
                    Event.Ended -> break
                    Event.Open -> {}
                }
            }
        } finally {
            ticker.cancel()
            try { g { closed() } } catch (_: Exception) {}
            opened.close(1000)
            if (socket === opened) socket = null
            if (answered) notices.tryEmit(Notice.Connected(false))
        }
        return answered
    }

    private fun handle(text: String) {
        val step = try { g { receive(text, now(), Store.random()) } } catch (_: Exception) { return }
        if (step.storeChanged) save()
        for (n in step.notices) {
            when (n.kind) {
                GatewayNoticeKind.SELECTION_CODE -> n.code?.let { notices.tryEmit(Notice.SelectionCode(it)) }
                GatewayNoticeKind.PAIRING_REQUESTED ->
                    notices.tryEmit(Notice.PairingRequested(n.name ?: "", n.client ?: "", n.returnsTo ?: "", n.code ?: ""))
                GatewayNoticeKind.USED -> n.pairing?.let { notices.tryEmit(Notice.Used(it)) }
                GatewayNoticeKind.CODE_UNAVAILABLE -> notices.tryEmit(Notice.CodeUnavailable)
                GatewayNoticeKind.ACCESS -> access(n)?.let { notices.tryEmit(Notice.Access(it)) }
            }
        }
        send(step.frames)
        // Calls are answered side by side, so a slow answer never holds the relay's pings.
        for (call in step.calls) {
            scope.launch {
                val reply = try { answer(call.body, Caller(call.pairing, call.name, Allowed(call.propose, call.save.toSet()))) } catch (_: Exception) { null }
                val frame = try { g { answer(call.call, reply?.toString(Charsets.UTF_8), now(), Store.random()) } } catch (_: Exception) { null }
                if (frame != null) send(listOf(frame))
            }
        }
    }

    private fun access(n: GatewayNotice): ChatAccess? {
        val state = when (n.access ?: return null) {
            GatewayAccessState.COVERED -> ChatAccess.State.COVERED
            GatewayAccessState.NOT_COVERED -> ChatAccess.State.NOT_COVERED
            GatewayAccessState.OTHER_KIND -> ChatAccess.State.OTHER_KIND
            GatewayAccessState.UNCHECKED -> ChatAccess.State.UNCHECKED
            GatewayAccessState.UNNAMED, GatewayAccessState.BAD_PROOF -> ChatAccess.State.UNCONFIRMED
            GatewayAccessState.FREE -> ChatAccess.State.FREE
        }
        return ChatAccess(state, n.by?.takeIf { it == "app" || it == "home" }, n.untilMs, n.kinds)
    }

    private fun send(frames: List<String>) {
        val s = socket ?: return
        for (f in frames) try { s.send(f) {} } catch (_: Exception) { return }
    }

    // Store

    private fun save() {
        val entries = g { entries() }
        val enc = Base64.getEncoder()
        val text = Json.write(entries.associate { it.name to enc.encodeToString(it.bytes) })
        store.parentFile?.mkdirs()
        val tmp = File(store.parentFile, "${store.name}.tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(store)) { store.delete(); check(tmp.renameTo(store)) { "the gateway store could not be saved" } }
    }

    private object Store {
        val secure = SecureRandom()
        fun random(): ByteArray = ByteArray(32).also { secure.nextBytes(it) }

        fun decode(file: File): List<GatewayEntry> {
            val text = try { file.readText() } catch (_: Exception) { return emptyList() }
            val obj = Json.obj(text) ?: return emptyList()
            val dec = Base64.getDecoder()
            return obj.mapNotNull { (name, value) ->
                (value as? String)?.let { v -> try { GatewayEntry(name, dec.decode(v)) } catch (_: IllegalArgumentException) { null } }
            }
        }
    }
}

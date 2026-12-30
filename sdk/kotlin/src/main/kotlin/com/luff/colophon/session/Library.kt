package com.luff.colophon.session

import com.luff.colophon.hosts.HostClock
import com.luff.colophon.hosts.SessionStreams
import com.luff.colophon.hosts.SocketFactory
import com.luff.colophon.hosts.SystemHostClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/** Who asks for the library. */
enum class LibraryEntry {
    /** A screen the person is looking at: it can show what the flow needs answered. */
    SCREEN,
    /** Everything else (a widget's button, a tile, a share, a job): opens what this device already has and never asks. */
    BACKGROUND,
}

/** The library can't be opened for this entry point now: [state] is what a screen shows, [reason] why, in the core's words. */
class LibraryUnavailable(val state: LibraryFlowState, val reason: LibraryReason) :
    Exception("The library isn't open: ${reason.code} (${state::class.simpleName})")

/**
 * Work the system runs for the app when nothing of it is on screen (Android: WorkManager). [Library] asks for it while
 * something waits on this device; when it runs, it calls [Library.backgroundRefresh].
 */
interface LibraryBackgroundWork {
    /** Something waits: run once, when there is a network. Asking again while it is asked changes nothing. */
    fun request()
    /** Nothing waits any more. */
    fun cancel()
}

/**
 * The app's one library (foundation entry `foundation.one-library`), as the Swift SDK's `Library` has it. Make it once,
 * in the app's initializer, and hand it to every entry point: each calls [ready], which opens the library once however
 * many ask at a time. Nothing else opens, locks or replaces a session.
 *
 * - Writes go through [write] into the durable [outbox] and never fail because the library is opening, offline or not
 *   known yet. [LibraryOutbox.status] says what waits and why.
 * - Background work (sync, changes that come due, retries, saving, packing) is the scheduler's ([DeviceApp.scheduler]),
 *   within a CPU budget per mode. The host says what the app is doing: [foreground], [background], [setPlaying],
 *   [networkCameBack]. On Android `AndroidLibrary` does.
 *
 * [scope] is the process's own (an Android `Application`'s), so a write's apply outlives the screen that made it.
 * [socket]: how to open a home's live stream; without one the homes are polled while the app is in the foreground.
 * [notices] shows the changes of keys, homes and access that wait and were not made in this app, once each, when a sync
 * finds them while the app is not in front.
 */
class Library(
    private val app: DeviceApp,
    val flow: DeviceLibraryFlow,
    private val scope: CoroutineScope,
    val outbox: LibraryOutbox = LibraryOutbox(app.privateDirectory, app.deviceSecrets),
    private val socket: SocketFactory? = null,
    private val clock: HostClock = SystemHostClock,
    private val work: LibraryBackgroundWork? = null,
    notices: WaitingChangeNotices? = null,
) {
    val scheduler: LibraryScheduler get() = app.scheduler
    private val opening = Mutex()
    private class Opening(val entry: LibraryEntry, val result: Deferred<ColophonSession>)
    private var open: Opening? = null
    @Volatile private var streams: SessionStreams? = null
    /** Whether the person has the app before them, and how often it came to the front. */
    @Volatile private var front = WaitingChangesTold.Front(now = true, times = 0)
    private val inForeground get() = front.now
    private val teller = notices?.let {
        WaitingChangesTeller(flow, WaitingChangesTold(File(app.privateDirectory, "waiting-changes-told.json"), { front }, LibraryFlowWords(app.appName, "")::moment, it))
    }
    @Volatile private var playing = false
    /** What the app last asked of pushes in this process. */
    @Volatile private var push: PushRequest? = null
    private val _pushState = MutableStateFlow(PushState.OFF)
    /** How the address of [registerForPush] stands: [PushState.ON] only where a home sends to its push service, else why not. */
    val pushState: StateFlow<PushState> = _pushState.asStateFlow()

    companion object {
        /** The process's library: the last one made. An entry point with no other way to reach it uses this. */
        @Volatile var shared: Library? = null
            private set
    }

    /** Above `init`, which starts what uses it. */
    private val outboxJob = JobId("outbox")

    init {
        shared = this
        flow.onLeft = { outbox.removeAll(it) }
        flow.onSetAside = { library, at -> outbox.copySetAside(library, at) }
        follow()
    }

    // Opening

    /**
     * The open library, opening it if no one has: one open at a time, shared by every caller. What waits in the outbox
     * goes in before this returns. Throws [LibraryUnavailable] with the reason when it can't open for this [entry]. A
     * [LibraryEntry.BACKGROUND] entry opens only a library this device already has.
     */
    suspend fun ready(entry: LibraryEntry = LibraryEntry.BACKGROUND): ColophonSession {
        val session = flow.session?.takeIf { it.hasUsableContent } ?: shareOpen(entry)
        drain(session)
        return session
    }

    /** Puts what waits into [session]; what was written for a library brought into it goes in too. */
    private suspend fun drain(session: ColophonSession) {
        // The earlier library's records are this app's own ones.
        outbox.drain(session, from = { flow.broughtInFrom(session) }, cameIn = app.medium::holds)
    }

    private suspend fun shareOpen(entry: LibraryEntry): ColophonSession {
        while (true) {
            val pass = opening.withLock {
                open?.takeIf { it.result.isActive } ?: Opening(entry, scope.async { openNow(entry) }).also { open = it }
            }
            try { return pass.result.await() } catch (e: LibraryUnavailable) {
                // An open for the background does less than a screen may: the screen asks again for itself.
                if (pass.entry == entry || pass.entry == LibraryEntry.SCREEN) throw e
            }
        }
    }

    private suspend fun openNow(entry: LibraryEntry): ColophonSession {
        fun fail(): Nothing = throw LibraryUnavailable(flow.state.value, reason())
        if (entry == LibraryEntry.BACKGROUND && flow.session == null) {
            val known = try { app.notes.read() != null } catch (e: Exception) {
                throw LibraryUnavailable(flow.state.value, LibraryOutbox.keepingReason(e))
            }
            if (!known) fail()
        }
        flow.startUnlessOpen()
        return flow.session?.takeIf { it.hasUsableContent } ?: fail()
    }

    /** Why the library isn't usable now: the flow's own reason from the core, else what its state or phase says. */
    private fun reason(): LibraryReason {
        flow.reason.value?.let { return it }
        val session = flow.session
        return LibraryReason(when (val state = flow.state.value) {
            LibraryFlowState.Unreachable -> mapOf("code" to "offline")
            is LibraryFlowState.TestLibraryEnded -> mapOf("code" to "testLibraryEnded", "endedMs" to (state.endedMs ?: 0))
            is LibraryFlowState.Removed -> mapOf("code" to "removed", "sinceMs" to state.sinceMs, "canStillRead" to state.session.hasUsableContent)
            LibraryFlowState.Unavailable -> mapOf("code" to "unexpected", "typeName" to "LibraryFlowState.Unavailable")
            is LibraryFlowState.Open -> phaseReason(session?.phase) ?: mapOf("code" to "libraryChanged")
            else -> mapOf("code" to "libraryChanged")
        })
    }

    private fun phaseReason(phase: SessionPhase?): Map<String, Any?>? = when (phase) {
        SessionPhase.UpdateRequired, is SessionPhase.Stopped -> mapOf("code" to "updateRequired")
        SessionPhase.Denied -> mapOf("code" to "removed", "sinceMs" to null, "canStillRead" to false)
        SessionPhase.Retry, SessionPhase.WaitingForDownload -> mapOf("code" to "storageUnavailable")
        is SessionPhase.Failed -> if (phase.error is SessionFailure.KeysUnavailable) mapOf("code" to "keysUnavailable") else null
        else -> null
    }

    // Writing

    /**
     * Takes a change. It is kept on this device before this returns and goes into the library in order, as soon as the
     * library can take it; the ticket's id follows its fate ([LibraryOutbox.settled], [LibraryOutbox.changes]). A
     * change this device can't keep is refused at once, with the reason.
     *
     * [to]: the library the change is for, when it can outlive the screen or playback it began in; otherwise the one the
     * app is working in. [observed]: only for a change that reflects what the person saw (a plan they edited, a note
     * revision). Everyday changes pass nothing. [coalescing]: a key naming what the change replaces (an episode's position).
     */
    suspend fun write(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null, to: String? = null): OutboxTicket {
        val ticket = outbox.add(command, library = to ?: workingLibrary(), fence = observed, coalescing = coalescing)
        if (ticket.fate == OutboxFate.Waiting) scope.launch { openQuietly() }
        return ticket
    }

    /**
     * Null when it isn't known before the library opens: this app holds two, or a home named the one it asks for and the
     * person hasn't compared the check. The change goes into the one that opens.
     */
    private fun workingLibrary(): String? = flow.session?.libraryId ?:
        if (flow.holdsTwoLibraries) null else try { app.notes.read()?.takeIf { it.asked?.mustCompare != true }?.account } catch (_: Exception) { null }

    /** Opens for what waits. Why it can't is in [LibraryOutbox.status] and the flow's state, so no one is told here. */
    private suspend fun openQuietly() { try { ready() } catch (_: LibraryUnavailable) {} }

    /** Writes [command] and waits until it is in the library (an entry point that answers only once it is made). */
    suspend fun writeAndWait(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null, to: String? = null): OutboxFate {
        val ticket = write(command, observed, coalescing, to)
        if (ticket.fate != OutboxFate.Waiting) return ticket.fate
        return outbox.settled(ticket.id) ?: OutboxFate.Waiting
    }

    /** Writes [command] and waits at most [waitingAtMostMs] for it to reach the library; `Waiting` when it is still kept here. */
    suspend fun write(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null, to: String? = null,
                      waitingAtMostMs: Long): OutboxFate = settled(write(command, observed, coalescing, to), waitingAtMostMs)

    /** The ticket's fate once it leaves `Waiting`, or `Waiting` after [limitMs] (the library is still opening). */
    suspend fun settled(ticket: OutboxTicket, limitMs: Long): OutboxFate {
        if (ticket.fate != OutboxFate.Waiting) return ticket.fate
        return withTimeoutOrNull(limitMs) { outbox.settled(ticket.id) } ?: OutboxFate.Waiting
    }

    // What the app is doing

    /** The app is on screen: what waits for it runs, and a home's stream that waits tries again. */
    fun foreground() {
        front = WaitingChangesTold.Front(now = true, times = front.times + 1)
        streams?.retryNow()
        scope.launch { scheduler.setMode(mode()) }
    }

    /** The app left the screen: nothing periodic runs, and the library is saved for the next open. */
    fun background() {
        front = front.copy(now = false)
        teller?.let { scope.launch { it.leftFront() } }
        scope.launch {
            scheduler.setMode(mode())
            flow.session?.takeIf { it.hasUsableContent }?.saveForNextOpen()
        }
    }

    /** The app plays (or runs something the person started) in the background, or stopped. */
    fun setPlaying(playing: Boolean) {
        this.playing = playing
        scope.launch { scheduler.setMode(mode()) }
    }

    /** The network came back or changed path. */
    fun networkCameBack() {
        streams?.retryNow()
        scope.launch { scheduler.fire(JobTrigger.NETWORK_CHANGE) }
    }

    private fun mode() = when {
        inForeground -> LibraryMode.FOREGROUND
        playing -> LibraryMode.BACKGROUND_PLAYING
        else -> LibraryMode.BACKGROUND_IDLE
    }

    /**
     * The system gave the app a moment in the background: opens the library, puts in what waits and runs one exchange
     * with its homes. True when nothing is left to try again for. Once it read all the history one home shows, the person
     * is told of each new change that waits, also when another home could not be reached.
     */
    suspend fun backgroundRefresh(): Boolean {
        val session = try { ready() } catch (_: LibraryUnavailable) { return false }
        teller?.hear(session)
        val finished = session.syncNow()
        tellOutbox(session, session.state.value)
        return finished || !session.homesConfigured
    }

    // Push

    /**
     * The key to ask a push service for an address with ([registerForPush]): the public key of the library's home, an
     * uncompressed P-256 point in unpadded base64url, as Web Push calls it (VAPID). Null when no home sends such pushes.
     * Throws when a home couldn't be asked, or [LibraryUnavailable].
     */
    suspend fun pushKey(): String? = ready().pushKey()

    /**
     * Registers the address a push service gave this app for pushes of changes that wait to take effect ([endpoint], an
     * `https` URL by the Web Push standard) at every home that pushes with [key], the one the address was made with,
     * and sends to its push service. [pushState] says how that went.
     * Call it at every start and whenever the service gives another address; the library keeps neither. It returns at once
     * and works before the library is open. A home that is offline is asked again after the next sync.
     *
     * A push has no content: on one, sync ([backgroundRefresh]), which tells of what waits.
     */
    fun registerForPush(endpoint: String, key: String) {
        val asked = PushRequest(app.appName, endpoint, key)
        push = asked
        scope.launch { tellPush(asked) }
    }

    /**
     * The person turned these pushes off: every home deletes this app's address. Whether each home did. On false a home
     * may still push: it is asked again after the next sync while the app runs. End the address at its push service too.
     */
    suspend fun turnOffPush(): Boolean = PushRequest(app.appName, null, null).let { push = it; tellPush(it) }

    /** Without an open library, false: the next one to open is asked. */
    private suspend fun tellPush(asked: PushRequest): Boolean = flow.session?.takeIf { it.hasUsableContent }?.let { session ->
        try { session.setPush(asked) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
    } ?: false.also { awaitsLibrary(asked) }
    private fun awaitsLibrary(asked: PushRequest) { _pushState.value = if (asked.endpoint == null) PushState.OFF else PushState.WAITING }

    // Following the open library

    private fun follow() {
        scope.launch {
            // A change the library couldn't take (the disk full, the keys not usable) is tried when that may have changed.
            scheduler.register(outboxJob, setOf(JobTrigger.FOREGROUND, JobTrigger.NETWORK_CHANGE)) {
                if (outbox.waitingCount() > 0) openQuietly()
                JobNext.Idle
            }
        }
        scope.launch {
            // What an earlier run left waiting is told, and opens the library, before anyone asks.
            try { outbox.restore() } catch (e: CancellationException) { throw e } catch (_: Exception) { return@launch }
            if (outbox.waitingCount() > 0) openQuietly()
        }
        work?.let { work ->
            scope.launch {
                outbox.status.map { it.items.isNotEmpty() }.distinctUntilChanged().collect { if (it) work.request() else work.cancel() }
            }
        }
        scope.launch {
            combine(flow.state, flow.reason) { state, reason ->
                // One open session is followed as one, whatever screen or reason changes around it.
                val session = (state as? LibraryFlowState.Open)?.session
                Triple(session, state.takeIf { session == null }, reason.takeIf { session == null })
            }.distinctUntilChanged().collectLatest { (session, _, _) ->
                if (session == null) { outbox.waits(applying = closedReason(), sending = null); push?.let(::awaitsLibrary); return@collectLatest }
                teller?.let { launch { it.hear(session) } }
                launch { session.pushState.filterNotNull().collect { _pushState.value = it } }
                push?.let { launch { tellPush(it) } }
                val live = socket?.let { SessionStreams(session, scope, it, clock) }
                streams = live
                try {
                    coroutineScope {
                        var drained: Pair<Long, Set<String>>? = null
                        session.state.collect { state ->
                            tellOutbox(session, state)
                            // A change of the library may be what a waiting change was waiting for.
                            val now = state.revision to state.namespaceRevisions.keys
                            if (session.hasUsableContent && drained != now) {
                                drained = now
                                launch { drain(session) }
                            }
                        }
                    }
                } finally {
                    if (streams === live) streams = null
                    live?.stop()
                }
            }
        }
    }

    /** While it opens nothing is in the way; a screen that needs an answer, or a failure, is. */
    private fun closedReason(): LibraryReason? = if (flow.state.value == LibraryFlowState.Starting) null else reason()

    private suspend fun tellOutbox(session: ColophonSession, state: SessionState) {
        val sending = state.sendingReason(app.now())
        val applying = if (session.hasUsableContent) null else phaseReason(state.phase)?.let(::LibraryReason)
        outbox.waits(applying, sending)
        val library = state.libraryId
        val upTo = state.sentUpToMs
        if (library != null && upTo != null) outbox.synced(library, upTo)
    }
}

package com.luff.colophon.session

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.util.concurrent.atomic.AtomicReference

// Changes waiting to take effect, told while the app is not in front: the twin of Swift's `WaitingChangesTold`.

/**
 * One change of the library's keys, homes or access that waits and was not made in this app. It can show on a locked screen
 * and be read days later: it names no device or key, and its time carries its date.
 */
class WaitingChangeNotice internal constructor(
    /** The change's own ID. A notice shown again under the same one takes the first one's place. */
    val id: String, val title: String, val body: String, val dueMs: Long?)

/** Shows a [WaitingChangeNotice] as a notification: on Android `WaitingChangeNotifications`. */
fun interface WaitingChangeNotices {
    /** Shows one. False when the person hasn't allowed notifications: it is tried again after a later sync. */
    suspend fun show(notice: WaitingChangeNotice): Boolean
}

/** What to tell of [notices], in their order. [mine]: the keys that are this app's own. */
internal fun waitingNotices(notices: SessionNotices, mine: Set<String>, moment: (Long) -> String): List<WaitingChangeNotice> {
    fun notice(id: String, title: String, dueMs: Long) =
        WaitingChangeNotice(id, title, "It can take effect from about ${moment(dueMs)}. If you don’t know of it, open the app now.", dueMs)
    fun title(adds: List<String>, removesKeys: Boolean, other: String) = when {
        adds.isNotEmpty() && adds.all { it in mine } -> "Your new key is waiting"
        adds.isNotEmpty() -> "A key is being added to your library"
        removesKeys -> "A key is being removed from your library"
        else -> other
    }
    val library = "A change to your library is waiting"
    val homes = "A change to your library’s homes is waiting"
    val access = "A change to who can use your library is waiting"
    // Until its homes have recorded it, a pending change has no time and can't take effect: it is told of once it has one.
    return notices.pending.mapNotNull { p -> p.dueMs?.let { due ->
        notice(p.digest, title(p.adds, p.removes.isNotEmpty(), when {
            p.components == listOf("homes") -> homes
            p.components == listOf("grant") -> access
            "keyring" in p.components -> "A change to your library’s keys is waiting"
            else -> library
        }), due)
    } } + notices.waiting.filter { it.id !in notices.madeHere }.map { c ->
        notice(c.id, title(c.addsKeys.map { it.id }, c.dropsKeys.isNotEmpty(), when {
            c.homes -> homes
            c.admits.isNotEmpty() || c.removes.isNotEmpty() || c.widens.isNotEmpty() -> access
            else -> library
        }), c.dueMs)
    }
}

/** Tells the person of each waiting change once per app, also across relaunches. In front, the app's own screens show them. */
internal class WaitingChangesTold(private val file: File, private val front: () -> Front, private val moment: (Long) -> String,
                                  private val shower: WaitingChangeNotices) {
    /** Whether the person has the app before them now, and how often it came to the front so far. */
    data class Front(val now: Boolean, val times: Int)
    private val turn = Mutex()
    /** What was told since launch, also when the file couldn't be written. */
    private var known = mapOf<String, Set<String>>()
    private var unsaved = false
    /** What a round didn't tell of because the app came to the front, by library. */
    private val left = HashMap<String, Set<String>>()

    /** Tells of what [notices] hold and this app hasn't told of: after a sync that read all the history a home shows, with the notices it left. */
    suspend fun tell(notices: SessionNotices, library: String, mine: Set<String>) = turn.withLock { run(notices, library, mine, null) }

    /** The app leaves the front: what a round left then is tried again, where it still waits in [notices]. */
    suspend fun leftFront(notices: SessionNotices, library: String, mine: Set<String>) = turn.withLock {
        left[library]?.let { run(notices, library, mine, it) }
    }

    private suspend fun run(notices: SessionNotices, library: String, mine: Set<String>, only: Set<String>?) {
        val waiting = (notices.pending.map { it.digest } + notices.waiting.map { it.id }).toSet()
        val all = HashMap(read())
        for ((of, told) in known) all[of] = all[of].orEmpty() + told
        val before = all[library].orEmpty()
        // A change that no longer waits is forgotten, and no other is. Only a sync says so.
        val told = (if (only == null) before.intersect(waiting) else before).toMutableSet()
        left.remove(library)
        val changes = waitingNotices(notices, mine, moment).filter { it.id !in told && (only == null || it.id in only) }
        fun leave(some: List<WaitingChangeNotice>) { left[library] = left[library].orEmpty() + some.map { it.id } }
        for ((index, change) in changes.withIndex()) {
            val front = front()
            if (front.now) { leave(changes.drop(index)); break }
            val shown = try { shower.show(change) } catch (e: CancellationException) { throw e } catch (_: Exception) { continue }
            if (!shown) {
                // Not allowed, or the app came to the front while that was asked.
                if (front() != front) leave(changes.drop(index))
                break
            }
            // The app came to the front meanwhile, if only for a moment: the system may not have shown it. It is tried again.
            if (front() != front) { leave(listOf(change)); continue }
            told.add(change.id)
            // Kept one by one: a stop in between repeats one at most, in the place of the first.
            all[library] = told.toSet()
            write(all)
        }
        known = all.toMap()
        if (!unsaved && told == all[library].orEmpty()) return
        if (told.isEmpty()) all.remove(library) else all[library] = told
        write(all)
    }

    /** An unreadable file only means that a change is told of again. */
    private fun read(): Map<String, Set<String>> = try {
        AtomicFile.read(file, 1 shl 20)?.let { Json.obj(String(it)) }.orEmpty().mapValues { (_, ids) -> (ids as List<*>).map { it as String }.toSet() }
    } catch (_: Exception) { mapOf() }
    private fun write(told: Map<String, Set<String>>) {
        known = told.toMap(); unsaved = true
        try { AtomicFile.write(file, Json.write(told.mapValues { it.value.sorted() }).toByteArray()); unsaved = false }
        // Tried again after the next sync; this launch still knows.
        catch (_: Exception) {}
    }
}

/** Follows a session's syncs for [WaitingChangesTold]. */
internal class WaitingChangesTeller(private val flow: DeviceLibraryFlow, private val told: WaitingChangesTold) {
    private val hearing = AtomicReference<ColophonSession?>()

    /** From now on each sync of [session] that read a home's history tells of what waits. What the launch's own sync left is told of here. */
    suspend fun hear(session: ColophonSession) {
        if (hearing.getAndSet(session) !== session) session.onNoticesSynced = { tell(session, it) }
        session.takeUnheardNotices()?.let { tell(session, it) }
    }
    private suspend fun tell(session: ColophonSession, notices: SessionNotices) {
        if (session === flow.session) session.state.value.libraryId?.let { told.tell(notices, it, flow.ownKeyIds()) }
    }
    suspend fun leftFront() {
        val state = flow.session?.state?.value ?: return
        state.libraryId?.let { told.leftFront(state.notices, it, flow.ownKeyIds()) }
    }
}

/** The keys that are this app's own: its member's, its owner key, the passkey it holds and the key it is adding. */
internal fun DeviceLibraryFlow.ownKeyIds(): Set<String> = setOfNotNull(session?.state?.value?.memberId, deviceOwnerId,
    runCatching { app.notes.read()?.passkey }.getOrNull(), waitingKey()?.id)

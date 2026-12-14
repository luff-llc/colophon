package com.luff.colophon.session

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** The library didn't open: the flow's state says why and what the person can do. */
class LibraryNotReady(val state: LibraryFlowState) : Exception("The library isn't open: ${state::class.simpleName}")

/**
 * The app's one library (foundation entry `foundation.one-library`), as the Swift SDK's `Library` has it. One per
 * process: every entry point (screens, widgets, a background job, a share) calls [ready], which opens the library once
 * however many ask at a time, and writes go through [write] into the durable [outbox], which never fails because the
 * library is opening or not known yet.
 *
 * [scope] is the process's own (an Android `Application`'s), so a write's apply outlives the screen that made it.
 */
class Library(val flow: DeviceLibraryFlow, val outbox: LibraryOutbox, private val scope: CoroutineScope) {
    private val opening = Mutex()
    private var open: Deferred<ColophonSession?>? = null

    /**
     * The open library, opening it if no one has: one open at a time, shared by every caller. What waits in the outbox
     * goes in before this returns. Throws [LibraryNotReady] when the flow stops on a screen the person must answer.
     */
    suspend fun ready(): ColophonSession {
        flow.session?.takeIf { it.hasUsableContent }?.let { session ->
            outbox.drain(session)
            return session
        }
        val pass = opening.withLock {
            open?.takeIf { it.isActive } ?: scope.async {
                flow.start()
                flow.session?.takeIf { it.hasUsableContent }
            }.also { open = it }
        }
        val session = pass.await() ?: throw LibraryNotReady(flow.state.value)
        outbox.drain(session)
        return session
    }

    /**
     * Takes a change. It is kept on this device before this returns and goes into the library in order, as soon as the
     * library can take it; the ticket's id follows its fate ([LibraryOutbox.settled], [LibraryOutbox.changes]).
     *
     * [observed]: only for a change that reflects what the person saw (a plan they edited, a note revision). Everyday
     * changes pass nothing. [coalescing]: a key naming what the change replaces (an episode's position).
     */
    suspend fun write(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null): OutboxTicket {
        val ticket = outbox.add(command, library = flow.session?.libraryId, fence = observed, coalescing = coalescing)
        scope.launch { runCatching { ready() } }
        return ticket
    }

    /** Writes [command] and waits until it is in the library (an entry point that answers only once it is made). */
    suspend fun writeAndWait(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null): OutboxFate {
        val ticket = write(command, observed, coalescing)
        if (ticket.fate != OutboxFate.Waiting) return ticket.fate
        return outbox.settled(ticket.id) ?: OutboxFate.Waiting
    }

    /** Writes [command] and waits at most [limitMs] for it to reach the library; `Waiting` when it is still kept here. */
    suspend fun write(command: DomainCommand, observed: ObservedRevision? = null, coalescing: String? = null,
                      waitingAtMostMs: Long): OutboxFate = settled(write(command, observed, coalescing), waitingAtMostMs)

    /** The ticket's fate once it leaves `Waiting`, or `Waiting` after [limitMs] (the library is still opening). */
    suspend fun settled(ticket: OutboxTicket, limitMs: Long): OutboxFate {
        if (ticket.fate != OutboxFate.Waiting) return ticket.fate
        return withTimeoutOrNull(limitMs) { outbox.settled(ticket.id) } ?: OutboxFate.Waiting
    }

    /** A home exchange finished: what was applied before it is sent. */
    suspend fun synced(atMs: Long = System.currentTimeMillis()) = outbox.synced(atMs)
}

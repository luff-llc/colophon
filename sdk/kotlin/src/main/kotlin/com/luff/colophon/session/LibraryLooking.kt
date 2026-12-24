package com.luff.colophon.session

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import kotlin.coroutines.cancellation.CancellationException

/** What [DeviceLibraryFlow.look] found. */
sealed class LookOutcome<out T> {
    data class Looked<out T>(val value: T) : LookOutcome<T>()
    /**
     * This app may not read that part. [canAllow]: this device can change the library, so the person can let it here
     * (`look(…, allowing = true)`); otherwise access is given on the library's access page. Nothing was changed.
     */
    data class NeedsAccess(val canAllow: Boolean) : LookOutcome<Nothing>()
    /** The library isn't open, went into another one, doesn't keep that part, or has no home to read it from. */
    data object Unavailable : LookOutcome<Nothing>()
    /** The read failed, or the part never reached this device whole and its home couldn't be asked. */
    data object Failed : LookOutcome<Nothing>()
}

/**
 * Side sessions over a part of the library the app doesn't open, one at a time. Each part has a folder of its own beside
 * the app's (`Looking/<library>/<part>`): its records, its session files, and `looked`, when it last had all of the
 * part. The app's key and the open session's verified history open it; nothing in it reaches the app's own records.
 */
internal class LibraryLooking(private val app: DeviceApp) {
    private val turn = Mutex()

    suspend fun <T> look(part: String, current: () -> ColophonSession?, canAllow: (ColophonSession) -> Boolean,
                         allow: (suspend (ColophonSession, String) -> Boolean)?, read: suspend (ColophonSession) -> T): LookOutcome<T> =
        try {
            if (part in app.namespaces) lookInOpen(part, current, read)
            else turn.withLock { lookBeside(part, current, canAllow, allow, read) }
        } catch (e: CancellationException) { throw e } catch (_: Exception) { LookOutcome.Failed }

    private fun usable(open: ColophonSession?): Boolean = open != null && open.hasUsableContent && open.combinedInto == null && open.libraryId != null

    private suspend fun <T> lookInOpen(part: String, current: () -> ColophonSession?, read: suspend (ColophonSession) -> T): LookOutcome<T> {
        val open = current()
        if (open == null || !usable(open)) return LookOutcome.Unavailable
        if (!reads(part, open)) {
            // What the app's own session may do is changed on the library's access page, never by a look.
            return if (part in open.declaredNamespaces()) LookOutcome.NeedsAccess(canAllow = false) else LookOutcome.Unavailable
        }
        val value = read(open)
        return if (current() === open) LookOutcome.Looked(value) else LookOutcome.Unavailable
    }

    private suspend fun <T> lookBeside(part: String, current: () -> ColophonSession?, canAllow: (ColophonSession) -> Boolean,
                                       allow: (suspend (ColophonSession, String) -> Boolean)?, read: suspend (ColophonSession) -> T): LookOutcome<T> {
        val open = current()
        if (open == null || !usable(open)) return LookOutcome.Unavailable
        val library = open.libraryId ?: return LookOutcome.Unavailable
        // The part names a folder below.
        if (!NAME.matches(part)) return LookOutcome.Unavailable
        // Each app keeps only its own records: without a home, no other app's can be here.
        if (!open.homesConfigured) return LookOutcome.Unavailable
        val folder = File(File(folder(app), library), part)
        var justAllowed = false
        if (!reads(part, open)) {
            // What an earlier look kept goes with the access.
            folder.deleteRecursively()
            if (part !in open.declaredNamespaces()) return LookOutcome.Unavailable
            // A limit set on this app is lifted on the library's access page, not from here.
            val grant = grant(open)
            if (grant == null || grant.limited || grant.import || grant.writeBudget != null || !canAllow(open)) return LookOutcome.NeedsAccess(canAllow = false)
            if (allow == null || !allow(open, part)) return LookOutcome.NeedsAccess(canAllow = true)
            // The library's own rules may hold the change for a while.
            if (!reads(part, open)) return LookOutcome.NeedsAccess(canAllow = false)
            // The home answers this app for the part once it has the change.
            withTimeoutOrNull(SYNC_LIMIT_MS) { open.syncNow() }
            justAllowed = true
        }
        val records = FolderMedium(File(folder, "records"))
        try { seed(open.worker.configuration.medium, records) } catch (e: StorageException.Conflict) { folder.deleteRecursively(); throw e }
        val homes = open.worker.homeConfigurations.map { HomeConfiguration(it.endpoint, it.label, transport = it.transport, allowsLoopbackHttp = it.allowsLoopbackHttp) }
        val side = ColophonSession(app.lookingConfiguration(part, records, File(folder, "session"), homes))
        fun isCurrent() = current() === open && open.libraryId == library
        try {
            side.restore()
            // One pass at most, and only when this look asks for it.
            side.stopSync()
            if (side.libraryId != library || !isCurrent()) return LookOutcome.Unavailable
            if (!side.hasUsableContent) return LookOutcome.Failed
            if (!upToDate(side, File(folder, "looked"), justAllowed, offline = open.state.value.syncState is HomeSyncState.Offline)) return LookOutcome.Failed
            if (!isCurrent()) return LookOutcome.Unavailable
            // The pass may have brought the end of this app's access.
            if (!side.hasUsableContent || !reads(part, side)) { folder.deleteRecursively(); return LookOutcome.NeedsAccess(canAllow = false) }
            val value = read(side)
            return if (isCurrent()) LookOutcome.Looked(value) else LookOutcome.Unavailable
        } finally {
            withContext(NonCancellable) {
                if (isCurrent()) try { side.flushCheckpoint() } catch (_: Exception) { /* read again next time */ }
                side.shutdown()
                // The app left or changed its library meanwhile: nothing of the part stays behind.
                if (!isCurrent()) folder.deleteRecursively()
            }
        }
    }

    /** Asks the home when that is due. False when the part never reached this device whole: an empty answer would say the person has nothing there. */
    private suspend fun upToDate(side: ColophonSession, looked: File, justAllowed: Boolean, offline: Boolean): Boolean {
        val last = looked.takeIf { it.isFile }?.readText()?.toLongOrNull()
        val now = app.now()
        if (!justAllowed && last != null && now - last in 0 until RECENT_MS) return true
        val whole = !offline && withTimeoutOrNull(SYNC_LIMIT_MS) {
            // A home that hasn't recorded a fresh change of access yet refuses a pass; it does so within moments.
            while (side.syncNow()) {
                if (side.homeFaults.isEmpty() && side.homeIssues.isEmpty()) return@withTimeoutOrNull true
                delay(250)
            }
            false
        } == true
        if (whole) {
            AtomicFile.write(looked, app.now().toString().toByteArray())
            return true
        }
        return last != null
    }

    /** The library's history as the open session holds it, so the side session opens the same library, as the same member. The engine verifies it again. */
    private fun seed(from: RecordMedium, into: RecordMedium) {
        val held = into.listing().map { it.path }.toSet()
        val missing = from.listing().map { it.path }.filter { path -> path !in held && HISTORY.any(path::startsWith) }
        if (missing.isNotEmpty()) into.write(missing.map { MediumWrite(it, from.read(it)) })
    }

    private fun grant(session: ColophonSession) =
        session.state.value.members.firstOrNull { it.id == session.memberId && it.revokedAt == null && !it.provisional }?.grant
    private fun reads(part: String, session: ColophonSession): Boolean = grant(session)?.let { part in it.readable } == true

    companion object {
        /** How long a look waits for the home before it reads what an earlier one kept. */
        const val SYNC_LIMIT_MS = 8_000L
        const val RECENT_MS = 300_000L
        private val NAME = Regex("[a-z0-9_][a-z0-9._]*")
        private val HISTORY = listOf("authority/", "transitions/", "vetoes/", "receipts/")
        fun folder(app: DeviceApp): File = File(app.privateDirectory, "Looking")
    }
}

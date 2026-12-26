package com.luff.colophon.session

import com.luff.colophon.ExchangeFault
import com.luff.colophon.ExchangeFaultKind

/** How the open library's sync stands ([SessionState.syncStatus]), each with when it last synced. */
sealed class LibrarySyncStatus {
    /** No home: the library lives on this device only. */
    data object DeviceOnly : LibrarySyncStatus()
    /** The last exchange finished ([atMs] null: not yet this launch). */
    data class Synced(val atMs: Long?) : LibrarySyncStatus()
    /** The home did not answer. Changes stay on this device until it does; the app tries again by itself. */
    data class Offline(val lastSyncedMs: Long?) : LibrarySyncStatus()
    /** The home answered that it can't now (busy, or a fault of its own). The app tries again by itself. */
    data class HomeBusy(val lastSyncedMs: Long?) : LibrarySyncStatus()
    /** The home answered and refused this device's changes, for a reason waiting won't fix. */
    data class Refused(val refusal: LibraryRefusal, val lastSyncedMs: Long?) : LibrarySyncStatus()
    /** The home stopped accepting this device's calls, or the exchange could not finish. */
    data class NotAccepted(val lastSyncedMs: Long?) : LibrarySyncStatus()
    /** The library has a change this version of the app can't read. Changes stay on this device until the app is updated. */
    data class UpdateNeeded(val lastSyncedMs: Long?) : LibrarySyncStatus()
}

/** Why a home refused this device's changes, as a person can act on it. */
enum class LibraryRefusal {
    HOME_FULL, NOT_PAID_FOR, ACCESS_ENDED, OTHER;

    companion object {
        /** The refusal a home's `refused:<reason>` result names, by the core's table ([LibraryReason.homeRefusal]). */
        fun of(code: String): LibraryRefusal = when (LibraryReason.homeRefusal(code)) {
            "full" -> HOME_FULL
            "needsAccess" -> NOT_PAID_FOR
            "accessEnded" -> ACCESS_ENDED
            else -> OTHER
        }
    }
}

/**
 * How the library's sync stands: from the last exchange that ended, so it doesn't change while the next one runs. The twin
 * of Swift's `DeviceLibraryFlow.syncStatus`, except that a home that answers with a fault of its own is not "offline".
 */
val SessionState.syncStatus: LibrarySyncStatus
    get() {
        if (homes.isEmpty()) return LibrarySyncStatus.DeviceOnly
        val last = lastSyncedMs
        // The connection itself failed: what an earlier exchange met says nothing about now.
        if ((settledSyncState as? HomeSyncState.Offline)?.reason.let { it != null && it != HomeWords.UNAVAILABLE }) return LibrarySyncStatus.Offline(last)
        if (homeIssues.any { it.problem == HomeProblem.Offline || it.problem is HomeProblem.TooSlow }) return LibrarySyncStatus.Offline(last)
        if (isHomeBusy(homeIssues, homeFaults)) return LibrarySyncStatus.HomeBusy(last)
        if (settledSyncState is HomeSyncState.Offline) return LibrarySyncStatus.Offline(last)
        refusal(homeIssues, homeFaults)?.let { return LibrarySyncStatus.Refused(it, last) }
        if (homeFaults.any { it.cannotReadHistory }) return LibrarySyncStatus.UpdateNeeded(last)
        return when (settledSyncState) {
            HomeSyncState.Unauthorized, is HomeSyncState.Error -> LibrarySyncStatus.NotAccepted(last)
            else -> LibrarySyncStatus.Synced(last)
        }
    }

/** Whether a home took nothing of this exchange for now, or refused what this device sent: that was no sync. */
internal fun keepsLastSync(issues: List<HomeIssue>, faults: List<HomeFault>): Boolean = isHomeBusy(issues, faults) || refusal(issues, faults) != null

private fun isHomeBusy(issues: List<HomeIssue>, faults: List<HomeFault>): Boolean =
    issues.any { it.problem is HomeProblem.HomeUnavailable || it.problem is HomeProblem.RemoteCallRefused && it.problem.retryAfterSeconds != null } ||
        faults.any { f -> f.fault.answered?.let { it >= 500 && it != FULL || it == 408 || it == 429 } == true }

/** A refusal waiting won't fix: one with `Retry-After` is a home that will answer later. */
private fun refusal(issues: List<HomeIssue>, faults: List<HomeFault>): LibraryRefusal? {
    issues.firstNotNullOfOrNull { (it.problem as? HomeProblem.RemoteCallRefused)?.takeIf { p -> p.retryAfterSeconds == null } }
        ?.let { return LibraryRefusal.of(it.code) }
    if (faults.any { it.fault.answered == FULL }) return LibraryRefusal.HOME_FULL
    return LibraryRefusal.OTHER.takeIf { faults.any { f -> f.fault.kind == ExchangeFaultKind.REFUSED || f.fault.answered?.let { it in 400..499 } == true } }
}

/** 507: the home has no room for the change. */
private const val FULL = 507
/** The status a home answered with, where that is all that is known of its answer. */
private val ExchangeFault.answered: Int? get() = if (kind == ExchangeFaultKind.STATUS) status?.toInt() else null

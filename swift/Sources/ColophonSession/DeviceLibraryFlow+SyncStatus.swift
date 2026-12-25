import ColophonKit
import ColophonKeys
import Foundation
import os

// How the open library's sync stands, for the Library row and its line: offline, refused by the home, or synced.
extension DeviceLibraryFlow {
    public var isOffline: Bool {
        guard let session else { return false }
        if case .offline = session.settledSyncState { return true }
        return session.homeIssues.contains { $0.problem.isUnavailable }
            || session.homeFaults.contains { Self.isUnavailable(status: $0.fault) }
    }

    public var syncStatus: LibrarySyncStatus {
        guard let session, session.hasConfiguredHomes else { return .deviceOnly }
        let last = session.lastSynced
        // Its homes answer and take this device's changes; only a newer version of the app gets the rest.
        if cannotFollowSince != nil { return .refused(.updateNeeded, lastSynced: last) }
        if isOffline { return .offline(lastSynced: last) }
        if let refusal = Self.refusal(in: session) { return .refused(refusal, lastSynced: last) }
        switch session.settledSyncState {
        case .unauthorized, .error: return .notAccepted(lastSynced: last)
        default: return .synced(at: last)
        }
    }

    /// Since when the library has had changes this version of the app can't read. A home between two steps looks the same
    /// for a moment, so nothing is said for an hour (the core's `STUCK_MS`).
    public var cannotFollowSince: Date? {
        guard let since = session?.cannotFollowSince, settings.now().timeIntervalSince(since) >= 3_600 else { return nil }
        return since
    }

    /// A refusal the home gave in the latest exchange that waiting won't fix (one with `Retry-After` is offline), or a
    /// status or refused fault of the engine's own.
    static func refusal(in session: ColophonSession) -> LibraryRefusal? {
        for issue in session.homeIssues {
            if case .remoteCallRefused(let code, nil) = issue.problem { return LibraryRefusal(code: code) }
        }
        return session.homeFaults.contains { $0.fault.kind == .refused || isRefusal(status: $0.fault) } ? .other : nil
    }

    /// A home answering 4xx said no; a 5xx, a timeout or "busy" is a home that will answer later: not syncing, not refused.
    private static func isRefusal(status fault: ExchangeFault) -> Bool {
        guard fault.kind == .status, let status = fault.status else { return false }
        return (400..<500).contains(status) && !isUnavailable(status: fault)
    }

    private static func isUnavailable(status fault: ExchangeFault) -> Bool {
        guard fault.kind == .status, let status = fault.status else { return false }
        return status >= 500 || status == 408 || status == 429
    }
}

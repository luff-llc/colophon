import ColophonKit
import ColophonKeys
import Foundation
import os

// How the open library's sync stands, for the Library row and its line: offline, refused by the home, or synced.
extension DeviceLibraryFlow {
    public var isOffline: Bool {
        guard let session else { return false }
        return Self.isOffline(session)
    }

    public var syncStatus: LibrarySyncStatus {
        guard let session else { return .deviceOnly }
        return Self.syncStatus(of: session, now: settings.now())
    }

    private static func isOffline(_ session: ColophonSession) -> Bool {
        if case .offline = session.settledSyncState { return true }
        return session.homeIssues.contains { $0.problem.isUnavailable }
            || session.homeFaults.contains { $0.fault.isUnavailable }
    }

    static func syncStatus(of session: ColophonSession, now: Date = Date()) -> LibrarySyncStatus {
        // The library went on in a form that this version can't read, so it exchanges nothing here (spec §1 "A stop").
        if session.phase.isStopped { return .updateNeeded(lastSynced: session.lastSynced) }
        guard session.hasConfiguredHomes else { return .deviceOnly }
        let last = session.lastSynced
        if isOffline(session) { return .offline(lastSynced: last) }
        if session.removedAtHome { return .removed(lastSynced: last) }
        if let refusal = refusal(in: session) { return .refused(refusal, lastSynced: last) }
        // Known at once where the home serves a change signed by the library's own keys that this version refuses;
        // otherwise once the home's list has said for an hour that a newer version got further.
        if session.homeFaults.contains(where: \.cannotReadHistory) || cannotFollowSince(session, now: now) != nil {
            return .updateNeeded(lastSynced: last)
        }
        switch session.settledSyncState {
        case .unauthorized, .error: return .notAccepted(lastSynced: last)
        default: return .synced(at: last)
        }
    }

    /// Since when the library has had changes this version of the app can't read, by what the home hands over or lists. A home between
    /// two steps can look the same for a moment, so nothing is said for an hour (the core's `STUCK_MS`).
    public var cannotFollowSince: Date? {
        session.flatMap { Self.cannotFollowSince($0, now: settings.now()) }
    }
    private static func cannotFollowSince(_ session: ColophonSession, now: Date) -> Date? {
        guard let since = session.cannotFollowSince, now.timeIntervalSince(since) >= 3_600 else { return nil }
        return since
    }

    /// A refusal the home gave in the latest exchange that waiting won't fix (one with `Retry-After` is offline), or a
    /// status or refused fault of the engine's own.
    static func refusal(in session: ColophonSession) -> LibraryRefusal? {
        for issue in session.homeIssues {
            if case .remoteCallRefused(let code, nil) = issue.problem { return LibraryRefusal(code: code) }
        }
        return session.homeFaults.contains { $0.fault.isRefusal } ? .other : nil
    }
}

extension ExchangeFault {
    /// The home said no: a 4xx, or a 507, which is a home without room. Waiting doesn't fix it.
    var isRefusal: Bool {
        guard kind == .status, let status else { return kind == .refused }
        return status == 507 || (400..<500).contains(status) && !isUnavailable
    }
    /// A 5xx, a timeout or "busy": a home that will answer later. Not syncing, not refused.
    var isUnavailable: Bool {
        guard kind == .status, let status else { return false }
        return status >= 500 && status != 507 || status == 408 || status == 429
    }
}

extension ColophonSession {
    /// Whether the library's home answered, in the last exchange, that this device was removed: it refused the device's
    /// own call, although the history here still lets it in. A removed device can't fetch the entry that removed it, so
    /// this is the home's word, not proof: what is here stays readable, and nothing may be deleted because of it. The
    /// device comes back only when it is let in again with a new key. (`SessionPhase.denied` is a removal this device
    /// verified itself.)
    public var removedAtHome: Bool {
        guard let main = (homes.first { $0.primary } ?? homes.first)?.id else { return false }
        return homeIssues.contains { issue in
            guard issue.home == main, case .remoteCallRefused(let code, _) = issue.problem else { return false }
            return code == "refused:revoked"
        } && homeFaults.contains { $0.home == main && $0.fault.kind == .unauthorized }
    }
}

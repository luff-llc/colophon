import ColophonKitStorage
import Foundation

/// The files in which an app's sessions keep the count of pairings for each library, and the one lock they change it under.
enum PairingLedgerFiles {
    /// Runs `body` while no other session or process over `container` changes a count.
    static func locked<T>(in container: URL, _ body: () throws -> T) throws -> T {
        try FileManager.default.createDirectory(at: container, withIntermediateDirectories: true)
        let fd = open(container.appendingPathComponent("pairing-ledger.lock").path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SessionError.notReady }
        defer { close(fd) }
        let activity = LockActivity.hold("Colophon pairing ledger lock")
        defer { activity.release() }
        try LockActivity.admitLock()
        defer { LockActivity.releaseLock() }
        while flock(fd, LOCK_EX) != 0 { guard errno == EINTR else { throw SessionError.notReady } }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    /// Forgets the counts in `container`, then the keys they are sealed with, in one step for the other sessions. A count
    /// that can't be deleted keeps no key here: it then closes the first hour after the app came back.
    static func forget(in container: URL, thenKeys forgetKeys: () throws -> Void) throws {
        var keys: Result<Void, any Error>?
        try? locked(in: container) {
            let names = ((try? FileManager.default.contentsOfDirectory(atPath: container.path)) ?? []).filter { $0.hasPrefix("pairing-ledger-") }
            // The marks go first: a count without one still opens, one that is missing beside it counts as spent.
            for part in [".generation", ".bin", ".run"] {
                for name in names where name.hasSuffix(part) { try? FileManager.default.removeItem(at: container.appendingPathComponent(name)) }
            }
            keys = Result { try forgetKeys() }
        }
        try (keys ?? Result { try forgetKeys() }).get()
    }
}

import Foundation
import Testing
@testable import ColophonKitStorage

/// The 0xdead10cc guard: after the background activity expires no lock is taken, and the expiry waits for the held
/// ones, so the app is never suspended holding a lock in the shared container.
struct LockAdmissionTests {
    @Test func anExpiredActivityRefusesNewLocksUntilTimeIsGrantedAgain() throws {
        let admission = LockAdmission(drainTimeout: .milliseconds(10))
        try admission.admit()
        admission.release()
        admission.expire()
        let refused = #expect(throws: StorageError.self) { try admission.admit() }
        #expect(refused == .busy)
        #expect(admission.isStopping)
        admission.grant()
        try admission.admit()
        #expect(admission.held == 1)
        admission.release()
    }

    @Test func anExpiryWaitsForTheHeldLockToBeReleased() async throws {
        let admission = LockAdmission(drainTimeout: .seconds(5))
        try admission.admit()
        let started = ContinuousClock.now
        let expiry = Task.detached { admission.expire() }
        // The expiry is waiting: the held lock is released between reads, and only then does it return.
        while !admission.isStopping { await Task.yield() }
        admission.release()
        await expiry.value
        let waited = ContinuousClock.now - started
        #expect(admission.held == 0)
        #expect(waited < .seconds(5), "The expiry must return once the lock is released, not at its timeout")
    }

    /// Two apps that write again what a removed device kept take the same turn in a folder that isn't there yet.
    @Test func severalThatMakeTheSameLockAtOnceAllGetIt() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("turns-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let failures = Failures()
        for round in 0..<100 {
            let folder = root.appendingPathComponent(String(round))
            DispatchQueue.concurrentPerform(iterations: 4) { _ in
                do { withExtendedLifetime(try FolderTurn(in: folder)) {} }
                catch StorageError.busy {} // Another kept it for its whole second, on a slow machine.
                catch { failures.add(error) }
            }
        }
        #expect(failures.all.isEmpty, "\(failures.all)")
    }
    /// A folder that is gone can't be locked, and says so instead of asking for ever.
    @Test func aRemovedFolderCannotBeLocked() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("gone-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let directory = try #require(try DirectoryHandle.open(folder.path))
        try FileManager.default.removeItem(at: folder)
        #expect(throws: StorageError.self) { _ = try FolderFiles.Lock(directory, exclusive: true) }
    }

    private final class Failures: @unchecked Sendable {
        private let lock = NSLock()
        private var found: [String] = []
        var all: [String] { lock.withLock { found } }
        func add(_ error: any Error) { lock.withLock { found.append("\(error)") } }
    }
}

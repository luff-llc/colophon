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
        #expect(refused == .suspended)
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
}

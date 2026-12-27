import Foundation

/// Keeps the process from being suspended while it holds a file lock. iOS kills a suspended app that holds a lock
/// on a file in a shared (app group) container (termination reason 0xdead10cc), and the library's records live in
/// one.
///
/// Two kinds of holders share one expiring activity:
/// - a whole operation (a restore, a checkpoint, an exchange) holds a token from start to end, so the many short
///   record locks inside it never start an activity each. One started after the background budget is spent expires at
///   once, and the next lock was then taken with nothing keeping the app awake;
/// - every `flock` is admitted through `admitLock()` and leaves through `releaseLock()`.
///
/// When the activity expires the app is about to be suspended: from then on no new lock is admitted (the caller gets
/// `StorageError.suspended`, which never starts a batch), and the expiry waits briefly for the locks already held to be
/// released, so the work stops between reads with nothing locked. The next activity the system grants (the app is
/// back in the foreground, or has background time again) admits locks again, and the session redoes what was refused.
public enum LockActivity {
    /// Holds the activity until the returned token is released (or deinitialized).
    public static func hold(_ reason: String) -> Token { Token(reason) }

    /// True after the activity expired and until the system grants a new one: the app is being suspended.
    public static var isStopping: Bool { LockAdmission.shared.isStopping }

    /// Admits one file lock, or refuses it with `StorageError.suspended` while the app is being suspended.
    public static func admitLock() throws { try LockAdmission.shared.admit() }
    public static func releaseLock() { LockAdmission.shared.release() }

    /// Runs `work` as soon as locks are admitted: now, or when the system next gives the app time.
    package static func whenAdmitting(_ work: @escaping @Sendable () -> Void) { LockAdmission.shared.whenAdmitting(work) }

    public final class Token: @unchecked Sendable {
        private var released = false
        private let lock = NSLock()
        init(_ reason: String) { LockActivity.begin(reason) }
        public func release() {
            lock.lock(); defer { lock.unlock() }
            guard !released else { return }
            released = true
            LockActivity.end()
        }
        deinit { release() }
    }

    #if os(iOS) || os(visionOS) || os(watchOS) || os(tvOS)
    nonisolated(unsafe) private static var held = 0
    /// Set while an activity is live. One that expired is gone even while holders remain: the next holder asks again.
    nonisolated(unsafe) private static var finished: DispatchSemaphore?
    private static let state = NSLock()

    private static func begin(_ reason: String) {
        state.lock(); defer { state.unlock() }
        held += 1
        guard finished == nil else { return }
        let done = DispatchSemaphore(value: 0)
        finished = done
        // The block runs on its own thread for as long as it does not return: that is the activity. On expiry it is
        // called again with `true`, on another thread.
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
            if expired {
                state.lock(); if finished === done { finished = nil }; state.unlock()
                LockAdmission.shared.expire()
                done.signal()
                return
            }
            LockAdmission.shared.grant()
            done.wait()
        }
    }

    private static func end() {
        state.lock(); defer { state.unlock() }
        held -= 1
        guard held == 0 else { return }
        finished?.signal()
        finished = nil
    }
    #else
    private static func begin(_: String) {}
    private static func end() {}
    #endif
}

/// Which file locks may be taken: none while the app is being suspended. Its own type so tests can drive one without
/// touching the process's.
package final class LockAdmission: @unchecked Sendable {
    package static let shared = LockAdmission()
    private let state = NSLock()
    private var stopping = false
    private var locks = 0
    private var drained: DispatchSemaphore?
    private var refused: [@Sendable () -> Void] = []
    /// How long an expiry waits for the locks already held: well inside the few seconds iOS allows.
    private let drainTimeout: DispatchTimeInterval

    package init(drainTimeout: DispatchTimeInterval = .milliseconds(1500)) { self.drainTimeout = drainTimeout }

    package var isStopping: Bool { state.lock(); defer { state.unlock() }; return stopping }
    package var held: Int { state.lock(); defer { state.unlock() }; return locks }

    package func admit() throws {
        state.lock(); defer { state.unlock() }
        guard !stopping else { throw StorageError.suspended }
        locks += 1
    }

    package func release() {
        state.lock(); defer { state.unlock() }
        locks -= 1
        if locks == 0 { drained?.signal(); drained = nil }
    }

    /// The system gave time again: locks are admitted.
    package func grant() {
        state.lock(); stopping = false; let redo = refused; refused = []; state.unlock()
        for work in redo { work() }
    }

    /// Runs `work` now while locks are admitted, else at the next grant: for work a refused lock left undone.
    package func whenAdmitting(_ work: @escaping @Sendable () -> Void) {
        state.lock()
        if stopping { refused.append(work); state.unlock(); return }
        state.unlock()
        work()
    }

    /// The activity expired: refuse new locks and wait (bounded) for the held ones to go.
    package func expire() {
        state.lock()
        stopping = true
        let wait: DispatchSemaphore? = locks > 0 ? DispatchSemaphore(value: 0) : nil
        if let wait { drained = wait }
        state.unlock()
        _ = wait?.wait(timeout: .now() + drainTimeout)
    }
}

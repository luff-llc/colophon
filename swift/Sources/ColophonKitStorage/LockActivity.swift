import Foundation

/// Keeps the process from being suspended while it holds a file lock. iOS kills a suspended app that holds a lock
/// on a file in a shared (app group) container (termination reason 0xdead10cc), and the library's records live in
/// one. Every `flock` the SDK takes holds this activity until it is released. One expiring activity covers all
/// locks held at once, so frequent short locks start no new activity each.
public enum LockActivity {
    /// Holds the activity until the returned token is released (or deinitialized).
    public static func hold(_ reason: String) -> Token { Token(reason) }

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
    nonisolated(unsafe) private static var finished: DispatchSemaphore?
    private static let state = NSLock()

    private static func begin(_ reason: String) {
        state.lock(); defer { state.unlock() }
        held += 1
        guard held == 1 else { return }
        let done = DispatchSemaphore(value: 0)
        finished = done
        // The block runs on its own thread for as long as it does not return: that is the activity. On expiry it is
        // called again with `true`; returning then lets the system suspend (nothing more can be done for the lock).
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
            guard !expired else { return }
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

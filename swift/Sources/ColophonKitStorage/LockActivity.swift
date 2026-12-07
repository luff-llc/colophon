import Foundation

/// Keeps the process from being suspended while it holds a file lock. iOS kills a suspended app that holds a lock
/// on a file in a shared (app group) container (termination reason 0xdead10cc), and the library's records live in
/// one. Every `flock` the SDK takes holds this activity until it is released. One expiring activity covers all
/// locks held at once, so frequent short locks start no new activity each.
public enum LockActivity {
    /// Holds the activity until the returned token is released (or deinitialized).
    public static func hold(_ reason: String) -> Token { Token(reason, state: shared) }

    public final class Token: @unchecked Sendable {
        private var released = false
        private let lock = NSLock()
        private let state: State?
        init(_ reason: String, state: State?) {
            self.state = state
            state?.begin(reason)
        }
        public func release() {
            lock.lock(); defer { lock.unlock() }
            guard !released else { return }
            released = true
            state?.end()
        }
        deinit { release() }
    }

    #if os(iOS) || os(visionOS) || os(watchOS) || os(tvOS)
    private static let shared: State? = State()
    #else
    private static let shared: State? = nil
    #endif

    final class State: @unchecked Sendable {
        private let lock = NSLock()
        private var held = 0
        private var finished: DispatchSemaphore?

        var snapshot: (holds: Int, activity: DispatchSemaphore?) {
            lock.withLock { (held, finished) }
        }

        fileprivate func begin(_ reason: String) {
            lock.lock(); defer { lock.unlock() }
            held += 1
            guard held == 1 else { return }
            let done = DispatchSemaphore(value: 0)
            finished = done
            #if os(iOS) || os(visionOS) || os(watchOS) || os(tvOS)
            // The block runs on its own thread for as long as it does not return: that is the activity. On expiry it is
            // called again with `true`; returning then lets the system suspend (nothing more can be done for the lock).
            ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
                guard !expired else { return }
                done.wait()
            }
            #endif
        }

        fileprivate func end() {
            lock.lock(); defer { lock.unlock() }
            held -= 1
            guard held == 0 else { return }
            finished?.signal()
            finished = nil
        }
    }
}

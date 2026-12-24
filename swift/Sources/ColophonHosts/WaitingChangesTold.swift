import ColophonSession
import Foundation
import os

/// What this device has told its person about changes waiting to take effect, per library: each change once. Kept in a
/// file, so a relaunch does not repeat one.
final class WaitingChangesTold: Sendable {
    private let file: URL
    private let lock = OSAllocatedUnfairLock()

    init(file: URL) { self.file = file }

    func untold(_ waiting: [WaitingNotice], library: String) -> [WaitingNotice] {
        let told = lock.withLock { read()[library] } ?? []
        return waiting.filter { !told.contains($0.id) }
    }

    func mark(_ id: String, library: String) throws {
        try lock.withLock {
            var all = read()
            // The newest hundred are enough: a change waits days, and an old one is not waiting any more.
            all[library] = Array((all[library, default: []] + [id]).suffix(100))
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(all).write(to: file, options: .atomic)
        }
    }

    /// An unreadable file only means a change may be told of twice.
    private func read() -> [String: [String]] {
        (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode([String: [String]].self, from: $0) } ?? [:]
    }
}

/// The words for one change that waits: of the law, or a key change of a library from before changes of law.
struct WaitingNotice: Equatable, Sendable {
    let id: String
    let title: String
    let message: String

    /// Who can still stop the change.
    enum Stop { case here, elsewhere, nobody }

    init(id: String, keys: Bool, dueMs: Int64?, stop: Stop, now: Date = Date()) {
        self.id = id
        title = keys ? "Your library's keys are changing" : "Access to your library is changing"
        let due = dueMs.map { Date(timeIntervalSince1970: Double($0) / 1000) }
        let when = due.map { $0 > now ? "It can take effect from \($0.formatted(date: .abbreviated, time: .shortened)). " : "It is about to take effect. " } ?? ""
        let what = switch stop {
        case .here: "Open the app to stop it if it isn't yours."
        case .elsewhere: "If it isn't yours, stop it on a device that manages the library."
        case .nobody: "It can no longer be stopped. Open the app to see it."
        }
        message = when + what
    }

    static func list(_ notices: SessionNotices, now: Date = Date()) -> [WaitingNotice] {
        notices.pending.map {
            let late = $0.vetoDeadlineMs.map { Double($0) / 1000 <= now.timeIntervalSince1970 } ?? false
            return WaitingNotice(id: $0.digest, keys: true, dueMs: $0.dueMs, stop: late ? .nobody : $0.vetoable ? .here : .elsewhere, now: now)
        }
            + notices.waiting.map {
                WaitingNotice(id: $0.id, keys: $0.recovery || $0.homes || !$0.addsKeys.isEmpty || !$0.dropsKeys.isEmpty, dueMs: $0.dueMs,
                              stop: notices.mayCancelWaiting ? .here : .elsewhere, now: now)
            }
    }
}

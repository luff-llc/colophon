import ColophonSession
import Foundation
import os

/// What this device has told its person about changes waiting to take effect, per library: each change once. Kept in a
/// file, so a relaunch does not repeat one.
final class WaitingChangesTold: Sendable {
    /// The push address the app registered last.
    struct Push: Codable, Equatable { let token: Data; let topic: String; let development: Bool; let reaches: String }
    private struct Entry: Codable {
        var push: Push?
        var told: [String] = []
    }
    private let file: URL
    private let lock = OSAllocatedUnfairLock()

    init(file: URL) { self.file = file }

    func untold(_ waiting: [WaitingNotice], library: String) -> [WaitingNotice] {
        let told = lock.withLock { read()[library] }?.told ?? []
        return waiting.filter { !told.contains($0.id) }
    }

    func mark(_ id: String, library: String) throws {
        // The newest hundred are enough: a change waits days, and an old one is not waiting any more.
        try update(library) { $0.told = Array(($0.told + [id]).suffix(100)) }
    }

    func push(library: String) -> Push? { lock.withLock { read()[library] }?.push }
    func setPush(_ push: Push, library: String) throws { try update(library) { $0.push = push } }

    private func update(_ library: String, _ change: @Sendable (inout Entry) -> Void) throws {
        try lock.withLock {
            var all = read()
            change(&all[library, default: Entry()])
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(all).write(to: file, options: .atomic)
        }
    }

    /// An unreadable file only means a change may be told of twice.
    private func read() -> [String: Entry] {
        (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode([String: Entry].self, from: $0) } ?? [:]
    }
}

/// The words for one change that waits: of the law, or a key change of a library from before changes of law.
struct WaitingNotice: Equatable, Sendable {
    let id: String
    let title: String
    let message: String

    init(id: String, keys: Bool, dueMs: Int64?, stoppable: Bool, now: Date = Date()) {
        self.id = id
        title = keys ? "Your library's keys are changing" : "Access to your library is changing"
        let due = dueMs.map { Date(timeIntervalSince1970: Double($0) / 1000) }
        let when = due.map { $0 > now ? "It takes effect \($0.formatted(date: .abbreviated, time: .shortened)). " : "It is about to take effect. " } ?? ""
        // A device that can't stop the change is not told to.
        message = when + (stoppable ? "Open the app to stop it if it isn't yours."
                                    : "If it isn't yours, stop it on a device that manages the library.")
    }

    static func list(_ notices: SessionNotices, now: Date = Date()) -> [WaitingNotice] {
        notices.pending.map { WaitingNotice(id: $0.digest, keys: true, dueMs: $0.dueMs, stoppable: $0.vetoable, now: now) }
            + notices.waiting.map {
                WaitingNotice(id: $0.id, keys: $0.recovery || $0.homes || !$0.addsKeys.isEmpty || !$0.dropsKeys.isEmpty, dueMs: $0.dueMs,
                              stoppable: notices.mayCancelWaiting, now: now)
            }
    }
}

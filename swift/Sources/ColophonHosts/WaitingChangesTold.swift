import ColophonSession
import Foundation
import os

/// What this device has told its person about changes waiting to take effect, per library: each change once, and none
/// while a home pushes to the app. Kept in a file, so a relaunch does not repeat one.
final class WaitingChangesTold: Sendable {
    private struct Entry: Codable {
        var pushed = false
        var told: [String] = []
    }
    private let file: URL
    private let lock = OSAllocatedUnfairLock()

    init(file: URL) { self.file = file }

    /// The changes to tell of now. One already in effect is past telling.
    func untold(_ waiting: [WaitingChange], library: String, now: Date = Date()) -> [WaitingChange] {
        let entry = lock.withLock { read()[library] } ?? Entry()
        guard !entry.pushed else { return [] }
        return waiting.filter { !entry.told.contains($0.id) && $0.due > now }
    }

    func mark(_ change: WaitingChange, library: String) throws {
        // The newest hundred are enough: a change waits days, and an old one is not waiting any more.
        try update(library) { $0.told = Array(($0.told + [change.id]).suffix(100)) }
    }

    func setPushed(_ pushed: Bool, library: String) throws { try update(library) { $0.pushed = pushed } }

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

extension WaitingChange {
    var due: Date { Date(timeIntervalSince1970: Double(dueMs) / 1000) }
    /// The change is to the library's own keys or homes, not to who else can use it.
    private var changesKeys: Bool { recovery || homes || !addsKeys.isEmpty || !dropsKeys.isEmpty }
    var title: String { changesKeys ? "Your library's keys are changing" : "Access to your library is changing" }
    var message: String {
        "It takes effect \(due.formatted(date: .abbreviated, time: .shortened)). Open the app to stop it if it isn't yours."
    }
}

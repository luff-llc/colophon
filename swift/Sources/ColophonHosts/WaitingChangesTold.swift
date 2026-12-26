import ColophonSession
import Foundation
import os
import UserNotifications

/// Tells the person of changes waiting to take effect while the app is not in front: each change once per app, also
/// across relaunches. In front, the app's own notice cards show them.
actor WaitingChangesTold {
    /// Whether the person has the app before them now, and how often it came to the front so far.
    struct Front: Equatable, Sendable { var now: Bool; var times: Int }
    private let file: URL
    private let front: @Sendable () async -> Front
    /// Shows one notification; false when the person hasn't allowed them. The same identifier replaces the earlier one, and
    /// the change's digest is also what a home gives Apple for its push.
    private let show: @Sendable (_ identifier: String, WaitingNotification) async throws -> Bool
    private var last: Task<Void, Never>?
    /// What was told since launch, also when the file couldn't be written.
    private var known: [String: Set<String>] = [:]
    private var unsaved = false
    /// What a round didn't tell of because the app came to the front, by library.
    private var left: [String: Set<String>] = [:]
    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    init(file: URL, front: @escaping @Sendable () async -> Front,
         show: @escaping @Sendable (String, WaitingNotification) async throws -> Bool) {
        self.file = file; self.front = front; self.show = show
    }

    /// Tells of what `notices` hold and this app hasn't told of. Call it after a sync that read all the history a home shows,
    /// with the notices that sync left. Calls run one after the other, so two of them never tell of the same change.
    func tell(_ notices: SessionNotices, library: String, mine: Set<String> = []) async {
        let task = Task { [last] in
            await last?.value
            await run(notices, library: library, mine: mine)
        }
        last = task
        await task.value
    }

    /// Call it when the app leaves the front, with the notices its session shows: what a round left then is tried again,
    /// where it still waits.
    func leftFront(_ notices: SessionNotices, library: String, mine: Set<String> = []) async {
        let task = Task { [last] in
            await last?.value
            guard let left = left[library] else { return }
            await run(notices, library: library, mine: mine, only: left)
        }
        last = task
        await task.value
    }

    private func run(_ notices: SessionNotices, library: String, mine: Set<String>, only: Set<String>? = nil) async {
        let waiting = Set(notices.pending.map(\.digest) + notices.waiting.map(\.id))
        var all = read().merging(known) { $0.union($1) }
        let before = all[library] ?? []
        // A change that no longer waits is forgotten, and no other is. Only a sync says so.
        var told = only == nil ? before.intersection(waiting) : before
        left[library] = nil
        let changes = GateModel.waitingNotifications(notices, mine: mine).filter {
            !told.contains($0.change) && only?.contains($0.change) != false
        }
        for (index, change) in changes.enumerated() {
            let front = await front()
            guard !front.now else {
                left[library, default: []].formUnion(changes[index...].map(\.change))
                break
            }
            do {
                guard try await show(change.change, change) else {
                    // Not allowed, or the app came to the front while that was asked.
                    if await self.front() != front { left[library, default: []].formUnion(changes[index...].map(\.change)) }
                    break
                }
            } catch {
                Self.log.error("a waiting change was not shown: \(String(describing: error), privacy: .public)")
                continue
            }
            // The app came to the front meanwhile, if only for a moment: the system may not have shown it.
            // It is tried again, and the others go on.
            guard await self.front() == front else {
                left[library, default: []].insert(change.change)
                continue
            }
            told.insert(change.change)
            // Kept one by one: a stop in between repeats one at most, in the place of the first.
            all[library] = told
            write(all)
        }
        known = all
        guard unsaved || told != all[library] ?? [] else { return }
        all[library] = told.isEmpty ? nil : told
        write(all)
    }

    /// An unreadable file only means that a change is told of again.
    private func read() -> [String: Set<String>] {
        (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode([String: Set<String>].self, from: $0) } ?? [:]
    }
    private func write(_ told: [String: Set<String>]) {
        known = told; unsaved = true
        do {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            // Readable while the phone is locked, when most of this happens.
            #if os(iOS) || os(visionOS)
            try JSONEncoder().encode(told).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try JSONEncoder().encode(told).write(to: file, options: .atomic)
            #endif
            unsaved = false
        } catch { Self.log.error("what was told could not be saved: \(String(describing: error), privacy: .public)") }
    }

    /// Through the system. The library never asks for permission: the app does, when it suits its person.
    @Sendable static func notify(_ identifier: String, _ change: WaitingNotification,
                                 unless inFront: @Sendable () async -> Bool) async throws -> Bool {
        #if os(iOS) || os(macOS) || os(visionOS)
        // The notification center exists only in an app, not in a test runner or a command line tool.
        guard Bundle.main.bundleURL.pathExtension == "app" else { return false }
        let center = UNUserNotificationCenter.current()
        guard [.authorized, .provisional].contains(await center.notificationSettings().authorizationStatus) else { return false }
        // Asking took a moment: in front, the app's cards show it.
        guard await !inFront() else { return false }
        let content = UNMutableNotificationContent()
        content.title = change.title
        content.body = change.body
        content.sound = .default
        try await center.add(UNNotificationRequest(identifier: identifier, content: content, trigger: nil))
        return true
        #else
        return false
        #endif
    }
}

import CryptoKit
import Foundation
import os

/// What became of one change written through the outbox.
public enum OutboxFate: Sendable, Equatable {
    /// Kept on this device; it goes into the library as soon as the library can take it.
    case waiting
    /// In the library on this device (a signed operation). Homes receive it on the next exchange.
    case applied(operationID: String)
    /// A home has it: an exchange finished after it was applied.
    case sent(operationID: String)
    /// Never made, for this reason. Nothing is dropped silently: the reason says what still works and the way on.
    case refused(LibraryReason)
    /// A newer change with the same coalescing key took its place before it was applied (positions).
    case replaced(by: UUID)

    public var isFinal: Bool {
        switch self {
        case .waiting, .applied: false
        case .sent, .refused, .replaced: true
        }
    }
}

/// A change the outbox took, and its fate when it was taken.
public struct OutboxTicket: Sendable, Hashable {
    public let id: UUID
    public let fate: OutboxFate
    public static func == (a: Self, b: Self) -> Bool { a.id == b.id && a.fate == b.fate }
    public func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

/// One change of fate.
public struct OutboxChange: Sendable, Equatable {
    public let id: UUID
    public let fate: OutboxFate
}

/// The device's outbox (foundation entry `foundation.outbox`). A write is accepted whenever it is made: opening,
/// syncing, before the first unlock, with the phone locked. It is kept on disk before `add` returns, sealed with a key
/// the device keeps in its keychain (after first unlock, this device only, never in a backup), and applied in order once
/// the library can take it. Everyday changes carry no revision fence: they apply over whatever the library holds then.
/// A change that reflects what the person saw (a plan they edited, a note revision) opts in with a fence, and is refused
/// with `LibraryReason.changedSinceSeen` rather than applied over a change made since.
///
/// A kind whose heads an earlier waiting change moves has an `OutboxRule` (finishes, one after another).
///
/// The outbox holds changes for one library: a change made before the device's library is known is bound to the first
/// library it is applied to; one made for a library this device no longer has open is refused (`forAnotherLibrary`), never
/// applied to another.
public actor LibraryOutbox {
    struct Fence: Codable, Equatable, Sendable {
        let context: UUID
        let revision: UInt64
        let namespaces: [String: UInt64]
        var observed: ObservedRevision { ObservedRevision(context: context, revision: revision, namespaces: namespaces) }
    }

    struct Entry: Codable, Equatable, Sendable {
        let id: UUID
        var library: String?
        var command: DomainCommand
        let fence: Fence?
        let coalesce: String?
        let made: Date
    }

    private struct Stored: Codable { var entries: [Entry] }

    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")
    private static let keyName = "colophon.outbox"

    public nonisolated let file: URL
    public nonisolated let capacity: Int
    private let secrets: any DeviceSecretStore
    private let rules: [any OutboxRule]
    private var key: SymmetricKey?
    private var loaded = false
    private var entries: [Entry] = []
    /// Entries a run is applying now: never coalesced over, never applied twice.
    private var inFlight: Set<UUID> = []
    private var fates: [UUID: OutboxFate] = [:]
    private var fateOrder: [UUID] = []
    private var appliedAt: [(id: UUID, operation: String, at: Date)] = []
    /// The changes this run put into the library, newest last, for a change with a rule whose writer had not read them yet.
    private var landed: [(library: String?, command: DomainCommand, operation: String)] = []
    private var watchers: [UUID: AsyncStream<OutboxChange>.Continuation] = [:]
    private var draining: Task<Void, Never>?
    private var drainAgain = false
    private var drainingContext: UUID?

    /// `folder` is the app's private container (never the shared records). `capacity` bounds what may wait.
    /// `rules`: the kinds that follow the changes made before them while they wait.
    public init(folder: URL, secrets: any DeviceSecretStore, capacity: Int = 4_096, rules: [any OutboxRule] = []) {
        file = folder.appendingPathComponent("outbox.sealed")
        self.secrets = secrets
        self.capacity = max(16, capacity)
        self.rules = rules
    }

    // MARK: Taking changes

    /// Takes `command`, kept on disk before this returns. `library` is the library it is for when the caller knows it.
    /// `fence`: only for a change that reflects what the person saw. `coalescing`: a key naming what the change
    /// replaces (an episode's position); a waiting change with the same key gives way to this one.
    @discardableResult
    public func add(_ command: DomainCommand, library: String? = nil, fence: ObservedRevision? = nil,
                    coalescing key: String? = nil, made: Date = Date()) -> OutboxTicket {
        loadIfNeeded()
        var command = command
        if let rule = rule(for: command) {
            for change in landed where library == nil || change.library == library {
                command = rule.following(change.command, as: change.operation, command)
            }
        }
        let entry = Entry(id: UUID(), library: library, command: command,
                          fence: fence.map { Fence(context: $0.context, revision: $0.revision, namespaces: $0.namespaces) },
                          coalesce: key, made: made)
        if let key, let index = entries.firstIndex(where: { $0.coalesce == key && !inFlight.contains($0.id) && $0.library == library }) {
            let old = entries.remove(at: index)
            setFate(.replaced(by: entry.id), for: old.id)
        } else if entries.count >= capacity {
            Self.log.error("outbox full: \(self.entries.count, privacy: .public) waiting; \(command.kind, privacy: .public) refused")
            let fate = OutboxFate.refused(.tooManyWaiting)
            setFate(fate, for: entry.id)
            return OutboxTicket(id: entry.id, fate: fate)
        }
        entries.append(entry)
        setFate(.waiting, for: entry.id)
        save()
        return OutboxTicket(id: entry.id, fate: .waiting)
    }

    /// The last fate known for `id` (recent changes only; a final fate is kept until 512 newer ones).
    public func fate(of id: UUID) -> OutboxFate? { fates[id] }

    /// How many changes wait to go into the library.
    public var waitingCount: Int { loadIfNeeded(); return entries.count }

    /// Every change of fate from now on.
    public func changes() -> AsyncStream<OutboxChange> {
        let (stream, continuation) = AsyncStream<OutboxChange>.makeStream(bufferingPolicy: .bufferingNewest(256))
        let id = UUID()
        watchers[id] = continuation
        continuation.onTermination = { [weak self] _ in Task { await self?.unwatch(id) } }
        return stream
    }

    /// Waits for the fate of `id` to be final, or `applied` (an entry point that needs the change in the library before
    /// it answers). Returns at once for an unknown id.
    public func settled(_ id: UUID, untilApplied: Bool = true) async -> OutboxFate? {
        let stream = changes()
        if let fate = fates[id], fate.isFinal || (untilApplied && fate != .waiting) { return fate }
        guard fates[id] != nil else { return nil }
        for await change in stream where change.id == id {
            if change.fate.isFinal || (untilApplied && change.fate != .waiting) { return change.fate }
        }
        return fates[id]
    }

    // MARK: Applying

    /// Applies what waits, in order, into `session`, as far as it can take them now. Returns when this pass stops: all
    /// applied, or the library can't take the next one yet (it is kept, and the next pass starts from it). A call while
    /// a pass runs makes that pass look again before it ends, unless it runs for another session: then this one follows.
    /// `continuing`: a library whose records are all in the open one now (`DeviceLibraryFlow.continuedLibrary`): a change
    /// made there goes into the open library, never refused as another library's.
    public func drain(into session: ColophonSession, continuing earlier: String? = nil) async {
        let context = await session.context
        while let draining {
            let same = drainingContext == context
            if same { drainAgain = true }
            await draining.value
            if same { return }
        }
        drainAgain = true
        drainingContext = context
        let task = Task { await self.runDrain(session, continuing: earlier) }
        draining = task
        await task.value
    }

    private func runDrain(_ session: ColophonSession, continuing earlier: String?) async {
        defer { draining = nil }
        loadIfNeeded()
        while drainAgain {
            drainAgain = false
            var attempts = 0
            while let run = nextRun(), attempts < 3 {
                switch await apply(run, into: session, continuing: earlier) {
                case .progressed: attempts = 0
                case .retry: attempts += 1
                case .blocked: return
                }
            }
        }
    }

    private enum RunResult { case progressed, retry, blocked }

    /// The next entries to apply together: one fenced entry, or one with a rule, alone; or the others before the next such.
    private func nextRun() -> [Entry]? {
        guard let first = entries.first(where: { !inFlight.contains($0.id) }) else { return nil }
        if first.fence != nil || rule(for: first.command) != nil { return [first] }
        var run: [Entry] = []
        for entry in entries where !inFlight.contains(entry.id) {
            guard entry.fence == nil, rule(for: entry.command) == nil, run.count < ColophonSession.maximumBatchCount else { break }
            run.append(entry)
        }
        return run
    }

    private func apply(_ run: [Entry], into session: ColophonSession, continuing earlier: String?) async -> RunResult {
        let (open, library, observed) = await MainActor.run {
            (session.hasUsableContent, session.libraryID, session.observedRevision)
        }
        guard open, let library else { return .blocked }
        var run = run
        // Bind changes made before the library was known, or in the library this one took the place of; refuse those
        // made for another library.
        for (index, entry) in run.enumerated().reversed() {
            if entry.library == nil || (earlier != nil && entry.library == earlier) { bind(entry.id, to: library); run[index].library = library }
            else if entry.library != library {
                finish(entry.id, .refused(.forAnotherLibrary))
                run.remove(at: index)
            }
        }
        guard !run.isEmpty else { save(); return .progressed }
        // A change for a part this library hasn't opened to this device yet (`DeviceLibraryFlow.openParts`) would be
        // refused for good. It waits here instead: the part opens when a key of the library adds it.
        if await MainActor.run(body: { run.contains { !session.hasOpened($0.command.namespace) } }) { save(); return .blocked }
        let ids = run.map(\.id)
        inFlight.formUnion(ids)
        defer { inFlight.subtract(ids); save() }

        // An earlier attempt can have stored a change and stopped before it left the outbox.
        do {
            let stored = try await session.storedChanges(ids)
            for entry in run { if let operation = stored[entry.id] { _ = settle(entry, .saved(operationID: operation)) } }
            run.removeAll { stored[$0.id] != nil }
        } catch {
            Self.log.notice("outbox kept \(run.count, privacy: .public) changes: \(Self.kind(of: error), privacy: .public)")
            return .blocked
        }
        guard !run.isEmpty else { return .progressed }

        if run.count == 1, let entry = run.first, let fence = entry.fence {
            guard fence.context == observed.context else { finish(entry.id, .refused(.changedSinceSeen)); return .progressed }
            do {
                let receipt = try await session.perform(entry.command, observed: fence.observed, queued: entry.id)
                return settle(entry, receipt)
            } catch {
                return refuseOrKeep(entry, error, fenced: true)
            }
        }
        var commands = run.map(\.command)
        if run.count == 1, let rule = rule(for: commands[0]) {
            // Read after `observed`: the write is refused, and this pass starts again, if the library moved since.
            do { commands = [try await rule.current(commands[0], in: session)] }
            catch SessionError.staleRevision { return .retry }
            catch { return refuseOrKeep(run[0], error, fenced: false) }
        }
        do {
            let receipts = try await session.perform(commands, observed: observed, queued: run.map(\.id))
            var result = RunResult.progressed
            for (entry, receipt) in zip(run, receipts) {
                if settle(entry, receipt) == .blocked { result = .blocked }
            }
            return result
        } catch let interruption as BatchInterruption {
            for (entry, receipt) in zip(run, interruption.receipts) { _ = settle(entry, receipt) }
            guard interruption.index < run.count else { return .blocked }
            return refuseOrKeep(run[interruption.index], interruption.error, fenced: false)
        } catch SessionError.staleRevision {
            // The library moved between reading its revision and writing: read it again.
            return .retry
        } catch {
            Self.log.notice("outbox kept \(run.count, privacy: .public) changes: \(Self.kind(of: error), privacy: .public)")
            return .blocked
        }
    }

    private func settle(_ entry: Entry, _ receipt: WriteReceipt) -> RunResult {
        switch receipt {
        case .saved(let operation):
            follow(entry, as: operation)
            finish(entry.id, .applied(operationID: operation))
            appliedAt.append((entry.id, operation, Date()))
            if appliedAt.count > 1_024 { appliedAt.removeFirst(appliedAt.count - 1_024) }
            return .progressed
        case .queued:
            return .blocked
        }
    }

    private func rule(for command: DomainCommand) -> (any OutboxRule)? { rules.first { $0.covers(command) } }

    /// What still waits after `change` follows it, kept by the save that removes `change`; so does what is added later by a
    /// writer that had not read it.
    private func follow(_ change: Entry, as operation: String) {
        guard !rules.isEmpty else { return }
        // What went into another library before says nothing about this one. Back in the first one, a change added late
        // is checked against that library's own heads when it is applied (`OutboxRule.current`).
        if landed.last?.library != change.library { landed = [] }
        landed.append((change.library, change.command, operation))
        if landed.count > 256 { landed.removeFirst(landed.count - 256) }
        guard let index = entries.firstIndex(where: { $0.id == change.id }) else { return }
        for later in entries.indices.dropFirst(index + 1) where !inFlight.contains(entries[later].id) {
            guard entries[later].library == nil || entries[later].library == change.library,
                  let rule = rule(for: entries[later].command) else { continue }
            entries[later].command = rule.following(change.command, as: operation, entries[later].command)
        }
    }

    /// A refusal the library's rules or the command itself gave is final; anything that waiting can fix keeps the entry.
    private func refuseOrKeep(_ entry: Entry, _ error: any Error, fenced: Bool) -> RunResult {
        if let reason = Self.finalReason(error, fenced: fenced) {
            Self.log.notice("outbox refused \(entry.command.kind, privacy: .public): \(reason.code, privacy: .public) (\(Self.kind(of: error), privacy: .public))")
            finish(entry.id, .refused(reason))
            return .progressed
        }
        Self.log.notice("outbox kept \(entry.command.kind, privacy: .public): \(Self.kind(of: error), privacy: .public)")
        return .blocked
    }

    /// The reason a change will never be made, or nil when the library may take it later (it is locked, opening, busy,
    /// its keys are not available yet, the store refused for now, a newer app wrote the library).
    nonisolated static func finalReason(_ error: any Error, fenced: Bool) -> LibraryReason? {
        switch error {
        case SessionError.staleRevision where fenced: .changedSinceSeen
        case SessionError.invalidCommand(_): .invalidChange
        case ColophonError.denied, ColophonError.refused: .writeRefused
        case ColophonError.malformed, ColophonError.wrongObject, ColophonError.bound: .invalidChange
        default: nil
        }
    }

    nonisolated static func kind(of error: any Error) -> String {
        switch error {
        case let colophon as ColophonError: "ColophonError.\(colophon.code)"
        case let session as SessionError: "SessionError.\(session)"
        default: String(describing: type(of: error))
        }
    }

    /// An exchange with a home finished at `date`: every change applied before it is sent.
    public func synced(at date: Date) {
        let sent = appliedAt.filter { $0.at <= date }
        appliedAt.removeAll { $0.at <= date }
        for item in sent { setFate(.sent(operationID: item.operation), for: item.id) }
    }

    // MARK: Fates

    private func bind(_ id: UUID, to library: String) {
        guard let index = entries.firstIndex(where: { $0.id == id }) else { return }
        entries[index].library = library
    }

    private func finish(_ id: UUID, _ fate: OutboxFate) {
        entries.removeAll { $0.id == id }
        setFate(fate, for: id)
    }

    private func setFate(_ fate: OutboxFate, for id: UUID) {
        if fates[id] == nil { fateOrder.append(id) }
        fates[id] = fate
        if fateOrder.count > 512 + entries.count {
            let stale = fateOrder.prefix(fateOrder.count - 512 - entries.count).filter { fates[$0]?.isFinal ?? true }
            for id in stale { fates[id] = nil }
            fateOrder.removeAll { fates[$0] == nil }
        }
        for watcher in watchers.values { watcher.yield(OutboxChange(id: id, fate: fate)) }
    }

    private func unwatch(_ id: UUID) { watchers[id] = nil }

    // MARK: Keeping

    private func sealingKey() -> SymmetricKey? {
        if let key { return key }
        guard let bytes = try? secrets.key(for: Self.keyName) else { return nil }
        let key = bytes.withUnsafeBytes { SymmetricKey(data: Data($0)) }
        self.key = key
        return key
    }

    /// Reads what an earlier run left, once its key can be read (after the first unlock since boot). Changes taken before
    /// then are kept in memory and go after the ones read.
    private func loadIfNeeded() {
        guard !loaded, let key = sealingKey() else { return }
        loaded = true
        let data: Data
        do { data = try Data(contentsOf: file) } catch { return }
        do {
            let stored = try JSONDecoder().decode(Stored.self, from: AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key))
            let taken = entries
            entries = stored.entries + taken.filter { new in !stored.entries.contains { $0.id == new.id } }
            for entry in stored.entries { setFate(.waiting, for: entry.id) }
            if !stored.entries.isEmpty { Self.log.notice("outbox: \(stored.entries.count, privacy: .public) changes from an earlier run") }
        } catch {
            // Sealed with a key this device no longer has (a restore from a backup): it can't be read by anyone.
            Self.log.error("outbox: an earlier run's changes can't be read; removed")
            try? FileManager.default.removeItem(at: file)
        }
    }

    /// Atomic, protected until the first unlock (so a change made while the phone is locked is kept), sealed, and out of
    /// backups. Before the key can be read nothing is written over what an earlier run left.
    private func save() {
        guard loaded, let key = sealingKey() else { return }
        let manager = FileManager.default
        do {
            if entries.isEmpty {
                if manager.fileExists(atPath: file.path) { try manager.removeItem(at: file) }
                return
            }
            try manager.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            guard let sealed = try AES.GCM.seal(JSONEncoder().encode(Stored(entries: entries)), using: key).combined else { return }
            #if os(iOS) || os(visionOS) || os(watchOS) || os(tvOS)
            try sealed.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try sealed.write(to: file, options: [.atomic])
            #endif
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var target = file
            try target.setResourceValues(values)
        } catch {
            Self.log.error("outbox not saved: \(Self.kind(of: error), privacy: .public)")
        }
    }

    /// Leaving the library on this device: what waits for it goes.
    public func removeAll() {
        for entry in entries { setFate(.refused(.forAnotherLibrary), for: entry.id) }
        entries = []
        landed = []
        try? FileManager.default.removeItem(at: file)
    }
}

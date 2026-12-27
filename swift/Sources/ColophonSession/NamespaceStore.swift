import Foundation
import Observation

/// A bounded set of typed query slices. Rendering reads cached(), never decodes or folds.
/// Await load() for cold completion (including widgets); warming is independently observable.
///
/// Entries are keyed by query and by the namespace revision they were read at. A namespace change
/// does not discard them: `cached` stops returning them (it serves only current values), while
/// `latest` keeps returning the last value so a view never blanks while it reloads. Only queries
/// that are loaded again are re-read, concurrent loads of one query share one read, and the bound
/// evicts stale entries first. Loss of readiness, or of this namespace alone, still clears everything.
@Observable @MainActor public final class NamespaceStore<Query: Hashable & Sendable, Result: Sendable> {
    public enum State: Equatable { case idle, warming, ready, unavailable }
    public private(set) var state: State = .idle
    public private(set) var revision: UInt64 = 0
    public let namespace: String
    private var results: [Query: Entry] = [:]
    @ObservationIgnored private var useOrder: [Query] = []
    @ObservationIgnored private var inFlight: [Query: (revision: UInt64, generation: UInt64, task: Task<Result, any Error>)] = [:]
    @ObservationIgnored private let session: ColophonSession
    @ObservationIgnored private let loader: @Sendable (Query) async throws -> Result
    @ObservationIgnored private var generation: UInt64 = 0
    @ObservationIgnored private var isClosed = false
    /// Whether the session has listed the namespace as this member's to read.
    @ObservationIgnored private var wasListed = false
    @ObservationIgnored private var registration: UUID?
    @ObservationIgnored private let maximumQueries: Int
    /// Reads served by the loader, for tests that prove incremental reloads.
    @ObservationIgnored public private(set) var reads = 0
    private struct Entry { let result: Result; let revision: UInt64 }
    public init(session: ColophonSession, namespace: String, maximumQueries: Int = 64,
                load: @escaping @Sendable (Query) async throws -> Result) {
        self.session = session; self.namespace = namespace; self.loader = load
        self.maximumQueries = max(1, maximumQueries)
        wasListed = session.namespaceRevisions[namespace] != nil
        registration = session.registerCache { [weak self] changed, lostAll in
            guard let self else { return }
            let listed = self.session.namespaceRevisions[namespace] != nil
            // A ready session that no longer lists the namespace: the member lost it and kept others.
            let lost = lostAll || (wasListed && !listed && self.session.phase == .ready)
            if listed || lost { wasListed = listed }
            guard lost || changed.contains(namespace) else { return }
            generation &+= 1
            revision = self.session.namespaceRevisions[namespace, default: 0]
            if lost { results = [:]; useOrder = []; inFlight = [:] }
            state = lost ? .unavailable : .idle
        }
    }
    isolated deinit { if let registration { session.unregisterCache(registration) } }
    private var currentRevision: UInt64 { session.namespaceRevisions[namespace, default: 0] }
    /// The value read at the current namespace revision, or nil.
    public func cached(_ query: Query) -> Result? {
        guard let entry = results[query], entry.revision == currentRevision else { return nil }
        return entry.result
    }
    /// The last value read for `query`, current or not. Render it while `load` refreshes.
    public func latest(_ query: Query) -> (value: Result, current: Bool)? {
        results[query].map { ($0.result, $0.revision == currentRevision) }
    }
    @discardableResult public func load(_ query: Query) async throws -> Result {
        await session.restore()
        guard !isClosed else { throw SessionError.notReady }
        if let result = cached(query) { touch(query); return result }
        let loadGeneration = generation
        let lease = session.context
        let observed = currentRevision
        // Every caller must still be entitled to the result when its own wait ends.
        func checked(_ result: Result) throws -> Result {
            guard !isClosed, generation == loadGeneration, session.context == lease, session.hasUsableContent,
                  currentRevision == observed else { throw SessionError.staleRevision }
            return result
        }
        if let running = inFlight[query], running.revision == observed, running.generation == loadGeneration {
            return try checked(await running.task.value)
        }
        state = .warming
        let task = Task<Result, any Error> { [loader] in try await loader(query) }
        inFlight[query] = (observed, loadGeneration, task)
        reads += 1
        defer { if inFlight[query]?.generation == loadGeneration, inFlight[query]?.revision == observed { inFlight[query] = nil } }
        do {
            let result = try checked(await task.value)
            store(query, Entry(result: result, revision: observed))
            revision = observed; state = .ready
            return result
        } catch {
            if generation == loadGeneration, !isClosed { state = .unavailable }
            throw error
        }
    }
    private func touch(_ query: Query) {
        if let index = useOrder.firstIndex(of: query) { useOrder.remove(at: index) }
        useOrder.append(query)
    }
    private func store(_ query: Query, _ entry: Entry) {
        if results[query] == nil, results.count >= maximumQueries {
            // Evict the least recently used stale entry, else the least recently used one.
            let current = currentRevision
            let victim = useOrder.first { results[$0]?.revision != current } ?? useOrder.first
            if let victim { results[victim] = nil; useOrder.removeAll { $0 == victim } }
        }
        results[query] = entry
        touch(query)
    }
    public func close() {
        isClosed = true; generation &+= 1
        if let registration { session.unregisterCache(registration) }
        registration = nil; results = [:]; useOrder = []; inFlight = [:]; state = .unavailable
    }
}

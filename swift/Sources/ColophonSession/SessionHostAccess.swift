import Foundation
import os

/// What the 0.6 hosts (`ColophonHosts`) need from a restored session: the member engine as it is now, the
/// `colophon.home.stream` call, an ordinary exchange pass, the member key for one raw signature, and a home's transport.
///
/// It has `package` access: only the targets of this package (`ColophonHosts`) can name it, and an application, which
/// depends on the package's products, cannot. The session keeps owning the engine, its lock and its exchange; this only
/// reaches them.
/// The session has no open member engine now (the application locked it, or it is opening or reopening one): what the
/// hosts' engine access answers instead of an engine, decided inside the session in the same step as the read.
package struct EngineSuspended: Error, Sendable {
    package init() {}
}

package struct SessionHostAccess: Sendable {
    let worker: SessionWorker
    /// Runs one exchange pass through the session (its own `syncNow`), so passes never overlap with its poll loop.
    let pass: @Sendable () async -> Bool
    /// The engine the handle was taken from, held, with that handle. Holding the engine (not its object identifier) keeps
    /// the closed engine from being freed while it is the key: a reopened engine allocated at a freed one's address would
    /// otherwise match it, and every host call would get the closed engine's handle (`locked`) for good.
    private let cache = OSAllocatedUnfairLock<(ColophonEngine, AccountEngine)?>(initialState: nil)

    init(worker: SessionWorker, pass: @escaping @Sendable () async -> Bool) { self.worker = worker; self.pass = pass }

    /// The member engine as it is now. A locked engine fails its calls (`locked`); a reopened one is another engine.
    ///
    /// The engine's handle is taken once per `ColophonEngine` and kept, so that a stream or endpoint call does not wait
    /// behind a long engine call on the engine's queue: the core's objects serialize their own calls, and an endpoint
    /// reads the engine's gate, never its lock (docs/bindings-05.md §10).
    package func engine() async throws -> AccountEngine {
        let current = try await worker.requireOpenEngine()
        if let (held, engine) = cache.withLock({ $0 }), held === current { return engine }
        let engine = try await current.run { $0 }
        cache.withLock { $0 = (current, engine) }
        return engine
    }
    /// Whether the session has its member engine open now (false while it is locked, or opening or reopening one).
    package func engineOpen() async -> Bool { await worker.hasOpenEngine() }
    /// The `colophon.home.stream` call for `home`, signed and judged by the core, as the envelope's bytes.
    package func streamCall(home: String) async throws -> Data { try await worker.streamCall(home: home) }
    /// One ordinary exchange pass with the homes. Throws when it did not finish.
    package func exchange() async throws {
        guard await pass() else { throw SessionError.notReady }
    }
    /// A raw P-256 signature (`r || s`) by this device's member key over `body`.
    package func signRaw(_ body: Data) async throws -> Data { try await worker.signRaw(body) }
    /// The transport this session was configured with for `home`, if any.
    package func transport(home: String) async -> (any HomeTransport)? { await worker.transport(home: home) }
}

extension ColophonSession {
    /// The 0.6 hosts' access to this session (`ColophonHosts.SessionHostAccount`).
    package var hostAccess: SessionHostAccess {
        SessionHostAccess(worker: worker, pass: { [weak self] in await self?.syncNow() ?? false })
    }
}

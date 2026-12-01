import Dispatch
import Foundation

/// The namespace content a replica reads in addition to the account's authority history.
public enum AccountReadScope: Sendable, Equatable {
    case all
    case authorityOnly
    /// An explicit selection of namespaces. Empty reads only authority history.
    case namespaces([String])

    package static func legacy(_ names: [String]) -> Self {
        names.isEmpty ? .all : .namespaces(names)
    }

    package var isAuthorityOnly: Bool {
        switch self {
        case .all: false
        case .authorityOnly: true
        case .namespaces(let names): names.isEmpty
        }
    }

    var kind: AccountReadScopeKind {
        switch self {
        case .all: .all
        case .authorityOnly: .authorityOnly
        case .namespaces: .namespaces
        }
    }

    var names: [String] {
        if case .namespaces(let names) = self { return names }
        return []
    }
}

/// One engine on one serial executor.
///
/// Every `AccountEngine` call is synchronous and may be slow (a resumed open of 10,000 records is
/// about 0.7 s), and the host's record source callback runs inside it. This actor owns the engine and
/// runs each call on its own `DispatchSerialQueue`, never on the main actor and never on the
/// cooperative pool, so a long call blocks neither. The queue is the executor of the actor: calls to
/// one engine are strictly ordered.
///
/// Threads and callbacks (docs/bindings-05.md §3a): a `HostSource` callback runs on this queue while
/// the engine is inside a call. It must do its own I/O and return; it must not call back into this
/// actor, and must not wait on anything that does (a main-actor hop, a lock held by a task awaiting
/// this actor). A callback that re-enters on the same thread is the typed error `.reentered`.
///
/// Lifecycle: `lock()` before the last reference goes. Dropping an engine erases its keys on a
/// best-effort basis (the box below locks it), but only `lock()` clears the opened plaintext at a
/// moment you choose.
public actor ColophonEngine {
    private let queue: DispatchSerialQueue
    private let box = EngineBox()

    public nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    /// The engine's own account ID, set at open.
    public nonisolated let account: String
    public nonisolated let identity: AccountIdentity

    /// Opens the engine over `source` on its own queue. See `AccountEngine.open` for the arguments.
    /// `deviceKey` is the 32-byte device-held key that seals saved state. It is lent to the export without a Swift
    /// copy; the bindings wipe their transfer copy.
    public static func open(label: String = "org.luff.colophon.engine", source: any HostSource, listing: [ListedPath],
                            identity: AccountIdentity, account: String, namespaces: [String] = [], batch: UInt64 = 0,
                            saved: SavedState? = nil, deviceKey: SecretBytes, nowMs: Int64) async throws -> ColophonEngine {
        try await open(label: label, source: source, listing: listing, identity: identity, account: account,
            readScope: .legacy(namespaces), batch: batch, saved: saved, deviceKey: deviceKey, nowMs: nowMs)
    }

    /// Open an account with an explicit scope, including when resuming its checkpoint.
    public static func open(label: String = "org.luff.colophon.engine", source: any HostSource, listing: [ListedPath],
                            identity: AccountIdentity, account: String, readScope: AccountReadScope, batch: UInt64 = 0,
                            saved: SavedState? = nil, deviceKey: SecretBytes, nowMs: Int64) async throws -> ColophonEngine {
        let engine = ColophonEngine(label: label, account: account, identity: identity)
        try await engine.start(source: source, listing: listing, readScope: readScope, batch: batch, saved: saved, deviceKey: deviceKey, nowMs: nowMs)
        return engine
    }

    /// Opens the engine over the stores `creation.takeResult()` returned (stored and listed by the host), unlocked as
    /// the creation left it (`AccountCreation.open_engine`): the owner is asked once at first run. One shot.
    public static func openCreated(_ creation: AccountCreation, label: String = "org.luff.colophon.engine", source: any HostSource,
                                   listing: [ListedPath], account: String, identity: AccountIdentity, namespaces: [String] = [],
                                   batch: UInt64 = 0, deviceKey: SecretBytes, nowMs: Int64) async throws -> ColophonEngine {
        try await openCreated(creation, label: label, source: source, listing: listing, account: account, identity: identity,
            readScope: .legacy(namespaces), batch: batch, deviceKey: deviceKey, nowMs: nowMs)
    }

    /// Open a newly created account with an explicit read scope.
    public static func openCreated(_ creation: AccountCreation, label: String = "org.luff.colophon.engine", source: any HostSource,
                                   listing: [ListedPath], account: String, identity: AccountIdentity, readScope: AccountReadScope,
                                   batch: UInt64 = 0, deviceKey: SecretBytes, nowMs: Int64) async throws -> ColophonEngine {
        let engine = ColophonEngine(label: label, account: account, identity: identity)
        try await engine.startCreated(creation, source: source, listing: listing, readScope: readScope, batch: batch, deviceKey: deviceKey, nowMs: nowMs)
        return engine
    }

    private func startCreated(_ creation: AccountCreation, source: any HostSource, listing: [ListedPath], readScope: AccountReadScope, batch: UInt64,
                              deviceKey: SecretBytes, nowMs: Int64) throws {
        do {
            box.engine = try deviceKey.withUnsafeData { key in
                try creation.openEngineScoped(source: source, listing: listing, scope: readScope.kind, namespaces: readScope.names, batch: batch, key: key, nowMs: nowMs)
            }
        } catch { throw ColophonError.wrap(error) }
    }

    private init(label: String, account: String, identity: AccountIdentity) {
        queue = DispatchSerialQueue(label: label, qos: .userInitiated, autoreleaseFrequency: .workItem)
        self.account = account; self.identity = identity
    }

    private func start(source: any HostSource, listing: [ListedPath], readScope: AccountReadScope, batch: UInt64, saved: SavedState?,
                       deviceKey: SecretBytes, nowMs: Int64) throws {
        do {
            let identity = identity, account = account
            box.engine = try deviceKey.withUnsafeData { key in
                try AccountEngine.openScoped(source: source, listing: listing, identity: identity, account: account,
                    scope: readScope.kind, namespaces: readScope.names, batch: batch, saved: saved ?? SavedState(verifier: Data(), checkpoint: Data(), parts: []),
                    key: key, nowMs: nowMs)
            }
        } catch { throw ColophonError.wrap(error) }
    }

    /// Runs `body` on the engine's queue with the engine. Errors from the bindings arrive as
    /// `ColophonError`. A locked or discarded engine is `ColophonError.locked`.
    public func run<T: Sendable>(_ body: @Sendable (AccountEngine) throws -> T) throws -> T {
        guard let engine = box.engine else {
            throw ColophonError.locked(code: "locked", detail: "this engine was locked or discarded; open a new one")
        }
        do { return try body(engine) } catch { throw ColophonError.wrap(error) }
    }

    /// Apply a scope change to this engine and its home exchanges.
    @discardableResult public func setReadScope(_ scope: AccountReadScope) throws -> Changes {
        try run { try $0.setReadScopeExplicit(scope: scope.kind, namespaces: scope.names) }
    }

    public var isLocked: Bool { box.engine == nil }

    /// Overwrites the engine's keys and opened plaintext and releases it. Further calls are `.locked`.
    public func lock() {
        guard let engine = box.engine else { return }
        _ = try? engine.lock()
        box.engine = nil
    }

    /// Opens a slot with the host's raw route secrets (`finish_unlock_slot`), lending them for the call only.
    public func finishUnlockSlot(index: UInt64, secrets: [HostUnlockSecret]) throws -> Changes {
        try run { engine in try secrets.withRecords { try engine.finishUnlockSlot(index: index, secrets: $0) } }
    }
    /// Opens a member's epoch shares (`finish_unlock_epochs`), lending the ECDH results for the call only.
    public func finishUnlockEpochs(answers: [HostEpochAnswer]) throws -> Changes {
        try run { engine in try answers.withRecords { try engine.finishUnlockEpochs(answers: $0) } }
    }

    /// Drops the engine after the call that ended in `.integrity` (it is unusable; do not call `lock`).
    public func discard() { box.engine = nil }

    // MARK: Prepare, sign, finish

    /// An action from `begin` to `Written`: prepare, answer PRF requests, sign every step, finish.
    ///
    /// The calls into the engine run on its queue; the key ceremonies in between (a passkey prompt, a
    /// Secure Enclave signature) run in `custody` outside it, so a person's pause never holds the
    /// engine. Between the steps other calls may interleave: callers that must not interleave (a write
    /// followed by persisting its stores) serialise above this type, as the session worker does.
    ///
    /// A write refused for access reasons throws `ColophonError.denied` (the denial is a value in the
    /// bindings; here it is an error). A failed finish changes nothing and consumes the action.
    public func execute(custody: KeyCustody, _ begin: @Sendable (AccountEngine) throws -> AccountAction) async throws -> Written {
        let action = try run(begin)
        if let denial = try action.denial() {
            throw ColophonError.denied(code: "denied:" + denial.reasonRaw.orEmpty(String(describing: denial.reason)),
                                       reason: denial.reason, reasonRaw: denial.reasonRaw, detail: denial.detail)
        }
        let requests = try action.prfRequests()
        if !requests.isEmpty {
            let answers = try await custody.answer(requests)
            try run { engine in try answers.withRecords { try engine.providePrf(action: action, results: $0) } }
        }
        let signatures = try await custody.sign(try action.steps())
        return try run { try $0.finish(action: action, signatures: signatures) }
    }
}

private extension Optional where Wrapped == String {
    func orEmpty(_ fallback: String) -> String { self ?? fallback }
}

/// Holds the engine so that dropping the last reference locks it.
private final class EngineBox: @unchecked Sendable {
    var engine: AccountEngine?
    deinit { if let engine { _ = try? engine.lock() } }
}

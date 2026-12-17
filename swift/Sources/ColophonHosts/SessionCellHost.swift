import Foundation
import os
import Security
import ColophonSession

/// A command the host refused or could not run.
public struct CellHostError: Error, Equatable, Sendable, CustomStringConvertible {
    public enum Code: String, Sendable { case closed, failed, commandQueueFull, notRun, timeout, superseded }
    public let code: Code
    public let message: String
    public init(_ code: Code, _ message: String) { self.code = code; self.message = message }
    public var description: String { "\(code.rawValue): \(message)" }
}

/// The account's engine did not answer within `persistTimeoutMs`.
struct EngineTimeout: Error, CustomStringConvertible {
    var description: String { "timeout: the engine did not answer in time" }
}

/// The member key did not sign a new endpoint's delegation within `signTimeoutMs`.
struct DelegationTimeout: Error, CustomStringConvertible {
    var description: String { "timeout: the member key did not sign the delegation in time" }
}

/// How `leave()` ended: the release was written and its `bye` sent, or the host closed before that (at its deadline).
public enum LeaveOutcome: String, Sendable { case released, closedBeforeWritten }

/// Why an endpoint was made again.
public enum RebuildReason: String, Sendable { case clockBackwards, wrongView, sessionChanged }
/// Why a cell host stopped acting: `store` (its writes or fence checks kept failing), `rebuild` (a new endpoint could not
/// be made), `superseded` (the store holds another instance's fence: it owns the cell now), `engine` (the engine refused
/// `fenceCheckMisses` consecutive inputs while the session had it open: the host could no longer drive its endpoint),
/// `delegation` (its session delegation could not be renewed before it ended: the other members would refuse it).
public enum FailReason: String, Sendable { case store, rebuild, superseded, engine, delegation }
/// An input the endpoint kept behind the `Persist` being written.
public enum KeptInput: String, Sendable { case frame, tick, link }

/// What a cell host reports. Session events and sent frames carry application state: show them, never log them.
public enum CellHostEvent: Sendable {
    /// The endpoint ran one step (an input or a command): what this member sees of the cell after it. Reported before
    /// the step's own effects (its sends, events and persists), so a listener has the view a step's events belong to.
    /// Only when `CellHostOptions.reportsSteps` is set.
    case stepped(CellState)
    /// An `Event` effect: the event's tag and the core's event JSON.
    case session(event: String, json: String)
    /// A frame was handed to the carrier (`frame` is the sealed text, `kind` its plaintext kind).
    case sent(kind: String, frame: String)
    /// A frame was not sent: the core could not seal it (`reason` its code), or the carrier was down (`carrier`, with the
    /// sealed `frame`).
    case unsent(kind: String, reason: String, frame: String?)
    /// A received frame was dropped (the §S3 code; `queueFull` when it could not be kept behind a write).
    case drop(reason: String, helloTo: String?)
    /// Effects decided under an older authority head were dropped instead of released.
    case discarded(count: UInt32)
    /// An input was kept behind the `Persist` being written.
    case queued(input: KeptInput)
    /// A `Persist` write started, completed (and was acknowledged), or failed (and will be retried).
    case persist(phase: PersistPhase, ack: UInt64, error: String?)
    /// A command waits for the write in progress (`session:persistPending`).
    case commandHeld(command: String)
    /// The endpoint's view was older than the engine's head (`session:staleAccount`).
    case stale
    /// A new view was installed: what this member may do now.
    case account(entitled: Bool, canWrite: Bool, seq: UInt64)
    /// The endpoint was made again from the stored claim.
    case rebuilt(reason: RebuildReason)
    /// A frame arrived while the endpoint was being made again: not judged (loss).
    case missed
    /// The cell stopped acting: its endpoint is gone, it sends nothing and is detached, and every held or new command is
    /// refused. Open a new host to take part again (from the last stored claim, so the restart rules apply).
    case failed(reason: FailReason, error: String?)
    /// Something the host could not do (`code` as the core spells it).
    case error(code: String, during: String)

    public enum PersistPhase: String, Sendable { case started, stored, failed }
}

/// How a cell host is made.
public struct CellHostOptions: Sendable {
    /// The account the cell is joined for (internal: only an opaque `ColophonHostAccount` comes in from outside).
    var source: any HostAccount
    public var carrier: any CellCarrier
    public var namespace: String
    public var cell: String
    /// Where the claim lives: a fenced `ClaimStore` (`MemoryClaimStore`, `SQLiteClaimStore`).
    public var store: any ClaimStore
    /// The §S1 policy as JSON (default `session_default_policy()`); every member of a cell uses the same one.
    public var policy: String?
    public var clock: any HostClock = SystemClock()
    /// The application's state for the cell, given with `join` (a restarted holder retakes with it, §S6).
    public var state: @Sendable () -> Data? = { nil }
    /// How long a delegation is valid (at most 86,400,000 ms; default that). It is renewed an hour before it ends.
    public var delegationMs: Int64 = 86_400_000
    /// How long to wait before writing a `Persist` again after its write failed.
    public var persistRetryMs: Int64 = 250
    /// Consecutive failed or overdue attempts of one write after which the cell fails.
    public var persistAttempts: Int = 20
    /// How long one write may take before it counts as failed; a late success is not acknowledged.
    public var persistTimeoutMs: Int64 = 10_000
    /// Consecutive failed or unanswered fence checks (one a beat) after which the cell fails closed. Also the number of
    /// consecutive inputs the engine may refuse while the session has it open before the cell fails closed (`engine`).
    public var fenceCheckMisses: Int = 3
    /// The most commands held at once; one more is refused with `commandQueueFull`.
    public var maxCommands: Int = 64
    /// How long one call to the carrier (`attach`, `onPass`, `sendSession`, `detach`) may take. A send that has not
    /// returned by then counts as unsent (`unsent`, reason `carrier`); an attach that has not, fails the open; a detach
    /// that has not is abandoned. The host never waits on its carrier longer than this.
    public var carrierTimeoutMs: Int64 = 5_000
    /// Report every endpoint step's view (`CellHostEvent.stepped`), for an adapter that drives a machine of its own from
    /// them (the `now-playing` cell's). Off by default.
    public var reportsSteps = false
    /// Host randomness (default `SecRandomCopyBytes`). The session key and the `fresh` seed are new on every start.
    public var random: @Sendable (Int) -> Data = { count in
        var bytes = Data(count: count)
        let ok = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        precondition(ok == errSecSuccess, "the system random number generator failed")
        return bytes
    }
    public init(account: ColophonHostAccount, carrier: any CellCarrier, namespace: String, cell: String, store: any ClaimStore) {
        self.init(source: account.source, carrier: carrier, namespace: namespace, cell: cell, store: store)
    }
    init(source: any HostAccount, carrier: any CellCarrier, namespace: String, cell: String, store: any ClaimStore) {
        self.source = source; self.carrier = carrier; self.namespace = namespace; self.cell = cell; self.store = store
    }
}

/// A command admitted to a cell host; `value()` waits until the endpoint ran it (or it was refused).
public struct CellCommand: Sendable {
    fileprivate let outcome: OneShot<Result<Void, CellCommandFailure>>
    /// Returns once the endpoint has run the command; throws the endpoint's refusal or a `CellHostError`.
    public func value() async throws {
        if case .failure(let failure) = await outcome.wait() { throw failure.error }
    }
}
struct CellCommandFailure: Error { let error: any Error }

/// The Swift host of one 0.6 session cell: it owns a `SessionEndpoint` and runs the reference host loop of
/// docs/bindings-05.md §10 exactly.
///
/// - Every input (a frame, a timer at the step's `next_deadline`, a carrier change, an application command, a completed
///   write, a delegation renewal) is one job on one serial queue: jobs run one at a time, in admission order, and a job
///   that suspends (to read the engine) is never interleaved with another, so nothing touches the endpoint outside the
///   job that owns it. Listeners hear events only between jobs, and anything a listener, store, socket or timer does
///   becomes a later job: nothing re-enters the endpoint.
/// - The step a call returns is carried out in order: `Send` to the carrier, `Event` to the application, `Persist` to the
///   store. A `Persist` is acknowledged (`persisted`) only when its durable write has completed, as a later job.
/// - `session:staleAccount` installs a fresh view of the engine (`set_account`) and the input is run again.
/// - `session:persistPending` keeps the command, in order, until the write completes. Admission is bounded.
/// - `session:clockBackwards` and a view of another engine (`session:wrongView`) discard the endpoint and make a new one
///   from the last claim the store holds, so the restart rules apply (sessions §S6).
/// - Drops, discarded effects and unsent frames are reported, never thrown away silently.
///
/// Frames reach `receive` as the text the carrier delivered, unchanged. Every timing decision is the core's: the host
/// only calls `tick` at the deadline the latest step carries. See docs/hosts-06.md §6 for the store, fencing and failure
/// rules (one save in flight, a write deadline, bounded attempts, a fence check every beat).
public actor SessionCellHost: StreamCell {
    public nonisolated let namespace: String
    public nonisolated let cell: String
    public nonisolated let me: String
    private let account: any HostAccount
    private let carrier: any CellCarrier
    private let store: any ClaimStore
    private let policy: String
    private let clock: any HostClock
    private let stateOf: @Sendable () -> Data?
    private let delegationMs: Int64
    private let persistRetryMs: Int64
    private let persistAttempts: Int
    private let persistTimeoutMs: Int64
    private let maxCommands: Int
    private let carrierTimeoutMs: Int64
    private let reportsSteps: Bool
    private let random: @Sendable (Int) -> Data
    private let watchMs: Int64
    private let watchMisses: Int
    /// Consecutive inputs the engine refused while the session had it open (reset by any call that runs).
    private var refusals = 0
    /// How long after a tick that could not run the next one is tried.
    static let tickRetryMs: Int64 = 1_000
    /// How long after a delegation renewal that failed the next one is tried.
    static let renewRetryMs: Int64 = 60_000
    /// How long before the delegation ends a renewal still in flight fails the cell.
    static let renewWatchBeforeMs: Int64 = 1_000
    /// How long the member key may take to sign a delegation when the endpoint is made (opened or rebuilt).
    static let signTimeoutMs: Int64 = 30_000
    /// What waits behind a pending acknowledgement, at most: the endpoint's own bound on what it keeps behind a write.
    static let deferredFrames = 64, deferredBytes = 1 << 20
    /// When the current delegation ends (wall clock), and whether an input just now was refused by the engine.
    private var delegationExpires: Int64 = .max
    private var inputRefused = false
    /// A completed durable write whose acknowledgement the engine refused (the session was locked, say): the write did
    /// complete, so it is delivered once the engine answers, before anything else; until then a retry timer runs.
    private var pendingAck: (ack: UInt64, endpoint: UInt64)?
    /// Inputs that arrived while the acknowledgement was pending, in order; they run once it has been delivered.
    private var deferred: [Job] = []
    private var deferredFrameBytes = 0
    /// A renewal is in flight (begun, its signature not yet back): the watchdog fails the cell if it has not completed
    /// shortly before the current delegation ends.
    private var renewing = false
    private var renewWatch = Deadline()

    public enum Phase: String, Sendable { case opening, open, rebuilding, failed, closed }
    private var phase: Phase = .opening
    private var endpoint: SessionEndpoint? { didSet { let e = endpoint; visible.withLock { $0 = e }; if e !== oldValue { made &+= 1 } } }
    /// Counts the endpoints made: what a write or a renewal that began under one endpoint is matched against when it
    /// completes (an object identifier could name a later endpoint allocated at a freed one's address).
    private var made: UInt64 = 0
    /// The authority head (seq and digest) of the view installed last, and this member's session number in it.
    private var installed: (seq: UInt64, digest: String, session: UInt64?)?
    /// The last `persisted_json` whose durable write completed: what a new endpoint starts from.
    private var lastStored: String? { didSet { let s = lastStored; storedVisible.withLock { $0 = s } } }
    /// Settles when the write in progress has ended (stored, or given up); set before any store code runs.
    private var writing: OneShot<Void>?
    /// This instance's fencing generation (above what the store held when it opened or rebuilt) and its save count.
    private var generation: Int64 = 1
    private var seq: Int64 = 0
    /// The fence this instance last saw held: what every save it makes expects (compare-and-set).
    private var heldFence: Fence?
    private var tickTimer = Deadline()
    private var renewTimer = Deadline()
    /// Timers that close and failure cancel (retry waits, write deadlines, beats).
    private var waits: [UUID: (OneShot<Waited>, HostTimer)] = [:]
    /// Commands that wait, in admission order: one the endpoint refused with `persistPending`, and every later one.
    private var held: [Held] = []
    // The endpoint starts linked and sends its first hello on join. After a link-down,
    // the stream can be live again before this cell receives its subscription ack.
    private var carrierUp: Bool?
    private var attached = false
    private var passToken: ListenerToken?
    private var outbox: [CellHostEvent] = []
    /// `leave` ran: close once the write in progress (the released claim) has completed and its step (the `bye`) has
    /// been carried out.
    private var closeAfterWrite = false
    /// The host closed because the release had been written (its `bye` carried out): what `leave()` reports.
    private var closedAfterWrite = false
    /// Resolved when the host ends (closed or failed).
    private nonisolated let ended = OneShot<Void>()
    /// Closed by `abort()`: the carrier hands no further frame of this host to its transport.
    private nonisolated let fence = SendFence()
    private var inJob = false
    /// Commands a job settled: their callers resume after the job's events were reported.
    private var settled: [(OneShot<Result<Void, CellCommandFailure>>, Result<Void, CellCommandFailure>)] = []

    /// Read without entering the actor: the endpoint (for its read-only calls), the stored claim, admitted commands,
    /// listeners, and whether the host has ended.
    private nonisolated let visible = OSAllocatedUnfairLock<SessionEndpoint?>(initialState: nil)
    private nonisolated let storedVisible = OSAllocatedUnfairLock<String?>(initialState: nil)
    private nonisolated let gate = OSAllocatedUnfairLock<Gate>(initialState: Gate())
    private nonisolated let listeners = OSAllocatedUnfairLock<[UUID: @Sendable (CellHostEvent) -> Void]>(initialState: [:])
    private nonisolated let jobs: AsyncStream<Job>.Continuation

    /// Statistics for tests and diagnostics.
    public struct Stats: Sendable { public var calls = 0, queued = 0, drops = 0, stale = 0, rebuilt = 0, persisted = 0, held = 0 }
    public private(set) var stats = Stats()

    private struct Gate {
        /// Closed or failed: every new command is refused with this.
        var over: CellHostError?
        var admitted: [UUID: Held] = [:]
    }
    fileprivate struct Held: Sendable {
        let id: UUID
        let name: String
        let json: String
        let outcome: OneShot<Result<Void, CellCommandFailure>>?
    }
    private enum Waited: Sendable { case fired, cancelled }
    private enum SaveResult: Sendable { case stored, stale, failed(String) }
    private enum Job: Sendable {
        case command(Held), frame(String), linkUp, linkDown, accountChanged, close, closeWhenWritten
        case tick(UInt64), renew(UInt64), renewWatch(UInt64)
        case stored(ack: UInt64, endpoint: UInt64)
        case writeEnded(fail: FailReason?, error: String?)
        case rebuilt(failure: FailReason?, error: String?)
        case renewed(body: Data, signature: Data, endpoint: UInt64, expires: Int64)
        case renewFailed(code: String, endpoint: UInt64)
        case fail(FailReason, error: String?)
    }

    private init(_ options: CellHostOptions) {
        account = options.source; carrier = options.carrier; namespace = options.namespace; cell = options.cell
        me = options.source.member; store = options.store
        policy = options.policy ?? ((try? sessionDefaultPolicy()) ?? "{}")
        clock = options.clock; stateOf = options.state
        delegationMs = min(max(options.delegationMs, 1), Self.day)
        persistRetryMs = max(0, options.persistRetryMs)
        persistAttempts = max(1, options.persistAttempts)
        persistTimeoutMs = max(1, options.persistTimeoutMs)
        maxCommands = max(1, options.maxCommands)
        carrierTimeoutMs = max(1, options.carrierTimeoutMs)
        reportsSteps = options.reportsSteps
        random = options.random
        var beat: Int64 = 5_000
        if let object = try? JSONSerialization.jsonObject(with: Data(policy.utf8)) as? [String: Any], let b = object["beatMs"] as? NSNumber, b.int64Value > 0 { beat = b.int64Value }
        watchMs = beat
        watchMisses = max(1, options.fenceCheckMisses)
        let (stream, continuation) = AsyncStream<Job>.makeStream()
        jobs = continuation
        Task { [weak self] in
            for await job in stream {
                guard let self else { return }
                await self.perform(job)
            }
        }
    }
    deinit { jobs.finish() }

    private static let day: Int64 = 86_400_000
    private static let renewBefore: Int64 = 3_600_000

    /// Starts a session for this member in the cell: loads the stored claim, reserves this instance's fence, makes the
    /// endpoint, has the member key sign its delegation, attaches to the carrier and joins with the application's state.
    /// If any of that fails the host is closed (detached, its endpoint dropped) and the error is thrown.
    public static func open(_ options: CellHostOptions, listener: (@Sendable (CellHostEvent) -> Void)? = nil) async throws -> SessionCellHost {
        let host = SessionCellHost(options)
        if let listener { _ = host.on(listener) }
        do {
            try await host.opening()
            try await host.command("join", json: await host.joinJSON())
        } catch {
            await host.end(.closed, CellHostError(.closed, "the cell host is closed"))
            throw error
        }
        return host
    }
    private func opening() async throws {
        let held = try await loadWithin()
        lastStored = held?.claim
        heldFence = held?.fence
        generation = held?.fence.generation ?? 0
        // Reserve this instance's generation by compare-and-set before any claim is saved under it.
        try await reserve(held?.claim)
        try await build()
        guard phase == .opening, !isOver else { throw CellHostError(.closed, "the cell host was closed while it opened") }
        phase = .open
        attached = true
        let carrier = carrier
        let gate = gate
        let attachedResult: Result<Void, CellCommandFailure>? = await bounded(nil) { [self] in
            do {
                try await carrier.attach(self)
                // An attach that completes after the host gave up on it (and ended, detaching) is undone here, so
                // nothing stays attached to a host that has ended.
                if gate.withLock({ $0.over != nil }) { await carrier.detach(self) }
                return .success(())
            } catch { return .failure(CellCommandFailure(error: error)) }
        }
        switch attachedResult {
        case .success: break
        case .failure(let failure): throw failure.error
        case nil: throw CellHostError(.timeout, "the carrier did not attach the cell within \(carrierTimeoutMs) ms")
        }
        // A registration that completes after its bound is dropped at once (its token would otherwise be lost).
        let registration = OSAllocatedUnfairLock<(timedOut: Bool, token: ListenerToken?)>(initialState: (false, nil))
        let registered: ListenerToken? = await bounded(nil) { [weak self] in
            let token = await carrier.onPass { [weak self] in self?.accountChanged() }
            let kept = registration.withLock { s -> Bool in
                if s.timedOut { return false }
                s.token = token; return true
            }
            if !kept { token?.cancel() }
            return token
        }
        if registered == nil {
            let stray = registration.withLock { s -> ListenerToken? in s.timedOut = true; defer { s.token = nil }; return s.token }
            stray?.cancel()
        }
        passToken = registered
        armTick(try? endpoint?.nextDeadline())
        watch()
    }
    private func joinJSON() -> String { Self.json(["command": "join", "state": stateValue()]) }

    /// Calls `listener` with every event, between jobs. Listeners may call any of this host's `nonisolated` calls
    /// (commands, inputs); each becomes a later job.
    public nonisolated func on(_ listener: @escaping @Sendable (CellHostEvent) -> Void) -> ListenerToken {
        let id = UUID()
        listeners.withLock { $0[id] = listener }
        return ListenerToken { [listeners] in listeners.withLock { $0[id] = nil } }
    }

    /// The endpoint (internal: only the host's queue may call it; tests and `CellSession` use its read-only calls), or
    /// nil while it is being made again (or after the host ended).
    nonisolated var current: SessionEndpoint? { visible.withLock { $0 } }
    /// What this member sees of the cell now, as a value; nil while the endpoint is being made again or after the host
    /// ended. Read without entering the host.
    public nonisolated var snapshot: CellState? { current.flatMap(CellState.init(endpoint:)) }
    /// The claim the store last confirmed, as JSON.
    public nonisolated var storedClaim: String? { storedVisible.withLock { $0 } }
    /// Whether a `Persist` write is in progress.
    public var writePending: Bool { writing != nil }
    public var state: Phase { phase }

    // MARK: Inputs (from anywhere, in order)

    /// Admits an application command (§S10) as the core's JSON, tagged by `command`, at its place in the input queue now.
    /// Refused at once when the host is closed or failed, or when `maxCommands` are already admitted and unsettled.
    public nonisolated func submit(_ name: String, json: String) -> CellCommand {
        let outcome = OneShot<Result<Void, CellCommandFailure>>()
        let held = Held(id: UUID(), name: name, json: json, outcome: outcome)
        let refusal: CellHostError? = gate.withLock { g in
            if let over = g.over { return over }
            if g.admitted.count >= maxCommands { return CellHostError(.commandQueueFull, "\(maxCommands) commands are already waiting") }
            g.admitted[held.id] = held
            return nil
        }
        if let refusal { outcome.resolve(.failure(CellCommandFailure(error: refusal))) } else { jobs.yield(.command(held)) }
        return CellCommand(outcome: outcome)
    }
    /// An application command; returns once the endpoint has run it.
    public nonisolated func command(_ name: String, json: String) async throws { try await submit(name, json: json).value() }
    public nonisolated func deliver(_ frame: String) { jobs.yield(.frame(frame)) }
    public nonisolated func linkUp() { jobs.yield(.linkUp) }
    public nonisolated func linkDown() { jobs.yield(.linkDown) }
    /// The account's verified head may have moved (after an exchange pass): install a fresh view if it did.
    public nonisolated func accountChanged() { jobs.yield(.accountChanged) }
    /// Stops at once, as a process that ends would: no `leave`; the stored claim is what a restart starts from.
    public nonisolated func close() {
        let why = CellHostError(.closed, "the cell host is closed")
        gate.withLock { g in if g.over == nil { g.over = why } }
        jobs.yield(.close)
    }
    /// Stops at once and fences every frame not yet handed to the carrier: like `close()`, and in addition a send that
    /// is still waiting (for the carrier, or behind the job in progress) is refused, so nothing of this host is
    /// transmitted after this call returns, except bytes the carrier had already taken. For an owner that has already
    /// told its state machine that a command failed (a command timeout) and must not let that command's frames escape
    /// late.
    public nonisolated func abort() {
        fence.close()
        close()
    }
    /// Ends this member's part: `leave` (a holder releases the role), then closes, which drops the endpoint and its key.
    /// A holder's release is persisted before its `bye` is sent (sessions §S5), so the host closes only once that write
    /// has completed and the `bye` has gone to the carrier; it returns when the host has ended.
    ///
    /// It is bounded from this call: if the host has not ended within `persistTimeoutMs` + 2 × `carrierTimeoutMs` (the
    /// release's write, the `bye` and the detach), it is closed as it is, and the `bye` may not have been sent. This holds
    /// also when the `leave` waits behind a write or a kept acknowledgement (a locked session). Answers `released` when the
    /// host closed after the release was written and its `bye` sent, `closedBeforeWritten` otherwise.
    @discardableResult public func leave() async throws -> LeaveOutcome {
        let fired = OSAllocatedUnfairLock(initialState: false)
        let limit = clock.schedule(after: persistTimeoutMs + 2 * carrierTimeoutMs) { [weak self] in fired.withLock { $0 = true }; self?.close() }
        defer { limit.cancel() }
        do { try await command("leave", json: Self.json(["command": "leave"])) } catch {
            close(); await ended.wait()
            if fired.withLock({ $0 }) { return .closedBeforeWritten }
            throw error
        }
        jobs.yield(.closeWhenWritten)
        await ended.wait()
        return closedAfterWrite ? .released : .closedBeforeWritten
    }

    // MARK: The queue

    private var isOver: Bool { phase == .closed || phase == .failed || gate.withLock { $0.over != nil } }
    private var isOpen: Bool { phase == .open && endpoint != nil && !isOver }

    private func perform(_ job: Job) async {
        inJob = true
        await body(job)
        if closeAfterWrite, writing == nil, phase != .closed, phase != .failed {
            closedAfterWrite = true
            await end(.closed, CellHostError(.closed, "the cell host is closed"))
        }
        inJob = false
        flush()
        let done = settled; settled.removeAll()
        for (outcome, result) in done { outcome.resolve(result) }
    }
    private func body(_ job: Job) async {
        if case .close = job { await end(.closed, CellHostError(.closed, "the cell host is closed")); return }
        if gate.withLock({ $0.over?.code == .closed }), phase != .closed { await end(.closed, CellHostError(.closed, "the cell host is closed")) }
        // While a kept acknowledgement is pending it goes to the endpoint first, and every later input waits behind it, in
        // order: one attempt per input (a tick is only the acknowledgement's retry), so each attempt is one refusal.
        if pendingAck != nil {
            switch job {
            case .tick(let token):
                guard tickTimer.fired(token) else { return }
                await deliverAck()
                if pendingAck == nil { await replayDeferred() }
                return
            case .command, .frame, .linkUp, .linkDown, .accountChanged:
                await deliverAck()
                if pendingAck != nil { keep(job); return }
                await replayDeferred()
            default: break
            }
        }
        switch job {
        case .command(let c): await admit(c)
        case .frame(let frame):
            if phase == .rebuilding { emit(.missed); return }
            guard isOpen else { return }
            let bytes = Data(frame.utf8)
            _ = try? await run("receive", input: .frame) { try $0.receive(bytes: bytes, engine: $1, clock: $2) }
        case .linkUp:
            carrierUp = true
            guard isOpen else { return }
            _ = try? await run("linkUp", input: .link) { try $0.linkUp(engine: $1, clock: $2) }
        case .linkDown:
            carrierUp = false
            guard isOpen else { return }
            _ = try? await run("linkDown", input: .link) { try $0.linkDown(engine: $1, clock: $2) }
        case .tick(let token):
            guard tickTimer.fired(token), isOpen else { return }
            let ran = (try? await run("tick", input: .tick) { try $0.tick(engine: $1, clock: $2) }) ?? false
            // A tick that did not run armed nothing: try again shortly (or at the core's deadline, if later), so a
            // holder keeps beating once its engine answers again, and one whose engine keeps refusing fails closed.
            if !ran, isOpen, tickTimer.due == nil {
                let retry = clock.monoMs() + Self.tickRetryMs
                armTick(max(UInt64(clamping: retry), (try? endpoint?.nextDeadline()) ?? 0))
            }
        case .renew(let token):
            guard renewTimer.fired(token), isOpen else { return }
            await renew()
        case .accountChanged:
            guard isOpen else { return }
            let head: (UInt64, String)
            do { let engine = try await engineWithin(); head = (try engine.headSeq(), try engine.headDigest()) } catch {
                emit(.error(code: codeOf(error), during: "accountChanged")); return
            }
            if let installed, installed.seq == head.0, installed.digest == head.1 { return }
            _ = await install()
            await drainCommands()
        case .stored(let ack, let id):
            writing?.resolve(()); writing = nil
            guard endpoint != nil, made == id, phase == .open, !isOver else { return }
            stats.persisted += 1
            emit(.persist(phase: .stored, ack: ack, error: nil))
            pendingAck = (ack, id)
            await deliverAck()
            await drainCommands()
        case .writeEnded(let reason, let error):
            writing?.resolve(()); writing = nil
            if let reason { await fail(reason, error: error) }
        case .rebuilt(let failure, let error):
            guard phase == .rebuilding else { return }
            if let failure { await fail(failure, error: error); return }
            phase = .open
            held.insert(Held(id: UUID(), name: "join", json: joinJSON(), outcome: nil), at: 0)
            armTick(try? endpoint?.nextDeadline())
            // An acknowledgement kept for the endpoint that was discarded is void: what waited behind it runs now.
            if pendingAck != nil { await deliverAck() }
            await replayDeferred()
            if carrierUp == false { _ = try? await run("linkDown", input: .link) { try $0.linkDown(engine: $1, clock: $2) } }
            if carrierUp == true { _ = try? await run("linkUp", input: .link) { try $0.linkUp(engine: $1, clock: $2) } }
            await drainCommands()
        case .renewed(let body, let signature, let id, let expires):
            guard let e = endpoint, made == id, isOpen, renewing else { return }
            renewing = false
            do { try e.finishDelegation(body: body, signature: signature, clock: clockNow()); renewWatch.clear(); armRenewal(expires) }
            catch { await renewalFailed(error) }
        case .renewFailed(let code, let id):
            guard made == id, isOpen, renewing else { return }
            renewing = false
            await renewalFailed(CellHostError(.failed, code))
        case .renewWatch(let token):
            guard renewWatch.fired(token), isOpen, renewing else { return }
            renewing = false
            await fail(.delegation, error: "timeout: the delegation's renewal did not complete before it ended")
        case .fail(let reason, let error): await fail(reason, error: error)
        case .closeWhenWritten: closeAfterWrite = true
        case .close: return
        }
    }

    private func emit(_ event: CellHostEvent) {
        outbox.append(event)
        if !inJob { flush() }
    }
    /// Reports what was produced, between jobs.
    private func flush() {
        while !outbox.isEmpty {
            let events = outbox; outbox.removeAll()
            let current = Array(listeners.withLock { $0 }.values)
            for event in events { for listener in current { listener(event) } }
        }
    }
    /// Settles a command. Inside a job its caller resumes only after the job's events reached the listeners, so a caller
    /// that awaited a command sees what the command did.
    private func settle(_ c: Held, _ result: Result<Void, any Error>) {
        gate.withLock { _ = $0.admitted.removeValue(forKey: c.id) }
        guard let outcome = c.outcome else { return }
        let r = result.mapError { CellCommandFailure(error: $0) }
        if inJob { settled.append((outcome, r)) } else { outcome.resolve(r) }
    }

    // MARK: Ending

    /// Stops acting: timers and waits cancelled, detached, every held and admitted command refused, the endpoint dropped.
    private func end(_ to: Phase, _ why: CellHostError) async {
        guard phase != .closed, phase != .failed else { return }
        phase = to
        let pending: [Held] = gate.withLock { g in
            if g.over == nil || to == .failed { g.over = why }
            let all = Array(g.admitted.values); g.admitted.removeAll(); return all
        }
        tickTimer.clear(); renewTimer.clear(); renewWatch.clear(); deferred.removeAll(); deferredFrameBytes = 0
        for (shot, timer) in waits.values { timer.cancel(); shot.resolve(.cancelled) }
        waits.removeAll()
        passToken?.cancel(); passToken = nil
        held.removeAll()
        for c in pending { settle(c, .failure(why)) }
        endpoint = nil
        if attached {
            attached = false
            let carrier = carrier
            _ = await bounded(()) { [self] in await carrier.detach(self) }
        }
        ended.resolve(())
    }
    private func fail(_ reason: FailReason, error: String? = nil) async {
        guard phase != .closed, phase != .failed else { return }
        await end(.failed, CellHostError(.failed, "the cell host failed (\(reason.rawValue))"))
        emit(.failed(reason: reason, error: error))
    }

    // MARK: The loop (inside jobs only)

    private func clockNow() -> SessionClock { SessionClock(monoMs: UInt64(max(0, clock.monoMs())), wallMs: clock.wallMs()) }
    private func armTick(_ due: UInt64?) {
        guard phase == .open, endpoint != nil else { tickTimer.clear(); return }
        let jobs = jobs
        tickTimer.at(due.map { Int64(clamping: $0) }, clock: clock) { jobs.yield(.tick($0)) }
    }

    /// One endpoint call and its step. `session:staleAccount` installs a fresh view and runs the input once more; a
    /// backwards clock or another engine's view makes the endpoint again. A command's other errors are thrown to its
    /// caller; an input's are reported. Returns whether the input ran.
    private func run(_ during: String, input: KeptInput?, again: Bool = true,
                     _ call: (SessionEndpoint, AccountEngine, SessionClock) throws -> SessionStep) async throws -> Bool {
        guard let e = endpoint, phase == .open else { return false }
        inputRefused = false
        let engine: AccountEngine
        do { engine = try await engineWithin() } catch {
            emit(.error(code: codeOf(error), during: during))
            await refused(error, during: during)
            return false
        }
        // Nothing else ran meanwhile (this is the only job), but the host may have been closed from outside.
        guard endpoint === e, phase == .open, !isOver else { return false }
        let step: SessionStep
        do {
            stats.calls += 1
            step = try call(e, engine, clockNow())
            refusals = 0
        } catch {
            let c = codeOf(error)
            if c == "locked", input != nil || during == "persisted" {
                emit(.error(code: c, during: during))
                await refused(error, during: during)
                return false
            }
            if c == "session:staleAccount", again {
                stats.stale += 1
                emit(.stale)
                guard await install() else { return false }
                return try await run(during, input: input, again: false, call)
            }
            if c == "session:clockBackwards" { rebuild(.clockBackwards); return false }
            if c == "session:wrongView" { rebuild(.wrongView); return false }
            if input == nil, during != "persisted" { throw error }
            emit(.error(code: c, during: during))
            return false
        }
        if let input, step.queued { stats.queued += 1; emit(.queued(input: input)) }
        await handle(step)
        return true
    }

    /// An input the engine refused (it could not be read, or it answered `locked`). While the session has no open engine
    /// (the application locked it, or it is opening or reopening one) the host is suspended, as a suspended app is: the
    /// input is lost and not counted. While the session has its engine open, a host whose inputs are refused cannot drive
    /// its endpoint, which still believes what it last saw (that it holds the cell, say) and hears nobody: after
    /// `fenceCheckMisses` consecutive refusals the cell fails closed (`engine`), so the application is told once.
    ///
    /// Whether the session had its engine open is decided with the refusal: the account's `engine()` answers
    /// `EngineSuspended` when it has none (in the same step as the read, inside the session), and a call that answered
    /// `locked` is judged by asking at once. A refusal while suspended resets the count, so refusals before a lock never
    /// add to one after it.
    private func refused(_ error: any Error, during: String) async {
        inputRefused = true
        // An engine that did not answer in time counts as refused while open (asking would wait on it again).
        let open = error is EngineSuspended ? false : error is EngineTimeout ? true : await engineOpenWithin()
        guard open else { refusals = 0; return }
        guard isOpen else { return }
        refusals += 1
        if refusals >= watchMisses { await fail(.engine, error: "\(during): \(codeOf(error))") }
    }

    /// Keeps an input behind the pending acknowledgement. Commands are bounded by admission; frames are bounded as the
    /// endpoint bounds what it keeps behind a write (64 frames, 1 MiB): past that a frame is dropped (`queueFull`).
    private func keep(_ job: Job) {
        if case .frame(let text) = job {
            let frames = deferred.count(where: { if case .frame = $0 { true } else { false } })
            guard frames < Self.deferredFrames, deferredFrameBytes + text.utf8.count <= Self.deferredBytes else {
                stats.drops += 1
                emit(.drop(reason: "queueFull", helloTo: nil))
                return
            }
            deferredFrameBytes += text.utf8.count
        }
        deferred.append(job)
    }
    /// Runs the inputs kept behind the acknowledgement, in order, once it has been delivered (or dropped).
    private func replayDeferred() async {
        while pendingAck == nil, !deferred.isEmpty, !isOver {
            let job = deferred.removeFirst()
            if case .frame(let text) = job { deferredFrameBytes -= text.utf8.count }
            await body(job)
        }
        if pendingAck == nil, !held.isEmpty { await drainCommands() }
    }

    /// Delivers the pending acknowledgement. If the engine refused it, it stays pending and a retry tick is armed (the
    /// endpoint, awaiting it, arms no deadline of its own), so it is tried every `tickRetryMs` until it runs; while the
    /// session has its engine open those refusals count, so a host that cannot deliver it fails closed within
    /// `fenceCheckMisses` tries. Any other refusal of the acknowledgement drops it, as before.
    private func deliverAck() async {
        guard let p = pendingAck else { return }
        guard endpoint != nil, made == p.endpoint, isOpen else { pendingAck = nil; return }
        let ran: Bool
        do { ran = try await run("persisted", input: nil) { try $0.persisted(ack: p.ack, engine: $1, clock: $2) } }
        catch { emit(.error(code: codeOf(error), during: "persisted")); ran = false; inputRefused = false }
        if ran || !inputRefused || !isOpen || made != p.endpoint { pendingAck = nil; return }
        if tickTimer.due == nil { armTick(UInt64(clamping: clock.monoMs() + Self.tickRetryMs)) }
    }

    /// Carries out a step's effects in order, reports its drops and discards, and arms the timer from it.
    private func handle(_ step: SessionStep) async {
        if reportsSteps, let e = endpoint, let view = CellState(endpoint: e) { emit(.stepped(view)) }
        for effect in step.effects {
            switch effect.kind {
            case .send:
                let frame = String(decoding: effect.bytes, as: UTF8.self)
                let kind = effect.frameKind ?? ""
                let carrier = carrier, fence = fence
                let sent = carrierUp == false || !fence.isOpen ? false : await bounded(false) { await carrier.sendSession(frame, fence: fence) }
                emit(sent ? .sent(kind: kind, frame: frame) : .unsent(kind: kind, reason: "carrier", frame: frame))
            case .event:
                emit(.session(event: effect.event ?? "unknown", json: effect.eventJson ?? "{}"))
            case .persist:
                // A step's effects end at its first Persist; its acknowledgement ID is the step's.
                if let json = effect.persistedJson, let ack = step.awaitingPersist { write(json, ack: ack) }
            case .unsent:
                emit(.unsent(kind: effect.frameKind ?? "", reason: effect.unsent ?? "unknown", frame: nil))
            }
        }
        for d in step.drops { stats.drops += 1; emit(.drop(reason: d.reason, helloTo: d.helloTo)) }
        if step.discarded > 0 { emit(.discarded(count: step.discarded)) }
        // While a Persist is outstanding the step carries no deadline: nothing to tick until its acknowledgement.
        armTick(step.nextDeadline)
    }

    // MARK: Writes and fences

    /// The durable write of one `Persist`; only its completion, as a later job, acknowledges it. One save is in flight at
    /// a time: an attempt that passes its deadline counts as failed, and the next one starts only once it has settled (a
    /// save that never settles uses up the attempts and fails the cell without another save being issued). A save that
    /// succeeds only after its deadline is not acknowledged: the claim is saved again under the next fence.
    private func write(_ json: String, ack: UInt64) {
        guard endpoint != nil else { return }
        let id = made
        // Marked before any store code runs, so nothing can see "no write" while this one is under way.
        writing = OneShot<Void>()
        emit(.persist(phase: .started, ack: ack, error: nil))
        Task { await self.writeLoop(json, ack: ack, endpoint: id) }
    }
    private func writeLoop(_ json: String, ack: UInt64, endpoint id: UInt64) async {
        var failures = 0
        func failed(_ error: String) -> Bool {
            failures += 1
            emit(.persist(phase: .failed, ack: ack, error: error))
            if failures < persistAttempts { return false }
            jobs.yield(.writeEnded(fail: .store, error: error))
            return true
        }
        while true {
            if isOver { jobs.yield(.writeEnded(fail: nil, error: nil)); return }
            seq += 1
            guard let fence = try? Fence(generation: generation, seq: seq) else { jobs.yield(.writeEnded(fail: .store, error: "the fence is exhausted")); return }
            let saving = OneShot<SaveResult>()
            let record = StoredClaim(claim: json, fence: fence)
            Task { saving.resolve(await self.save(record)) }
            var late = false
            var result: SaveResult
            while true {
                let deadline = wait(persistTimeoutMs)
                let first = await Self.first(saving, deadline.shot)
                deadline.cancel()
                switch first {
                case .left(let r): result = r
                case .right(.cancelled): jobs.yield(.writeEnded(fail: nil, error: nil)); return
                case .right(.fired):
                    late = true
                    if failed("timeout: the store did not finish a write within \(persistTimeoutMs) ms") { return }
                    continue
                }
                break
            }
            switch result {
            case .failed(let error):
                // A failed write may still have been written: what is held now is read before the next attempt.
                _ = await adopt()
                if failed(error) { return }
                if await wait(persistRetryMs).shot.wait() == .cancelled { jobs.yield(.writeEnded(fail: nil, error: nil)); return }
                continue
            case .stale:
                // Stale against this instance's own earlier save (one it could not see complete) is adopted and saved
                // again; anything else means another instance holds the cell.
                switch await adopt() {
                case .own: continue
                case .other: jobs.yield(.writeEnded(fail: .superseded, error: nil)); return
                case .unknown(let error):
                    // What is held could not be read (or not in time): a failed attempt, so a store that keeps doing
                    // this uses up the attempts.
                    if failed(error) { return }
                    if await wait(persistRetryMs).shot.wait() == .cancelled { jobs.yield(.writeEnded(fail: nil, error: nil)); return }
                    continue
                }
            case .stored:
                if late { continue }
            }
            break
        }
        // Stored: a restart starts from it, whatever happens to this endpoint.
        lastStored = json
        jobs.yield(.stored(ack: ack, endpoint: id))
    }
    /// Takes the next generation by compare-and-set from the fence last seen held, saving `claim` under
    /// `{generation, 0}`. Another instance that reserved first makes it stale: `superseded`.
    private func reserve(_ claim: String?) async throws {
        let next = generation + 1
        guard let fence = try? Fence(generation: next, seq: 0) else { throw CellHostError(.failed, "the fence generation is exhausted") }
        generation = next; seq = 0
        let saving = OneShot<SaveResult>()
        Task { saving.resolve(await self.save(StoredClaim(claim: claim, fence: fence))) }
        let deadline = wait(persistTimeoutMs)
        let first = await Self.first(saving, deadline.shot)
        deadline.cancel()
        switch first {
        case .right: throw CellHostError(.timeout, "the store did not reserve this host's fence in time")
        case .left(.failed(let error)): throw CellHostError(.failed, "the store could not reserve this host's fence: \(error)")
        case .left(.stale): throw CellHostError(.superseded, "another instance of this cell reserved the fence first")
        case .left(.stored): return
        }
    }
    /// One compare-and-set save from the fence last seen held; never throws. A stored save moves that fence.
    private func save(_ record: StoredClaim) async -> SaveResult {
        let expected = heldFence
        do {
            switch try await store.save(record, expected: expected) {
            case .stored: heldFence = record.fence; return .stored
            case .stale: return .stale
            }
        } catch { return .failed(String(describing: error)) }
    }
    private enum Adopted: Sendable { case own, other, unknown(String) }
    /// Reads the held fence after a save this instance could not see complete: `own` when it is one of this instance's
    /// (adopted as the fence to expect) or the one it already expected; `other` when another instance's; `unknown` when
    /// the read failed or did not answer within `persistTimeoutMs`.
    private func adopt() async -> Adopted {
        let now: StoredClaim?
        do { now = try await loadWithin() } catch { return .unknown(String(describing: error)) }
        guard let f = now?.fence else { return heldFence == nil ? .own : .other }
        if f.generation == generation, f.seq <= seq { heldFence = f; return .own }
        return f == heldFence ? .own : .other
    }
    /// The account's engine, or `EngineTimeout` once `persistTimeoutMs` has passed without it (an engine queue that does
    /// not answer is an engine the host cannot drive).
    private func engineWithin() async throws -> AccountEngine {
        let reading = OneShot<Result<AccountEngine, CellCommandFailure>>()
        let account = account
        Task { do { reading.resolve(.success(try await account.engine())) } catch { reading.resolve(.failure(CellCommandFailure(error: error))) } }
        let deadline = wait(persistTimeoutMs)
        let first = await Self.first(reading, deadline.shot)
        deadline.cancel()
        switch first {
        case .left(.success(let engine)): return engine
        case .left(.failure(let failure)): throw failure.error
        case .right: throw EngineTimeout()
        }
    }
    /// Whether the session has its engine open, asked of a session that may itself be stuck: an answer that does not
    /// come within `persistTimeoutMs` counts as open (the refusal counts), so the host never waits on it unbounded.
    private func engineOpenWithin() async -> Bool {
        let asking = OneShot<Bool>()
        let account = account
        Task { asking.resolve(await account.engineOpen()) }
        let deadline = wait(persistTimeoutMs)
        let first = await Self.first(asking, deadline.shot)
        deadline.cancel()
        if case .left(let open) = first { return open }
        return true
    }
    /// `store.load()`, or a `timeout` once `persistTimeoutMs` has passed without an answer.
    private func loadWithin() async throws -> StoredClaim? {
        let loading = OneShot<Result<StoredClaim?, CellCommandFailure>>()
        let store = store
        Task { do { loading.resolve(.success(try await store.load())) } catch { loading.resolve(.failure(CellCommandFailure(error: error))) } }
        let deadline = wait(persistTimeoutMs)
        let first = await Self.first(loading, deadline.shot)
        deadline.cancel()
        switch first {
        case .left(.success(let held)): return held
        case .left(.failure(let failure)): throw failure.error
        case .right: throw CellHostError(.timeout, "the store did not load the claim within \(persistTimeoutMs) ms")
        }
    }
    /// The member key's signature over a delegation `body`, or `DelegationTimeout` once `signTimeoutMs` has passed (a
    /// signature that comes back later is not used).
    private func signWithin(_ body: Data) async throws -> Data {
        let signing = OneShot<Result<Data, CellCommandFailure>>()
        let account = account
        Task { do { signing.resolve(.success(try await account.signRaw(body))) } catch { signing.resolve(.failure(CellCommandFailure(error: error))) } }
        let deadline = wait(Self.signTimeoutMs)
        let first = await Self.first(signing, deadline.shot)
        deadline.cancel()
        switch first {
        case .left(.success(let signature)): return signature
        case .left(.failure(let failure)): throw failure.error
        case .right: throw DelegationTimeout()
        }
    }
    /// Checks, every beat, that the store still holds this instance's fence, by reading the fence alone. It is never
    /// skipped: while a write is in flight the held fence may be that write's (one of this instance's own fences, which
    /// counts as its own). Another instance's fence fails the cell as `superseded` within one beat. One read starts each
    /// beat and must answer within it; after `fenceCheckMisses` consecutive beats whose read failed or did not answer,
    /// the cell fails closed (`store`): a host that cannot tell whether it still holds the cell stops acting.
    private func watch() {
        Task { await self.watchLoop() }
    }
    private func watchLoop() async {
        var misses = 0
        if await wait(watchMs).shot.wait() == .cancelled { return }
        // One read per beat: each read must answer within its beat, and the next starts when that beat ends.
        while !isOver {
            let beat = wait(watchMs)
            let reading = OneShot<Result<Fence?, CellCommandFailure>>()
            let store = store
            Task { do { reading.resolve(.success(try await store.fence())) } catch { reading.resolve(.failure(CellCommandFailure(error: error))) } }
            let first = await Self.first(reading, beat.shot)
            if isOver { beat.cancel(); return }
            switch first {
            case .right(.cancelled): return
            case .left(.success(let f)):
                misses = 0
                if !mine(f) { beat.cancel(); jobs.yield(.fail(.superseded, error: nil)); return }
            case .left(.failure), .right(.fired):
                misses += 1
                if misses >= watchMisses {
                    beat.cancel()
                    let error: String
                    if case .left(.failure(let failure)) = first { error = String(describing: failure.error) } else { error = "timeout: the store did not answer a fence check in time" }
                    jobs.yield(.fail(.store, error: error))
                    return
                }
            }
            if case .right(.fired) = first { continue }
            if await beat.shot.wait() == .cancelled { return }
        }
    }
    /// Whether `f` is a fence this instance saved (the one it last saw held, or one of its current generation's).
    private func mine(_ f: Fence?) -> Bool {
        guard let f else { return false }
        if f == heldFence { return true }
        return f.generation == generation && f.seq <= seq
    }
    /// A timer that close and failure cancel.
    private func wait(_ ms: Int64) -> (shot: OneShot<Waited>, cancel: @Sendable () -> Void) {
        let shot = OneShot<Waited>()
        if isOver { shot.resolve(.cancelled); return (shot, {}) }
        waits = waits.filter { $0.value.0.value == nil }
        let id = UUID()
        let timer = clock.schedule(after: ms) { shot.resolve(.fired) }
        waits[id] = (shot, timer)
        return (shot, { timer.cancel(); shot.resolve(.cancelled) })
    }
    /// `call`, or `fallback` once `carrierTimeoutMs` has passed without an answer (the call is then cancelled and its
    /// late answer ignored). Its timer is not one that close cancels, so it bounds the carrier on every path.
    private func bounded<T: Sendable>(_ fallback: T, _ call: @escaping @Sendable () async -> T) async -> T {
        let shot = OneShot<T>()
        let task = Task { shot.resolve(await call()) }
        let timer = clock.schedule(after: carrierTimeoutMs) { shot.resolve(fallback) }
        let value = await shot.wait()
        timer.cancel(); task.cancel()
        return value
    }
    private enum Either<A: Sendable, B: Sendable>: Sendable { case left(A), right(B) }
    /// Whichever of two one-shots resolves first.
    private static func first<A: Sendable, B: Sendable>(_ a: OneShot<A>, _ b: OneShot<B>) async -> Either<A, B> {
        let either = OneShot<Either<A, B>>()
        Task { either.resolve(.left(await a.wait())) }
        Task { either.resolve(.right(await b.wait())) }
        return await either.wait()
    }

    // MARK: Commands

    /// A command at its place in the input queue: run now, or held behind an earlier held command.
    private func admit(_ c: Held) async {
        guard c.outcome?.value == nil else { return }
        if isOver {
            let why = gate.withLock { $0.over } ?? CellHostError(.closed, "the cell host is closed")
            settle(c, .failure(why)); return
        }
        held.append(c)
        if held.count == 1 { await drainCommands() }
    }
    /// Runs held commands in order; one refused with `session:persistPending` waits for the write to complete.
    private func drainCommands() async {
        while let c = held.first, isOpen, pendingAck == nil {
            let ran: Bool
            do {
                ran = try await run("command", input: nil) { try $0.command(commandJson: c.json, engine: $1, clock: $2) }
            } catch {
                if codeOf(error) == "session:persistPending" { stats.held += 1; emit(.commandHeld(command: c.name)); return }
                held.removeFirst()
                settle(c, .failure(ColophonError.wrap(error)))
                continue
            }
            // Not run because the endpoint is being made again (or the host ended): it stays first in line, or was refused.
            if !ran, phase != .open { return }
            if !held.isEmpty { held.removeFirst() }
            settle(c, ran ? .success(()) : .failure(CellHostError(.notRun, "the \(c.name) command could not be run")))
        }
    }

    // MARK: Views, delegation and rebuilding

    /// Installs the engine's current view (`set_account`). False when the endpoint is being made again instead.
    private func install() async -> Bool {
        guard let e = endpoint else { return false }
        let engine: AccountEngine, view: SessionAccountView
        do {
            engine = try await engineWithin()
            view = try engine.sessionAccount(namespace: namespace, atMs: clock.wallMs())
        } catch { emit(.error(code: codeOf(error), during: "install")); return false }
        guard endpoint === e else { return false }
        do {
            let session = view.sessionOf(member: me)
            let seq = try engine.headSeq(), digest = try engine.headDigest()
            // A new session number needs a new session key (sessions §S2): a new endpoint.
            if let installed, let was = installed.session, let session, session != was { rebuild(.sessionChanged); return false }
            let step: SessionStep
            do { step = try e.setAccount(view: view, engine: engine, clock: clockNow()) } catch {
                let c = codeOf(error)
                if c == "session:clockBackwards" { rebuild(.clockBackwards); return false }
                if c == "session:wrongView" { rebuild(.wrongView); return false }
                emit(.error(code: c, during: "install"))
                return false
            }
            installed = (seq, digest, session ?? installed?.session)
            await handle(step)
            emit(.account(entitled: (try? e.entitled()) ?? false, canWrite: (try? e.canWrite()) ?? false, seq: seq))
            return true
        } catch {
            emit(.error(code: codeOf(error), during: "install"))
            return false
        }
    }

    /// Makes the endpoint from the stored claim with new randomness, and installs a signed delegation.
    private func build() async throws {
        let engine = try await engineWithin()
        let view = try engine.sessionAccount(namespace: namespace, atMs: clock.wallMs())
        var keyRandom = random(32), seed = random(16)
        defer { keyRandom.resetBytes(in: 0..<keyRandom.count); seed.resetBytes(in: 0..<seed.count) }
        let made = try SessionEndpoint(account: account.account, namespace: namespace, cell: cell, me: me, policyJson: policy,
                                       persistedJson: lastStored, view: view, keyRandom: keyRandom, freshSeed: seed, clock: clockNow())
        installed = (try engine.headSeq(), try engine.headDigest(), view.sessionOf(member: me))
        endpoint = made
        let notBefore = clock.wallMs() - 60_000
        let body = try made.beginDelegation(notBeforeMs: notBefore, expiresMs: notBefore + delegationMs)
        let signature = try await signWithin(body)
        guard endpoint === made else { throw CellHostError(.closed, "the cell host ended while its delegation was signed") }
        try made.finishDelegation(body: body, signature: signature, clock: clockNow())
        armRenewal(notBefore + delegationMs)
    }
    private func armRenewal(_ expires: Int64) {
        delegationExpires = expires
        let jobs = jobs
        renewTimer.at(clock.monoMs() + max(60_000, expires - clock.wallMs() - Self.renewBefore), clock: clock) { jobs.yield(.renew($0)) }
    }
    /// Signs a new delegation for the same session key before the old one ends.
    private func renew() async {
        guard let e = endpoint else { return }
        let notBefore = clock.wallMs() - 60_000, expires = notBefore + delegationMs
        let body: Data
        do { body = try e.beginDelegation(notBeforeMs: notBefore, expiresMs: expires) } catch { await renewalFailed(error); return }
        let account = account, jobs = jobs, id = made
        renewing = true
        // Fails the cell if this renewal (or a retry of it) has not completed a second before the delegation ends; a
        // signature that arrives after that is ignored.
        if renewWatch.due == nil {
            let left = delegationExpires == .max ? Self.day : delegationExpires - Self.renewWatchBeforeMs - clock.wallMs()
            renewWatch.at(clock.monoMs() + max(0, left), clock: clock) { jobs.yield(.renewWatch($0)) }
        }
        Task {
            do { jobs.yield(.renewed(body: body, signature: try await account.signRaw(body), endpoint: id, expires: expires)) }
            catch { jobs.yield(.renewFailed(code: codeOf(error), endpoint: id)) }
        }
    }
    /// A renewal that failed (begun, signed or finished) is tried again every `renewRetryMs` while that still lands
    /// before the current delegation ends; once it would not, the cell fails (`delegation`), before the other members
    /// would refuse this host's frames while it still acted on its claim.
    private func renewalFailed(_ error: any Error) async {
        emit(.error(code: codeOf(error), during: "delegation"))
        let now = clock.wallMs()
        guard now + Self.renewRetryMs < delegationExpires else {
            await fail(.delegation, error: codeOf(error))
            return
        }
        let jobs = jobs
        renewTimer.at(clock.monoMs() + Self.renewRetryMs, clock: clock) { jobs.yield(.renew($0)) }
    }

    /// Discards the endpoint and makes a new one from the last stored claim (after the write in progress, if any, ends),
    /// then joins again with the application's state. Frames that arrive meanwhile are not judged (`missed`). If the new
    /// endpoint cannot be made, the cell fails.
    private func rebuild(_ reason: RebuildReason) {
        guard phase == .open else { return }
        phase = .rebuilding
        stats.rebuilt += 1
        emit(.rebuilt(reason: reason))
        tickTimer.clear(); renewTimer.clear(); renewWatch.clear(); renewing = false
        endpoint = nil
        let writing = writing
        Task { await self.rebuilding(after: writing) }
    }
    private func rebuilding(after writing: OneShot<Void>?) async {
        do {
            if let writing { await writing.wait() }
            guard phase == .rebuilding, !isOver else { return }
            // The new endpoint takes a new generation by compare-and-set, like an open.
            try await reserve(lastStored)
            try await build()
        } catch {
            let superseded = (error as? CellHostError)?.code == .superseded
            let reason: FailReason = superseded ? .superseded : error is DelegationTimeout ? .delegation : .rebuild
            jobs.yield(.rebuilt(failure: reason, error: String(describing: error)))
            return
        }
        jobs.yield(.rebuilt(failure: nil, error: nil))
    }

    private func stateValue() -> Any {
        guard let s = stateOf() else { return NSNull() }
        return s.base64EncodedString()
    }
    static func json(_ object: [String: Any]) -> String {
        // Commands are flat objects of strings and nulls; the core compares values, not spelling.
        guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { return "{}" }
        return String(decoding: data, as: UTF8.self)
    }
}

import Foundation
import Observation
import os
import Security
import ColophonKit
import ColophonHosts

/// The `listening.podcasts/now-playing` cell for a player (sessions §S12, docs/now-playing.md): this device is playing
/// episode E at position P; another device can continue from exactly there, and this one pauses.
///
/// An adapter over the core's `NowPlayingCore` (docs/now-playing-core.md): every rule of the cell (when to publish,
/// what the holder does with an ask, the pass, how a request ends, translation, presence, offsets) is the core's. This
/// type delivers the core's inputs and carries out its effects in order: it submits the core's commands to a
/// `SessionCellHost`, pauses and reads the player through the app, answers the callers of `requestPlayback()`, keeps
/// one timer at the core's next deadline, and renders the core's state. It decides nothing.
///
/// Everything runs on the main actor, and every call into the core is synchronous, so calls never interleave. Inputs
/// that arrive from elsewhere (the cell host's steps and events, the stream's status, command results, the player's
/// readings, the timer) reach the core through one ordered queue.
@MainActor @Observable public final class NowPlayingSession {
    /// The cell's namespace and name.
    public nonisolated static let namespace = "listening.podcasts"
    public nonisolated static let cellName = "now-playing"
    /// The claim store's record name for this cell (one SQLite file may hold several cells).
    public nonisolated static let storeName = "listening.podcasts/now-playing"

    /// What the app can show (the core's state).
    public private(set) var state = NowPlayingState()
    /// Called with every event, on the main actor, in order. `pause` is called before the role is handed over. Events
    /// that happen before it is set are kept and delivered, in order, when it is set.
    @ObservationIgnored public var onEvent: (@MainActor (NowPlayingEvent) -> Void)? {
        didSet {
            guard let onEvent else { return }
            let kept = undelivered
            undelivered = []
            for event in kept { onEvent(event) }
        }
    }
    /// Reads the player when the core asks (`ReadPosition`, after the pause that ends the role).
    @ObservationIgnored public var positionProvider: NowPlayingPositionProvider? {
        didSet { let present = positionProvider != nil; configure { try $0.setPositionProvider(present: present) } }
    }
    /// What this device does when another device asks (it may be changed at any time).
    @ObservationIgnored public var handoffPolicy: NowPlayingHandoffPolicy {
        didSet { let p: ColophonKit.NowPlayingHandoffPolicy = handoffPolicy == .automatic ? .automatic : .never; configure { try $0.setHandoffPolicy(policy: p) } }
    }
    /// This device's member ID.
    public nonisolated let member: String

    @ObservationIgnored private let core: ColophonKit.NowPlayingCore?
    @ObservationIgnored private let coreError: String?
    @ObservationIgnored private let clock: any HostClock
    @ObservationIgnored private let cellPolicy: String?
    @ObservationIgnored private let make: @Sendable () async throws -> CellHostOptions
    /// The bytes the endpoint joins with (`local_anchor()`), read by the cell host from its own queue.
    @ObservationIgnored private let joinState: OSAllocatedUnfairLock<Data?>
    @ObservationIgnored private let inputs: AsyncStream<Input>.Continuation
    @ObservationIgnored private var loop: Task<Void, Never>?
    @ObservationIgnored private var host: SessionCellHost?
    @ObservationIgnored private var streamToken: ListenerToken?
    @ObservationIgnored private var timer: HostTimer?
    @ObservationIgnored private var timerToken: UInt64 = 0
    @ObservationIgnored private var undelivered: [NowPlayingEvent] = []
    /// Callers of `leave()` waiting for the cell to close.
    @ObservationIgnored private var leaving: [CheckedContinuation<Void, Never>] = []
    @ObservationIgnored private var cellClosed = false

    // MARK: Opening

    /// Opens the cell for `session` over `stream`, with its claim kept durably in the SQLite database at
    /// `claimsDatabase` (created if needed; it may hold other cells' claims, and nothing else). It never throws: if the
    /// cell cannot be joined the session reports why (`state.availability`) and local playback goes on; `retry()`
    /// tries again.
    public static func open(session: ColophonSession, stream: HomeStreamHost, claimsDatabase: URL,
                            options: NowPlayingOptions) async -> NowPlayingSession {
        do {
            return await open(account: try ColophonHostAccount(session: session), stream: stream, claimsDatabase: claimsDatabase, options: options)
        } catch {
            let s = NowPlayingSession(member: session.memberID ?? "", clock: SystemClock(), streamLive: false, options: options) { throw error }
            await s.join()
            return s
        }
    }

    /// Opens the cell for `account` over `stream`, with its claim in the SQLite database at `claimsDatabase`.
    public static func open(account: ColophonHostAccount, stream: HomeStreamHost, claimsDatabase: URL,
                            options: NowPlayingOptions) async -> NowPlayingSession {
        let s = NowPlayingSession(member: account.member, clock: SystemClock(), streamLive: await stream.live, options: options) {
            let store = try await SQLiteClaimStore(path: claimsDatabase, name: NowPlayingSession.storeName)
            return CellHostOptions(account: account, carrier: stream, namespace: NowPlayingSession.namespace, cell: NowPlayingSession.cellName, store: store)
        }
        let inputs = s.inputs
        s.streamToken = stream.on { event in
            if case .status(let status) = event { inputs.yield(.stream(status.kind == .live)) }
        }
        // A status that changed between reading `live` and listening is read again.
        inputs.yield(.stream(await stream.live))
        await s.join()
        return s
    }

    /// For tests: any carrier and store, a given clock and stream state.
    static func open(member: String, clock: any HostClock, streamLive: Bool, options: NowPlayingOptions,
                     make: @escaping @Sendable () async throws -> CellHostOptions) async -> NowPlayingSession {
        let s = NowPlayingSession(member: member, clock: clock, streamLive: streamLive, options: options, make: make)
        await s.join()
        return s
    }
    /// For tests: the stream's state changed.
    func streamChanged(live: Bool) { inputs.yield(.stream(live)) }
    /// For tests: the cell host.
    var hostForTests: SessionCellHost? { host }

    private init(member: String, clock: any HostClock, streamLive: Bool, options: NowPlayingOptions,
                 make: @escaping @Sendable () async throws -> CellHostOptions) {
        self.member = member; self.clock = clock; self.make = make
        cellPolicy = options.cellPolicy
        handoffPolicy = options.handoffPolicy
        positionProvider = options.positionProvider
        func u(_ v: Int64?) -> UInt64? { v.map { UInt64(max(0, $0)) } }
        let coreOptions = ColophonKit.NowPlayingOptions(
            label: options.label, handoffPolicy: options.handoffPolicy == .automatic ? .automatic : .never,
            positionProvider: options.positionProvider != nil, streamLive: streamLive,
            maximumProjectionMs: u(options.maximumProjectionMs), republishMs: u(options.republishMs),
            requestTimeoutMs: u(options.requestTimeoutMs), positionTimeoutMs: u(options.positionTimeoutMs), pingMs: u(options.pingMs))
        let policy = options.cellPolicy ?? ((try? sessionDefaultPolicy()) ?? "{}")
        var made: ColophonKit.NowPlayingCore?
        var failure: String?
        do {
            made = try ColophonKit.NowPlayingCore(member: member, policyJson: policy, options: coreOptions,
                                                  restoredAnchor: options.restoredAnchor?.encoded, idSeed: Self.randomSeed())
        } catch { failure = String(describing: error) }
        core = made
        coreError = failure
        joinState = OSAllocatedUnfairLock(initialState: (try? made?.localAnchor()) ?? nil)
        let (stream, continuation) = AsyncStream<Input>.makeStream()
        inputs = continuation
        loop = Task { @MainActor [weak self] in
            for await input in stream {
                guard let self else { return }
                self.enqueue(.input(input))
            }
        }
        render()
    }
    deinit { inputs.finish() }

    private static func randomSeed() -> Data {
        var bytes = Data(count: 16)
        let ok = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        precondition(ok == errSecSuccess, "the system random number generator failed")
        return bytes
    }
    private var now: UInt64 { UInt64(max(0, clock.monoMs())) }

    // MARK: What the app calls

    /// Opens the cell again when the core allows it (after a failure or a failed open): the restart rules apply.
    public func retry() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in enqueue(.retry(c)) }
    }
    /// Gives the role up (a holder pauses first and leaves its stopped position behind) and leaves the session; returns
    /// once the cell has closed.
    public func leave() async {
        guard core != nil, !closing else { close(); return }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in enqueue(.leave(c)) }
    }
    /// Stops at once, as a process that ends would: the stored claim is what the next start begins from. A holder is
    /// told to pause; every waiting caller is answered; queued inputs are dropped and nothing more reaches the core.
    public func close() {
        guard !closing else { return }
        closing = true
        // Whatever the loop awaits (a command, a reading) ends: the cell host closes now.
        host?.close()
        dropQueue()
        if !running { finishClose() }
    }
    /// The app resumed after a suspension or sleep: offsets are measured again before a start is projected. Call it on
    /// entering the foreground, with `HomeStreamHost.retryNow()`.
    public func resumed() { call { try $0.resumed(nowMs: $1) } }

    /// Reports this device's playback: on play, pause, seek, rate change and episode change (and after a stall). The core
    /// decides what it publishes. A value outside the anchor's format is refused: when the session is idle the refusal
    /// is thrown; while it is carrying out earlier work the update waits its turn, and a refusal then changes nothing.
    public func update(episode: String, show: String, positionMs: Int64, ratePermille: Int64 = 1_000, playing: Bool) throws(NowPlayingCodingError) {
        guard positionMs >= 0, ratePermille >= 0 else { throw .outOfRange }
        let playback = ColophonKit.NowPlayingPlayback(episode: episode, show: show, positionMs: UInt64(positionMs),
                                                       ratePermille: UInt64(ratePermille), playing: playing)
        guard let core, !closing else { return }
        if idle {
            let step: NowPlayingStep
            do { step = try core.update(playback: playback, nowMs: now) } catch { throw NowPlayingCodingError(error) ?? .syntax }
            enqueue(.carry(step))
        } else {
            call { try $0.update(playback: playback, nowMs: $1) }
        }
    }

    /// The user pressed Play on this device. The core decides the outcome (docs/now-playing.md §4.1). A request whose
    /// task is already cancelled answers `cancelled` and puts nothing on the wire; cancelling the calling task later
    /// answers `cancelled` for that caller alone.
    public func requestPlayback() async -> NowPlayingRequestOutcome {
        if Task.isCancelled { return .cancelled }
        guard core != nil, !closing else {
            return .playLocally(closing ? .closed : .couldNotJoin(coreError ?? "the now-playing machine is unavailable"), nil)
        }
        let caller = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<NowPlayingRequestOutcome, Never>) in
                callers[caller] = c
                enqueue(.request(caller))
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.cancel(caller) }
        }
    }
    /// Stops waiting for the holder: every waiting caller gets `cancelled`.
    public func cancelRequest() { call { try $0.cancelRequest(request: nil, nowMs: $1) } }

    // MARK: The loop: one piece of work at a time, each step's effects finished in order

    private enum Input: Sendable {
        /// From the cell host, in its order: a step's view, then that step's events; its failure.
        case host(CellHostEvent)
        case stream(Bool)
        case tick(UInt64)
    }
    private enum Work {
        case input(Input)
        /// An application call into the core, made when its turn comes.
        case call((ColophonKit.NowPlayingCore, UInt64) throws -> NowPlayingStep)
        /// A step the core already returned (an idle `update`), carried out in its turn.
        case carry(NowPlayingStep)
        case request(UUID)
        case cancel(UUID)
        case leave(CheckedContinuation<Void, Never>)
        case retry(CheckedContinuation<Void, Never>)
        case join(CheckedContinuation<Void, Never>)
        /// A setting the core is told of in its turn.
        case configure((ColophonKit.NowPlayingCore) throws -> Void)
    }
    @ObservationIgnored private var queue: [Work] = []
    /// The loop is carrying out work (and may be awaiting a command or a reading).
    @ObservationIgnored private var running = false
    @ObservationIgnored private var closing = false
    private var idle: Bool { !running && queue.isEmpty }

    private func configure(_ f: @escaping (ColophonKit.NowPlayingCore) throws -> Void) {
        guard core != nil, !closing else { return }
        enqueue(.configure(f))
    }
    private func call(_ f: @escaping (ColophonKit.NowPlayingCore, UInt64) throws -> NowPlayingStep) {
        guard core != nil, !closing else { return }
        enqueue(.call(f))
    }
    private func enqueue(_ work: Work) {
        if closing {
            settle(work)
            return
        }
        queue.append(work)
        guard !running else { return }
        running = true
        Task { @MainActor [weak self] in await self?.drain() }
    }
    private func drain() async {
        while !queue.isEmpty, !closing {
            let work = queue.removeFirst()
            await perform(work)
        }
        running = false
        if closing { finishClose() }
    }
    private func perform(_ work: Work) async {
        guard let core else { settle(work); return }
        switch work {
        case .input(let input): await carry(step(for: input, core))
        case .call(let f): await carry(guarded { try f(core, now) })
        case .carry(let step): await carry(step)
        case .request(let caller):
            guard callers[caller] != nil else { return }
            let step = guarded { try core.requestPlayback(nowMs: now) }
            guard let id = step?.request else {
                // No ID: the core answers this caller with the step's `RequestRefused` effect.
                let refused = step?.effects.first { $0.kind == .requestRefused }
                let json = refused.flatMap { NowPlayingCoreJSON.object($0.json) } ?? [:]
                resolveCaller(caller, refused == nil ? .playLocally(.exhausted, nil) : NowPlayingCoreJSON.outcome(json["outcome"]))
                await carry(step)
                return
            }
            requestOf[caller] = id
            await carry(step)
        case .cancel(let caller):
            guard let id = requestOf[caller] else { return }
            await carry(guarded { try core.cancelRequest(request: id, nowMs: now) })
        case .leave(let c):
            leaving.append(c)
            await carry(guarded { try core.leave(nowMs: now) })
            if cellClosed { resumeLeaving() }
        case .retry(let c):
            if (try? core.canRetry()) == true { dropHost(); await openCell() }
            c.resume()
        case .join(let c):
            await openCell()
            c.resume()
        case .configure(let f): try? f(core)
        }
    }
    /// Work that will not run because the session is closing: its caller is answered.
    private func settle(_ work: Work) {
        switch work {
        case .request(let caller): resolveCaller(caller, .playLocally(.closed, nil))
        case .leave(let c), .retry(let c), .join(let c): c.resume()
        default: break
        }
    }
    private func dropQueue() {
        let dropped = queue
        queue = []
        for work in dropped { settle(work) }
    }
    /// One core call. A refusal of the calling rule (`nowPlaying:busy`, `reentered`) is a defect of this adapter.
    private func guarded(_ f: () throws -> NowPlayingStep) -> NowPlayingStep? {
        do { return try f() } catch {
            let code = (ColophonError.wrap(error) as? ColophonError)?.code ?? ""
            assert(code != "nowPlaying:busy" && code != "nowPlaying:reentered", "the now-playing adapter called its core concurrently")
            return nil
        }
    }
    private func step(for input: Input, _ core: ColophonKit.NowPlayingCore) -> NowPlayingStep? {
        switch input {
        case .host(let event):
            switch event {
            case .stepped(let view): return guarded { try core.cellView(view: Self.view(view), nowMs: now) }
            case .session(_, let json): return guarded { try core.cellEvent(eventJson: json, nowMs: now) }
            case .failed(let reason, _): return guarded { try core.cellFailed(reason: reason.rawValue, nowMs: now) }
            default: return nil
            }
        case .stream(let live): return guarded { try core.stream(live: live, nowMs: now) }
        case .tick(let token): return token == timerToken ? guarded { try core.tick(nowMs: now) } : nil
        }
    }

    private static func view(_ s: CellState?) -> ColophonKit.NowPlayingCellView {
        ColophonKit.NowPlayingCellView(holder: s?.holder, isHolder: s?.isHolder ?? false, gated: s?.gated ?? false,
                                       entitled: s?.entitled ?? false, canWrite: s?.canWrite ?? false)
    }

    /// Opens the cell host and tells the core: `opened` with the endpoint's view, the claim it was made from and its
    /// state, or `open_failed`. Nothing else reaches the core meanwhile; the host's reports queue behind.
    private func openCell() async {
        guard let core, host == nil, !cellClosed else { return }
        do {
            var o = try await make()
            o.namespace = Self.namespace; o.cell = Self.cellName; o.clock = clock; o.reportsSteps = true
            if let cellPolicy { o.policy = cellPolicy }
            let joinState = joinState
            o.state = { joinState.withLock { $0 } }
            let inputs = inputs
            let opened = try await SessionCellHost.open(o) { inputs.yield(.host($0)) }
            if closing { opened.close(); return }
            host = opened
            let view = opened.snapshot
            await carry(guarded { try core.opened(view: Self.view(view), persistedJson: opened.storedClaim, cellState: view?.state, nowMs: now) })
        } catch {
            let notEntitled = (ColophonError.wrap(error) as? ColophonError)?.code == "denied:notGranted"
            await carry(guarded { try core.openFailed(notEntitled: notEntitled, detail: String(describing: error), nowMs: now) })
        }
    }
    private func join() async {
        guard core != nil else { state.availability = .unavailable(.couldNotJoin(coreError ?? "")); return }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in enqueue(.join(c)) }
    }

    // MARK: Effects, finished in order

    @ObservationIgnored private var callers: [UUID: CheckedContinuation<NowPlayingRequestOutcome, Never>] = [:]
    @ObservationIgnored private var requestOf: [UUID: UInt64] = [:]

    /// Carries out a step's effects in the order given, each finished before the next starts: a command is awaited
    /// and its result goes to the core next, ahead of anything queued, and that result's own step is carried out before
    /// the rest of this one. Then the timer is armed for the step's deadline.
    private func carry(_ step: NowPlayingStep?) async {
        guard let step else { return }
        for effect in step.effects {
            if cellClosed { break }
            await perform(effect)
        }
        arm(step.nextDeadline)
    }
    private func perform(_ effect: NowPlayingEffect) async {
        let json = NowPlayingCoreJSON.object(effect.json) ?? [:]
        let unknown = NowPlayingMember(id: effect.member ?? "", label: nil, isThisDevice: false)
        switch effect.kind {
        case .cell:
            guard let id = effect.commandId, let core else { return }
            let failure = await run(effect)
            await carry(guarded { try core.commandResult(commandId: id, failure: failure, nowMs: now) })
        case .pausePlayer: emit(.pause(NowPlayingCoreJSON.pauseReason(json["reason"])))
        case .readPosition: await read(effect.read ?? 0, deadline: effect.deadlineMs)
        case .resolved:
            let outcome = NowPlayingCoreJSON.outcome(json["outcome"])
            if let id = effect.request { for (caller, r) in requestOf where r == id { resolveCaller(caller, outcome) } }
        case .passFailed:
            emit(.passFailed(to: NowPlayingCoreJSON.member(json["to"]) ?? unknown, reason: json["reason"] as? String ?? ""))
        case .otherState:
            emit(.otherState(NowPlayingCoreJSON.anchor(json["anchor"], encoded: effect.bytes.isEmpty ? nil : effect.bytes),
                             from: NowPlayingCoreJSON.member(json["from"]) ?? unknown))
        case .availabilityChanged: emit(.availabilityChanged(NowPlayingCoreJSON.availability(json["availability"])))
        case .stateChanged: render()
        case .closeCell: closeCell()
        case .requestRefused: break
        }
    }
    /// A `Cell` effect's command, run to its end on the cell host: nil, or the host's error code. `leave` is the host's
    /// own `leave()`, which closes only once the release is stored and its `bye` sent.
    private func run(_ effect: NowPlayingEffect) async -> String? {
        guard let host, let json = effect.commandJson, let name = effect.command else { return CellHostError.Code.closed.rawValue }
        do {
            if name == "leave" { try await host.leave() } else { try await host.command(name, json: json) }
            return nil
        } catch { return Self.code(error) }
    }
    private static func code(_ error: any Error) -> String {
        if let e = error as? CellHostError { return e.code.rawValue }
        if let e = ColophonError.wrap(error) as? ColophonError { return e.code }
        return String(describing: type(of: error))
    }
    /// A `ReadPosition` effect: the app's provider, on the main actor, waited for until `deadline` at most. An answer in
    /// time goes to the core next; a provider that has not answered by then is let go (its late answer is ignored), and
    /// the core falls back by itself at its deadline.
    private func read(_ read: UInt64, deadline: UInt64?) async {
        guard let core else { return }
        guard let provider = positionProvider else {
            await carry(guarded { try core.positionFailed(read: read, nowMs: now) }); return
        }
        let wait = max(0, Int64(clamping: deadline ?? 0) - clock.monoMs())
        let reading: NowPlayingPlayback?? = await Self.first(within: wait, clock: clock) { await provider() }
        switch reading {
        case .none: return
        case .some(.none): await carry(guarded { try core.positionNothingLoaded(read: read, nowMs: now) })
        case .some(.some(let p)):
            guard p.positionMs >= 0, p.ratePermille >= 0 else { await carry(guarded { try core.positionFailed(read: read, nowMs: now) }); return }
            let value = ColophonKit.NowPlayingPlayback(episode: p.episode, show: p.show, positionMs: UInt64(p.positionMs),
                                                        ratePermille: UInt64(p.ratePermille), playing: p.playing)
            await carry(guarded { try core.positionRead(read: read, playback: value, nowMs: now) })
        }
    }
    /// `body`'s answer, or nil when `ms` passes first (then `body` is let go, still running).
    private static func first<T: Sendable>(within ms: Int64, clock: any HostClock,
                                           _ body: @escaping @MainActor @Sendable () async -> T) async -> T? {
        let once = ResumeOnce<T?>()
        return await withCheckedContinuation { (c: CheckedContinuation<T?, Never>) in
            once.set(c)
            let timer = clock.schedule(after: ms) { once.resume(nil) }
            Task { @MainActor in
                let v = await body()
                timer.cancel()
                once.resume(v)
            }
        }
    }

    private func resolveCaller(_ caller: UUID, _ outcome: NowPlayingRequestOutcome) {
        requestOf[caller] = nil
        callers.removeValue(forKey: caller)?.resume(returning: outcome)
    }
    /// One caller's task was cancelled: it is answered now, and the core is told (in turn) once no other caller waits
    /// for the same request.
    private func cancel(_ caller: UUID) {
        guard callers[caller] != nil else { return }
        let id = requestOf[caller]
        let others = id.map { r in requestOf.contains { $0.key != caller && $0.value == r } } ?? false
        if let id, !others {
            // The core answers that request `cancelled`; this caller already has its answer.
            let marker = UUID()
            requestOf[marker] = id
            enqueue(.cancel(marker))
        }
        resolveCaller(caller, .cancelled)
    }
    private func render() {
        guard let core, let json = try? core.stateJson() else { return }
        let local = (try? core.localAnchor()) ?? nil
        joinState.withLock { $0 = local }
        if let next = NowPlayingCoreJSON.state(json, localAnchor: local), next != state { state = next }
    }
    private func emit(_ event: NowPlayingEvent) {
        if let onEvent { onEvent(event) } else if undelivered.count < 64 { undelivered.append(event) }
    }
    private func arm(_ due: UInt64?) {
        timer?.cancel(); timer = nil
        timerToken &+= 1
        guard let due, !cellClosed else { return }
        let token = timerToken, inputs = inputs
        timer = clock.schedule(after: max(0, Int64(clamping: due) - clock.monoMs())) { inputs.yield(.tick(token)) }
    }
    /// A `CloseCell` effect: the cell host ends, the timer stops, queued work is dropped (its callers answered).
    private func closeCell() {
        cellClosed = true
        closing = true
        timer?.cancel(); timer = nil
        dropHost()
        dropQueue()
        render()
    }
    /// `close()` once nothing is running: the core closes (a holder is told to pause, waiting requests answered), the
    /// cell host ends, and the loop stops.
    private func finishClose() {
        if let core, !cellClosed {
            // The core's own close: its effects are pause, answers and CloseCell, none awaited.
            if let step = guarded({ try core.close(nowMs: now) }) {
                for effect in step.effects where effect.kind != .cell { performNow(effect) }
            }
        }
        closeCell()
        for (caller, _) in callers { resolveCaller(caller, .playLocally(.closed, nil)) }
        resumeLeaving()
        streamToken?.cancel(); streamToken = nil
        inputs.finish()
    }
    /// The effects of `close`, carried out at once (none awaits).
    private func performNow(_ effect: NowPlayingEffect) {
        let json = NowPlayingCoreJSON.object(effect.json) ?? [:]
        switch effect.kind {
        case .pausePlayer: emit(.pause(NowPlayingCoreJSON.pauseReason(json["reason"])))
        case .resolved:
            let outcome = NowPlayingCoreJSON.outcome(json["outcome"])
            if let id = effect.request { for (caller, r) in requestOf where r == id { resolveCaller(caller, outcome) } }
        case .availabilityChanged: emit(.availabilityChanged(NowPlayingCoreJSON.availability(json["availability"])))
        case .stateChanged: render()
        default: break
        }
    }
    private func resumeLeaving() {
        let all = leaving
        leaving = []
        for c in all { c.resume() }
    }
    private func dropHost() {
        host?.close()
        host = nil
    }
}

/// Resumes a continuation once, whichever caller comes first. `set` is called before either can resume it.
private final class ResumeOnce<Value: Sendable>: Sendable {
    private let state = OSAllocatedUnfairLock<CheckedContinuation<Value, Never>?>(initialState: nil)
    func set(_ c: CheckedContinuation<Value, Never>) { state.withLock { $0 = c } }
    func resume(_ value: Value) { state.withLock { s in let c = s; s = nil; return c }?.resume(returning: value) }
}

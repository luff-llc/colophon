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
        didSet { try? core?.setPositionProvider(present: positionProvider != nil) }
    }
    /// What this device does when another device asks (it may be changed at any time).
    @ObservationIgnored public var handoffPolicy: NowPlayingHandoffPolicy {
        didSet { try? core?.setHandoffPolicy(policy: handoffPolicy == .automatic ? .automatic : .never) }
    }
    /// This device's member ID.
    public nonisolated let member: String

    private enum Input: Sendable {
        /// From the cell host, in its order: a step's view, then that step's events; its failure.
        case host(CellHostEvent)
        case stream(Bool)
        case commandResult(UInt64, String?)
        case reading(UInt64, NowPlayingPlayback?, failed: Bool)
        case tick(UInt64)
    }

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
    /// The cell host's reports that arrived before `opened` was delivered, kept for after it.
    @ObservationIgnored private var beforeOpen: [CellHostEvent]?
    @ObservationIgnored private var undelivered: [NowPlayingEvent] = []
    /// Callers waiting, by the core's request ID and then by caller.
    @ObservationIgnored private var waiting: [UInt64: [UUID: CheckedContinuation<NowPlayingRequestOutcome, Never>]] = [:]
    /// Callers of `leave()` waiting for the cell to close.
    @ObservationIgnored private var leaving: [CheckedContinuation<Void, Never>] = []
    @ObservationIgnored private var cellClosed = false
    /// Steps waiting to be carried out, and whether one is being carried out now.
    @ObservationIgnored private var steps: [NowPlayingStep] = []
    @ObservationIgnored private var carrying = false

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
                self.handle(input)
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

    /// Opens the cell host and tells the core: `opened` with the endpoint's view, the claim it was made from and its
    /// state, or `open_failed`. The host's reports that arrive meanwhile are delivered after `opened`, in order.
    private func join() async {
        guard let core else { state.availability = .unavailable(.couldNotJoin(coreError ?? "")); return }
        guard host == nil, !cellClosed else { return }
        beforeOpen = []
        do {
            var o = try await make()
            o.namespace = Self.namespace; o.cell = Self.cellName; o.clock = clock
            if let cellPolicy { o.policy = cellPolicy }
            let joinState = joinState
            o.state = { joinState.withLock { $0 } }
            let inputs = inputs
            let opened = try await SessionCellHost.open(o) { inputs.yield(.host($0)) }
            host = opened
            let view = opened.snapshot
            carry(try core.opened(view: Self.view(view), persistedJson: opened.storedClaim, cellState: view?.state, nowMs: now))
        } catch {
            let notEntitled = (ColophonError.wrap(error) as? ColophonError)?.code == "denied:notGranted"
            carry(try? core.openFailed(notEntitled: notEntitled, detail: String(describing: error), nowMs: now))
        }
        let kept = beforeOpen ?? []
        beforeOpen = nil
        for event in kept { hostEvent(event) }
    }

    /// Opens the cell again when the core allows it (after a failure or a failed open): the restart rules apply.
    public func retry() async {
        guard let core, (try? core.canRetry()) == true else { return }
        dropHost()
        await join()
    }
    /// Gives the role up (a holder pauses first and leaves its stopped position behind) and leaves the session; returns
    /// once the cell has closed.
    public func leave() async {
        guard let core, !cellClosed else { close(); return }
        carry(try? core.leave(nowMs: now))
        if !cellClosed { await withCheckedContinuation { leaving.append($0) } }
        close()
    }
    /// Stops at once, as a process that ends would: the stored claim is what the next start begins from.
    public func close() {
        if let core, !cellClosed { carry(try? core.close(nowMs: now)) }
        closeCell()
        streamToken?.cancel(); streamToken = nil
        inputs.finish()
    }
    /// The app resumed after a suspension or sleep: offsets are measured again before a start is projected. Call it on
    /// entering the foreground, with `HomeStreamHost.retryNow()`.
    public func resumed() {
        if let core, !cellClosed { carry(try? core.resumed(nowMs: now)) }
    }

    // MARK: What the app calls

    /// Reports this device's playback: on play, pause, seek, rate change and episode change (and after a stall). The core
    /// decides what it publishes. A value outside the anchor's format is refused and changes nothing.
    public func update(episode: String, show: String, positionMs: Int64, ratePermille: Int64 = 1_000, playing: Bool) throws(NowPlayingCodingError) {
        guard positionMs >= 0, ratePermille >= 0 else { throw .outOfRange }
        guard let core, !cellClosed else { return }
        let playback = ColophonKit.NowPlayingPlayback(episode: episode, show: show, positionMs: UInt64(positionMs),
                                                       ratePermille: UInt64(ratePermille), playing: playing)
        let step: NowPlayingStep
        do { step = try core.update(playback: playback, nowMs: now) } catch { throw NowPlayingCodingError(error) ?? .syntax }
        carry(step)
    }

    /// The user pressed Play on this device. The core decides the outcome (docs/now-playing.md §4.1). A request whose
    /// task is already cancelled answers `cancelled` and puts nothing on the wire; cancelling the calling task later
    /// answers `cancelled` for that caller alone.
    public func requestPlayback() async -> NowPlayingRequestOutcome {
        if Task.isCancelled { return .cancelled }
        guard let core, !cellClosed, let step = try? core.requestPlayback(nowMs: now), let id = step.request else {
            return .playLocally(cellClosed ? .closed : .couldNotJoin(coreError ?? "the now-playing machine is unavailable"), nil)
        }
        let caller = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<NowPlayingRequestOutcome, Never>) in
                waiting[id, default: [:]][caller] = c
                carry(step)
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.cancel(id, caller) }
        }
    }
    /// One caller stopped waiting: it is answered now; the core is told once no other caller waits for that request.
    private func cancel(_ id: UInt64, _ caller: UUID) {
        guard let c = waiting[id]?.removeValue(forKey: caller) else { return }
        c.resume(returning: .cancelled)
        if waiting[id]?.isEmpty ?? true {
            waiting[id] = nil
            if let core, !cellClosed { carry(try? core.cancelRequest(request: id, nowMs: now)) }
        }
    }
    /// Stops waiting for the holder: every waiting caller gets `cancelled`.
    public func cancelRequest() {
        if let core, !cellClosed { carry(try? core.cancelRequest(request: nil, nowMs: now)) }
    }

    // MARK: Inputs

    private func handle(_ input: Input) {
        guard let core, !cellClosed || isLeaveResult(input) else { return }
        switch input {
        case .host(let event): hostEvent(event)
        case .stream(let live): carry(try? core.stream(live: live, nowMs: now))
        case .commandResult(let id, let failure): carry(try? core.commandResult(commandId: id, failure: failure, nowMs: now))
        case .reading(let read, let playback, let failed):
            if failed {
                carry(try? core.positionFailed(read: read, nowMs: now))
            } else if let p = playback {
                guard p.positionMs >= 0, p.ratePermille >= 0 else { carry(try? core.positionFailed(read: read, nowMs: now)); return }
                let reading = ColophonKit.NowPlayingPlayback(episode: p.episode, show: p.show, positionMs: UInt64(p.positionMs),
                                                              ratePermille: UInt64(p.ratePermille), playing: p.playing)
                carry(try? core.positionRead(read: read, playback: reading, nowMs: now))
            } else {
                carry(try? core.positionNothingLoaded(read: read, nowMs: now))
            }
        case .tick(let token): if token == timerToken { carry(try? core.tick(nowMs: now)) }
        }
    }
    /// After the cell closed, a command result still reaches the core (the `leave` command's closes the machine).
    private func isLeaveResult(_ input: Input) -> Bool { if case .commandResult = input { true } else { false } }

    /// The cell host's report: a step's view (`cell_view`), each of its events (`cell_event`), in order; its failure.
    private func hostEvent(_ event: CellHostEvent) {
        if beforeOpen != nil { beforeOpen?.append(event); return }
        guard let core, !cellClosed else { return }
        switch event {
        case .stepped(let view): carry(try? core.cellView(view: Self.view(view), nowMs: now))
        case .session(_, let json): carry(try? core.cellEvent(eventJson: json, nowMs: now))
        case .failed(let reason, _): carry(try? core.cellFailed(reason: reason.rawValue, nowMs: now))
        default: break
        }
    }

    private static func view(_ s: CellState?) -> ColophonKit.NowPlayingCellView {
        ColophonKit.NowPlayingCellView(holder: s?.holder, isHolder: s?.isHolder ?? false, gated: s?.gated ?? false,
                                       entitled: s?.entitled ?? false, canWrite: s?.canWrite ?? false)
    }

    // MARK: Effects, in order

    /// Carries out a step's effects in the order given, then arms the timer for its deadline. A step produced while
    /// another is being carried out (an event handler that calls `update`, for example) waits until every effect of the
    /// earlier one has been carried out: one effect is finished before the next starts.
    private func carry(_ step: NowPlayingStep?) {
        guard let step else { return }
        steps.append(step)
        guard !carrying else { return }
        carrying = true
        defer { carrying = false }
        while !steps.isEmpty {
            let next = steps.removeFirst()
            for effect in next.effects { perform(effect) }
            arm(next.nextDeadline)
        }
    }
    private func perform(_ effect: NowPlayingEffect) {
        let json = NowPlayingCoreJSON.object(effect.json) ?? [:]
        let unknown = NowPlayingMember(id: effect.member ?? "", label: nil, isThisDevice: false)
        switch effect.kind {
        case .cell: submit(effect)
        case .pausePlayer: emit(.pause(NowPlayingCoreJSON.pauseReason(json["reason"])))
        case .readPosition: read(effect.read ?? 0)
        case .resolved:
            let outcome = NowPlayingCoreJSON.outcome(json["outcome"])
            if let id = effect.request, let callers = waiting.removeValue(forKey: id) { for c in callers.values { c.resume(returning: outcome) } }
        case .passFailed:
            emit(.passFailed(to: NowPlayingCoreJSON.member(json["to"]) ?? unknown, reason: json["reason"] as? String ?? ""))
        case .otherState:
            emit(.otherState(NowPlayingCoreJSON.anchor(json["anchor"], encoded: effect.bytes.isEmpty ? nil : effect.bytes),
                             from: NowPlayingCoreJSON.member(json["from"]) ?? unknown))
        case .availabilityChanged: emit(.availabilityChanged(NowPlayingCoreJSON.availability(json["availability"])))
        case .stateChanged: render()
        case .closeCell: closeCell()
        }
    }
    /// A `Cell` effect: the command goes to the cell host now, after every earlier one, and its result back to the core.
    /// `leave` is the host's own `leave()`, which closes only once the release is stored and its `bye` sent.
    private func submit(_ effect: NowPlayingEffect) {
        guard let id = effect.commandId else { return }
        let inputs = inputs
        guard let host, let json = effect.commandJson, let name = effect.command else {
            inputs.yield(.commandResult(id, CellHostError.Code.closed.rawValue)); return
        }
        if name == "leave" {
            Task { do { try await host.leave(); inputs.yield(.commandResult(id, nil)) } catch { inputs.yield(.commandResult(id, Self.code(error))) } }
            return
        }
        let command = host.submit(name, json: json)
        Task { do { try await command.value(); inputs.yield(.commandResult(id, nil)) } catch { inputs.yield(.commandResult(id, Self.code(error))) } }
    }
    private static func code(_ error: any Error) -> String {
        if let e = error as? CellHostError { return e.code.rawValue }
        if let e = ColophonError.wrap(error) as? ColophonError { return e.code }
        return String(describing: type(of: error))
    }
    /// A `ReadPosition` effect: the app's provider, on the main actor; its answer goes back whenever it comes (the core
    /// stops waiting at its own deadline).
    private func read(_ read: UInt64) {
        let inputs = inputs
        guard let provider = positionProvider else { inputs.yield(.reading(read, nil, failed: true)); return }
        Task { @MainActor in inputs.yield(.reading(read, await provider(), failed: false)) }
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
    /// A `CloseCell` effect (or `close()`): the cell host ends and the timer stops; waiting callers of `leave()` resume.
    private func closeCell() {
        cellClosed = true
        timer?.cancel(); timer = nil
        dropHost()
        let all = leaving
        leaving = []
        for c in all { c.resume() }
        render()
    }
    private func dropHost() {
        host?.close()
        host = nil
    }
}

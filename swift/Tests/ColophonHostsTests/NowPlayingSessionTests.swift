import Foundation
import os
import Testing
@testable import ColophonHosts
@testable import ColophonListeningKit
import ColophonSession

/// `NowPlayingSession` over real endpoints of two members of a local account, an in-memory carrier and a manual clock
/// (the fast policy, so lapses and gates are short): every transition the kit adds to the cell, and that the app is
/// told to pause exactly once per loss of the role.
@MainActor @Suite(.serialized, .timeLimit(.minutes(2))) struct NowPlayingSessionTests {
    /// One device: its session, the events it heard (with whether a `pass` had left the device when each arrived), and
    /// its store.
    @MainActor final class Player {
        let name: String
        let session: NowPlayingSession
        let store: any ClaimStore
        let log: Log<CellHostEvent>
        var events: [NowPlayingEvent] = []
        /// For each `pause`, whether the cell host had sent a `pass` frame by then.
        var passSentAtPause: [Bool] = []
        init(_ name: String, _ session: NowPlayingSession, store: any ClaimStore, log: Log<CellHostEvent>) {
            self.name = name; self.session = session; self.store = store; self.log = log
            session.onEvent = { [weak self] event in
                guard let self else { return }
                self.events.append(event)
                if case .pause = event { self.passSentAtPause.append(self.sent("pass") > 0) }
            }
        }
        var id: String { session.member }
        var pauses: [NowPlayingPauseReason] { events.compactMap { if case .pause(let r) = $0 { r } else { nil } } }
        func sent(_ kind: String) -> Int { log.all.filter { if case .sent(kind, _) = $0 { true } else { false } }.count }
        var holds: Bool { session.state.isHolder }
    }

    struct World {
        let clock: ManualClock
        let carrier: LoopCarrier
        let first: Device
        let second: Device
    }
    /// Two members of an account of these tests' own: other suites move the shared pair's authority head while they
    /// run (approving a third member), which would make these members drop each other's frames mid-test.
    @MainActor enum Pair {
        static var made: (Device, Device)?
        static func get() async throws -> (Device, Device) {
            if let made { return made }
            let first = Device()
            await first.session.create()
            try #require(first.session.phase == .ready)
            let second = Device(medium: first.medium)
            await second.session.restore()
            try await approveByScan(joining: second.session, approving: first.session)
            await second.session.refresh()
            try #require(second.session.phase == .ready)
            made = (first, second)
            return (first, second)
        }
    }
    func world() async throws -> World {
        let (first, second) = try await Pair.get()
        return World(clock: ManualClock(), carrier: LoopCarrier(), first: first, second: second)
    }
    func player(_ w: World, _ device: Device, _ name: String, label: String, policy: NowPlayingHandoffPolicy = .automatic,
                store: (any ClaimStore)? = nil, restored: Data? = nil, live: Bool = true, cellPolicy: String? = nil,
                gate: SendGate? = nil, configure: (inout NowPlayingOptions) -> Void = { _ in },
                source: ((SessionHostAccount) -> any HostAccount)? = nil) async throws -> Player {
        let inner = try device.account()
        let account: any HostAccount = source?(inner) ?? inner
        let store = store ?? MemoryClaimStore()
        var options = NowPlayingOptions(label: label, handoffPolicy: policy, restoredAnchor: restored)
        options.cellPolicy = try cellPolicy ?? fastPolicy()
        configure(&options)
        let log = Log<CellHostEvent>()
        let carrier = w.carrier
        let session = await NowPlayingSession.open(member: account.member, clock: w.clock, streamLive: live, options: options) {
            CellHostOptions(source: account, carrier: gate.map { $0.wrap(carrier.view()) } ?? carrier.view(), namespace: "", cell: "", store: store)
        }
        _ = session.hostForTests?.on { log.append($0) }
        await settle()
        return Player(name, session, store: store, log: log)
    }
    /// `a` takes the free cell and plays `episode` from `position`.
    func play(_ a: Player, from position: Int64, rate: Int64 = 1_000) async throws {
        let outcome = await a.session.requestPlayback()
        guard case .play = outcome else { Issue.record("\(a.name) did not get the free cell: \(outcome)"); return }
        try a.session.update(episode: "ep-1", show: "show-1", positionMs: position, ratePermille: rate, playing: true)
        await settle()
    }
    func request(_ p: Player) -> Task<NowPlayingRequestOutcome, Never> { Task { await p.session.requestPlayback() } }
    func close(_ players: Player...) async { for p in players { p.session.close() }; await settle() }

    // MARK: Ask and pass

    @Test func anAskIsPassedAutomaticallyWithTheFinalAnchorAtTheExactPositionAndTheHolderPausesOnce() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 60_000, rate: 1_250)
        await eventually("B follows A") { b.session.state.holder?.id == a.id && b.session.state.lastAnchor?.positionMs == 60_000 }
        #expect(b.session.state.holder?.label == "Kitchen iPad")
        await w.clock.advance(4_000)
        let expected: Int64 = 60_000 + 1_250 * 4_000 / 1_000
        let outcome = await request(b).value
        guard case .play(let start?) = outcome else { Issue.record("B: \(outcome)"); return }
        #expect(start.source == .passed(from: a.id))
        #expect(start.positionMs == expected && !start.anchor.playing && start.anchor.ratePermille == 1_250)
        #expect(start.projection?.errorBoundMs == 0)
        // A paused exactly once, before its pass left the device, and published the stopped anchor first.
        #expect(a.pauses == [.passed(to: NowPlayingMember(id: b.id, label: "Car", isThisDevice: false))])
        #expect(a.passSentAtPause == [false])
        #expect(a.session.state.localAnchor?.positionMs == expected && a.session.state.localAnchor?.playing == false)
        #expect(!a.holds && b.holds)
        // B plays on from there; A follows B.
        await eventually("A follows B") { a.session.state.holder?.id == b.id && a.session.state.lastAnchor?.playing == true }
        #expect(a.session.state.lastAnchor?.positionMs == expected)
        await w.clock.advance(2_000)
        #expect(a.pauses.count == 1 && b.pauses.isEmpty)
        #expect(a.session.state.writesPassiveProgress == false && b.session.state.writesPassiveProgress)
        await close(a, b)
    }

    @Test func withNeverEveryAskIsDeclined() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", policy: .never), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        guard case .declined = await request(b).value else { Issue.record("B was not declined"); return }
        #expect(a.holds && a.pauses.isEmpty && b.pauses.isEmpty && !b.holds)
        await close(a, b)
    }

    // MARK: Lapse and take

    @Test func aLapsedHolderIsTakenOverFromItsLastAnchorProjectedAndTheProjectionIsCapped() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 100_000, rate: 1_500)
        let published = try #require(a.session.state.localAnchor)
        await eventually("B follows A's anchor") { b.session.state.lastAnchor == published }
        await settle()
        // A's process ends while it plays: it stops sending.
        a.session.close()
        await w.clock.advance(2_000)
        #expect(b.session.state.holderLapsed)
        let outcome = await request(b).value
        guard case .play(let start?) = outcome else { Issue.record("B: \(outcome)"); return }
        #expect(start.source == .taken(from: a.id))
        let elapsed = w.clock.mono - published.at
        #expect(start.positionMs == 100_000 + 1_500 * elapsed / 1_000)
        #expect(start.projection?.capped == false)
        #expect(b.holds && b.pauses.isEmpty)
        // The take carried the anchor re-stamped on B's clock: what B publishes keeps A's trajectory.
        #expect(b.session.state.lastAnchor?.at == w.clock.mono && b.session.state.lastAnchor?.playing == true)
        await close(b)
    }

    @Test func anAnchorOlderThanTheLimitIsProjectedOnlyToTheLimit() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.lastAnchor?.playing == true }
        await settle()
        a.session.close()
        await w.clock.advance(120_000)
        guard case .play(let start?) = await request(b).value else { Issue.record("B did not take"); return }
        // The fast policy's holderTimeoutMs is 1,500: the default limit is 61,500 ms.
        #expect(start.projection?.capped == true)
        #expect(start.positionMs == 61_500)
        await close(b)
    }

    // MARK: Restart

    @Test func aRestartedHolderIsGatedThenRetakesWithTheAnchorItKept() async throws {
        let w = try await world()
        let store = MemoryClaimStore()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: store), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        let kept = try #require(a.session.state.localAnchor)
        let keptBytes = try #require(a.session.keptAnchor)
        a.session.close()
        await settle()
        let again = try await player(w, w.first, "A2", label: "Kitchen iPad", store: store, restored: keptBytes)
        #expect(again.holds && again.session.state.gated)
        let publishedBefore = again.sent("msg")
        await w.clock.advance(400)
        await eventually("A retakes") { !again.session.state.gated && again.holds }
        #expect(again.pauses.isEmpty)
        // It published what it is doing (the kept anchor, re-stamped), so B follows the right position.
        #expect(again.sent("msg") > publishedBefore)
        await eventually("B follows the re-stamped anchor") {
            guard let l = b.session.state.lastAnchor, l.at > kept.at else { return false }
            return l.playing && l.positionMs == kept.positionMs + (l.at - kept.at)
        }
        await close(again, b)
    }

    @Test func aRestartedHolderThatWasTakenOverYieldsAndIsToldToPauseOnce() async throws {
        let w = try await world()
        let store = MemoryClaimStore()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: store), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        let kept = try #require(a.session.keptAnchor)
        a.session.close()
        await w.clock.advance(2_000)
        guard case .play = await request(b).value else { Issue.record("B did not take"); return }
        let again = try await player(w, w.first, "A2", label: "Kitchen iPad", store: store, restored: kept)
        await w.clock.advance(400)
        await eventually("A yields") { !again.holds && again.session.state.holder?.id == b.id && !again.pauses.isEmpty }
        guard case .displaced(let by)? = again.pauses.first, again.pauses.count == 1 else { Issue.record("\(again.pauses)"); return }
        #expect(by?.id == b.id)
        await w.clock.advance(2_000)
        #expect(again.pauses.count == 1 && b.holds && b.pauses.isEmpty)
        // B is told what A held when it was displaced.
        await eventually { b.events.contains { if case .otherState(_, let from) = $0 { from.id == a.id } else { false } } }
        await close(again, b)
    }

    // MARK: Races

    @Test func twoDevicesPressingPlayAtOnceEndWithOneHolderAndTheOtherPausesOnce() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        let ra = request(a), rb = request(b)
        let (oa, ob) = (await ra.value, await rb.value)
        await settle()
        await w.clock.advance(1_000)
        #expect([a.holds, b.holds].filter { $0 }.count == 1)
        let loser = a.holds ? b : a, winner = a.holds ? a : b
        #expect(loser.pauses.count == 1 && winner.pauses.isEmpty)
        if case .displaced(let by) = loser.pauses.first { #expect(by?.id == winner.id) } else { Issue.record("the loser was not displaced") }
        for o in [oa, ob] { if case .play = o {} else { Issue.record("\(o)") } }
        #expect(loser.session.state.holder?.id == winner.id && winner.session.state.holder?.id == winner.id)
        await close(a, b)
    }

    /// The user seeks and changes the rate on A at every point around B's request: before it is admitted, while the
    /// ask is in flight, while the pass is being written, after it. Whatever the interleaving, B starts from exactly the
    /// anchor A stopped at when it was told to pause, A publishes nothing after its final anchor, and A pauses once.
    @Test(arguments: [0, 1, 2, 3, 5, 8, 13, 50, 200])
    func aSeekOrRateChangeRacingTheAskNeverSplitsThePosition(_ yields: Int) async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 1_000)
        await eventually { b.session.state.holder?.id == a.id }
        await w.clock.advance(500)
        let before = a.sent("msg")
        let asking = request(b)
        let seeking = Task { @MainActor in
            for _ in 0..<yields { await Task.yield() }
            try? a.session.update(episode: "ep-1", show: "show-1", positionMs: 300_000, ratePermille: 1_500, playing: true)
        }
        await seeking.value
        guard case .play(let start?) = await asking.value else { Issue.record("B did not get the pass"); return }
        await settle()
        await w.clock.advance(1_000)
        // B starts from exactly the anchor A passed: A's state at the pause, stopped.
        let stopped = start.anchor
        #expect(a.pauses.count == 1 && !a.holds && b.holds)
        #expect(start.positionMs == stopped.positionMs && !stopped.playing && start.source == .passed(from: a.id))
        let seekFirst = stopped.positionMs == 300_000
        #expect(seekFirst ? stopped.ratePermille == 1_500 : (stopped.positionMs == 1_500 && stopped.ratePermille == 1_000),
                "the stopped position is the seek or the projection, never a mix")
        // A's messages: the seek if it came first, then exactly one final anchor; nothing after the pause.
        #expect(a.sent("msg") == before + (seekFirst ? 2 : 1))
        #expect(b.session.state.lastAnchor?.positionMs == stopped.positionMs)
        await close(a, b)
    }

    // MARK: Reading the player at the handover

    /// A player the test drives: its position, and whether the app had been told to pause when it was read.
    @MainActor final class FakePlayer {
        var reading: NowPlayingPlayback?
        var readsAfterPause: [Bool] = []
        var gate: CheckedContinuation<Void, Never>?
        var slow = false
    }
    func provide(_ p: Player, _ fake: FakePlayer) {
        p.session.positionProvider = { [weak fake, weak p] in
            guard let fake else { return nil }
            fake.readsAfterPause.append(!(p?.pauses.isEmpty ?? true))
            if fake.slow { await withCheckedContinuation { fake.gate = $0 } }
            return fake.reading
        }
    }

    @Test func theFinalAnchorIsThePlayersReadingTakenAfterThePause() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 60_000)
        await eventually { b.session.state.holder?.id == a.id }
        let fake = FakePlayer()
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 123_456, ratePermille: 1_000, playing: false)
        provide(a, fake)
        guard case .play(let start?) = await request(b).value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 123_456 && !start.anchor.playing)
        #expect(fake.readsAfterPause == [true], "read once, after the pause")
        #expect(a.session.state.lastStop == .player && a.passSentAtPause == [false])
        #expect(a.session.state.localAnchor?.positionMs == 123_456)
        await close(a, b)
    }

    @Test func aRateAboveOneWithAStaleUpdatePassesThePlayersPositionNotTheProjection() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 1_000)
        await eventually { b.session.state.holder?.id == a.id }
        // Silence skipping ran the player at 2× for a while; the app's last update (1×) is 20 s old.
        await w.clock.advance(20_000)
        let projected = 1_000 + 20_000
        let fake = FakePlayer()
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 41_000, ratePermille: 2_000, playing: true)
        provide(a, fake)
        guard case .play(let start?) = await request(b).value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 41_000 && start.positionMs != Int64(projected))
        #expect(start.anchor.ratePermille == 2_000 && !start.anchor.playing)
        await close(a, b)
    }

    @Test func aProviderSlowerThanItsTimeoutFallsBackToTheLastUpdateAndSaysSo() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        await w.clock.advance(1_000)
        let fake = FakePlayer()
        fake.slow = true
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 999_999, playing: false)
        provide(a, fake)
        let asking = request(b)
        await eventually("A reads its player") { fake.gate != nil }
        // The fast policy's askTimeoutMs is 300: the provider gets 75 ms.
        await w.clock.advance(75)
        guard case .play(let start?) = await asking.value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 6_000 && a.session.state.lastStop == .lastUpdate(.timedOut))
        fake.gate?.resume()
        await settle()
        #expect(a.session.state.localAnchor?.positionMs == 6_000 && a.pauses.count == 1)
        await close(a, b)
    }

    @Test func aProviderWithNothingLoadedFallsBackToTheLastUpdate() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let fake = FakePlayer()
        provide(a, fake)
        guard case .play(let start?) = await request(b).value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 5_000 && a.session.state.lastStop == .lastUpdate(.nothingLoaded))
        #expect(fake.readsAfterPause == [true])
        await close(a, b)
    }

    @Test func leavingReadsThePlayerAndLeavesTheStoppedPositionBehind() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let fake = FakePlayer()
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 7_777, playing: false)
        provide(a, fake)
        await a.session.leave()
        #expect(a.pauses == [.ended] && fake.readsAfterPause == [true] && a.session.state.lastStop == .player)
        await eventually("B has A's stopped position") { b.session.state.lastAnchor?.positionMs == 7_777 && b.session.state.lastAnchor?.playing == false }
        await close(b)
    }

    @Test func aRequestCancelledBeforeItStartsPutsNothingOnTheWire() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        // Nobody holds: a request would take. Cancelled first, it does not.
        let free = Task { @MainActor in
            withUnsafeCurrentTask { $0?.cancel() }
            return await b.session.requestPlayback()
        }
        guard case .cancelled = await free.value else { Issue.record("not cancelled"); return }
        // Someone holds: a request would ask. Cancelled first, it does not.
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        let held = Task { @MainActor in
            withUnsafeCurrentTask { $0?.cancel() }
            return await b.session.requestPlayback()
        }
        guard case .cancelled = await held.value else { Issue.record("not cancelled"); return }
        await settle()
        await w.clock.advance(1_000)
        #expect(b.sent("ask") == 0 && b.sent("take") == 0 && !b.holds && a.holds && a.pauses.isEmpty)
        await close(a, b)
    }

    /// While a pass is in flight, a request on the passing device waits for the pass to settle and then asks the new
    /// holder like any other device: it never asks itself.
    @Test func aHolderThatRequestsPlaybackWhilePassingWaitsAndNeverAsksItself() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let fake = FakePlayer()
        fake.slow = true
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 8_000, playing: false)
        provide(a, fake)
        let bAsking = request(b)
        await eventually("A is reading its player, mid-pass") { fake.gate != nil }
        let aAsking = request(a)
        await settle()
        #expect(a.sent("ask") == 0 && a.session.state.requesting == false)
        fake.gate?.resume()
        guard case .play(let bStart?) = await bAsking.value else { Issue.record("B did not get the pass"); return }
        #expect(bStart.positionMs == 8_000)
        guard case .play(let aStart?) = await aAsking.value else { Issue.record("A did not get the role back"); return }
        #expect(aStart.source == .passed(from: b.id))
        let shapes = a.log.all.map(shape)
        let passed = try #require(shapes.firstIndex(of: "sent:pass")), asked = try #require(shapes.firstIndex(of: "sent:ask"))
        #expect(passed < asked, "A asked only after its pass")
        #expect(a.holds && !b.holds && a.pauses.count == 1 && b.pauses.count == 1)
        await close(a, b)
    }

    /// A request made while a pass is in flight, where the core then refuses the pass: this device still holds, so the
    /// request answers as for a holder, with no ask.
    @Test func aRequestDuringAPassTheCoreRefusesAnswersAsTheHolderWithoutAsking() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let fake = FakePlayer()
        fake.slow = true
        fake.reading = NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 8_000, playing: false)
        provide(a, fake)
        let bAsking = request(b)
        await eventually("A is reading its player, mid-pass") { fake.gate != nil }
        let aAsking = request(a)
        // B leaves before A's pass is sent: A's core no longer has its ask and refuses the pass.
        await b.session.leave()
        _ = await bAsking.value
        await settle()
        fake.gate?.resume()
        guard case .play(let start?) = await aAsking.value else { Issue.record("A's request did not answer as the holder"); return }
        #expect(start.source == .held && start.positionMs == 8_000)
        #expect(a.events.contains { if case .passFailed = $0 { true } else { false } })
        #expect(a.holds && a.sent("ask") == 0 && a.pauses.count == 1)
        await close(a)
    }

    /// Caller bookkeeping is the adapter's: while frames are held (the carrier paused), B's request waits; every caller
    /// of a request is answered once, a cancelled task alone gets `cancelled`, and closing answers the rest.
    @Test func eachCallerIsAnsweredOnceAndACancelledTaskAlone() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        w.carrier.pause()
        let first = request(b), second = request(b)
        await eventually { b.session.state.requesting }
        first.cancel()
        guard case .cancelled = await first.value else { Issue.record("the cancelled caller was not answered"); return }
        #expect(b.session.state.requesting)
        w.carrier.resume()
        guard case .play(let start?) = await second.value else { Issue.record("the other caller did not get the pass"); return }
        #expect(start.source == .passed(from: a.id))
        // Closing answers every caller still waiting.
        w.carrier.pause()
        let third = request(a)
        await eventually { a.session.state.requesting }
        a.session.close()
        guard case .playLocally(.closed, _) = await third.value else { Issue.record("a caller still waits after close"); return }
        w.carrier.resume()
        await close(b)
    }

    // MARK: The adapter's own duties

    /// Holds a cell's sends until the test lets each go.
    final class SendGate: Sendable {
        private let state = OSAllocatedUnfairLock<(closed: Bool, held: [CheckedContinuation<Void, Never>])>(initialState: (false, []))
        func close() { state.withLock { $0.closed = true } }
        var held: Int { state.withLock { $0.held.count } }
        func releaseOne() { state.withLock { $0.held.isEmpty ? nil : $0.held.removeFirst() }?.resume() }
        func open() {
            let all = state.withLock { s -> [CheckedContinuation<Void, Never>] in s.closed = false; let h = s.held; s.held = []; return h }
            for c in all { c.resume() }
        }
        func wait() async {
            await withCheckedContinuation { c in
                let pass = state.withLock { s -> Bool in if s.closed { s.held.append(c); return false }; return true }
                if pass { c.resume() }
            }
        }
        func wrap(_ inner: any CellCarrier) -> any CellCarrier { Gated(inner: inner, gate: self) }
        private struct Gated: CellCarrier {
            let inner: any CellCarrier
            let gate: SendGate
            func attach(_ cell: any StreamCell) async throws { try await inner.attach(cell) }
            func detach(_ cell: any StreamCell) async { await inner.detach(cell) }
            func sendSession(_ frame: String) async -> Bool { await gate.wait(); return await inner.sendSession(frame) }
            /// Like a carrier with a queue of its own: the inner carrier hands the frame on inside the fence.
            func sendSession(_ frame: String, fence: SendFence) async -> Bool {
                await gate.wait()
                return await inner.sendSession(frame, fence: fence)
            }
            func onPass(_ listener: @escaping @Sendable () -> Void) async -> ListenerToken? { await inner.onPass(listener) }
        }
    }

    /// Effects are finished in order: a request answered `play` is answered only after its `publish` has completed.
    @Test func aRequestIsAnsweredOnlyAfterItsPublishHasCompleted() async throws {
        let w = try await world()
        let gate = SendGate()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", gate: gate)
        try a.session.update(episode: "ep-1", show: "show-1", positionMs: 9_000, playing: false)
        await settle()
        gate.close()
        let asking = request(a)
        let answered = OSAllocatedUnfairLockBox(false)
        Task { @MainActor in _ = await asking.value; answered.set(true) }
        var msgsWhenAnswered: Int?
        for _ in 0..<200 {
            await settle()
            if answered.get() { msgsWhenAnswered = a.sent("msg"); break }
            gate.releaseOne()
        }
        gate.open()
        let msgs = try #require(msgsWhenAnswered, "the request was answered")
        #expect(msgs >= 1, "the start's publish completed before the answer")
        guard case .play(let start?) = await asking.value else { Issue.record("A did not get the free cell"); return }
        #expect(start.positionMs == 9_000)
        await close(a)
    }

    /// After `close()`, nothing reaches the core: an `update` made from the pause handler is dropped, nothing is sent,
    /// and every caller is answered.
    @Test func inputQueuedAfterCloseNeverReachesTheCore() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad")
        try await play(a, from: 1_000)
        let session = a.session
        session.onEvent = { event in
            if case .pause = event {
                session.close()
                try? session.update(episode: "ep-2", show: "show-1", positionMs: 2_000, playing: true)
            }
        }
        session.close()
        let sentAtClose = a.log.all.filter { if case .sent = $0 { true } else { false } }.count
        try? session.update(episode: "ep-3", show: "show-1", positionMs: 3_000, playing: true)
        let late = await session.requestPlayback()
        guard case .playLocally(.closed, _) = late else { Issue.record("a request after close: \(late)"); return }
        await settle()
        await w.clock.advance(5_000)
        #expect(a.log.all.filter { if case .sent = $0 { true } else { false } }.count == sentAtClose)
        #expect(session.state.localAnchor?.episode == "ep-1" && !session.state.isHolder)
    }

    /// A provider that never returns is let go at the core's deadline; the pass goes on from the last update.
    @Test func aProviderThatNeverReturnsIsLetGoAtTheDeadline() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let reads = OSAllocatedUnfairLockBox(0)
        let provider = OneShot<Void>()
        defer { provider.resolve(()) }
        a.session.positionProvider = {
            reads.set(reads.get() + 1)
            await provider.wait()
            return nil
        }
        let asking = request(b)
        await eventually("A reads its player") { reads.get() == 1 }
        await w.clock.advance(100)
        guard case .play(let start?) = await asking.value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 5_000 && a.session.state.lastStop == .lastUpdate(.timedOut))
        await close(a, b)
    }

    /// A provider that calls back into the session: the call waits its turn (no core input crosses the read) and the
    /// pass uses the reading.
    @Test func aReentrantProviderWaitsItsTurn() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let session = a.session
        a.session.positionProvider = {
            try? session.update(episode: "ep-1", show: "show-1", positionMs: 7_000, playing: false)
            return NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 6_000, playing: false)
        }
        guard case .play(let start?) = await request(b).value else { Issue.record("B did not get the pass"); return }
        #expect(start.positionMs == 6_000 && a.session.state.lastStop == .player)
        #expect(a.pauses.count == 1)
        await close(a, b)
    }

    // MARK: Review fixes: bounds, interruption, closing, deadlines, restoring

    @Test func moreThanTheQueueHoldsClosesTheSessionAsOverloaded() async throws {
        let w = try await world()
        let gate = SendGate()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", gate: gate)
        try await play(a, from: 0)
        gate.close()
        // A publish waits on the carrier; every update after it queues.
        try a.session.update(episode: "ep-1", show: "show-1", positionMs: 1, playing: true)
        await settle()
        for i in 0..<(NowPlayingSession.maximumQueued + 8) { try? a.session.update(episode: "ep-1", show: "show-1", positionMs: Int64(i + 2), playing: true) }
        #expect(a.events.contains { if case .overloaded = $0 { true } else { false } })
        #expect(a.pauses == [.ended] && a.session.state.availability == .unavailable(.closed))
        gate.open()
        await close(a)
    }

    /// The stopped anchor's publish never ends: at `commandTimeoutMs` the core is told the command timed out (so the
    /// pass fails, `passFailed(timeout)`) and then that the cell failed; the host is aborted, so the held frame, when
    /// its carrier opens, transmits nothing; and what the host reported before the timeout never reaches the core.
    @Test func aCommandThatNeverEndsTimesOutAbortsTheHostAndFailsTheCell() async throws {
        let w = try await world()
        let gate = SendGate()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", gate: gate) { $0.commandTimeoutMs = 500 }
        let b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        let host = try #require(a.session.hostForTests)
        gate.close()
        _ = request(b)
        await eventually("A's stopped-anchor publish is held") { gate.held > 0 }
        let carriedBefore = w.carrier.carried(from: host).count
        await w.clock.advance(600)
        await eventually { a.session.state.availability == .unavailable(.cellFailed("commandTimeout")) }
        #expect(a.events.contains { if case .passFailed(_, "timeout") = $0 { true } else { false } })
        // The pass failed (A still held, paused), then the cell failed: the role is lost once, with its own pause.
        #expect(a.session.hostForTests == nil && a.pauses.last == .failed("commandTimeout"))
        // The held send opens after the timeout: the aborted host hands nothing to the carrier.
        gate.open()
        await settle()
        #expect(w.carrier.carried(from: host).count == carriedBefore)
        await close(a, b)
    }

    /// A command held behind a write that never completes times out, while the host goes on reporting frames from B:
    /// those reports, queued behind the awaited command, belong to the dropped host and never reach the core.
    @Test func aHostReportQueuedBeforeATimeoutIsDropped() async throws {
        let w = try await world()
        let store = TestStore(clock: w.clock)
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: store) { $0.commandTimeoutMs = 500 }
        let b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        // The pass's claim write is held: the next command waits behind it, and the host keeps receiving B's frames.
        store.set { $0.hold = true }
        _ = request(b)
        await eventually("A's pass write is held") { store.heldWrites > 0 }
        await w.clock.advance(400)
        await w.clock.advance(200)
        await eventually { a.session.state.availability == .unavailable(.cellFailed("commandTimeout")) }
        #expect(a.session.staleDroppedForTests > 0, "the host's reports from before the timeout were dropped")
        store.release()
        await close(a, b)
    }

    @Test func closeDuringACommandAnswersAtOnceAndItsLateCompletionIsIgnored() async throws {
        let w = try await world()
        let gate = SendGate()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", gate: gate)
        try await play(a, from: 0)
        gate.close()
        // A holder's request: the start's publish is awaited (its send is held), and the caller waits for it.
        let asking = request(a)
        await eventually { gate.held > 0 && a.session.state.isHolder }
        let answered = OSAllocatedUnfairLockBox<NowPlayingRequestOutcome?>(nil)
        Task { @MainActor in answered.set(await asking.value) }
        await settle()
        #expect(answered.get() == nil, "the caller waits for the publish")
        a.session.close()
        await settle()
        // Before the held work is released: the caller is answered, the loop idle, the session closed.
        guard case .playLocally(.closed, _)? = answered.get() else { Issue.record("the caller still waits: \(String(describing: answered.get()))"); return }
        #expect(a.session.idleForTests && a.pauses == [.ended] && a.session.state.availability == .unavailable(.closed))
        let state = a.session.state
        gate.open()
        await settle()
        await w.clock.advance(1_000)
        #expect(a.session.state == state && a.session.idleForTests)
    }

    @Test func closeDuringAReadingEndsTheWaitAtOnce() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 5_000)
        await eventually { b.session.state.holder?.id == a.id }
        let reading = OSAllocatedUnfairLockBox(false)
        let release = OSAllocatedUnfairLockBox<CheckedContinuation<Void, Never>?>(nil)
        a.session.positionProvider = {
            reading.set(true)
            await withCheckedContinuation { release.set($0) }
            return NowPlayingPlayback(episode: "ep-1", show: "show-1", positionMs: 9_999, playing: false)
        }
        _ = request(b)
        await eventually("A reads its player") { reading.get() }
        a.session.close()
        await settle()
        // Before the provider is released: the loop is idle and the session closed.
        #expect(a.session.idleForTests && a.session.state.availability == .unavailable(.closed) && a.pauses.count == 1)
        // The provider answers late: ignored.
        release.get()?.resume()
        await settle()
        #expect(a.session.idleForTests && a.session.state.localAnchor?.positionMs != 9_999)
        await close(b)
    }

    /// Producers fill the ingress while the main actor is busy: beyond the limit an input is refused, and the session
    /// closes as overloaded once the main actor takes what is there.
    @Test func anIngressThatFillsWhileTheMainActorIsBusyClosesTheSession() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad")
        try await play(a, from: 0)
        // One synchronous burst: the main actor does not run the session's loop in between.
        for i in 0..<(NowPlayingSession.maximumQueued + 16) { a.session.streamChanged(live: i % 2 == 0) }
        #expect(a.session.ingressHighWaterForTests <= NowPlayingSession.maximumQueued, "the ingress never held more than its limit")
        await eventually { a.events.contains { if case .overloaded = $0 { true } else { false } } }
        #expect(a.pauses == [.ended] && a.session.state.availability == .unavailable(.closed))
    }

    /// Many producers push at once while the session's loop is blocked on a command: what is admitted and not yet
    /// consumed (the ingress, the queue and the answers together) never exceeds the limit.
    @Test func concurrentProducersAgainstABlockedConsumerNeverExceedTheLimit() async throws {
        let w = try await world()
        let gate = SendGate()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", gate: gate)
        try await play(a, from: 0)
        gate.close()
        try a.session.update(episode: "ep-1", show: "show-1", positionMs: 1_000, playing: true)
        await eventually { gate.held > 0 }
        let session = a.session
        await withTaskGroup(of: Void.self) { group in
            for p in 0..<8 {
                group.addTask { for i in 0..<400 { session.streamChanged(live: (i + p) % 2 == 0) } }
            }
        }
        await settle()
        #expect(a.session.ingressHighWaterForTests <= NowPlayingSession.maximumQueued, "admitted minus consumed stayed within the limit")
        #expect(a.events.contains { if case .overloaded = $0 { true } else { false } })
        gate.open()
        await close(a)
    }

    /// Inputs still waiting in the ingress when the session closes are dropped and counted as consumed: nothing stays
    /// admitted, and a caller queued at that moment is answered.
    @Test func inputsStillInTheIngressAtCloseLeaveNothingAdmitted() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad")
        try await play(a, from: 0)
        await eventually { a.session.idleForTests }
        // A caller, then a burst the main actor has not taken yet, then close in the same turn.
        let asking = request(a)
        for i in 0..<200 { a.session.streamChanged(live: i % 2 == 0) }
        a.session.close()
        #expect(a.session.admittedForTests == 0, "everything admitted was consumed or dropped")
        let outcome = await asking.value
        guard case .playLocally(.closed, _) = outcome else { Issue.record("the caller: \(outcome)"); return }
        await settle()
        #expect(a.session.admittedForTests == 0)
    }

    @Test func theEffectsAfterCloseCellAreCarriedOut() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad")
        try await play(a, from: 0)
        await a.session.leave()
        // The core reports its final availability after `CloseCell`; the adapter still carries it out.
        #expect(a.events.contains(.availabilityChanged(.unavailable(.closed))))
        #expect(a.session.state.availability == .unavailable(.closed))
    }

    @Test func theTimerIsArmedForTheLatestDeadlineTheCoreGave() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        // A pass: its steps nest (the publish's result, the pass, its result); the timer must end at the core's own.
        guard case .play = await request(b).value else { Issue.record("B did not get the pass"); return }
        await eventually { a.session.idleForTests && b.session.idleForTests }
        #expect(a.session.armedDeadlineForTests == a.session.coreDeadlineForTests)
        #expect(b.session.armedDeadlineForTests == b.session.coreDeadlineForTests)
        await close(a, b)
    }

    @Test func aRestoredAnchorThatIsNotCanonicalBytesIsRefusedNotDropped() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", restored: Data("not an anchor".utf8))
        guard case .unavailable(.couldNotJoin) = a.session.state.availability else { Issue.record("\(a.session.state.availability)"); return }
        await close(a)
    }

    @Test func thePauseIsReportedOncePerLossOfTheRole() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        guard case .play = await request(b).value else { Issue.record("B did not get the pass"); return }
        await eventually { a.session.state.holder?.id == b.id }
        guard case .play = await request(a).value else { Issue.record("A did not get the pass back"); return }
        await eventually { b.session.state.holder?.id == a.id }
        guard case .play = await request(b).value else { Issue.record("B did not get the pass again"); return }
        await w.clock.advance(3_000)
        #expect(a.pauses.count == 2 && b.pauses.count == 1)
        #expect(a.pauses.allSatisfy { if case .passed = $0 { true } else { false } })
        await close(a, b)
    }

    // MARK: Closing, leaving, cancelling and deadlines

    @Test func closingWhileHoldingPausesOnceAndNoLongerReportsTheRole() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        a.session.close()
        #expect(a.pauses == [.ended] && !a.session.state.isHolder && a.session.state.availability == .unavailable(.closed))
        a.session.close()
        await w.clock.advance(1_000)
        #expect(a.pauses.count == 1)
        await close(b)
    }

    @Test func leavingWhileHoldingPausesOnceAndReleasesTheCell() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.holder?.id == a.id }
        await a.session.leave()
        #expect(a.pauses == [.ended] && !a.session.state.isHolder)
        await eventually("B's core sees nobody holding", seconds: 2) { b.session.hostForTests?.snapshot?.holder == nil }
        await eventually("B sees nobody holding", seconds: 2) { b.session.state.holder == nil }
        await w.clock.advance(1_000)
        #expect(a.pauses.count == 1)
        await close(b)
    }

    /// A member approved with `grant` (narrowed terms) on an account of its own, which declares `listening.podcasts` and
    /// `notes`. Its own account, so that the shared pair's authority head does not move under the other tests.
    func member(grant: RecordGrantOptions) async throws -> (owner: Device, member: Device) {
        let owner = Device(namespaces: [listening, "notes"])
        await owner.session.create()
        try #require(owner.session.phase == .ready)
        let device = Device(medium: owner.medium, namespaces: [listening, "notes"])
        await device.session.restore()
        let scanned = try await owner.session.scanRequest(try await device.session.exportRequest())
        try await owner.session.approve(scanned.request, pairing: scanned.pairing, grant: grant)
        await device.session.refresh()
        try #require(device.session.phase == .ready)
        return (owner, device)
    }

    @Test func aMemberThatMayOnlyReadFollowsButPlaysLocally() async throws {
        let w = try await world()
        let (owner, reader) = try await member(grant: RecordGrantOptions(namespaces: nil, access: [.read], expires: nil, writeBudget: nil))
        defer { owner.close(); reader.close() }
        let r = try await player(w, reader, "R", label: "Reader")
        #expect(r.session.state.availability == .unavailable(.readOnly))
        guard case .playLocally(.readOnly, _) = await r.session.requestPlayback() else { Issue.record("blocked"); return }
        #expect(!r.holds && r.pauses.isEmpty)
        await close(r)
    }

    @Test func aMemberWithoutTheNamespaceIsNotEntitledAndPlaysLocally() async throws {
        let w = try await world()
        let (owner, outsider) = try await member(grant: RecordGrantOptions(namespaces: ["notes"], access: nil, expires: nil, writeBudget: nil))
        defer { owner.close(); outsider.close() }
        let o = try await player(w, outsider, "O", label: "Outsider")
        #expect(o.session.state.availability == .unavailable(.notEntitled))
        guard case .playLocally(.notEntitled, _) = await o.session.requestPlayback() else { Issue.record("blocked"); return }
        await close(o)
    }

    // MARK: Fail-safe

    @Test func withTheStreamDownHandoffIsUnavailableAndLocalPlaybackGoesOn() async throws {
        let w = try await world()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad"), b = try await player(w, w.second, "B", label: "Car")
        try await play(a, from: 0)
        await eventually { b.session.state.lastAnchor?.playing == true }
        a.session.streamChanged(live: false); b.session.streamChanged(live: false)
        await eventually { b.session.state.availability == .unavailable(.streamDown) && a.session.state.availability == .unavailable(.streamDown) }
        #expect(b.events.contains(.availabilityChanged(.unavailable(.streamDown))))
        // B plays locally at once, from what it knew.
        guard case .playLocally(.streamDown, let start?) = await request(b).value else { Issue.record("B was blocked"); return }
        #expect(start.anchor.positionMs == 0)
        #expect(b.session.state.writesPassiveProgress)
        // A keeps playing locally and keeps the role; nothing tells it to pause.
        try a.session.update(episode: "ep-2", show: "show-1", positionMs: 9_000, playing: true)
        await eventually { a.session.state.localAnchor?.episode == "ep-2" }
        #expect(a.holds && a.pauses.isEmpty)
        a.session.streamChanged(live: true); b.session.streamChanged(live: true)
        await eventually { a.session.state.availability == .available && b.session.state.availability == .available }
        await close(a, b)
    }

    @Test func aFailedCellTellsTheHolderToPauseOnceAndLocalPlaybackStaysOpen() async throws {
        let w = try await world()
        let store = TestStore(clock: w.clock)
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: store)
        try await play(a, from: 0)
        store.set { $0.fenceFailures = 100 }
        await w.clock.advance(400 * 4)
        await eventually { a.session.state.availability == .unavailable(.cellFailed("store")) }
        #expect(a.pauses == [.failed("store")])
        try a.session.update(episode: "ep-1", show: "show-1", positionMs: 1_000, playing: true)
        guard case .playLocally(.cellFailed("store"), _) = await request(a).value else { Issue.record("A was blocked"); return }
        await w.clock.advance(2_000)
        #expect(a.pauses.count == 1)
        await close(a)
    }

    @Test func aSecondInstanceOfTheAppSupersedesTheFirstWhichPauses() async throws {
        let w = try await world()
        let store = MemoryClaimStore()
        let a = try await player(w, w.first, "A", label: "Kitchen iPad", store: store)
        try await play(a, from: 0)
        let other = try await player(w, w.first, "A'", label: "Kitchen iPad", store: store)
        await w.clock.advance(800)
        await eventually { a.session.state.availability == .unavailable(.cellFailed("superseded")) }
        #expect(a.pauses == [.superseded])
        await close(a, other)
    }

    @Test func aCellThatCannotBeJoinedReportsWhyAndNeverBlocksPlayback() async throws {
        let w = try await world()
        struct NoStore: Error {}
        let session = await NowPlayingSession.open(member: "m", clock: w.clock, streamLive: true, options: NowPlayingOptions(label: "Car")) { throw NoStore() }
        guard case .unavailable(.couldNotJoin) = session.state.availability else { Issue.record("\(session.state.availability)"); return }
        try session.update(episode: "ep-1", show: "show-1", positionMs: 5, playing: true)
        guard case .playLocally(.couldNotJoin, let start?) = await session.requestPlayback() else { Issue.record("blocked"); return }
        #expect(start.source == .local && start.positionMs == 5)
        session.close()
    }
}

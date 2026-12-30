import ColophonKeys
import ColophonSession
import Foundation
import Network
import Observation
import os
#if canImport(UIKit) && !os(watchOS)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Who asks for the library.
public enum LibraryEntry: Sendable, Equatable {
    /// A screen the person is looking at: opening may make the device's first library, or ask for a passkey.
    case screen
    /// Everything else (an App Intent, Siri, a widget's button, CarPlay, the watch, a background task, the gateway):
    /// opens what this device already has, never asks the person anything, and says why when it can't.
    case background
}

/// The open library, as an entry point uses it.
public struct LibraryHandle: Sendable {
    /// The open session: reads (`query`, `view`) go here. Writes go through `Library.write`.
    public let session: ColophonSession
    public let libraryID: String
}

/// The library can't be opened for this entry point now.
public struct LibraryUnavailable: Error, Sendable, Equatable {
    /// What the app shows about the library now.
    public let state: LibraryState
    public let reason: LibraryReason
}

/// The one library of an app process (foundation entry `foundation.one-library`). Make it once, in the app's
/// initializer, and hand it to every entry point: screens, App Intents, widgets, CarPlay, the watch, background tasks,
/// the gateway. Each calls `try await library.ready()`, which is single-flight (two callers at once share one open) and
/// never runs its work on the caller's actor. Nothing else opens, locks or replaces a session.
///
/// - Writes go through `write(_:to:observed:coalescing:)` into the outbox and never fail because the library is opening,
///   syncing or the phone is locked.
/// - Background work (sync, due transitions, retries, the journey's check, compaction) is the scheduler's, within a CPU
///   budget per mode. The app says when it plays in the background (`setPlaying`); the Library follows the app's
///   foreground and background itself.
/// - The owning app's kinds stay open in the background: there is no background lock.
/// - `flow` is the observable face screens render (`LibraryFlowGate` observes it); it decides nothing about when to open.
public final class Library: Sendable {
    public let flow: DeviceLibraryFlow
    public let scheduler: LibraryScheduler
    public let outbox: LibraryOutbox
    private let app: DeviceApp
    private let opener = Opener()
    private let host: Host

    private static let current = OSAllocatedUnfairLock<Library?>(initialState: nil)
    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")

    /// The process's library: the last one made. An App Intent, a widget's button or a CarPlay scene that has no other
    /// way to reach it uses this.
    public static var shared: Library? { current.withLock { $0 } }

    /// `outboxRules`: how the app's kinds follow earlier waiting changes (`PlaybackCompletionRule` for a podcast player).
    /// Given here, so they hold for what an earlier run of the app left waiting.
    @MainActor
    public convenience init(app: DeviceApp, settings: LibraryFlowSettings, ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies(),
                            outboxRules: [any OutboxRule] = []) {
        self.init(app: app, settings: settings, ceremonies: ceremonies, outboxRules: outboxRules,
                  showing: { try await WaitingChangesTold.notify($0, $1) { await Host.front.now } })
    }

    /// `showing`: how a waiting change is shown, for a test.
    @MainActor
    package init(app: DeviceApp, settings: LibraryFlowSettings, ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies(),
                 outboxRules: [any OutboxRule] = [],
                 showing show: @escaping @Sendable (_ identifier: String, WaitingNotification) async throws -> Bool) {
        let scheduler = LibraryScheduler()
        var app = app
        app.scheduler = scheduler
        self.app = app
        self.scheduler = scheduler
        outbox = LibraryOutbox(folder: app.privateContainer, secrets: app.keychain.secrets, rules: outboxRules)
        flow = DeviceLibraryFlow(app: app, settings: settings, ceremonies: ceremonies)
        host = Host(flow: flow, scheduler: scheduler, outbox: outbox,
                    told: WaitingChangesTold(file: app.privateContainer.appendingPathComponent("waiting-changes-told.json"),
                                             front: { await Host.front }, show: show))
        host.start()
        Self.current.withLock { $0 = self }
    }

    // MARK: Opening

    /// The open library, opening it first if needed. `.screen` may make the device's first library or show a passkey
    /// sheet; `.background` never asks the person and throws `LibraryUnavailable` with the reason when it can't open. While
    /// iCloud sends the library's files, which can take minutes, `.background` throws at once and the open carries on.
    public func ready(_ entry: LibraryEntry = .background) async throws -> LibraryHandle {
        let started = ContinuousClock.now
        let opening = Task { [opener, host, app] in
            try await opener.ready(entry) { try await host.open(entry, app: app) }
        }
        if entry == .background, await !flow.finishes(Task { _ = try? await opening.value }) {
            Task { [host] in if (try? await opening.value) != nil { await host.drainOutbox() } }
            throw LibraryUnavailable(state: await state, reason: .storageUnavailable)
        }
        let handle = try await opening.value
        Self.log.notice("timing ready.\(entry == .screen ? "screen" : "background", privacy: .public) \(Int(((ContinuousClock.now - started) / .milliseconds(1)).rounded()), privacy: .public) ms")
        Task { [host] in await host.drainOutbox() }
        return handle
    }

    /// What the app shows about the library now.
    public var state: LibraryState { get async { await MainActor.run { flow.state } } }

    // MARK: Writing

    /// Takes a change. It is kept on this device before this returns and goes into the library in order, as soon as
    /// the library can take it; the ticket's id follows its fate (`outbox.fate(of:)`, `outbox.changes()`).
    ///
    /// Pass the originating library ID if a change can outlive the screen or playback session.
    /// Otherwise use the library this app is working in. During Not Now the device's selection
    /// still names the other library. The outbox refuses a bound change if another library opens.
    /// `observed`: only for a change that reflects what the person saw (a plan they edited, a note revision): it is
    /// refused rather than made over a change since. Everyday changes pass nothing. `coalescing`: a key naming what the
    /// change replaces (an episode's position), so a run of them keeps only the newest.
    @discardableResult
    public func write(_ command: DomainCommand, to destination: String? = nil, observed: ObservedRevision? = nil, coalescing key: String? = nil) async -> OutboxTicket {
        let library: String?
        if let destination {
            library = destination
        } else {
            let working = await MainActor.run { () -> String? in
                if let id = flow.session?.libraryID { return id }
                return flow.journey.map { $0.working == .earlier ? $0.pair.source : $0.pair.kept }
            }
            library = working ?? (try? app.keychain.account()?.account)
        }
        let ticket = await outbox.add(command, library: library, fence: observed, coalescing: key)
        Task { [weak self] in
            guard let self else { return }
            _ = try? await self.ready(.background)
        }
        return ticket
    }

    /// Writes `command` and waits until it is in the library (an entry point that answers only once the change is made,
    /// such as a Shortcut). Returns its fate: `applied`, or why it was not made.
    public func writeAndWait(_ command: DomainCommand, to destination: String? = nil, observed: ObservedRevision? = nil, coalescing key: String? = nil) async -> OutboxFate {
        let ticket = await write(command, to: destination, observed: observed, coalescing: key)
        guard ticket.fate == .waiting else { return ticket.fate }
        return await outbox.settled(ticket.id) ?? .waiting
    }

    /// Writes `command` and waits at most `limit` for it to reach the library: for a screen that shows the change made
    /// when it can be, and kept on the device (`waiting`) when the library can't take it yet. It is never lost either way:
    /// the outbox applies it as soon as the library opens.
    public func write(_ command: DomainCommand, to destination: String? = nil, observed: ObservedRevision? = nil, coalescing key: String? = nil,
                      waitingAtMost limit: Duration) async -> OutboxFate {
        await settled(await write(command, to: destination, observed: observed, coalescing: key), within: limit)
    }

    /// The ticket's fate once it leaves `waiting`, or `waiting` after `limit` (the library is still opening).
    public func settled(_ ticket: OutboxTicket, within limit: Duration) async -> OutboxFate {
        guard ticket.fate == .waiting else { return ticket.fate }
        let outbox = outbox
        return await withTaskGroup(of: OutboxFate?.self) { group in
            group.addTask { await outbox.settled(ticket.id) }
            group.addTask {
                try? await Task.sleep(for: limit)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first ?? .waiting
        }
    }

    // MARK: Live sessions

    /// Calls `handler` now and each time the open library or the live stream to its main home is another one: what a
    /// session cell joins over (`NowPlayingPublisher`). Both are nil while no library is open or it has no stream. The
    /// Library starts and stops the stream; the last handler given is the one called.
    ///
    /// This stream isn't behind the person's follow-along switch: what an app says in a cell of its own over it
    /// (`NowPlayingSession`, to hand playback over between the person's devices) is heard by every member that may read
    /// that part, agents included. An app that shows the switch joins such a cell only while `LibraryFlow.followAlong` is
    /// true; one that only says what plays uses `NowPlayingPublisher`, which keeps to it.
    @MainActor public func onHomeStream(_ handler: @escaping @MainActor (ColophonSession?, HomeStreamHost?) -> Void) {
        host.onHomeStream = handler
    }

    /// The same as `onHomeStream`, only while the person lets agents follow along (`LibraryFlow.followAlong`); both are nil
    /// otherwise. Any number of publishers may follow, each called when what it was told changes. It makes the library's
    /// screens show the switch.
    @MainActor package func onFollowAlong(_ follower: @escaping @MainActor (ColophonSession?, HomeStreamHost?) -> Void) {
        host.addFollower(follower)
    }

    /// Whether the person still lets agents follow along, as the device has it now: another app here can have turned it
    /// off without this one hearing of it. A publisher asks before it says anything and as long as it repeats it. When it
    /// is off, every follower was told so (`onFollowAlong`) by the time this returns.
    @MainActor package func stillFollowsAlong() -> Bool { host.stillFollowsAlong() }

    /// The session the app has open now, a moment before a follower hears of it (`onFollowAlong`).
    @MainActor package var openSession: ColophonSession? { host.flow.session }

    // MARK: The app's mode

    /// The app plays (or runs something the person started) in the background, or stopped. Background work keeps to the
    /// matching budget.
    public func setPlaying(_ playing: Bool) {
        Task { @MainActor [host] in host.setPlaying(playing) }
    }

    /// A background task the system granted (`BGAppRefreshTask`): opens the library, applies what waits, and runs one
    /// exchange with its homes. Returns whether the exchange finished. Once it has read all the history one home
    /// shows, the person gets a notification for each new change waiting to take effect, if the app has their permission for
    /// notifications; also when another home could not be reached.
    @discardableResult
    public func backgroundRefresh() async -> Bool {
        guard let handle = try? await ready(.background) else { return false }
        await host.drainOutbox()
        await host.tellWaitingChanges(of: handle.session)?.value
        return await handle.session.syncNow()
    }

    // MARK: Push

    /// Registers this device for pushes of changes that wait to take effect, at every home of the library that can push to
    /// this app. Hand it the token the system gave at this launch, from
    /// `application(_:didRegisterForRemoteNotificationsWithDeviceToken:)`, at every launch, and never keep one: the
    /// library doesn't either. Call it whether or not the library is open. A home that is offline is asked again after
    /// the next sync, and one that can't push to this app gets nothing.
    public func registerForPush(token: Data) {
        guard let app = Bundle.main.bundleIdentifier else { return }
        Task { @MainActor [host] in _ = await host.setPush(PushRoute(app: app, token: token)) }
    }

    /// The person turned these pushes off: every home deletes this app's address. Returns whether each home did. On false
    /// a home may still push: it is asked again after the next sync while the app runs, or call this again.
    @discardableResult
    public func turnOffPush() async -> Bool {
        guard let app = Bundle.main.bundleIdentifier else { return true }
        return await host.setPush(PushRoute(app: app, token: nil))
    }

    /// A projection of `kind` in the app's shared folder, for its extensions (`LibraryProjection`).
    public func projection<Value: Codable & Sendable>(_ kind: String, format: Int, of _: Value.Type, in folder: URL) -> LibraryProjection<Value> {
        LibraryProjection(kind: kind, format: format, folder: folder)
    }

    /// Writes `value` as the projection of `kind`, stamped with the open library and its revision.
    public func publish<Value: Codable & Sendable>(_ value: Value, to projection: LibraryProjection<Value>) async throws {
        let handle = try await ready(.background)
        let revision = await MainActor.run { handle.session.revision }
        try projection.write(value, library: handle.libraryID, revision: revision)
    }
}

// MARK: - Single flight

/// One open at a time. A caller arriving while an open runs shares its result, unless that open was for the background
/// and this caller is a screen (which may do more): it waits for that one, and opens again if it failed.
private actor Opener {
    private var running: (entry: LibraryEntry, task: Task<LibraryHandle, any Error>)?

    func ready(_ entry: LibraryEntry, _ open: @escaping @Sendable () async throws -> LibraryHandle) async throws -> LibraryHandle {
        if let running {
            if running.entry == entry || running.entry == .screen { return try await running.task.value }
            if let handle = try? await running.task.value { return handle }
        }
        let task = Task { try await open() }
        running = (entry, task)
        defer { if running?.task == task { running = nil } }
        return try await task.value
    }
}

// MARK: - The main-actor side

@MainActor private final class Host {
    let flow: DeviceLibraryFlow
    let scheduler: LibraryScheduler
    let outbox: LibraryOutbox
    private var streams: SessionStreams? {
        didSet {
            guard streams !== oldValue else { return }
            oldValue?.onMain = nil
            streams?.onMain = { [weak self] in self?.reportHomeStream() }
            reportHomeStream()
        }
    }
    private var streamsFor: ObjectIdentifier?
    var onHomeStream: (@MainActor (ColophonSession?, HomeStreamHost?) -> Void)? {
        didSet { reportHomeStream() }
    }
    private var followers: [@MainActor (ColophonSession?, HomeStreamHost?) -> Void] = []
    /// What the followers were last told.
    private var followed: (session: ColophonSession, stream: HomeStreamHost)?
    private var approvalStreams: SessionStreams?
    private weak var approvalReader: ColophonSession?
    /// What the app asked of push at this launch, and the session that has it.
    private var push: PushRoute?
    private weak var pushSession: ColophonSession?
    private var playing = false
    private var inForeground = true
    private var observers: [NSObjectProtocol] = []
    private var path: NWPathMonitor?
    private var lastPath: NWPath.Status?
    private var lastSynced: Date?
    private let told: WaitingChangesTold
    private var telling: Task<Void, Never>?

    init(flow: DeviceLibraryFlow, scheduler: LibraryScheduler, outbox: LibraryOutbox, told: WaitingChangesTold) {
        self.flow = flow; self.scheduler = scheduler; self.outbox = outbox; self.told = told
    }

    func start() {
        observeFlow()
        observeApproval()
        watchNetwork()
        #if canImport(UIKit) && !os(watchOS)
        let center = NotificationCenter.default
        func on(_ name: Notification.Name, _ action: @escaping @MainActor @Sendable (Host) -> Void) {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { if let self { action(self) } }
            })
        }
        on(UIApplication.didBecomeActiveNotification) { $0.foreground() }
        on(UIApplication.didEnterBackgroundNotification) { $0.background() }
        on(UIApplication.protectedDataDidBecomeAvailableNotification) { host in
            host.flow.readFollowAlong()
            Task { await host.drainOutbox() }
        }
        // `UIApplication.shared` is not for extensions; a Library made in one is never in an app's background.
        let application = UIApplication.value(forKey: "sharedApplication") as? UIApplication
        inForeground = application.map { $0.applicationState != .background } ?? true
        #endif
        #if canImport(AppKit) && !targetEnvironment(macCatalyst)
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { Self.timesInFront += 1 }
        })
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.tellWhatTheFrontHeldBack() }
        })
        #endif
        let mode = currentMode
        Task { [scheduler] in await scheduler.setMode(mode) }
    }

    private var currentMode: LibraryMode { inForeground ? .foreground : playing ? .backgroundPlaying : .backgroundIdle }

    func setPlaying(_ playing: Bool) {
        self.playing = playing
        let mode = currentMode
        Task { [scheduler] in await scheduler.setMode(mode) }
    }

    private func foreground() {
        inForeground = true
        Self.timesInFront += 1
        flow.readFollowAlong()
        streams?.foreground()
        approvalStreams?.foreground()
        Task { [scheduler] in await scheduler.setMode(.foreground) }
    }

    private func background() {
        inForeground = false
        let mode = currentMode
        let session = flow.session
        tellWhatTheFrontHeldBack()
        Task { [scheduler, flow] in
            await scheduler.setMode(mode)
            await flow.enteredBackground()
            await session?.saveForNextOpen()
        }
    }

    private func watchNetwork() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let status = path.status
            Task { @MainActor in self?.networkChanged(status) }
        }
        monitor.start(queue: DispatchQueue(label: "works.luff.colophon.library.path"))
        path = monitor
    }

    private func networkChanged(_ status: NWPath.Status) {
        defer { lastPath = status }
        guard let lastPath, lastPath != status, status == .satisfied else { return }
        Task { [scheduler] in await scheduler.fire(.networkChange) }
    }

    private func reportHomeStream() {
        let stream = streams?.main
        onHomeStream?(stream == nil ? nil : streams?.session, stream)
        reportFollowed()
    }

    // MARK: Following along

    func addFollower(_ follower: @escaping @MainActor (ColophonSession?, HomeStreamHost?) -> Void) {
        if followers.isEmpty {
            flow.offerFollowAlong()
            observeFollowAlong()
        }
        reportFollowed()
        followers.append(follower)
        follower(followed?.session, followed?.stream)
    }

    func stillFollowsAlong() -> Bool {
        flow.readFollowAlong()
        reportFollowed()
        return followAlongHolds
    }

    /// On, and for the library whose stream this is: the switch is read for the one the flow has open, and the streams
    /// move to another library a moment after it does.
    private var followAlongHolds: Bool {
        guard flow.followAlong == true else { return false }
        return streams == nil || streams?.session.libraryID == flow.session?.libraryID
    }

    private func observeFollowAlong() {
        withObservationTracking { _ = flow.followAlong } onChange: { [weak self] in
            Task { @MainActor in
                self?.observeFollowAlong()
                self?.reportFollowed()
            }
        }
    }

    private func reportFollowed() {
        let on = followAlongHolds
        var now: (session: ColophonSession, stream: HomeStreamHost)?
        if on, let streams, let stream = streams.main { now = (streams.session, stream) }
        guard now?.session !== followed?.session || now?.stream !== followed?.stream else { return }
        followed = now
        for follower in followers { follower(now?.session, now?.stream) }
    }

    // MARK: Following the open library

    private func observeApproval() {
        let reader = withObservationTracking {
            flow.approvalReader
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeApproval() }
        }
        guard reader !== approvalReader else { return }
        approvalStreams?.stop()
        approvalStreams = nil
        approvalReader = reader
        guard let reader else { return }
        let streams = SessionStreams(session: reader)
        streams.onHomePass = { [weak flow, weak reader] receivedNotice in
            if let reader { await flow?.approvalChanged(in: reader, receivedNotice: receivedNotice) }
        }
        approvalStreams = streams
    }

    /// The home streams follow the open session, and an exchange that finished marks the outbox's applied changes sent.
    private func observeFlow() {
        withObservationTracking {
            _ = flow.session
            _ = flow.session?.lastSynced
            _ = flow.session?.hasUsableContent
            _ = flow.session?.holdsWrites
        } onChange: { [weak self] in
            Task { @MainActor in self?.flowChanged() }
        }
    }

    private func flowChanged() {
        defer { observeFlow() }
        let session = flow.session.flatMap { $0.hasUsableContent ? $0 : nil }
        let id = session.map(ObjectIdentifier.init)
        if id != streamsFor {
            streams?.stop()
            // The kept reader may itself become the selected session. Transfer ownership before
            // either observer can tear down the new stream's session hooks.
            if let session, session === approvalReader, let active = approvalStreams {
                approvalReader = nil
                approvalStreams = nil
                active.onHomePass = nil
                streams = active
            } else {
                streams = session.map { SessionStreams(session: $0) }
            }
            streamsFor = id
        }
        if let session, let push, session !== pushSession {
            pushSession = session
            Task { _ = await session.setPush(push) }
        }
        if let synced = flow.session?.lastSynced, synced != lastSynced {
            lastSynced = synced
            Task { [outbox] in await outbox.synced(at: synced) }
        }
        if let session {
            tellWaitingChanges(of: session)
            Task { await drainOutbox() }
        }
    }

    /// How often the app came to the front since it was launched.
    static var timesInFront = 0
    static var front: WaitingChangesTold.Front { .init(now: inFront, times: timesInFront) }
    /// Whether the person has the app before them, where its notice cards show what waits.
    private static var inFront: Bool {
        #if canImport(UIKit) && !os(watchOS)
        // `UIApplication.shared` is not for extensions, which are never in front in this sense.
        let application = UIApplication.value(forKey: "sharedApplication") as? UIApplication
        return application.map { $0.applicationState != .background } ?? false
        #elseif canImport(AppKit)
        return NSApp?.isActive ?? false
        #else
        return false
        #endif
    }

    private func tellWhatTheFrontHeldBack() {
        guard let session = flow.session, let library = session.libraryID else { return }
        let notices = session.notices, mine = flow.ownKeyIDs
        Task { [told] in await told.leftFront(notices, library: library, mine: mine) }
    }

    /// From now on each sync of `session` that read all the history a home shows ends by telling of the changes that wait, as it left them.
    /// The launch's own sync can be over by now: what that one left is told of by the task returned.
    @discardableResult
    func tellWaitingChanges(of session: ColophonSession) -> Task<Void, Never>? {
        let tell: @MainActor (SessionNotices) async -> Void = { [weak self, weak session] notices in
            guard let self, let session, session === flow.session, let library = session.libraryID else { return }
            await told.tell(notices, library: library, mine: flow.ownKeyIDs)
        }
        // What a later sync left is never overtaken by what the launch's did.
        session.onNoticesSynced = { [weak self] notices in
            await self?.telling?.value
            await tell(notices)
        }
        if let unheard = session.takeUnheardNotices() { telling = Task { await tell(unheard) } }
        return telling
    }

    /// Without an open library, false: the next one to open is asked.
    func setPush(_ push: PushRoute) async -> Bool {
        self.push = push
        guard let session = flow.session, session.hasUsableContent else { pushSession = nil; return false }
        pushSession = session
        return await session.setPush(push)
    }

    func drainOutbox() async {
        guard case .open = flow.state, let session = flow.session, session.hasUsableContent else { return }
        await outbox.drain(into: session, continuing: flow.continuedLibrary)
    }

    // MARK: Opening

    func open(_ entry: LibraryEntry, app: DeviceApp) async throws -> LibraryHandle {
        var started = false
        // Each turn moves the flow on or waits for it to settle; a flow that keeps changing under an entry point is
        // reported, never followed for ever.
        for _ in 0..<8 {
            switch flow.state {
            case .open:
                guard let session = flow.session else { await settle(); continue }
                if session.phase == .locked { await session.unlock() }
                await session.restore()
                guard session.hasUsableContent, let id = session.libraryID else {
                    throw LibraryUnavailable(state: flow.state, reason: Self.reason(phase: session.phase))
                }
                return LibraryHandle(session: session, libraryID: id)
            case .signingIn:
                guard entry == .screen else { throw LibraryUnavailable(state: .signingIn, reason: .libraryChanged) }
                await settle()
            case .starting:
                if flow.isWorking { await settle(); continue }
                guard !started else { throw LibraryUnavailable(state: flow.state, reason: .libraryChanged) }
                // From the background, only a library this device already has: making one, or asking for a passkey,
                // is for a screen the person sees.
                if entry == .background, (try? app.keychain.account()) == nil {
                    throw LibraryUnavailable(state: .starting, reason: .libraryChanged)
                }
                started = true
                await flow.start()
            case .unreachable, .cannotOpen(.keysUnavailable), .cannotOpen(.deviceFull), .cannotOpen(.updateRequired),
                 .cannotOpen(.choiceUnread), .cannotOpen(.homeShowsLess):
                if !started, !flow.isWorking {
                    started = true
                    await flow.start()
                    continue
                }
                throw LibraryUnavailable(state: flow.state, reason: Self.reason(state: flow.state))
            default:
                throw LibraryUnavailable(state: flow.state, reason: Self.reason(state: flow.state))
            }
        }
        throw LibraryUnavailable(state: flow.state, reason: .libraryChanged)
    }

    /// Waits for the flow to finish what it is doing (an open, a passkey sheet, a step a screen started).
    private func settle() async {
        let flow = self.flow
        await Self.waitUntil { !flow.isWorking && flow.state != .signingIn }
    }

    /// Waits until `condition` holds, woken by Observation, never by polling.
    static func waitUntil(_ condition: @escaping @MainActor () -> Bool) async {
        while !condition() {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let once = Once(continuation)
                let holds = withObservationTracking { condition() } onChange: { once.resume() }
                if holds { once.resume() }
            }
        }
    }

    // MARK: Reasons

    /// The reason a state the entry point can't use gives. (The core's machine names these itself once the Library
    /// drives it; until then they are read off the flow's state.)
    static func reason(state: LibraryState) -> LibraryReason {
        switch state {
        case .unreachable: .offline(retryAt: nil)
        case .cannotOpen(.keysUnavailable): .keysUnavailable
        case .cannotOpen(.deviceFull): .deviceFull
        case .cannotOpen(.updateRequired): .updateRequired
        case .cannotOpen(.homeGone): .homeGone
        case .cannotOpen(.homeShowsLess): .homeShowsLess(retryAt: nil)
        case .cannotOpen(.copyDamaged(let homeHasIt)): .copyDamaged(homeHasIt: homeHasIt)
        case .cannotOpen(.testLibraryEnded(let ended)): .testLibraryEnded(ended ?? .distantPast)
        case .cannotOpen(.choiceUnread): .storageUnavailable
        case .cannotOpen(.other): .unexpected(typeName: "LibraryProblem.other")
        case .removed(let removed): .removed(since: removed.since, canStillRead: removed.canStillRead)
        case .foundRecords, .otherLibrary, .waiting, .signingIn, .starting, .open: .libraryChanged
        }
    }

    static func reason(phase: SessionPhase) -> LibraryReason {
        switch phase {
        case .updateRequired, .stopped: .updateRequired
        case .failed(.keysUnavailable): .keysUnavailable
        case .denied: .removed(since: nil, canStillRead: false)
        default: .unexpected(typeName: "SessionPhase.\(phase)")
        }
    }
}

/// Resumes a continuation once, whichever of its callers comes first.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Never>?
    init(_ continuation: CheckedContinuation<Void, Never>) { self.continuation = continuation }
    func resume() {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume()
    }
}

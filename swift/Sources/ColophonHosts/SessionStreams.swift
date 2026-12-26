import Foundation
import Observation
import ColophonSession

/// Runs a library’s home streams for as long as the app holds the open session.
@MainActor public final class SessionStreams {
    private let session: ColophonSession
    private let socket: SocketFactory?
    private let fallback: Duration
    /// Recheck an approval after catching up, a notice, or a change to the accepted history.
    /// A pending permission may send a notice without advancing the head.
    var onHomePass: ((_ receivedNotice: Bool) async -> Void)?
    private var context: UUID?
    private var stopped = false
    private var retryOnUnlock = false
    private var homes: [String: (task: Task<Void, Never>, host: HomeStreamHost?, live: Bool)] = [:] {
        didSet { reportMain() }
    }
    /// The stream to the library's main home (its only one, when it has one), and who hears that it changed.
    private(set) var main: HomeStreamHost?
    var onMain: (() -> Void)?

    public convenience init(session: ColophonSession) {
        self.init(session: session, socket: nil, fallback: .seconds(60))
    }

    // The loopback journey uses the World socket factory and a shorter poll interval.
    init(session: ColophonSession, socket: SocketFactory?, fallback: Duration) {
        self.session = session
        self.socket = socket
        self.fallback = fallback
        session.onPass = { [weak self] in
            guard let self else { return }
            reconcile()
            for entry in homes.values { entry.host?.historyChanged() }
        }
        observeSession()
    }

    isolated deinit { stop() }

    public func foreground() {
        reconcile()
        for entry in homes.values { entry.host?.retryNow() }
    }

    public func stop() {
        guard !stopped else { return }
        stopped = true
        stopHosts()
        session.onPass = nil
        session.homesLive = false
        session.livePollCeiling = nil
    }

    private func observeSession() {
        guard !stopped else { return }
        withObservationTracking {
            _ = session.phase
            _ = session.hasUsableContent
            _ = session.context
            _ = session.homes
        } onChange: { [weak self] in
            // Observation fires before the change. Read the new state on the main actor's next turn.
            Task { @MainActor in self?.observeSession() }
        }
        reconcile()
    }

    private var canKeepHosts: Bool {
        // An exchange briefly marks the ready session as refreshing while it publishes new records.
        session.hasUsableContent && (session.phase == .ready || session.phase == .refreshing)
    }

    private func reconcile() {
        guard !stopped else { return }
        if context != session.context {
            stopHosts()
            context = session.context
        }
        guard canKeepHosts else {
            if session.phase == .locked { retryOnUnlock = true }
            stopHosts()
            session.homesLive = false
            session.livePollCeiling = nil
            return
        }

        let wanted = Set(session.homes.map(\.id))
        for id in homes.keys.filter({ !wanted.contains($0) }) {
            stopHost(id)
        }
        updateCeiling(for: wanted)
        reportMain()
        guard session.phase == .ready, let account = try? ColophonHostAccount(session: session) else { return }
        let retry = retryOnUnlock
        retryOnUnlock = false
        for id in wanted where homes[id] == nil {
            openHost(id, account: account, context: session.context, retry: retry)
        }
    }

    private func openHost(_ id: String, account: ColophonHostAccount, context: UUID, retry: Bool) {
        let task = Task { [weak self, socket] in
            guard let transport = await account.transport(home: id), !Task.isCancelled,
                  let host = try? await HomeStreamHost(account: account, home: id, transport: transport, socket: socket) else {
                if !Task.isCancelled { self?.homes[id] = nil }
                return
            }
            guard !Task.isCancelled, self?.install(host, for: id, context: context) == true else {
                host.stop()
                if !Task.isCancelled { self?.homes[id] = nil }
                return
            }
            let (events, updates) = AsyncStream<StreamHostEvent>.makeStream()
            let followsApproval = self?.onHomePass != nil
            let token = host.on { event in
                switch event {
                case .status: updates.yield(event)
                case .pass(_, nil) where followsApproval: updates.yield(event)
                case .event(let hint) where followsApproval && [.connected, .resync, .notice].contains(hint.kind):
                    updates.yield(event)
                default: break
                }
            }
            defer {
                token.cancel()
                updates.finish()
            }
            host.start()
            if retry { host.retryNow() }
            var receivedNotice = false
            var catchUp = true
            var lastHead: UInt64?
            for await event in events {
                guard !Task.isCancelled, let self, homes[id]?.host === host else { return }
                switch event {
                case .status(let status):
                    homes[id]?.live = status.kind == .live
                    updateCeiling(for: Set(session.homes.map(\.id)))
                case .event(let hint):
                    if hint.kind == .notice { receivedNotice = true }
                    catchUp = true
                case .pass(let head, nil):
                    guard session.context == context, catchUp || head != lastHead else { continue }
                    catchUp = false
                    lastHead = head
                    await onHomePass?(receivedNotice)
                    receivedNotice = false
                default: break
                }
            }
        }
        homes[id] = (task, nil, false)
    }

    private func install(_ host: HomeStreamHost, for id: String, context: UUID) -> Bool {
        guard !stopped, session.context == context, canKeepHosts,
              session.homes.contains(where: { $0.id == id }) else { return false }
        homes[id]?.host = host
        return true
    }

    private func reportMain() {
        let home = session.homes.first(where: \.primary) ?? session.homes.first
        let host = home.flatMap { homes[$0.id]?.host }
        guard host !== main else { return }
        main = host
        onMain?()
    }

    private func updateCeiling(for wanted: Set<String>) {
        guard canKeepHosts else { return }
        let live = !wanted.isEmpty && wanted.allSatisfy { homes[$0]?.live == true }
        // Live: the home says when something changed, and the session's exchange waits for that (no poll).
        session.homesLive = live
        let ceiling: Duration? = live ? nil : fallback
        if session.livePollCeiling != ceiling { session.livePollCeiling = ceiling }
    }

    private func stopHost(_ id: String) {
        guard let entry = homes.removeValue(forKey: id) else { return }
        entry.host?.stop()
        entry.task.cancel()
    }

    private func stopHosts() {
        for id in Array(homes.keys) { stopHost(id) }
    }
}

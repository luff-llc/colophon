import ColophonKit
import CryptoKit
import Foundation
import Security

/// Lets chat apps reach the library through a relay (Ligature), with pairings the person approves
/// on this device. The protocol is the core's (`LibraryGateway`, the same code `colophon mcp --relay`
/// runs); this type only carries frames over a WebSocket, keeps the gateway's small store in a file,
/// and asks the app to answer each tool call.
///
/// The app answers tool calls from its own session, so a chat app reads only what this device's key
/// reads: `answer` gets the JSON-RPC message, the pairing, and what the person lets that pairing do
/// (`Allowed`), and returns the JSON-RPC response (nil for a notification). When this device's own access
/// changes, call `endPairings(after:)` so no pairing outlives it.
///
/// Own one per relay for the life of the process. `start()` connects and reconnects with backoff until
/// `stop()`.
public actor ChatGateway {
    /// What the app shows: the selection code a chat app uses to find this device, a chat app asking
    /// to pair (the person compares `code` with the one the chat app shows), or a pairing that read.
    public enum Notice: Sendable, Equatable {
        case selectionCode(String)
        case pairingRequested(name: String, client: String, returnsTo: String, code: String)
        case used(pairing: String)
        /// True once the relay answered on a new connection (not when the socket was only asked for); false when it closed.
        case connected(Bool)
        /// The relay could not give a selection code yet; the gateway asks again by itself.
        case codeUnavailable
        /// The relay could not be reached; the gateway tries again at `retryAt` (or at once after `retryNow()`).
        case unreachable(retryAt: Date)
        /// The relay's word on paid access for this library (sent after every connect and every proof).
        case access(Access)
    }

    /// Whether the relay serves chat apps for this library, as it said last.
    public struct Access: Sendable, Equatable {
        public enum State: Sendable, Equatable {
            /// Paid access covers what this app serves.
            case covered
            /// Nothing pays for chat apps in this library.
            case notCovered
            /// Paid access covers other kinds of data (`kinds`), not this app's.
            case otherKind
            /// The relay could not check paid access now; chat apps may be refused until it can.
            case unchecked
            /// The relay could not tie this device to its library (no library named, or a proof it could not read).
            case unconfirmed
            /// The relay does not charge (a development relay).
            case free
        }
        public let state: State
        /// What pays: a purchase in an app (`.app`) or a rented home (`.home`); nil when unknown or unpaid.
        public let paidBy: PaidBy?
        public enum PaidBy: Sendable, Equatable { case app, home }
        /// Until when it is paid, when known.
        public let until: Date?
        /// The kinds of data paid for (`podcasts`, `books`, `saved`, `notes`).
        public let kinds: [String]
        /// Whether chat apps can read now.
        public var serves: Bool { state == .covered || state == .free }

        public init(state: State, paidBy: PaidBy?, until: Date?, kinds: [String]) {
            self.state = state; self.paidBy = paidBy; self.until = until; self.kinds = kinds
        }
    }

    /// A pairing as the device keeps it.
    public struct Pairing: Sendable, Equatable, Identifiable {
        public let id: String
        public let name: String
        /// What the relay says to the person beside the name: show it before they approve.
        public let client: String
        /// The OAuth client ID. Nil for one approved by an earlier version.
        public let clientId: String?
        /// "pending" or "approved".
        public let state: String
        /// Shown while pending, for the person to match. This device makes it from the sign-in's own details.
        public let code: String?
        /// While pending, the site (or the app's own scheme) the sign-in returns to. Show it with the name: the
        /// name is only what the chat app calls itself. It ends with a colon when it is an app's own scheme: say so,
        /// since `chat.example:` reads like a site. Make it as prominent as the code: a sign-in that someone else
        /// started has a matching code too. Say as well that the relay can read what passes through it.
        public let returnsTo: String?
        /// When a pending request lapses, as the core formats it (ISO 8601).
        public let expires: String?
        public let allowed: Allowed
        /// The end, as the core formats it (ISO 8601), while approved.
        public let ends: String?
        public let lastUsed: String?
    }

    /// What the person lets a chat app do beside reading: nothing, unless they say so.
    public struct Allowed: Sendable, Equatable {
        /// It may suggest changes, which a person accepts.
        public let propose: Bool
        /// The namespaces it may save in: what the person asked for in that chat is done at once there, with Undo.
        /// The library has only the chat app's word for what was asked. Decide with `agentRule`; everything the
        /// person did not ask for stays a suggestion.
        public let save: Set<String>

        public init(propose: Bool = false, save: Set<String> = []) { self.propose = propose; self.save = save }
    }

    /// The chat app that sent a message: its pairing, the name it gave, and what the person lets it do.
    public struct Caller: Sendable, Equatable {
        public let pairing: String
        public let name: String
        public let allowed: Allowed

        public init(pairing: String, name: String, allowed: Allowed) {
            self.pairing = pairing; self.name = name; self.allowed = allowed
        }
    }

    public typealias Answer = @Sendable (_ body: Data, _ from: Caller) async -> Data?

    private let gateway: LibraryGateway
    private let storeURL: URL
    private let platform: String
    private let library: String?
    private let answer: Answer
    private let notices: AsyncStream<Notice>.Continuation
    /// Notices, in order.
    public nonisolated let noticeStream: AsyncStream<Notice>
    private var socket: URLSessionWebSocketTask?
    private var running = false
    /// Set by `retryNow()`: the wait between attempts ends early.
    private var retryRequested = false
    /// Signs a fresh membership proof for a tunnel, sent after every connect (`proveMembership`).
    private var membership: (@Sendable (_ tunnel: String) async -> String?)?

    /// A gateway at `relay` (its https origin). `app` names this app on the relay's paths
    /// (`taupe` → `/taupe/mcp`). The store is kept at `store` (a file only this app reads; made on
    /// first use, with the device's relay identity). `library`, the library's ID, is sent as `X-Colophon-Library` on
    /// connect so a paid relay can check that the library's purchase covers what this app serves.
    public init(relay: URL, app: String, store: URL, platform: String = ChatGateway.defaultPlatform, library: String? = nil,
                answer: @escaping Answer) throws {
        let saved = (try? Data(contentsOf: store)).flatMap(Self.decode) ?? []
        gateway = try LibraryGateway(origin: relay.absoluteString, app: app, entries: saved, random: try Self.random())
        storeURL = store
        self.platform = platform
        self.library = library
        self.answer = answer
        let stream = AsyncStream.makeStream(of: Notice.self)
        noticeStream = stream.stream
        notices = stream.continuation
        try Self.save(gateway.entries(), to: store)
    }

    public static var defaultPlatform: String {
        #if os(macOS)
        "macOS"
        #elseif os(visionOS)
        "visionOS"
        #else
        "iOS"
        #endif
    }

    /// Where chat apps find this device on the relay (the tunnel's ID).
    public func tunnel() throws -> String { try gateway.tunnel() }

    // MARK: Pairings

    /// Pending and approved pairings.
    public func pairings() throws -> [Pairing] {
        let json = try gateway.pairingsJson(nowMs: Self.now())
        let list = (try JSONSerialization.jsonObject(with: Data(json.utf8))) as? [[String: Any]] ?? []
        return list.map {
            Pairing(id: $0["id"] as? String ?? "", name: $0["name"] as? String ?? "",
                    client: $0["client"] as? String ?? "", clientId: $0["clientId"] as? String, state: $0["state"] as? String ?? "",
                    code: $0["code"] as? String, returnsTo: $0["returnsTo"] as? String, expires: $0["expires"] as? String, 
                    allowed: Allowed(propose: $0["propose"] as? Bool ?? false, save: Set($0["save"] as? [String] ?? [])),
                    ends: $0["ends"] as? String, lastUsed: $0["lastUsed"] as? String)
        }
    }

    /// Approves the pending pairing showing `code` until `ends` (never later than this device's own
    /// access: the app passes the earlier of the two). `allowed` is what the person chose; name only sections this
    /// device writes, one by one, and say that the chat app's word on what they asked is trusted there.
    public func approve(code: String, allowed: Allowed, ends: Date) throws {
        _ = try gateway.decide(code: code, approve: true, propose: allowed.propose, save: allowed.save.sorted(),
                               endsMs: Int64(ends.timeIntervalSince1970 * 1000), nowMs: Self.now())
        try persist()
    }

    /// Denies the pending pairing showing `code`.
    public func deny(code: String) throws {
        _ = try gateway.decide(code: code, approve: false, propose: false, save: [], endsMs: 0, nowMs: Self.now())
        try persist()
    }

    /// Moves an approved pairing's end to `ends` (the person keeps it longer). Never later than this device's own
    /// access: the app passes the earlier of the two.
    public func extend(pairing id: String, until ends: Date) throws {
        _ = try gateway.extend(id: id, endsMs: Int64(ends.timeIntervalSince1970 * 1000), nowMs: Self.now())
        try persist()
    }

    /// Ends an approved pairing now.
    public func remove(pairing id: String) throws {
        _ = try gateway.revoke(id: id, nowMs: Self.now())
        try persist()
    }

    /// This device's own access changed: pairings that would outlive it end now (all of them when
    /// `ends` is nil because the device lost access).
    @discardableResult
    public func endPairings(after ends: Date?) throws -> Int {
        let n = try gateway.clamp(endsMs: ends.map { Int64($0.timeIntervalSince1970 * 1000) }, nowMs: Self.now())
        try persist()
        return Int(n)
    }

    /// Asks the relay for a new selection code.
    public func newSelectionCode() async {
        guard let frames = try? gateway.askCode(nowMs: Self.now()) else { return }
        await send(frames)
    }

    /// Sets the proof of purchase the relay asks of chat apps: for Apple apps a StoreKit
    /// transaction's `jwsRepresentation`. Colophon passes it through unread. It is kept and sent
    /// after every connect, and at once when connected; nil stops sending it.
    public func entitlement(jws: String?) async {
        guard let frames = try? gateway.entitlement(jws: jws) else { return }
        await send(frames)
    }

    // MARK: Membership (a library at a rented home)

    /// The reserved purpose of a membership proof (Colophon `colophon.membership`).
    public static let membershipPurpose = "colophon.membership"
    /// Where a checker takes a membership proof, relative to its origin.
    public static let membershipPath = "/api/paid/v1/membership"

    /// A membership proof: a call signed by this device's member key, with the reserved purpose `colophon.membership`,
    /// for the checker's `POST /api/paid/v1/membership` with exactly `body`, `{"library","tunnel"}`. It asks for no
    /// service grant: being a current member of the library is the whole claim. `authorization` is the header's value.
    public struct MembershipCall: Sendable, Equatable {
        public let authorization: String
        public let body: String
    }

    /// Signs a fresh membership proof for `library` on `tunnel`, for `checker` (its https origin). The relay passes it
    /// to the checker, which verifies it with `CallVerifier.verifyMembership`. Sign one for each connect: the checker
    /// refuses a replay.
    public static func membershipCall(session: ColophonSession, library: String, tunnel: String,
                                      checker: URL) async throws -> MembershipCall {
        guard checker.scheme == "https", let host = checker.host(), !host.isEmpty,
              let body = SessionWorker.canonicalJSON(["library": library, "tunnel": tunnel]) else {
            throw SessionError.invalidCommand
        }
        let origin = "https://\(host)" + (checker.port.map { ":\($0)" } ?? "")
        let digest = SHA256.hash(data: Data(body.utf8)).map { String(format: "%02x", $0) }.joined()
        let args = SessionWorker.canonicalJSON(["method": "POST", "path": membershipPath, "body": digest]) ?? "{}"
        let call = try await session.signCall(audience: origin, purpose: membershipPurpose, argsJSON: args)
        return MembershipCall(authorization: "Colophon \(call)", body: body)
    }

    /// For a library kept at a rented home (no app purchase to show): after every connect, and now if connected, sign a
    /// fresh membership proof with `session` for this gateway's `library` and tunnel, and send it to the relay in the
    /// `entitlement` frame as `membership: {headers, body}`. Nil `session` stops sending it.
    public func proveMembership(session: ColophonSession?, checker: URL) async {
        guard let session, let library, !library.isEmpty else { membership = nil; return }
        membership = { tunnel in
            guard let call = try? await Self.membershipCall(session: session, library: library, tunnel: tunnel,
                                                            checker: checker) else { return nil }
            let frame: [String: Any] = ["type": "entitlement",
                                        "membership": ["headers": ["authorization": call.authorization], "body": call.body]]
            return SessionWorker.canonicalJSON(frame)
        }
        if socket != nil { await sendMembership() }
    }

    private func sendMembership() async {
        guard let membership, let tunnel = try? gateway.tunnel(), let frame = await membership(tunnel) else { return }
        await send([frame])
    }

    // MARK: Connection

    /// Connects, and reconnects with backoff (1 s doubling to 60 s), until `stop()`.
    public func start() {
        guard !running else { return }
        running = true
        Task { await self.run() }
    }

    public func stop() {
        running = false
        socket?.cancel(with: .goingAway, reason: nil)
        socket = nil
    }

    /// Ends the wait after a failed attempt and tries again now.
    public func retryNow() { retryRequested = true }

    private func run() async {
        var backoff: UInt64 = 1_000
        while running {
            let opened = await connectOnce()
            if opened { backoff = 1_000 }
            guard running else { break }
            // A connection that never answered is worth saying so, with when the next try is.
            if !opened { notices.yield(.unreachable(retryAt: Date.now.addingTimeInterval(Double(backoff) / 1000))) }
            retryRequested = false
            var waited: UInt64 = 0
            while waited < backoff, running, !retryRequested {
                try? await Task.sleep(nanoseconds: 250_000_000)
                waited += 250
            }
            backoff = min(backoff * 2, 60_000)
        }
    }

    /// One connection, until it closes. True when the relay answered on it.
    private func connectOnce() async -> Bool {
        guard let urlString = try? gateway.connectUrl(), let url = URL(string: urlString),
              let headers = try? gateway.connectHeaders(platform: platform) else { return false }
        var request = URLRequest(url: url)
        for h in headers { request.setValue(h.value, forHTTPHeaderField: h.name) }
        if let library, !library.isEmpty { request.setValue(library, forHTTPHeaderField: "X-Colophon-Library") }
        let task = URLSession.shared.webSocketTask(with: request)
        socket = task
        task.resume()
        guard let first = try? gateway.opened(nowMs: Self.now()) else { return false }
        await send(first)
        await sendMembership()
        let ticker = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, await self.tick() else { break }
            }
        }
        var answered = false
        defer {
            ticker.cancel()
            try? gateway.closed()
            if answered { notices.yield(.connected(false)) }
        }
        while running, socket === task {
            // The socket counts as open only once the relay answered on it: a refused or unreachable relay fails here.
            guard let message = try? await task.receive() else { return answered }
            if !answered { answered = true; notices.yield(.connected(true)) }
            guard case .string(let text) = message else { continue }
            await handle(text)
        }
        return answered
    }

    /// Pings and code retries; false when the relay stopped answering (the socket is closed).
    private func tick() async -> Bool {
        do {
            await send(try gateway.tick(nowMs: Self.now()))
            return true
        } catch {
            socket?.cancel(with: .goingAway, reason: nil)
            return false
        }
    }

    private func handle(_ text: String) async {
        guard let seed = try? Self.random(),
              let step = try? gateway.receive(text: text, nowMs: Self.now(), random: seed) else { return }
        if step.storeChanged { try? persist() }
        for n in step.notices {
            switch n.kind {
            case .selectionCode: if let c = n.code { notices.yield(.selectionCode(c)) }
            case .pairingRequested:
                notices.yield(.pairingRequested(name: n.name ?? "", client: n.client ?? "", returnsTo: n.returnsTo ?? "", code: n.code ?? ""))
            case .used: if let p = n.pairing { notices.yield(.used(pairing: p)) }
            case .codeUnavailable: notices.yield(.codeUnavailable)
            case .access: if let access = Self.access(n) { notices.yield(.access(access)) }
            }
        }
        await send(step.frames)
        for call in step.calls {
            let reply = await answer(call.body, Caller(pairing: call.pairing, name: call.name,
                                                       allowed: Allowed(propose: call.propose, save: Set(call.save))))
            let json = reply.map { String(decoding: $0, as: UTF8.self) }
            if let seed = try? Self.random(), let frame = try? gateway.answer(call: call.call, replyJson: json, nowMs: Self.now(), random: seed) {
                await send([frame])
            }
        }
    }

    private static func access(_ n: GatewayNotice) -> Access? {
        guard let raw = n.access else { return nil }
        let state: Access.State = switch raw {
        case .covered: .covered
        case .notCovered: .notCovered
        case .otherKind: .otherKind
        case .unchecked: .unchecked
        case .unnamed, .badProof: .unconfirmed
        case .free: .free
        }
        let paidBy: Access.PaidBy? = switch n.by {
        case "app"?: .app
        case "home"?: .home
        default: nil
        }
        return Access(state: state, paidBy: paidBy, until: n.untilMs.map { Date(timeIntervalSince1970: Double($0) / 1000) },
                      kinds: n.kinds)
    }

    private func send(_ frames: [String]) async {
        guard let socket else { return }
        for f in frames { try? await socket.send(.string(f)) }
    }

    // MARK: Store

    private func persist() throws { try Self.save(gateway.entries(), to: storeURL) }

    private static func save(_ entries: [GatewayEntry], to url: URL) throws {
        let object = Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0.bytes.base64EncodedString()) })
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(macOS)
        try data.write(to: url, options: [.atomic])
        #else
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #endif
    }

    private static func decode(_ data: Data) -> [GatewayEntry]? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: String] else { return nil }
        return object.compactMap { name, b64 in Data(base64Encoded: b64).map { GatewayEntry(name: name, bytes: $0) } }
    }

    private static func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    private struct RandomUnavailable: Error {}

    private static func random() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw RandomUnavailable() }
        return Data(bytes)
    }
}

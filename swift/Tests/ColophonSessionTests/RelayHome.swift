import CryptoKit
import Foundation
import Testing
import ColophonSession

/// The real relay as a home: `bun relay/server.js` started on loopback with a temporary data directory and the explicit
/// test clock (`--test-clock`, a clock file the transport sets to the device's clock before each request), one slot
/// provisioned for one account. Its key is a P-256 key this test made, given to the relay as a private JWK; the home's
/// signed member request is made with the same key, so the account can appoint it. Stopped (and its directory removed)
/// by `stop()` or when it goes.
///
/// It needs Bun and the home module (`colophon_home_wasm.wasm`, built by `scripts/test-swift.sh` or
/// `scripts/test-home.sh`): without them `start` throws and the test fails; it never passes by skipping.
final class RelayHome: @unchecked Sendable {
    enum Failure: Error, CustomStringConvertible {
        case missing(String), noListeningLine(String)
        var description: String {
            switch self { case .missing(let m): "relay prerequisite missing: \(m)"; case .noListeningLine(let m): "the relay did not start: \(m)" }
        }
    }
    let key = P256.Signing.PrivateKey()
    let agreement = P256.KeyAgreement.PrivateKey()
    /// The public base the account names (an `https://` name; spec §9.1).
    let base: String
    private var boundPort: UInt16 = 0
    var port: UInt16 { lock.withLock { boundPort } }
    private var resolveFile: URL { dir.appendingPathComponent("resolve.json") }
    private let lock = NSLock()
    private var process: (task: Process, exited: DispatchSemaphore)?
    private let dir: URL
    private let clock: URL

    /// With `clock`, the relay runs on that clock (set before every request and pass) with no scheduler timer: heads are
    /// published only by `tick()`, so nothing waits on real time.
    let clockSource: (@Sendable () -> Int64)?
    private var input: FileHandle?
    private var output: FileHandle?
    private var buffered = Data()

    /// Whether the relay runs its own scheduler (every 50 ms, at its clock) as well as on `tick()`.
    let scheduling: Bool

    /// A relay on `source` (the device's clock) runs its scheduler only on `tick()` unless `scheduling` says otherwise.
    /// Whether the relay keeps wall time with no test clock: for journeys with a separate process (the CLI) on wall time.
    let wallClock: Bool

    init(base: String, clock source: (@Sendable () -> Int64)? = nil, scheduling: Bool? = nil, wallClock: Bool = false) {
        self.base = base; self.clockSource = source; self.scheduling = scheduling ?? (source == nil); self.wallClock = wallClock
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("colophon-swift-relay-\(UUID().uuidString)")
        clock = dir.appendingPathComponent("clock")
    }
    deinit { stop() }

    var id: String { (try? accountKeyId(signing: key.publicKey.x963Representation)) ?? "" }

    static var repository: URL { URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() }
    static func bun() throws -> URL {
        let env = ProcessInfo.processInfo.environment
        var candidates = (env["PATH"] ?? "").split(separator: ":").map { URL(fileURLWithPath: String($0)).appendingPathComponent("bun") }
        candidates += [URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".bun/bin/bun"), URL(fileURLWithPath: "/opt/homebrew/bin/bun"), URL(fileURLWithPath: "/usr/local/bin/bun")]
        if let path = env["COLOPHON_BUN"] { candidates.insert(URL(fileURLWithPath: path), at: 0) }
        guard let bun = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) else { throw Failure.missing("bun (set COLOPHON_BUN)") }
        return bun
    }
    static func module() throws -> URL {
        let env = ProcessInfo.processInfo.environment
        let path = env["COLOPHON_HOME_WASM"].map { URL(fileURLWithPath: $0) }
            ?? URL(fileURLWithPath: env["CARGO_TARGET_DIR"] ?? repository.appendingPathComponent("target").path)
                .appendingPathComponent("wasm32-unknown-unknown/release/colophon_home_wasm.wasm")
        guard FileManager.default.fileExists(atPath: path.path) else { throw Failure.missing("the home module at \(path.path) (set COLOPHON_HOME_WASM)") }
        return path
    }

    /// The private JWK the relay signs with.
    private var jwk: String {
        let point = key.publicKey.x963Representation
        func b64(_ d: Data) -> String { d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"\(b64(point[1..<33]))\",\"y\":\"\(b64(point[33..<65]))\",\"d\":\"\(b64(key.rawRepresentation))\"}"
    }

    /// Start the relay for `account`; `peers` are the other homes of the account (forwarding). `provision` is the
    /// config file's `provision` object (the door), as JSON; `push` its bundle ID to send pushes to, with a key made here.
    func start(account: String, peers: [RelayHome] = [], provision: String? = nil, push: String? = nil) throws {
        let bun = try Self.bun(), module = try Self.module()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try String(clockSource?() ?? Self.nowMs()).write(to: clock, atomically: true, encoding: .utf8)
        let config = dir.appendingPathComponent("config.json")
        var settings: [String: Any] = [:]
        if let provision { settings["provision"] = try JSONSerialization.jsonObject(with: Data(provision.utf8)) }
        if let push {
            let signing = dir.appendingPathComponent("push.p8")
            try P256.Signing.PrivateKey().pemRepresentation.write(to: signing, atomically: true, encoding: .utf8)
            settings["push"] = ["apns": ["keyFile": signing.path, "keyId": "ABCDEFGHIJ", "teamId": "ABCDEFGHIJ", "topics": [push]]]
        }
        try JSONSerialization.data(withJSONObject: settings).write(to: config)
        let p = Process()
        p.executableURL = bun
        p.arguments = [Self.repository.appendingPathComponent("relay/server.js").path] + (wallClock ? [] : ["--test-clock"]) + ["--config", config.path]
        var env = ProcessInfo.processInfo.environment
        // Let Bun bind port zero itself. A restart keeps the original endpoint.
        env["COLOPHON_RELAY_PORT"] = String(self.port)
        env["COLOPHON_RELAY_RESOLVE_FILE"] = peers.isEmpty ? nil : resolveFile.path
        env["COLOPHON_RELAY_DATA"] = dir.appendingPathComponent("data").path
        env["COLOPHON_RELAY_HOME_SLOTS"] = "home=\(account)@\(base)"
        env["COLOPHON_HOME_KEY"] = jwk
        env["COLOPHON_HOME_WASM"] = module.path
        env["COLOPHON_PEER_ALLOW_PRIVATE"] = "1"
        env["COLOPHON_RELAY_CLOCK_FILE"] = wallClock ? nil : clock.path
        env["COLOPHON_RELAY_TICK_MS"] = scheduling ? "50" : "0"
        p.environment = env
        let out = Pipe(), inPipe = Pipe()
        p.standardOutput = out
        p.standardInput = inPipe
        p.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }
        try p.run()
        lock.withLock { process = (p, exited) }
        // The first stdout line is machine-readable: {"listening":{…}}.
        var line = Data()
        while !line.contains(0x0a) {
            let chunk = out.fileHandleForReading.availableData
            if chunk.isEmpty { throw Failure.noListeningLine(String(decoding: line, as: UTF8.self)) }
            line.append(chunk)
        }
        guard let end = line.firstIndex(of: 0x0a),
              let message = try JSONSerialization.jsonObject(with: line[..<end]) as? [String: [String: Any]],
              let port = message["listening"]?["port"] as? UInt16, port > 0 else {
            throw Failure.noListeningLine(String(decoding: line, as: UTF8.self))
        }
        lock.withLock {
            boundPort = port
            input = inPipe.fileHandleForWriting; output = out.fileHandleForReading
            buffered = line.suffix(from: end + 1)
        }
        // The last relay to bind publishes the whole group's routes, including the first home's way back to it.
        guard !peers.isEmpty else { return }
        let homes = peers + [self]
        guard homes.allSatisfy({ $0.port > 0 }) else { return }
        for home in homes {
            let routes = Dictionary(uniqueKeysWithValues: homes.filter { $0 !== home }.map {
                ($0.base, "http://127.0.0.1:\($0.port)/v1/libraries/home")
            })
            try JSONEncoder().encode(routes).write(to: home.resolveFile, options: .atomic)
        }
    }
    /// One scheduler pass of the relay (its test hook: a `tick` line on stdin), on its clock, finished when it answers:
    /// the deterministic way to publish heads.
    func tick() async throws {
        // The read blocks until the relay answers: off the main actor, so other tests' tasks keep running meanwhile.
        try await Task.detached { try self.tickBlocking() }.value
    }
    private func tickBlocking() throws {
        touch()
        let (input, output) = lock.withLock { (self.input, self.output) }
        guard let input, let output else { throw Failure.missing("a started relay") }
        try input.write(contentsOf: Data("tick\n".utf8))
        while true {
            let line: Data? = lock.withLock {
                guard let end = buffered.firstIndex(of: 0x0a) else { return nil }
                let l = buffered.prefix(upTo: end); buffered = Data(buffered.suffix(from: end + 1)); return Data(l)
            }
            if let line { if String(decoding: line, as: UTF8.self).contains("\"ticked\"") { return } else { continue } }
            let chunk = output.availableData
            if chunk.isEmpty { throw Failure.noListeningLine("the relay closed its output") }
            lock.withLock { buffered.append(chunk) }
        }
    }
    /// Sets the relay's clock: to the injected clock when there is one, else to now.
    func touch() { setClock(clockSource?() ?? Self.nowMs()) }
    func stop() {
        guard let child = lock.withLock({ defer { process = nil }; return process }) else { return }
        if child.task.isRunning { child.task.terminate() }
        // A Foundation waitUntilExit can stay in its run loop even after the child has exited.
        // Never report a successful journey or erase the relay's data while shutdown is uncertain.
        guard child.exited.wait(timeout: .now() + 10) == .success else {
            Issue.record("The test relay did not confirm shutdown within ten seconds")
            return
        }
        try? FileManager.default.removeItem(at: dir)
    }
    static func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    /// Moves the relay's test clock to `ms` (the device's clock).
    func setClock(_ ms: Int64) { try? String(ms).write(to: clock, atomically: true, encoding: .utf8) }

    /// The home's signed member request (§9.1) naming `account`, as a home service answers it.
    func memberRequest(account: String) throws -> Data {
        let spec = RequestSpec(account: account, signing: key.publicKey.x963Representation, agreement: agreement.publicKey.x963Representation,
            label: "Relay home", kind: .server, termsJson: "{\"serves\":[\"home\"]}", created: try accountFormatDate(ms: (clockSource?() ?? Self.nowMs()) - 5_000),
            custody: nil, operator: nil, endpoints: [base + "/"])
        let request = try AccountRequest.prepare(spec: spec)
        let signature = try key.signature(for: try request.step().body).rawRepresentation
        return try request.finish(signature: Signature(signature: signature, authenticatorData: nil, clientData: nil)).raw
    }

    /// The session's transport to this relay: the account's `https://` name goes to the process on loopback (`http`,
    /// allowed for loopback only, by the SDK's testing option), and the relay's clock is set to the device's first.
    /// With `refusals`, the `result` of every 403 the relay answers is recorded there (`-` when it names none; a 401 only
    /// asks for a call).
    func transport(refusals: Refusals? = nil) -> any HomeTransport { Transport(relay: self, refusals: refusals) }
    private struct Transport: HomeTransport {
        let relay: RelayHome
        let refusals: Refusals?
        let inner = URLSessionHomeTransport(allowingLoopbackHTTP: true)
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            relay.touch()
            guard request.url.hasPrefix(relay.base) else { throw URLError(.unsupportedURL) }
            let port = relay.port
            guard port > 0 else { throw Failure.missing("a started relay") }
            let local = "http://127.0.0.1:\(port)/v1/libraries/home" + request.url.dropFirst(relay.base.count)
            let answer = try await inner.send(HttpRequest(ticket: request.ticket, home: request.home, method: request.method, url: local,
                                                          headers: request.headers, body: request.body))
            if answer.status == 403 {
                let result = (try? JSONSerialization.jsonObject(with: answer.body) as? [String: Any])?["result"] as? String
                refusals?.append(result ?? "-")
            }
            return answer
        }
    }

    /// This relay's door (`POST /v1/provision`) on loopback.
    var door: URL { URL(string: "http://127.0.0.1:\(port)/v1/provision")! }
    /// A transport to the door that sets the relay's clock first.
    func doorTransport() -> any HomeTransport { Slot(relay: self, base: nil, local: "") }
    /// The transport to a slot this relay provisioned: `base` (its `https://` name) goes to `/v1/libraries/<slot>`.
    func slotTransport(base: String, slot: String) -> any HomeTransport { Slot(relay: self, base: base, local: "http://127.0.0.1:\(port)/v1/libraries/\(slot)") }
    private struct Slot: HomeTransport {
        let relay: RelayHome
        let base: String?
        let local: String
        let inner = URLSessionHomeTransport(allowingLoopbackHTTP: true)
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            relay.touch()
            guard let base else { return try await inner.send(request) }
            guard request.url.hasPrefix(base) else { throw URLError(.unsupportedURL) }
            return try await inner.send(HttpRequest(ticket: request.ticket, home: request.home, method: request.method, url: local + request.url.dropFirst(base.count),
                                                    headers: request.headers, body: request.body))
        }
    }

    /// The refusals one device's transports saw, in order.
    final class Refusals: @unchecked Sendable {
        private let lock = NSLock()
        private var codes: [String] = []
        func append(_ code: String) { lock.withLock { codes.append(code) } }
        var all: [String] { lock.withLock { codes } }
        func clear() { lock.withLock { codes.removeAll() } }
    }
}

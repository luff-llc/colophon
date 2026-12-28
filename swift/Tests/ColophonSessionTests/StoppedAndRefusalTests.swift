import CryptoKit
import Foundation
import Testing
import ColophonKeys
@testable import ColophonSession

/// **Test-only, below the 0.5 builders**: a transition raising the account's layout to 3 (spec §20 "The upgrade door"),
/// signed by the owner controller and written to the device's store. 0.5's write side deliberately builds no `layout`
/// component, so this helper writes the canonical body itself (every value is plain ASCII, keys in order): the account,
/// the anchor (the verified head), the owner as `by` and only signer, the change, the clock. The session's own refresh then
/// records the `activate` (`record_due`), final at once in an account with no home: the device is stopped.
@MainActor func raiseLayout(_ device: Device, to layout: Int = 3, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) async throws {
    let account = try #require(device.session.libraryID)
    let entries = try device.medium.listing().map(\.path).filter { $0.hasPrefix("authority/") }.sorted()
    let last = try #require(entries.last)
    let envelope = try #require(try JSONSerialization.jsonObject(with: device.medium.read(last)) as? [String: Any])
    let bodyText = try #require(envelope["body"] as? String)
    let headBody = try #require(Data(base64Encoded: bodyText))
    let seq = try #require(Int(last.dropFirst("authority/".count).prefix(8)))
    let owner = try accountKeyId(signing: try await device.owner.publicKeys().signing)
    let issued = try accountFormatDate(ms: nowMs)
    let body = Data(("{\"account\":\"\(account)\",\"anchor\":{\"digest\":\"\(hex(headBody))\",\"seq\":\(seq)},\"by\":\"\(owner)\","
        + "\"change\":{\"layout\":\(layout)},\"issued\":\"\(issued)\",\"protocol\":\"colophon/transition/5\",\"signers\":[\"\(owner)\"]}").utf8)
    let signature = try device.owner.sign(body: body)
    let transition = Data("{\"body\":\"\(body.base64EncodedString())\",\"signature\":\"\(signature.base64EncodedString())\"}".utf8)
    try device.medium.write([MediumWrite(path: "transitions/\(hex(body)).json", bytes: transition)])
}
func hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

@MainActor struct StoppedAccountTests {
    private struct Fixture: Decodable {
        struct Pair: Decodable { let `private`: Data }
        struct Keys: Decodable { let signing: Pair, agreement: Pair }
        let records: [String: Data]
        let owner: Keys, member: Keys
    }
    private func keys(_ keys: Fixture.Keys) throws -> SoftwareKeys {
        try SoftwareKeys(signingPrivateKey: keys.signing.private, agreementPrivateKey: keys.agreement.private)
    }
    /// A device of the library from before 1.0 that `crates/colophon-ffi/tests/v05_stopped.rs` writes: only such a library
    /// can be stopped. Its member may write `notes`.
    private func earlier(homes: [HomeConfiguration] = [], files: [String: Data]? = nil) throws -> Device {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<4 { root.deleteLastPathComponent() }
        let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: root.appendingPathComponent("crates/colophon-ffi/tests/host-library.json")))
        return Device(medium: MemoryMedium(files: files ?? fixture.records), member: try keys(fixture.member), owner: try keys(fixture.owner),
                      homes: homes, namespaces: ["notes"])
    }
    /// A note, written as the Rust journey writes it.
    private func note(_ session: ColophonSession, _ id: String) async throws {
        let payload = try JSONEncoder().encode(["id": id, "text": id])
        try await session.perform(DomainCommand(namespace: "notes", kind: "note.put", payloadJSON: payload), observed: session.observedRevision)
    }
    /// How many notes the session shows.
    private func admitted(_ session: ColophonSession) async throws -> Int {
        let view = try #require(try JSONSerialization.jsonObject(with: try await session.view(namespace: "notes")) as? [String: Any])
        return try #require((view["value"] as? [String: Any])?["admitted"] as? [Any], "\(view)").count
    }

    /// A final layout raise this device verified stops the account (spec §1 "A stop"): the phase says to update the app,
    /// what the device holds stays readable, nothing is written, no exchange runs, and it persists across relaunch; lock and
    /// sign-out still work.
    @Test func aFinalRaiseStopsTheAccountReadablyAndForGood() async throws {
        let home = SimHome()
        // A home is configured for the session (so a sync loop exists) but not appointed: the raise is final at once.
        let device = try earlier(homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, transport: home)])
        await device.session.restore()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        try await note(device.session, "before")
        try #require(try await admitted(device.session) == 1)
        let head = try device.medium.listing().filter { $0.path.hasPrefix("authority/") }.count

        try await raiseLayout(device)
        await device.session.flushExternalChanges()
        guard case .stopped(let seq, let layout) = device.session.phase else {
            Issue.record("expected stopped, got \(device.session.phase) \(device.session.lastError ?? "") pending \(device.session.notices.pending.map { "\($0.components) due \(String(describing: $0.dueMs)) full \(String(describing: $0.fullSet))" }) files \((try? device.medium.listing().map(\.path).filter { !$0.hasPrefix("ops/") }) ?? [])"); return
        }
        #expect(seq == UInt64(head + 1) && layout == 3, "the raising activation and its layout: \(seq) \(String(describing: layout))")
        #expect(device.session.lastError == nil, "no fault is shown: \(device.session.lastError ?? "")")
        // Reads go on, as of the stop.
        #expect(device.session.hasUsableContent)
        #expect(try await admitted(device.session) == 1)
        // A write is refused, and the phase stays: the stop is not a new fault.
        let refusal = await #expect(throws: ColophonError.self) {
            try await note(device.session, "after")
        }
        #expect(refusal?.localizedDescription == "Update to a newer Colophon to keep writing to this library. What this device holds stays readable.")
        #expect(device.session.phase.isStopped, "\(device.session.phase)")
        #expect(try device.medium.listing().filter { $0.path.hasPrefix("ops/") }.count == 1, "nothing new was written")
        // No exchange runs: not a failure, and the home is never contacted.
        #expect(await device.session.syncNow())
        #expect(await device.session.sync() != .synced)
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .updateNeeded(lastSynced: device.session.lastSynced))
        #expect(device.session.syncState == .disabled)
        #expect(home.requestLog.isEmpty, "\(home.requestLog)")

        // Lock and unlock: back to stopped.
        await device.session.lock()
        #expect(device.session.phase == .locked)
        let last = device.session.lastSynced
        device.session.onPass = { Issue.record("a locked session attempted a pass") }
        #expect(await !device.session.syncNow())
        device.session.onPass = nil
        #expect(device.session.lastSynced == last)
        #expect(device.session.syncState == .disabled)
        #expect(home.requestLog.isEmpty)
        await device.session.unlock()
        #expect(device.session.phase.isStopped, "\(device.session.phase)")

        // Relaunch: still stopped, still readable.
        device.session.stopSync()
        let relaunched = device.relaunch()
        await relaunched.restore()
        relaunched.stopSync()
        #expect(relaunched.phase == .stopped(seq: seq, layout: 3), "\(relaunched.phase)")
        #expect(try await admitted(relaunched) == 1)
        // Sign-out works.
        try await relaunched.leave()
        #expect(relaunched.phase == .noLibrary)
    }

    /// A stop once verified survives its evidence going missing: the store loses the raising transition and its
    /// activate (a hostile shared folder), and a relaunch is still stopped and still writes nothing.
    @Test func aStopSurvivesItsEvidenceGoingMissing() async throws {
        let device = try earlier()
        await device.session.restore()
        device.session.stopSync()
        try await note(device.session, "kept")
        let before = Set(try device.medium.listing().map(\.path))
        try await raiseLayout(device)
        await device.session.flushExternalChanges()
        try #require(device.session.phase.isStopped, "\(device.session.phase)")
        // Remove every authority and pending file the raise added.
        for path in try device.medium.listing().map(\.path) where !before.contains(path)
            && (path.hasPrefix("authority/") || path.hasPrefix("transitions/")) { device.medium.remove(path) }
        let relaunched = device.relaunch()
        await relaunched.restore()
        relaunched.stopSync()
        #expect(relaunched.phase.isStopped, "\(relaunched.phase) \(relaunched.lastError ?? "")")
        await #expect(throws: (any Error).self) {
            try await note(relaunched, "after")
        }
        #expect(try await admitted(relaunched) == 1)
        await relaunched.lock()
    }

    /// Nothing that arrives after the stop is admitted: a record written elsewhere under the old authority and put into
    /// the store afterwards does not change what the device shows, and the session does not refresh content while stopped.
    @Test func aRecordThatArrivesAfterTheStopIsNotAdmitted() async throws {
        let device = try earlier()
        await device.session.restore()
        device.session.stopSync()
        try await note(device.session, "one")
        // The same member on another copy of the store writes a second note that this device has not seen.
        var files: [String: Data] = [:]
        for path in try device.medium.listing().map(\.path) { files[path] = try device.medium.read(path) }
        let copy = try earlier(files: files)
        await copy.session.restore()
        copy.session.stopSync()
        try #require(copy.session.phase == .ready, "\(copy.session.phase)")
        try await note(copy.session, "late")
        let late = try copy.medium.listing().map(\.path).filter { $0.hasPrefix("ops/") && files[$0] == nil }
        try #require(late.count == 1)
        try await raiseLayout(device)
        await device.session.flushExternalChanges()
        try #require(device.session.phase.isStopped, "\(device.session.phase)")
        try #require(try await admitted(device.session) == 1)
        try device.medium.write(late.map { MediumWrite(path: $0, bytes: try copy.medium.read($0)) })
        await device.session.flushExternalChanges()
        #expect(try await admitted(device.session) == 1)
        await copy.session.lock()
    }

    /// A raise that is only held (not activated) changes nothing.
    @Test func aRaiseThatIsNotYetRecordedStopsNothing() async throws {
        let device = try earlier()
        await device.session.restore()
        device.session.stopSync()
        // Issued in the future: the transition is held, its activate not yet due.
        try await raiseLayout(device, nowMs: Int64(Date().timeIntervalSince1970 * 1000) + 3_600_000)
        await device.session.flushExternalChanges()
        #expect(!device.session.phase.isStopped, "\(device.session.phase)")
    }
}

/// A home's refusals, shown raw (spec §14, §19): an unknown `refused:` name, and the four reserved ones, refuse only that
/// request and are surfaced with their name as given, validated and bounded, never echoing the body; `Retry-After` is
/// honoured; `503 {"result":"unavailable"}` is the home being unavailable; none of them is a verified state of the account.
@MainActor struct HomeRefusalTests {
    private func device(_ home: SimHome, clock: @escaping @Sendable () -> Date = { Date() }) -> Device {
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        return Device(homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, label: "Home", request: make, transport: home)],
                      createWithoutHome: false, clock: clock)
    }

    @Test func theResultGrammarIsBoundedAndNothingElseIsRead() {
        for good in ["refused:overQuota", "refused:noEntitlement", "refused:closed", "refused:notProvisioned", "refused:subscriptionLapsed", "refused:somethingNew2", "unavailable"] {
            #expect(HomeRefusal.isValid(good), "\(good)")
        }
        for bad in ["refused:", "refused:Upper", "refused:a-b", "refused:<script>", "refused:" + String(repeating: "a", count: 49), "nope", "refused:é"] {
            #expect(!HomeRefusal.isValid(bad), "\(bad)")
        }
        let refusal = HomeRefusal(status: 410, headers: [Header(name: "Retry-After", value: "30")], body: refusalBody("refused:closed"))
        #expect(refusal?.code == "refused:closed" && refusal?.retryAfterSeconds == 30)
        #expect(HomeRefusal(status: 410, headers: [], body: refusalBody("refused:<x>")) == nil, "an invalid result is not read")
        #expect(HomeRefusal(status: 200, headers: [], body: refusalBody("refused:closed")) == nil)
        func waits(_ status: UInt32, _ value: String) -> Int? {
            HomeRefusal(status: status, headers: [Header(name: "Retry-After", value: value)], body: Data())?.retryAfterSeconds
        }
        for (value, seconds) in [("0", 1), ("30", 30), ("3600", 3_600), ("172800", 3_600), ("999999999999999999999", 3_600)] {
            #expect(waits(403, value) == seconds, "\(value)")
        }
        let date = "Sun, 27 Dec 2026 12:00:00 GMT"
        #expect(waits(403, date) == nil && waits(429, date) == 5 && waits(503, date) == 5)
    }

    /// Each reserved name, and one no version defines, refuses one request (a write), shows its name, and leaves the
    /// account ready; the rest of the pass goes on.
    @Test func unknownAndReservedRefusalsAreShownRawAndRefuseOnlyThatRequest() async throws {
        for (code, status) in [("refused:overQuota", UInt32(507)), ("refused:noEntitlement", 402), ("refused:closed", 410),
                               ("refused:somethingNew", 409), ("refused:notGranted", 403)] {
            let home = SimHome()
            let device = device(home)
            await device.session.create()
            device.session.stopSync()
            try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
            home.answer = { request in
                request.method == .put && request.url.contains("/records/ops/") ? HttpAnswer(status: status, headers: [], body: refusalBody(code)) : nil
            }
            try await device.session.perform(try .saveLink(url: URL(string: "https://example.org/\(status)")!, title: "Refused"),
                                             observed: device.session.observedRevision)
            _ = await device.session.syncNow()
            await device.session.drainSync()
            #expect(device.session.homeIssues.contains { $0.problem == .remoteCallRefused(code: code) }, "\(code): \(device.session.homeIssues)")
            #expect(device.session.syncState != .unauthorized, "a refused PUT applies only to that record")
            #expect(!device.session.homeIssues.description.contains("SECRET"), "the body is never echoed")
            #expect(device.session.phase == .ready, "\(code) is not a state of the account: \(device.session.phase)")
            #expect(home.requestLog.contains { $0.hasPrefix("GET /changes") || $0.hasPrefix("GET /records") || $0.hasPrefix("PUT /records/heads") }
                    || home.requestLog.count > 3, "the pass went on past the refused request")
        }
    }

    /// `refused:notProvisioned` (403) ends the pass, as a refused call does, and is still only the home's word.
    @Test func aRefusedCallIsTheHomesWordNotAState() async throws {
        let home = SimHome()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        // One clean pass first: the background loop is stopped and nothing races the answers below.
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        home.answer = { request in request.url.hasSuffix("/head") ? nil : HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notProvisioned")) }
        _ = await device.session.syncNow()
        // A local refresh can still be in flight when the exchange returns. Check the settled session.
        await device.session.drainSync()
        #expect(device.session.homeIssues.contains { $0.problem == .remoteCallRefused(code: "refused:notProvisioned") }, "\(device.session.homeIssues) log \(home.requestLog) sync \(device.session.syncState)")
        // A refusal by name to a request that carried no call is not retried with a call.
        #expect(!device.session.homeIssues.contains { if case .callRefused = $0.problem { true } else { false } }, "\(device.session.homeIssues)")
        #expect(device.session.phase == .ready)
        #expect(device.session.hasUsableContent)
    }

    /// `Retry-After` is honoured: the home is not contacted again before then, and nothing loops.
    @Test(arguments: [401, 429, 503] as [UInt32]) func retryAfterIsHonoured(status: UInt32) async throws {
        let home = SimHome()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        // One clean pass first: the background loop is stopped and nothing races the answers below.
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        let last = device.session.lastSynced
        let named = status != 503
        let body = named ? refusalBody("refused:window") : Data()
        home.answer = { _ in HttpAnswer(status: status, headers: [Header(name: "Retry-After", value: "120")], body: body) }
        let problem: HomeProblem = named ? .remoteCallRefused(code: "refused:window", retryAfterSeconds: 120)
            : .homeUnavailable(retryAfterSeconds: 120)
        #expect(await device.session.syncNow() == false)
        #expect(device.session.homeIssues.map(\.problem) == [problem])
        let sent = home.requestLog.count
        #expect(await device.session.syncNow() == false)
        #expect(device.session.homeIssues.map(\.problem) == [problem])
        #expect(device.session.lastSynced == last)
        #expect(home.requestLog.count == sent, "not contacted again before the time it asked for")
    }

    /// A home that is full for one writer is not a busy home: the pass goes on, and the next one asks at once.
    @Test func aHomeThatIsFullForOneWriterStillTakesTheRest() async throws {
        final class Puts: @unchecked Sendable {
            private let lock = NSLock()
            private var refused: String?
            private var others: Set<String> = []
            var othersCount: Int { lock.withLock { others.count } }
            /// Whether this is the first one it saw, which stays refused.
            func refuses(_ url: String) -> Bool {
                lock.withLock {
                    if refused == nil { refused = url }
                    if url != refused { others.insert(url) }
                    return url == refused
                }
            }
        }
        let home = SimHome(), puts = Puts()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        for name in ["refused", "after"] {
            try await device.session.perform(try .saveLink(url: URL(string: "https://example.org/\(name)")!, title: name),
                                             observed: device.session.observedRevision)
        }
        home.answer = { request in
            guard request.method == .put, request.url.contains("/records/ops/"), puts.refuses(request.url) else { return nil }
            return HttpAnswer(status: 429, headers: [Header(name: "Retry-After", value: "3600")], body: refusalBody("refused:overQuota"))
        }
        _ = await device.session.syncNow()
        await device.session.drainSync()
        #expect(puts.othersCount == 1)
        #expect(Set(device.session.homeIssues.map(\.problem)) == [.remoteCallRefused(code: "refused:overQuota", retryAfterSeconds: 3600)])
        home.answer = nil
        #expect(await device.session.syncNow(), "\(device.session.homeIssues)")
        #expect(device.session.homeIssues.isEmpty)
    }

    /// The exchange after a busy answer waits for the time the home named, and asks nothing before it.
    @Test func aBusyHomeNamesTheTimeOfTheNextExchange() async throws {
        let home = SimHome(), clock = Clock()
        let device = device(home, clock: { clock.now })
        await device.session.create()
        defer { device.session.stopSync() }
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        // The sync itself lasts longer than the wait, which counts from the answer.
        home.answer = { _ in
            clock.advance(by: 300)
            return HttpAnswer(status: 503, headers: [Header(name: "Retry-After", value: "120")], body: Data())
        }
        guard case let .after(first, _) = await device.session.syncPass() else { Issue.record("no next time"); return }
        #expect(first > .seconds(100) && first <= .seconds(151), "\(first)")
        let sent = home.requestLog.count
        for _ in 0..<3 {
            guard case let .after(delay, inBackground) = await device.session.syncPass() else { Issue.record("no next time"); return }
            #expect(delay > .seconds(100) && delay <= .seconds(151) && !inBackground, "\(delay)")
        }
        #expect(home.requestLog.count == sent)
        // The engine alone knows it now. A pass that may ask nothing is no sync.
        await device.session.worker.forgetWaits()
        #expect(await device.session.syncNow() == false)
        #expect(home.requestLog.count == sent)
        // A clock set back by a day doesn't make the wait a day longer.
        clock.advance(by: -86_400)
        #expect(await device.session.syncNow() == false)
        #expect(home.requestLog.count == sent + 1)
    }

    /// One busy home does not slow the exchange with another: only a home that was asked and failed counts.
    @Test func aHealthyHomeKeepsItsPaceBesideABusyOne() async throws {
        let homes = [SimHome(base: "https://first.example"), SimHome(base: "https://second.example")]
        let device = Device(homes: homes.map { home in
            HomeConfiguration(endpoint: URL(string: home.base + "/")!, request: { account in
                home.setAccount(account)
                return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
            }, transport: home)
        }, createWithoutHome: false, headQuorum: 1)
        await device.session.create()
        defer { device.session.stopSync() }
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        homes[0].answer = { _ in HttpAnswer(status: 503, headers: [Header(name: "Retry-After", value: "3600")], body: Data()) }
        _ = await device.session.syncPass()
        // The session's own loop runs too, so the failures are compared and not counted.
        let failures = device.session.syncFailures, asked = homes[0].requestLog.count
        for _ in 0..<3 {
            let before = homes[1].requestLog.count
            guard case let .after(delay, _) = await device.session.syncPass() else { Issue.record("no next time"); return }
            #expect(delay <= device.session.duties.pollInterval, "\(delay)")
            #expect(homes[1].requestLog.count > before)
        }
        #expect(homes[0].requestLog.count == asked)
        #expect(device.session.syncFailures == failures)
    }

    @Test func theWaitAfterAFailureKeepsTheBackoffABusyHomesTimeAndTheOtherHomesPoll() {
        func wait(_ failures: Int, _ time: Duration?, everyHome: Bool = true, following: Duration? = nil, poll: Duration = .seconds(60)) -> Duration {
            ColophonSession.retrySync(failures: failures, jitter: 1, wait: time.map { ($0, everyHome) }, following: following, poll: poll)
        }
        #expect(wait(1, nil) == .seconds(1))
        #expect(wait(20, nil) == .seconds(60))
        #expect(wait(1, .seconds(120)) == .seconds(120))
        #expect(wait(1, .seconds(120), everyHome: false) == .seconds(60))
        #expect(wait(1, .seconds(120), everyHome: false, following: .seconds(4)) == .seconds(4))
        #expect(wait(6, .seconds(2)) == .seconds(32))
        // However often the busy one failed, the other is asked at its poll.
        #expect(wait(6, .seconds(2), everyHome: false, poll: .seconds(20)) == .seconds(20))
        #expect(wait(20, .seconds(2), everyHome: false, poll: .seconds(20)) == .seconds(20))
        #expect(wait(0, .seconds(2), everyHome: false) == .seconds(2))
    }

    @Test(arguments: [403, 422] as [UInt32]) func authorityUploadHonoursRetryAfter(status: UInt32) async throws {
        let home = SimHome()
        let device = device(home)
        home.answer = { request in
            guard request.method == .post, request.url.hasSuffix("/authority") else { return nil }
            return HttpAnswer(status: status, headers: [Header(name: "Retry-After", value: "120")], body: refusalBody("refused:window"))
        }
        await device.session.create()
        device.session.stopSync()
        #expect(await device.session.syncNow() == false)
        try #require(home.requestLog.contains("ANSWERED " + home.base + "/authority"))
        let sent = home.requestLog.count
        #expect(await device.session.syncNow() == false)
        #expect(home.requestLog.count == sent)
        #expect(device.session.homeIssues.map(\.problem) == [.remoteCallRefused(code: "refused:window", retryAfterSeconds: 120)])
    }

    /// `503 {"result":"unavailable"}`: the home is not available, retried with backoff; never the device being stopped.
    @Test func anUnavailableHomeIsNotAStoppedDevice() async throws {
        let home = SimHome()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        // One clean pass first: the background loop is stopped and nothing races the answers below.
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        home.answer = { _ in HttpAnswer(status: 503, headers: [], body: refusalBody("unavailable")) }
        #expect(await device.session.syncNow() == false, "a failure, so the loop backs off")
        #expect(device.session.syncState == .offline(reason: HomeWords.unavailable), "\(device.session.syncState)")
        #expect(device.session.homeIssues.contains { $0.problem == .homeUnavailable(retryAfterSeconds: nil) }, "\(device.session.homeIssues)")
        #expect(!device.session.phase.isStopped && device.session.hasUsableContent, "\(device.session.phase)")
        home.answer = nil
        #expect(await device.session.syncNow(), "it recovers when the home is back")
    }

    enum NotSynced: Sendable { case homeFull, refused, offline, notAccepted }
    /// A home without room said no, whether it says why or not; one that fails will answer later; and an answer that can't
    /// be read, or a bare 403, is neither. None synced anything. Only a no leaves nothing to try again.
    @Test(arguments: [(507, "refused:historyQuota", .homeFull), (507, nil, .refused), (402, nil, .refused), (500, nil, .offline), (429, nil, .offline),
                      (403, nil, .notAccepted), (200, "not an answer", .notAccepted)] as [(UInt32, String?, NotSynced)])
    func aHomeThatTakesNothingDidNotSync(status: UInt32, result: String?, expected: NotSynced) async throws {
        let home = SimHome(), clock = Clock()
        let device = device(home, clock: { clock.now })
        await device.session.create()
        device.session.stopSync()
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        let last = try #require(device.session.lastSynced)
        let body = status == 200 ? Data("no".utf8) : result.map(refusalBody) ?? Data()
        home.answer = { _ in HttpAnswer(status: status, headers: [], body: body) }
        #expect(await device.session.syncNow() == false, "\(device.session.syncState) \(device.session.homeFaults)")
        let refused = expected == .homeFull || expected == .refused
        let outcome: ColophonSession.SyncOutcome = refused ? .refused(read: false) : .failed
        #expect(await device.session.sync() == outcome)
        #expect(device.session.lastSynced == last)
        let shown = DeviceLibraryFlow.syncStatus(of: device.session)
        let words: LibrarySyncStatus = switch expected {
        case .homeFull: .refused(.homeFull, lastSynced: last)
        case .refused: .refused(.other, lastSynced: last)
        case .offline: .offline(lastSynced: last)
        case .notAccepted: .notAccepted(lastSynced: last)
        }
        #expect(shown == words, "\(shown)")
        home.answer = nil
        // A 429 that names no time is waited out for five seconds, and a quarter more at most.
        if status == 429 { clock.advance(by: 7) }
        #expect(await device.session.syncNow())
        #expect(try #require(device.session.lastSynced) > last)
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .synced(at: device.session.lastSynced))
    }

    /// A home that refused is asked again, each time after twice as long and at most half an hour, also on a live stream,
    /// which says nothing when there is room again. The person reads all the while that it refused.
    @Test(arguments: [false, true]) func aRefusalIsAskedAgainSlowly(live: Bool) async throws {
        let home = SimHome()
        let device = device(home), session = device.session
        await session.create()
        try #require(await session.syncNow(), "\(session.homeIssues)")
        session.stopSync()
        await session.drainSync()
        session.refusedJitter = 1...1
        session.homesLive = live
        let refuses: @Sendable (HttpRequest) -> HttpAnswer? = { _ in HttpAnswer(status: 402, headers: [], body: Data()) }
        func after(_ seconds: Int) -> JobNext { .after(.seconds(seconds), inBackground: false) }
        let last = try #require(session.lastSynced)

        home.answer = refuses
        // The loop's own first exchange is the first refusal. Its next is a minute away, so these are alone.
        session.startSync()
        await session.drainSync()
        for wait in [120, 240, 480, 960, 1_800, 1_800] {
            #expect(await session.syncPass() == after(wait))
            #expect(DeviceLibraryFlow.syncStatus(of: session) == .refused(.other, lastSynced: last))
        }
        // No answer at all is a failure with its own wait, and doesn't start the refusals again.
        home.answer = { _ in HttpAnswer(status: 503, headers: [], body: Data()) }
        _ = await session.syncPass()
        home.answer = refuses
        #expect(await session.syncPass() == after(1_800))

        // The person made room and synced by hand: the next refusal is a first one again.
        home.answer = nil
        #expect(await session.syncNow())
        #expect(try #require(session.lastSynced) > last)
        #expect(DeviceLibraryFlow.syncStatus(of: session) == .synced(at: session.lastSynced))
        home.answer = refuses
        #expect(await session.syncPass() == after(60))
        #expect(await session.syncPass() == after(120))

        // So it is once the exchange was stopped and started.
        session.stopSync()
        session.startSync()
        await session.drainSync()
        #expect(await session.syncPass() == after(120))

        home.answer = nil
        let next = await session.syncPass()
        #expect(next == (live ? .idle : .after(session.duties.pollInterval, inBackground: false)), "\(next)")
        session.stopSync()
        await session.drainSync()
    }

    /// Reading more than one exchange takes is no refusal: the next one follows soon, however many it takes.
    @Test func whatIsLeftToReadIsReadSoon() async throws {
        let home = SimHome()
        let device = device(home), session = device.session
        await session.create()
        try #require(await session.syncNow(), "\(session.homeIssues)")
        session.stopSync()
        await session.drainSync()
        session.refusedJitter = 1...1
        home.pendingNeverEnds = true
        session.startSync()
        await session.drainSync()
        for _ in 0..<3 {
            #expect(await session.syncPass() == .after(.seconds(15), inBackground: false), "\(session.homeFaults)")
        }
        session.stopSync()
        await session.drainSync()
    }

    @Test func aRefusalWaitsAtMostHalfAnHour() {
        #expect([1, 2, 5, 6, 7, 1_000].map { ColophonSession.refusedRetry($0, jitter: 1) }
            == [60, 120, 960, 1_800, 1_800, 1_800].map { Duration.seconds($0) })
        #expect(ColophonSession.refusedRetry(6, jitter: 0.5) == .seconds(900))
    }

    /// A home that went back, or that names another history, was not synced with, and says so until it is right again.
    @Test(arguments: [(.earlier, .rollback), (.other, .fork)] as [(SimHome.WrongHead, ExchangeFaultKind)])
    func aHomeWithAnotherHistoryDidNotSync(head: SimHome.WrongHead, kind: ExchangeFaultKind) async throws {
        let home = SimHome()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        try await device.session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        try #require(await device.session.sync() == .synced, "\(device.session.homeFaults)")
        let last = try #require(device.session.lastSynced)
        home.wrongHead = head
        #expect(await device.session.sync() == .failed, "\(device.session.homeFaults)")
        #expect(device.session.homeFaults.contains { $0.fault.kind == kind }, "\(device.session.homeFaults)")
        #expect(device.session.lastSynced == last)
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .notAccepted(lastSynced: last))
        home.wrongHead = nil
        #expect(await device.session.sync() == .synced, "\(device.session.homeFaults)")
    }

    private func fault(_ kind: ExchangeFaultKind, feed: String? = nil, code: String? = nil, status: UInt32? = nil) -> HomeFault {
        HomeFault(home: "home", fault: ExchangeFault(kind: kind, home: "home", path: nil, feed: feed, code: code, what: nil, why: nil,
                                                     purpose: nil, audience: nil, endpoints: [], status: status))
    }
    /// What a sync's outcome is made of: whether it failed, whether something is still open (`leftOpen`), and what the home said.
    private struct Weighed: Equatable { var failed = false; var open: Bool?; var refused = false; var offline = false }
    /// Every kind of fault, by what is left of the sync it stands in: whether it failed, and whether something is still open.
    @Test func everyFaultIsWeighed() {
        func weighed(_ faults: [HomeFault], standing: Bool = true) -> Weighed {
            var result = SessionWorker.ExchangeResult()
            result.faults = faults
            if standing { result.standing = faults }
            return Weighed(failed: result.failed, open: result.leftOpen, refused: result.refused, offline: result.offline)
        }
        let failing = [fault(.rollback), fault(.fork), fault(.foreignAccount), fault(.mismatch), fault(.malformed), fault(.redirect),
                       fault(.noProgress, feed: "authority"), fault(.noProgress, feed: "changes"), fault(.badObject, code: "badSignature"),
                       fault(.badObject), fault(.status, status: 0), fault(.status, status: 302)]
        for each in failing {
            for standing in [true, false] { #expect(weighed([each], standing: standing).failed, "\(each)") }
        }
        for code in ["notARecord", "notALiveValue"] {
            #expect(weighed([fault(.badObject, code: code)]) == Weighed(), "one record is left out, and the rest is synced")
        }
        for (each, read) in [(fault(.more), false), (fault(.headAhead), false), (fault(.conflict), true), (fault(.race), true)] {
            #expect(weighed([each]) == Weighed(open: read), "\(each)")
            #expect(weighed([each], standing: false) == Weighed(), "a later pass did it")
        }
        #expect(weighed([fault(.race), fault(.more)]) == Weighed(open: false))
        #expect(weighed([fault(.cursorReset)]) == Weighed(), "it listed again at once")
        #expect(weighed([fault(.cursorReset), fault(.cursorReset)]).failed)
        #expect(weighed([fault(.unauthorized)]) == Weighed(), "the exchange says itself whether a call was accepted")
        for each in [fault(.refused, code: "refused:notGranted"), fault(.status, status: 413), fault(.status, status: 507)] {
            #expect(weighed([each]) == Weighed(refused: true), "\(each)")
        }
        for status in [408, 429, 500, 503] as [UInt32] { #expect(weighed([fault(.status, status: status)]) == Weighed(offline: true), "\(status)") }
    }

    /// Every issue of the exchange itself, the same way.
    @Test func everyIssueIsWeighed() {
        func weighed(_ problem: HomeProblem) -> Weighed {
            var result = SessionWorker.ExchangeResult()
            result.record(HomeIssue(home: "home", problem: problem))
            return Weighed(failed: result.failed, open: result.leftOpen, refused: result.refused, offline: result.offline)
        }
        for problem in [.insecureEndpoint("http://a"), .responseTooLarge(limit: 1), .tooManySteps(1), .callNotBound("a"),
                        .callRefused(code: "refused:revoked"), .stillWaiting] as [HomeProblem] {
            #expect(weighed(problem).failed, "\(problem)")
        }
        #expect(weighed(.authorityDeferred(warning: "an older home")) == Weighed(open: true))
        #expect(weighed(.waitingForApproval) == Weighed(open: false))
        for problem in [.offline, .tooSlow(seconds: 1), .homeUnavailable(retryAfterSeconds: nil),
                        .remoteCallRefused(code: "refused:closed", retryAfterSeconds: 5)] as [HomeProblem] {
            #expect(weighed(problem) == Weighed(offline: true), "\(problem)")
        }
        #expect(weighed(.remoteCallRefused(code: "refused:closed")) == Weighed(refused: true))
    }

    /// A home that takes nothing but answers what it has was read: that is enough to open a library, and no sync.
    @Test func aFullHomeThatCanBeReadIsReadAndDidNotSync() async throws {
        let home = SimHome()
        let device = device(home)
        await device.session.create()
        device.session.stopSync()
        try #require(await device.session.syncNow(), "first sync: \(device.session.homeIssues)")
        let last = try #require(device.session.lastSynced)
        home.answer = { $0.method == .get ? nil : HttpAnswer(status: 507, headers: [], body: refusalBody("refused:historyQuota")) }
        _ = try await device.session.perform(.saveLink(url: try #require(URL(string: "https://example.org/a")), title: "A"), observed: device.session.observedRevision)
        #expect(await device.session.sync() == .refused(read: true), "\(device.session.homeFaults)")
        #expect(await device.session.syncNow())
        #expect(device.session.lastSynced == last)
        home.answer = nil
        #expect(await device.session.sync() == .synced)
    }

    /// A device that asked to join and holds no grant for itself is waiting for approval, not revoked, when a home answers
    /// `refused:revoked` (the 0.5 result for a member no grant names). A member the account does name is shown the home's
    /// refusal as received.
    @Test func aJoiningDeviceIsWaitingForApprovalNotRevoked() async throws {
        let home = SimHome()
        let first = device(home)
        await first.session.create()
        first.session.stopSync()
        try #require(await first.session.syncNow())
        let joining = Device(medium: first.medium, homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, transport: home)],
                             createWithoutHome: false)
        await joining.session.restore()
        joining.session.stopSync()
        try #require(joining.session.phase == .waitingForApproval, "\(joining.session.phase)")
        home.answer = { request in request.url.hasSuffix("/head") ? nil : HttpAnswer(status: 403, headers: [], body: refusalBody("refused:revoked")) }
        _ = await joining.session.syncNow()
        #expect(joining.session.homeIssues.contains { $0.problem == .waitingForApproval }, "\(joining.session.homeIssues)")
        #expect(!joining.session.homeIssues.contains { $0.problem == .remoteCallRefused(code: "refused:revoked") })
        #expect(joining.session.phase == .waitingForApproval)
        // The approved owner sees the same refusal as received.
        _ = await first.session.syncNow()
        #expect(first.session.homeIssues.contains { $0.problem == .remoteCallRefused(code: "refused:revoked") }, "\(first.session.homeIssues)")
        // The other session shares the folder: a refresh its write asked for ends first.
        await first.session.flushExternalChanges()
        #expect(first.session.phase == .ready)
        // A delayed challenge carries no verdict about the joining member.
        home.answer = { _ in HttpAnswer(status: 401, headers: [Header(name: "Retry-After", value: "120")],
                                      body: refusalBody("refused:revoked")) }
        let last = joining.session.lastSynced
        for _ in 0..<2 {
            #expect(await joining.session.syncNow() == false)
            #expect(joining.session.phase == .waitingForApproval)
            #expect(joining.session.homeIssues.map(\.problem) == [.waitingForApproval])
            #expect(joining.session.syncState == .offline(reason: HomeWords.unavailable))
            #expect(joining.session.lastSynced == last)
        }
    }
}

/// A home's error body: the result, and bytes a session must never echo.
func refusalBody(_ result: String) -> Data { Data("{\"result\":\"\(result)\",\"detail\":\"SECRET-BODY-BYTES\"}".utf8) }

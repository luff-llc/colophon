import CryptoKit
import Foundation
import Testing
@testable import ColophonSession

/// A pass cancelled while a request is in flight must not leave the engine with an outstanding request: the next pass
/// starts again from the head. Before the fix the cancelled pass skipped `exchange_abort` (its gate checked
/// cancellation first), every later `exchange_next` returned `Waiting`, which the loop took as done, and the session
/// reported clean exchanges that moved nothing. The Kotlin SDK's `ExchangeCancelTest` is the same test.
@MainActor @Suite(.serialized) struct ExchangeCancelTests {
    /// Once armed, the next request waits until it is cancelled; every other one is answered 503. Every URL is recorded.
    final class HangingTransport: HomeTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var urls: [String] = []
        private var armed = false
        private(set) var hung = false
        func arm() { lock.withLock { armed = true } }
        var hanging: Bool { lock.withLock { hung } }
        var seen: [String] { lock.withLock { urls } }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            let hang = lock.withLock { () -> Bool in
                urls.append("\(request.method) \(request.url)")
                if armed { armed = false; hung = true; return true }
                return false
            }
            if hang { try await Task.sleep(for: .seconds(3600)) }
            return HttpAnswer(status: 503, headers: [Header(name: LibraryReads.header, value: accountReadsHeader(app: "", version: ""))], body: Data())
        }
    }

    @Test func aCancelledPassIsAbandonedAndTheNextOneStartsClean() async throws {
        let base = "https://hanging-home.test/v1/accounts/k"
        let home = SimHome(base: base)
        let transport = HangingTransport()
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: base + "/")!, request: make, transport: transport)], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        _ = await device.session.syncNow() // any pass the loop began has finished
        let worker = device.session.worker
        transport.arm()
        let start = transport.seen.count
        let pass = Task { try await worker.exchange() }
        for _ in 0..<250 where !transport.hanging { try await Task.sleep(for: .milliseconds(20)) }
        try #require(transport.hanging, "the pass reached the home")
        pass.cancel()
        _ = try? await pass.value
        _ = try await worker.exchange()
        let after = transport.seen.dropFirst(start + 1)
        #expect(!after.isEmpty, "the next pass sent nothing: the engine still held the cancelled request")
        #expect(after.first == "get \(base)/head", "the next pass starts again from the head: \(Array(after))")
    }

    /// An engine that answers `Waiting` again after the one recovery: the pass cannot finish. Before the fix the loop ended
    /// on the second `Waiting` with no fault, `syncNow()` returned true and an app called it a complete sync.
    @Test func aPassThatStillWaitsAfterItsRecoveryFails() async throws {
        let base = "https://waiting-home.test/v1/accounts/w"
        let home = SimHome(base: base)
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: base + "/")!, request: make, transport: home)], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        let worker = device.session.worker
        await worker.setNextStepOverride { _ in ExchangeStep(kind: .waiting, request: nil, need: nil) }
        let ok = await device.session.syncNow()
        #expect(!ok, "a pass that still waits is a failed sync")
        #expect(device.session.homeIssues.contains { $0.problem == .stillWaiting }, "named: \(device.session.homeIssues)")
        if case .error = device.session.syncState {} else { Issue.record("sync state \(device.session.syncState)") }
        await worker.setNextStepOverride(nil)
        #expect(await device.session.syncNow(), "the next real pass succeeds")
    }

    /// Nothing is sent to a home whose history the engine can't take. The pass was called a complete sync before, and the
    /// library's row said it was synced. Only an entry of a later version asks for an update.
    @Test func aSyncThatStopsAtHistoryItCannotTakeIsNoSync() async throws {
        let base = "https://newer-home.test/v1/accounts/n"
        let home = SimHome(base: base)
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: base + "/")!, request: make, transport: home)], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        try #require(await device.session.syncNow())
        let last = try #require(device.session.lastSynced)
        func serve(_ page: Data) {
            home.answer = { request in
                if request.url.hasSuffix("/head") { return HttpAnswer(status: 404, headers: [], body: Data()) }
                guard request.method == .get, request.url.contains("/authority?") else { return nil }
                return HttpAnswer(status: 200, headers: [], body: page)
            }
        }
        serve(Data(#"{"entries":[],"receipts":[],"more":true}"#.utf8))
        #expect(!(await device.session.syncNow()), "nothing was sent, so this is no sync")
        #expect(device.session.homeFaults.contains { $0.stopsAtHistory }, "\(device.session.homeFaults)")
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .notAccepted(lastSynced: last), "a home that stalls asks for no update")
        let later = try await laterEntry(device)
        serve(Data(#"{"entries":[\#(later)],"receipts":[],"more":false}"#.utf8))
        #expect(!(await device.session.syncNow()))
        #expect(device.session.homeFaults.contains { $0.cannotReadHistory }, "\(device.session.homeFaults)")
        #expect(device.session.syncState == .error(reason: HomeWords.cannotRead))
        #expect(device.session.lastSynced == last, "the last sync stays when it was")
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .updateNeeded(lastSynced: last))
        home.answer = nil
        #expect(await device.session.syncNow(), "the next pass that can read it is a sync")
        #expect(DeviceLibraryFlow.syncStatus(of: device.session) == .synced(at: device.session.lastSynced))
    }

    /// The entry after the device's own last one, as the owner's key signs it on a later version.
    private func laterEntry(_ device: Device) async throws -> String {
        let path = try #require(try device.medium.listing().map(\.path).filter { $0.hasPrefix("authority/") }.max())
        let envelope = try #require(try JSONSerialization.jsonObject(with: try device.medium.read(path)) as? [String: Any])
        let encoded = try #require(envelope["body"] as? String)
        let bytes = try #require(Data(base64Encoded: encoded))
        let last = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let seq = try #require((last["seq"] as? NSNumber)?.uint64Value)
        var next: [String: Any] = ["protocol": try #require(last["protocol"] as? String), "seq": seq + 1, "kind": "law", "operation": "later",
                                   "previous": SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
                                   "by": try await KeyCustody.keyID(of: device.owner),
                                   "issued": try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000))]
        next["account"] = last["account"]
        let body = try JSONSerialization.data(withJSONObject: next, options: [.sortedKeys, .withoutEscapingSlashes])
        let signature = try device.owner.sign(body: body)
        return #"{"body":"\#(body.base64EncodedString())","signature":"\#(signature.base64EncodedString())"}"#
    }
}

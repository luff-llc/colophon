import Foundation
import Testing
import ColophonKit
@testable import ColophonSession

/// A device's push address at its homes: registered with the token of this launch where the home can push to the app, and
/// deleted when the person turns pushes off or leaves.
@MainActor struct PushTests {
    private static let app = "works.example.reader"

    private func device(_ home: SimHome, transport: (any HomeTransport)? = nil) async throws -> Device {
        let configuration = HomeConfiguration(endpoint: try #require(URL(string: home.base + "/")), request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5_000)
        }, transport: transport ?? home)
        let device = Device(homes: [configuration], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        try #require(await device.session.syncNow())
        return device
    }
    private func push(_ byte: UInt8?, app: String = PushTests.app) -> PushRoute {
        PushRoute(app: app, token: byte.map { Data(repeating: $0, count: 32) }, development: true)
    }
    private func address(_ byte: UInt8, app: String = PushTests.app) -> String {
        "apns:development:\(app):" + SessionWorker.hex(Data(repeating: byte, count: 32))
    }
    /// The requests about push, in order.
    private func asked(_ home: SimHome) -> [String] { home.requestLog.filter { $0 == "GET " || $0.contains(" /routes") } }

    @Test func aHomeThatListsTheAppGetsTheAddress() async throws {
        let home = SimHome()
        home.pushApps = ["other.app", Self.app]
        let device = try await device(home)
        #expect(asked(home).isEmpty, "nothing before the app asks")
        #expect(await device.session.setPush(push(1)))
        #expect(asked(home) == ["GET ", "POST /routes", "GET /routes"], "the base first")
        #expect(home.routeAddresses == [address(1)])
        #expect(home.refusedCalls.isEmpty, "\(home.refusedCalls)")
        #expect(device.session.duties.routes.map(\.registered) == [true])

        #expect(await device.session.syncNow())
        _ = await device.session.worker.registerPush()
        #expect(asked(home).count == 3, "once in a launch")

        // The token is nowhere on this device's disk, nor among the library's records.
        let token = SessionWorker.hex(Data(repeating: 1, count: 32)), raw = Data(repeating: 1, count: 32)
        var kept = try device.medium.listing().map { try device.medium.read($0.path) }
        for path in try FileManager.default.subpathsOfDirectory(atPath: device.home.path) {
            if let bytes = FileManager.default.contents(atPath: device.home.appendingPathComponent(path).path) { kept.append(bytes) }
        }
        #expect(!kept.isEmpty && !kept.contains { $0.range(of: Data(token.utf8)) != nil || $0.range(of: raw) != nil })
    }

    @Test(arguments: [nil, ["other.app"]] as [[String]?])
    func aHomeThatDoesNotListTheAppIsAskedOnceAndNothingIsSigned(_ apps: [String]?) async throws {
        let home = SimHome()
        home.pushApps = apps
        let device = try await device(home)
        let calls = home.acceptedCalls
        #expect(await !device.session.setPush(push(1)))
        #expect(await device.session.syncNow())
        _ = await device.session.worker.registerPush()
        #expect(asked(home) == ["GET "])
        #expect(home.acceptedCalls == calls && home.refusedCalls.isEmpty)
        #expect(device.session.duties.routes.map(\.registered) == [false])
    }

    @Test func theTokenOfTheNextLaunchReplacesTheEarlierOne() async throws {
        let home = SimHome()
        home.pushApps = [Self.app, "works.example.notes"]
        let device = try await device(home)
        // Another app of the same publisher shares this device's key.
        #expect(await device.session.setPush(push(9, app: "works.example.notes")))
        #expect(await device.session.setPush(push(1)))
        #expect(home.routeAddresses == [address(9, app: "works.example.notes"), address(1)].sorted())
        await device.session.lock()

        let next = device.relaunch()
        await next.restore()
        next.stopSync()
        let before = asked(home).count
        #expect(await next.syncNow())
        _ = await next.worker.registerPush()
        #expect(asked(home).count == before, "nothing is kept from the launch before")
        #expect(await next.setPush(push(2)))
        #expect(home.routeAddresses == [address(9, app: "works.example.notes"), address(2)].sorted())
        await next.lock()
    }

    @Test func turningOffDeletesTheAddress() async throws {
        let home = SimHome()
        home.pushApps = [Self.app]
        let device = try await device(home)
        try #require(await device.session.setPush(push(1)))
        #expect(await device.session.setPush(push(nil)))
        #expect(home.routeAddresses.isEmpty)
        #expect(asked(home).last?.hasPrefix("DELETE /routes/") == true)
        #expect(device.session.duties.routes.map(\.registered) == [false])
        #expect(await device.session.syncNow())
        _ = await device.session.worker.registerPush()
        #expect(home.routeAddresses.isEmpty, "a sync does not bring it back")
    }

    @Test func leavingTheLibraryDeletesTheAddress() async throws {
        let home = SimHome()
        home.pushApps = [Self.app]
        let device = try await device(home)
        try #require(await device.session.setPush(push(1)))
        try await device.session.leave()
        #expect(home.routeAddresses.isEmpty)
        #expect(device.session.phase == .noLibrary)

        // A home that is offline keeps no one in.
        let away = SimHome()
        away.pushApps = [Self.app]
        let other = try await self.device(away)
        try #require(await other.session.setPush(push(1)))
        away.online = false
        try await other.session.leave()
        #expect(other.session.phase == .noLibrary && away.routeAddresses == [address(1)])
    }

    @Test func anOfflineHomeIsAskedAfterTheNextSync() async throws {
        let home = SimHome()
        home.pushApps = [Self.app]
        let device = try await device(home)
        home.online = false
        #expect(await !device.session.setPush(push(1)))
        #expect(await !device.session.syncNow())
        #expect(device.session.hasUsableContent)
        home.online = true
        #expect(await device.session.syncNow())
        _ = await device.session.worker.registerPush()
        #expect(home.routeAddresses == [address(1)])

        home.online = false
        #expect(await !device.session.setPush(push(nil)), "a home that wasn't asked may still push")
        home.online = true
        #expect(await device.session.syncNow())
        _ = await device.session.worker.registerPush()
        #expect(home.routeAddresses.isEmpty)
    }

    /// Before a sync a home may not know this device: a refusal is tried once more, and then not again in this launch.
    @Test func aRefusalIsTriedOnceMore() async throws {
        let home = SimHome()
        home.pushApps = [Self.app]
        let device = try await device(home)
        let full = HttpAnswer(status: 507, headers: [], body: Data(#"{"result":"refused:overQuota"}"#.utf8))
        home.answer = { $0.method == .post && $0.url.hasSuffix("/routes") ? full : nil }
        #expect(await !device.session.setPush(push(1)))
        for _ in 0..<3 { _ = await device.session.worker.registerPush() }
        #expect(asked(home) == ["GET ", "GET "])
        #expect(home.routeAddresses.isEmpty)
    }

    /// The library works on while a home takes its time, and turning off then leaves nothing registered.
    @Test func aSlowHomeHoldsNothingUp() async throws {
        let home = SimHome()
        home.pushApps = [Self.app]
        let slow = PausingTransport(home: home)
        let device = try await device(home, transport: slow)
        await slow.arm()
        let registering = Task { await device.session.setPush(push(1)) }
        for await _ in slow.started { break }
        try await device.session.perform(.saveLink(url: try #require(URL(string: "https://example.org/meanwhile")), title: "Meanwhile"),
                                         observed: device.session.observedRevision)
        let off = Task { await device.session.setPush(push(nil)) }
        slow.release.finish()
        #expect(await off.value)
        _ = await registering.value
        #expect(home.routeAddresses.isEmpty)
    }

    @Test func theProfileSaysWhichOfApplesServicesTheTokenIsFor() {
        func profile(_ key: String, _ value: String) -> Data {
            Data([0x30, 0x82, 0xff]) + Data("""
            <?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Entitlements</key><dict><key>\(key)</key><string>\(value)</string></dict></dict></plist>
            """.utf8) + Data([0xa0, 0x00])
        }
        #expect(PushRoute.namesDevelopment(profile("aps-environment", "development")))
        #expect(PushRoute.namesDevelopment(profile("com.apple.developer.aps-environment", "development")))
        #expect(!PushRoute.namesDevelopment(profile("aps-environment", "production")))
        #expect(!PushRoute.namesDevelopment(Data("no list".utf8)))
    }
}

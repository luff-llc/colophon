import Foundation
import Testing
@testable import ColophonSession

/// The host duties of spec §17.5 the session computes and performs, against a simulated home.
@MainActor struct HostDutiesTests {
    private func homeConfiguration(_ home: SimHome, routes: [DeliveryRoute] = [], register: (@Sendable (String, [DeliveryRoute]) async throws -> Bool)? = nil) -> HomeConfiguration {
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5_000)
        }
        return HomeConfiguration(endpoint: URL(string: home.base + "/")!, request: make, transport: home, deliveryRoutes: routes, registerRoutes: register)
    }

    @Test func anAccountWithOneDeviceIsWarnedAndOneWithASecondKeyIsNot() async throws {
        let alone = Device()
        await alone.session.create()
        #expect(alone.session.duties.soleDevice, "one control key: a stolen sole device can't be vetoed")
        let laptop = SoftwareKeys()
        let two = Device(additional: [AdditionalController(provider: laptop, label: "Laptop", roles: [.approve, .control])])
        await two.session.create()
        #expect(!two.session.duties.soleDevice)
    }

    /// Two routes on different devices are registered with each home that offers it; a home that does not, and a host
    /// with fewer than two routes, are states the UI shows.
    @Test func deliveryRoutesAreRegisteredOrTheirAbsenceIsShown() async throws {
        let routes = [DeliveryRoute(kind: .push, address: "token-a", reaches: "iPhone"), DeliveryRoute(kind: .email, address: "a@example.org", reaches: "mail")]
        let calls = RouteLog()
        let offered = SimHome()
        let device = Device(homes: [homeConfiguration(offered, routes: routes, register: { account, given in calls.add(account, given); return true })], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        #expect(calls.count == 1 && calls.routes == routes, "registered once with both routes")
        #expect(device.session.duties.routes.map(\.registered) == [true])

        let silent = SimHome()
        let other = Device(homes: [homeConfiguration(silent, routes: routes)], createWithoutHome: false)
        await other.session.create()
        other.session.stopSync()
        let state = try #require(other.session.duties.routes.first)
        #expect(!state.registered && state.detail.contains("does not offer notices"), "\(state.detail)")

        let one = Device(homes: [homeConfiguration(SimHome(), routes: [routes[0]])], createWithoutHome: false)
        await one.session.create()
        one.session.stopSync()
        #expect(one.session.duties.routes.first?.detail.contains("fewer than two") == true)
    }

    /// Polling follows recoveryDelay / 6, faster while a change waits.
    @Test func pollingFollowsTheDelayAndIsFasterWhileAChangeWaits() async throws {
        let home = SimHome()
        let device = Device(homes: [homeConfiguration(home)], createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        #expect(device.session.duties.pollInterval == .seconds(259_200 / 6), "the default 72 h delay polls every 12 h")
        try await makeChangesWait(device.session, owner: device.owner)
        #expect(device.session.duties.pollInterval == .seconds(259_200 / 6), "nothing waits yet")
        try await device.session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        device.session.stopSync()
        #expect(device.session.notices.waiting.count == 1)
        #expect(device.session.duties.pollInterval == .seconds(15), "faster while a change waits")
        await #expect(throws: SessionError.waitingChanged) { try await device.session.cancelChanges(only: ["another"]) }
        #expect(device.session.notices.waiting.count == 1, "nothing was called off")
        #expect(try await device.session.cancelChanges(only: device.session.notices.waiting.map(\.id) + ["gone"]) == StoppedChanges(gone: ["gone"]), "one that was read waits no more")
        await #expect(throws: SessionError.waitingChanged) { try await device.session.cancelChanges(only: ["gone"]) }
        #expect(try await device.session.cancelAllChanges().isPlain, "nothing waits: nothing to do")
        #expect(device.session.duties.pollInterval == .seconds(259_200 / 6), "\(device.session.duties.pollInterval)")
    }
}

final class RouteLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(String, [DeliveryRoute])] = []
    func add(_ account: String, _ routes: [DeliveryRoute]) { lock.withLock { entries.append((account, routes)) } }
    var count: Int { lock.withLock { entries.count } }
    var routes: [DeliveryRoute] { lock.withLock { entries.last?.1 ?? [] } }
}

final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset: TimeInterval = 0
    var now: Date { lock.withLock { Date().addingTimeInterval(offset) } }
    func advance(by seconds: TimeInterval) { lock.withLock { offset += seconds } }
}

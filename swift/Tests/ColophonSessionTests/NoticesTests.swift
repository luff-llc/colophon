import Foundation
import Testing
@testable import ColophonSession

@MainActor struct NoticesTests {
    private func deviceWithALaptop(home withHome: Bool = true) async throws -> (Device, SoftwareKeys, SimHome?) {
        let laptop = SoftwareKeys()
        if !withHome {
            let device = Device(additional: [AdditionalController(provider: laptop, label: "Laptop", roles: [.approve, .control, .recover])])
            await device.session.create()
            return (device, laptop, nil)
        }
        // With no home nothing witnesses time, so a change takes effect at once: the delay and the veto need a home.
        let home = SimHome()
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, request: make, transport: home)],
                            createWithoutHome: false, additional: [AdditionalController(provider: laptop, label: "Laptop", roles: [.approve, .control, .recover])])
        await device.session.create()
        device.session.stopSync()
        return (device, laptop, home)
    }

    /// The laptop alone signs a change: it waits, and the owner, who did not sign it, may call it off until it is due.
    @Test func aWaitingChangeIsShownWithItsSignerAndDueTimeAndOneCallCancelsIt() async throws {
        let (device, laptop, simHome) = try await deviceWithALaptop()
        let home = try #require(simHome)
        try await makeChangesWait(device.session, owner: device.owner)
        #expect(device.session.notices.waiting.isEmpty)
        try await changeAsLaptop(device, laptop: laptop)
        await device.session.refresh()
        #expect(await device.session.syncNow())
        let waiting = try #require(device.session.notices.waiting.first, "the change is shown")
        let laptopID = try await KeyCustody.keyID(of: laptop)
        #expect(waiting.by == laptopID)
        #expect(waiting.homes && waiting.homeEndpoints.contains { $0.hasPrefix("https://second.example") }, "\(waiting)")
        #expect(waiting.dueMs >= waiting.issuedMs + 3_600_000)
        #expect(device.session.notices.mayCancelWaiting)
        #expect(device.session.homes.count == 1, "not in before it is due")
        let card = try #require(GateModel.notices(device.session.notices, names: device.session.keyNames).first { $0.id.hasPrefix("library.notice.waiting.") })
        #expect(card.lines.contains("Made by “Laptop”."), "\(card.lines)")
        #expect(card.lines.contains { $0.hasPrefix("If this wasn’t you, tap Stop This Change before ") }, "\(card.lines)")
        #expect(card.controls.map(\.action) == [.cancelChanges])
        try await device.session.cancelChanges()
        #expect(device.session.notices.waiting.isEmpty, "a change called off no longer waits")
        #expect(await device.session.syncNow())
        #expect(device.session.notices.waiting.isEmpty)
        #expect(device.session.homes.map(\.id) == [home.id])
    }

    @Test func vetoingSomethingThatIsNotPendingIsRefusedWithATypedError() async throws {
        let device = Device()
        await device.session.create()
        let before = device.medium.snapshot().count
        await #expect(throws: ColophonError.self) { try await device.session.veto(String(repeating: "0", count: 64)) }
        #expect(device.medium.snapshot().count == before, "a refused veto stores nothing")
    }

    @Test func aChangeNoKeyOnThisDeviceSignedIsShownAfterwardsUntilTheyAcknowledge() async throws {
        let (device, laptop, _) = try await deviceWithALaptop(home: false)
        // The laptop's key is not on this device: a change it makes alone takes effect at once and is shown afterwards.
        try await changeAsLaptop(device, laptop: laptop)
        let later = Device(medium: device.medium, member: device.member, owner: device.owner)
        await later.session.restore()
        await later.session.refresh()
        let unseen = later.session.notices.unseenActivations
        #expect(!unseen.isEmpty, "an activation no key on this device signed is shown")
        for activation in unseen { await later.session.acknowledgeActivation(seq: activation.seq) }
        #expect(later.session.notices.unseenActivations.isEmpty, "acknowledged")
    }
}

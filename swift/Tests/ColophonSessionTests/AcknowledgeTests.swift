import Foundation
import Testing
@testable import ColophonSession

/// Ported from the independent check's probe (`IndependentCheckerNoticeProbe`): acknowledging what took effect must
/// not dismiss a change that is still waiting. Before the fix the waiting change vanished after the acknowledgement.
@MainActor struct AcknowledgeTests {
    @Test func acknowledgingActivationsNeverDismissesAWaitingChange() async throws {
        let laptop = SoftwareKeys()
        let home = SimHome()
        let request: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5_000)
        }
        let device = Device(homes: [.init(endpoint: URL(string: home.base + "/")!, request: request, transport: home)], createWithoutHome: false,
                            additional: [.init(provider: laptop, label: "Laptop", roles: [.approve, .control, .recover])])
        await device.session.create()
        device.session.stopSync()

        // One change by the laptop alone takes effect; with a delay set, the next one waits. This device signed neither.
        try await changeAsLaptop(device, laptop: laptop, home: "https://first.example")
        await device.session.refresh()
        try #require(!device.session.notices.unseenActivations.isEmpty)
        try await makeChangesWait(device.session, owner: device.owner)
        try await changeAsLaptop(device, laptop: laptop)
        await device.session.refresh()
        #expect(await device.session.syncNow())
        let waiting = device.session.notices.waiting
        #expect(waiting.count == 1, "the laptop's change waits")
        // Acknowledge every activation shown (and one that is not): the waiting change stays.
        for activation in device.session.notices.unseenActivations { await device.session.acknowledgeActivation(seq: activation.seq) }
        await device.session.acknowledgeActivation(seq: 1)
        #expect(device.session.notices.unseenActivations.isEmpty)
        #expect(device.session.notices.waiting == waiting, "a waiting change is not dismissed by acknowledging activations")
        await device.session.refresh()
        #expect(device.session.notices.waiting == waiting, "nor after a refresh")
    }
}

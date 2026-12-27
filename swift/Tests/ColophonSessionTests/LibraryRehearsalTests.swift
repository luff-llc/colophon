#if DEBUG
import ColophonSavedKit
import ColophonKitStorage
import Foundation
import Testing
@testable import ColophonSession

@MainActor struct LibraryRehearsalTests {
    @Test(arguments: [false, true])
    func opensCopiedLibraryFromLaunchArguments(scalars: Bool) async throws {
        let base = "https://home.example/v1/libraries/rehearsal"
        let endpoint = try #require(URL(string: base))
        let relay = RelayHome(base: base)
        defer { relay.stop() }
        let transport = relay.transport()
        let home = HomeConfiguration(endpoint: endpoint, request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: transport)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }

        // The §7.5 scalars for the fixture seed. The hosted member uses the scalars directly so
        // the seed-format run succeeds only if the imported seed reconstructs that same identity.
        let seed = Data(repeating: 17, count: 32)
        let signing = try #require(Data(base64Encoded: "LWabD726koMmIMEjDlrSO/THyKTwssHRzO3B8XtWGMI="))
        let agreement = try #require(Data(base64Encoded: "0MfWdPWB4Hhc3N59w3TrqPw1l/OZ14OvOV+73IagBb4="))
        let keys = try SoftwareKeys(signingPrivateKey: signing, agreementPrivateKey: agreement)
        let copy = Device(member: keys, homes: [home], createWithoutHome: false, history: .members)
        await copy.session.create()
        copy.session.stopSync()
        await copy.session.drainSync()
        try #require(copy.session.phase == .ready)
        let account = try #require(copy.session.libraryID)
        let member = try #require(copy.session.memberID)
        let link = try #require(URL(string: "https://example.org/"))
        try await copy.session.perform(try .saveLink(url: link, title: "Already copied"), observed: copy.session.observedRevision)
        var published = false
        for _ in 0..<6 {
            published = await copy.session.syncNow() && copy.session.homeIssues.isEmpty && copy.session.homeFaults.isEmpty
            try await relay.tick()
            if published { break }
        }
        try #require(published)

        // Give a second member its own identity before exporting the rehearsal.
        let peer = Device(medium: MemoryMedium(files: copy.medium.snapshot().filter { $0.key.hasPrefix("authority/") }),
                          homes: [HomeConfiguration(endpoint: endpoint, transport: transport)], createWithoutHome: false)
        await peer.session.restore()
        peer.session.stopSync()
        try await approveByCode(joining: peer.session, approving: copy.session)
        try #require(await copy.session.syncNow())
        try await relay.tick()
        _ = await peer.session.syncNow()
        await peer.session.refresh()
        try #require(peer.session.phase == .ready && peer.session.memberID != member)

        let report = try #require(try DeviceAuthorityCopy.verify(copy.medium.snapshot(), now: Date()))
        let head = try #require(report.branch.last)
        let reader = ColophonJoin(configuration: copy.configuration, account: account, home: endpoint, seq: report.seq, head: head)
        guard case .admitted(let history) = try await reader.fetchDeviceHistory() else {
            Issue.record("The copied library's member was not admitted")
            return
        }
        let request = try accountRequestInfo(raw: history.request)
        let device = root.appendingPathComponent(account).appendingPathComponent("device")
        try FileManager.default.createDirectory(at: device, withIntermediateDirectories: true)
        let keyFile = device.appendingPathComponent("key.json")
        var key: [String: String] = ["seal": Data(repeating: 41, count: 32).base64EncodedString()]
        if scalars {
            key["format"] = "colophon-cli/key/2"
            key["signing"] = signing.base64EncodedString()
            key["agreement"] = agreement.base64EncodedString()
        } else {
            key["format"] = "colophon-cli/key/1"
            key["seed"] = seed.base64EncodedString()
        }
        let keyBytes = try JSONSerialization.data(withJSONObject: key)
        try keyBytes.write(to: keyFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyFile.path)
        let memberFile = device.appendingPathComponent("member.json")
        let memberBytes = try JSONSerialization.data(withJSONObject: [
            "format": "colophon-cli/member/1", "name": "device", "account": account, "home": base,
            "seq": report.seq, "head": head, "label": request.label, "member": member,
            "terms": JSONSerialization.jsonObject(with: Data(request.termsJson.utf8)), "namespaces": ["reading.saved"],
            "request": history.request.base64EncodedString(), "joined": true, "pinned": true,
            "createdMs": Int64(Date().timeIntervalSince1970 * 1000),
        ])
        try memberBytes.write(to: memberFile)

        let items = MemoryKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "test.rehearsal", backend: .software, items: items)
        let deviceRecords = root.appendingPathComponent("device-records")
        let deviceState = root.appendingPathComponent("device-state")
        let scratch = root.appendingPathComponent("scratch")
        let app = DeviceApp(deviceLabel: "Test app", namespaces: ["notes"], deviceNamespaces: ["notes"], libraryNamespaces: ["notes"],
                            records: .folder(deviceRecords), privateContainer: deviceState, keychain: keychain, homeTransport: transport)
        let flow: any LibraryFlow = DeviceLibraryFlow(app: app, settings: LibraryFlowSettings(
            appName: "Test app", defaultHomeBase: endpoint, defaultHomeLabel: "Home", relyingParty: "example.org"))
        let address = scalars ? base : "\(account) \(base)"
        let launch = try #require(try LibraryRehearsalArguments(arguments: [
            "App", "--rehearse-library", address, "--rehearse-key", keyFile.path,
        ]))
        let wrongAccount = String(repeating: "0", count: 64)
        await #expect(throws: SessionError.destinationChanged) {
            try await flow.openRehearsal(address: "\(wrongAccount) \(base)", keyFile: launch.keyFile, scratch: scratch)
        }
        await #expect(throws: SessionError.invalidCommand) {
            try await flow.openRehearsal(address: "\(account) https://h\u{f6}me.example", keyFile: launch.keyFile, scratch: scratch)
        }
        await flow.start()
        #expect(flow.session == nil)
        #expect(!FileManager.default.fileExists(atPath: scratch.path))

        try await flow.openRehearsal(address: launch.address, keyFile: launch.keyFile, scratch: scratch)
        #expect(flow.state == .open(.returning))
        let session = try #require(flow.session)
        defer { session.stopSync() }
        #expect(session.scheduler === app.scheduler)
        #expect(session.memberID == member)
        #expect(session.libraryID == account)
        let saved = SavedStore(session: session)
        #expect(try await saved.load(ItemsQuery(limit: 10)).get().total == 1)
        let receipt = try await session.perform(try .saveLink(url: link.appendingPathComponent("new"), title: "Rehearsal"),
                                                observed: session.observedRevision)
        guard case .saved = receipt else {
            Issue.record("The rehearsal member's write was not durable")
            return
        }
        #expect(try await saved.load(ItemsQuery(limit: 10)).get().total == 2)
        // Only the app returns to the foreground. No socket, explicit reader sync or polling delay.
        await session.drainSync()
        await app.scheduler.setMode(.backgroundIdle)
        try await peer.session.perform(try .saveLink(id: "peer", url: link.appendingPathComponent("peer"), title: "Peer"),
                                       observed: peer.session.observedRevision)
        try #require(await peer.session.syncNow())
        try await relay.tick()
        #expect(try await saved.load(ItemsQuery(limit: 10)).get().total == 2)
        await app.scheduler.setMode(.foreground)
        await session.drainSync()
        let refreshed = try await saved.load(ItemsQuery(limit: 10)).get()
        #expect(refreshed.total == 3 && refreshed.rows.contains { $0.id == "peer" })
        #expect(!flow.canChangeKeys)
        #expect(flow.unsentItemsIfLeft == nil)
        await flow.leave()
        #expect(flow.state == .open(.returning))
        #expect(items.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: deviceRecords.path))
        #expect(!FileManager.default.fileExists(atPath: deviceState.path))
        #expect(try Data(contentsOf: keyFile) == keyBytes)
        #expect(try Data(contentsOf: memberFile) == memberBytes)
        let runs = try FileManager.default.contentsOfDirectory(atPath: scratch.path)
        let run = scratch.appendingPathComponent(try #require(runs.first))
        #expect(runs.count == 1)
        #expect(FileManager.default.fileExists(atPath: run.appendingPathComponent("session.json").path))
        #expect(!FileManager.default.fileExists(atPath: run.appendingPathComponent("Library/requests").path))
    }
}
#endif

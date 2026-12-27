import Foundation
import Testing
import ColophonKit
@testable import ColophonSession

/// The shared catalog: the copy in `LibraryCatalog` matches `kinds/`, and a device holding the library's own key declares
/// what is missing and gets write access to it, once.
@MainActor struct LibraryCatalogTests {
    private static let kindsFolder = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("kinds")

    private static func canonical(_ json: Data) throws -> Data {
        let value = try JSONSerialization.jsonObject(with: json)
        return try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    }

    @Test func theCopyMatchesTheKindsFolder() throws {
        let files = try FileManager.default.contentsOfDirectory(atPath: Self.kindsFolder.path)
            .filter { $0.hasSuffix(".kinds.json") }.sorted()
        let names = files.map { String($0.dropLast(".kinds.json".count)) }
        let copied = LibraryCatalog.namespaces.map(\.namespace)
        #expect(copied == names)
        for entry in LibraryCatalog.namespaces {
            let file = try Data(contentsOf: Self.kindsFolder.appendingPathComponent("\(entry.namespace).kinds.json"))
            let fromFile = try Self.canonical(file)
            let fromCopy = try Self.canonical(Data(entry.kindsJSON.utf8))
            #expect(fromFile == fromCopy, "\(entry.namespace) differs from kinds/")
        }
    }

    @Test func anApprovalDropsOnlyAnUndeclaredDeviceRecordsNamespace() throws {
        let asked = #"{"records":[{"access":"write","namespace":"library.devices"},{"access":"write","namespace":"reading.saved"}]}"#
        let narrowed = try SessionWorker.droppingUndeclaredDeviceRecords(asked, declared: ["reading.saved"])
        let object = try #require(try JSONSerialization.jsonObject(with: Data(narrowed.utf8)) as? [String: Any])
        let records = try #require(object["records"] as? [[String: Any]])
        let names = records.compactMap { $0["namespace"] as? String }
        #expect(names == ["reading.saved"])
        let declared = try SessionWorker.droppingUndeclaredDeviceRecords(asked, declared: ["reading.saved", "library.devices"])
        #expect(declared == asked)
        let only = #"{"records":[{"access":"write","namespace":"library.devices"}]}"#
        #expect(throws: SessionError.notReady) { try SessionWorker.droppingUndeclaredDeviceRecords(only, declared: []) }
        let service = #"{"records":[{"access":"write","namespace":"library.devices"}],"services":[{"audience":"https://service.test","purposes":["x"]}]}"#
        #expect(throws: SessionError.notReady) { try SessionWorker.droppingUndeclaredDeviceRecords(service, declared: []) }
    }

    @Test func theOwnersDeviceDeclaresTheCatalogAndCanWriteItOnce() async throws {
        let device = Device(namespaces: ["reading.saved"])
        await device.session.create()
        try #require(device.session.phase == .ready)
        let member = try #require(device.session.memberID)

        try await device.session.ensureCatalog()
        let grant = try #require(device.session.members.first { $0.id == member }?.grant)
        #expect(grant.namespaces.contains("connections"))
        #expect(grant.namespaces.contains("library"))
        #expect(Set(LibraryCatalog.defaultNamespaces.map(\.namespace)).isSubset(of: grant.writable))
        let entries = device.medium.snapshot().count

        // Opening again writes nothing.
        try await device.session.ensureCatalog()
        #expect(device.medium.snapshot().count == entries)
        // A refresh may still be running here (phase .refreshing), so check for an error, not the phase.
        #expect(device.session.lastError == nil, "\(device.session.lastError ?? "")")

        // A new collection appears after the owner has restricted this device.
        // Keep every current write but exclude future collections. Terms and effective access still look identical.
        let scope = Dictionary(uniqueKeysWithValues: grant.writable.map { ($0, "write") })
        let args = try JSONSerialization.data(withJSONObject: ["member": member, "scope": scope])
        try await device.session.performAct("member.limit", arguments: args) { _ in true }
        let restricted = try #require(device.session.members.first { $0.id == member }?.grant)
        #expect(restricted.limited)
        #expect(restricted.writable == grant.writable)
        let before = device.medium.snapshot().count
        try await device.session.ensureCatalog()
        try await device.session.ensureCatalog([LibraryCatalog.displayNames])
        #expect(device.medium.snapshot().count == before)
        #expect(device.session.members.first { $0.id == member }?.grant == restricted)
    }

    /// Setting up the catalog gives another device its own decisions' collection only where that device asked for it, and
    /// never lifts a device let in to read.
    @Test func anotherDeviceGetsOnlyTheDeviceRecordsItAskedFor() async throws {
        let devices = ColophonSession.deviceNamespace
        let owner = Device(namespaces: ["reading.saved"])
        await owner.session.create()
        try #require(owner.session.phase == .ready)
        func letIn(asking namespaces: [String], _ access: [AccessKind]) async throws -> String {
            let device = Device(medium: owner.medium, namespaces: namespaces)
            await device.session.restore()
            try await approveByScan(joining: device.session, approving: owner.session,
                                    grant: RecordGrantOptions(namespaces: ["reading.saved"], access: access, expires: nil, writeBudget: nil))
            return try #require(device.session.memberID)
        }
        let reader = try await letIn(asking: ["reading.saved", devices], [.read])
        let neverAsked = try await letIn(asking: ["reading.saved"], [.read, .write])
        let asked = try await letIn(asking: ["reading.saved", devices], [.read, .write])

        try await owner.session.ensureCatalog()
        await owner.session.refresh()
        func grant(_ id: String) throws -> AccountGrant { try #require(owner.session.members.first { $0.id == id }?.grant) }
        #expect(try grant(reader).namespaces == ["reading.saved"] && grant(reader).writable.isEmpty, "let in to read, stays so")
        #expect(try grant(neverAsked).namespaces == ["reading.saved"], "it never asked for device records")
        #expect(try grant(asked).writable.contains(devices), "it asked, and may write")

        let entries = owner.medium.snapshot().count
        try await owner.session.ensureCatalog()
        #expect(owner.medium.snapshot().count == entries, "opening again writes nothing")
    }

    /// A device whose access ended can't be given more. It is left alone, and setting up the catalog goes on for the others.
    @Test func aDeviceWhoseAccessEndedDoesNotStopTheCatalog() async throws {
        let devices = ColophonSession.deviceNamespace
        let clock = Clock()
        let owner = Device(namespaces: ["reading.saved"], clock: { clock.now })
        await owner.session.create()
        try #require(owner.session.phase == .ready)
        func letIn(until expires: Date?) async throws -> String {
            let device = Device(medium: owner.medium, namespaces: ["reading.saved", devices], clock: { clock.now })
            await device.session.restore()
            try await approveByScan(joining: device.session, approving: owner.session,
                                    grant: RecordGrantOptions(namespaces: ["reading.saved"], access: [.read, .write],
                                                              expires: expires.map { ISO8601DateFormatter().string(from: $0) }, writeBudget: nil))
            return try #require(device.session.memberID)
        }
        let ended = try await letIn(until: clock.now.addingTimeInterval(3600))
        clock.advance(by: 7200)
        let current = try await letIn(until: nil)

        try await owner.session.ensureCatalog()
        await owner.session.refresh()
        func grant(_ id: String) throws -> AccountGrant { try #require(owner.session.members.first { $0.id == id }?.grant) }
        #expect(try grant(current).writable.contains(devices), "the other device still gets its own records")
        #expect(try grant(ended).namespaces == ["reading.saved"], "its access ended, so nothing is added")
    }

    /// A change the kind's rules don't take says nothing about the library: the next one is made as before.
    @Test func aChangeThatBreaksARuleLeavesTheSessionOpen() async throws {
        let device = Device(namespaces: ["reading.saved", "connections"], libraryNamespaces: ["reading.saved", "connections"])
        let session = device.session
        await session.create()
        try #require(session.phase == .ready)
        let kinds = ##"[{"name":"task","version":2,"merge":"fields","maxBytes":120,"required":["status"],"fields":{"status":{"type":"string"}},"rules":{"transitions":{"status":{"":["open"],"open":["done"]}}}}]"##
        try await session.ensureCatalog([CatalogNamespace(namespace: "connections", kindsJSON: kinds)])
        func put(_ status: String) async throws {
            try await session.perform(DomainCommand(namespace: "connections", kind: "task", payload: ["id": "x", "status": status]),
                                      observed: session.observedRevision)
        }
        try await put("open")
        do {
            try await put("lost")
            Issue.record("the rule let it through")
        } catch ColophonError.refused(_, let reason, _) {
            #expect(reason == "rule")
        }
        #expect(session.hasUsableContent)
        try await put("done")
    }

    @Test func theDefaultCatalogLeavesOutThePartsOnlySomeAppsKeep() async throws {
        let defaults = Set(LibraryCatalog.defaultNamespaces.map(\.namespace))
        #expect(defaults.isDisjoint(with: LibraryCatalog.appParts))
        let parts = LibraryCatalog.parts(["body.workouts", "body.plans", "unknown"]).map(\.namespace)
        #expect(parts == ["body.plans", "body.workouts"])

        let device = Device(namespaces: ["reading.saved"])
        await device.session.create()
        try #require(device.session.phase == .ready)
        try await device.session.ensureCatalog()
        let declared = try await device.session.declaredNamespaces()
        #expect(declared.isDisjoint(with: LibraryCatalog.appParts))
        #expect(!device.session.hasOpened("body.workouts"))
        #expect(device.session.hasOpened("reading.saved"))
    }

    @Test func aPasskeyOwnerIsNeverAsked() async throws {
        let passkey = TestPasskey()
        let device = Device(namespaces: ["reading.saved"], ownerKey: passkey)
        await device.session.create()
        try #require(device.session.phase == .ready)
        let entries = device.medium.snapshot().count
        let asked = passkey.assertCount
        try await device.session.ensureCatalog()
        #expect(device.medium.snapshot().count == entries)
        #expect(passkey.assertCount == asked)
    }
}

/// Which app opens a kind of data (`library.default`) as an app reads it.
@MainActor struct LibraryDefaultsTests {
    @Test func theDefaultAppIsReadFromTheLibrary() async throws {
        let device = Device(namespaces: ["listening.podcasts", "library"], libraryNamespaces: ["listening.podcasts", "library"])
        await device.session.create()
        try #require(device.session.phase == .ready)
        try await device.session.ensureCatalog()
        #expect(try await device.session.defaultApp(for: "listening.podcasts") == nil)
        #expect(try await device.session.isDefault(appID: "org.luff.taupe", for: "listening.podcasts"))

        let other = LibraryApp(id: "org.example.podcasts", name: "Podcasts", publisher: "Example",
                               link: "examplepodcasts://record/{namespace}/{kind}/{id}?anchor={anchor}")
        // The choice can arrive before the corresponding app description.
        try await device.session.perform(try .libraryDefault(for: "listening.podcasts", app: other.id), observed: device.session.observedRevision)
        await #expect(throws: SessionError.notReady) {
            try await device.session.defaultApp(for: "listening.podcasts")
        }
        #expect(try await device.session.isDefault(appID: "org.luff.taupe", for: "listening.podcasts") == false)
        try await device.session.perform(try .libraryApp(other), observed: device.session.observedRevision)
        #expect(try await device.session.defaultApp(for: "listening.podcasts") == other)
        #expect(try await device.session.isDefault(appID: "org.luff.taupe", for: "listening.podcasts") == false)
        #expect(try await device.session.isDefault(appID: other.id, for: "listening.podcasts"))
    }
}

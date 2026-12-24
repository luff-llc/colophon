import Foundation
import Testing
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
        let emptied = try SessionWorker.droppingUndeclaredDeviceRecords(only, declared: [])
        #expect(emptied == "{}")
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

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

    /// The journal is declared by the app that keeps one, never by the normal setup of another app.
    @Test func theJournalIsAskedForByName() throws {
        let defaults = LibraryCatalog.defaultNamespaces.map(\.namespace)
        #expect(!defaults.contains("journal"))
        #expect(LibraryCatalog.namespaces.contains(LibraryCatalog.journal))
        #expect(LibraryCatalog.journal.kindsJSON == LibraryCatalog.journalKinds)
        let value = try JSONSerialization.jsonObject(with: Data(LibraryCatalog.journalKinds.utf8))
        let kinds = try #require(value as? [[String: Any]])
        let names = kinds.compactMap { $0["name"] as? String }
        #expect(names == ["entry", "journal", "media", "mention", "passed", "template", "text"])

        #expect(LibraryCatalog.toSetUp(for: ["reading.saved", "library"]) == LibraryCatalog.defaultNamespaces)
        let kept = LibraryCatalog.toSetUp(for: ["journal"]).map(\.namespace)
        #expect(Set(kept) == Set(defaults + ["journal"]))
        #expect(kept.count == defaults.count + 1)
    }

    /// An app that keeps a journal declares it on a device that holds a key, writes it, and reads it back.
    @Test func aDeviceWithAKeyDeclaresTheJournal() async throws {
        let device = Device(namespaces: ["reading.saved", "journal"])
        await device.session.create()
        try #require(device.session.phase == .ready)
        let before = try await device.session.declaredNamespaces()
        #expect(!before.contains("journal"))
        try await device.session.ensureCatalog([LibraryCatalog.journal])
        let after = try await device.session.declaredNamespaces()
        #expect(after.contains("journal"))
        struct Entry: Encodable, Sendable { let id: String, at: String, day: String, feelings: [String] }
        let entry = Entry(id: "e1", at: "2026-12-24T09:00:00Z", day: "2026-12-24", feelings: ["calm"])
        let command = try DomainCommand(namespace: "journal", kind: "entry", payload: entry)
        try await device.session.perform(command, observed: device.session.observedRevision)
        let arguments = Data(#"{"kind":"entry","limit":10}"#.utf8)
        let listed = try await device.session.query(namespace: "journal", name: "list", arguments: arguments)
        let answer = try #require(try JSONSerialization.jsonObject(with: listed) as? [String: Any])
        let items = try #require(answer["items"] as? [[String: Any]])
        #expect(items.compactMap { $0["id"] as? String } == ["e1"])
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

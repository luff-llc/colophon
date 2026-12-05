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

    @Test func theOwnersDeviceDeclaresTheCatalogAndCanWriteItOnce() async throws {
        let device = Device(namespaces: ["reading.saved"])
        await device.session.create()
        try #require(device.session.phase == .ready)
        let member = try #require(device.session.memberID)

        try await device.session.ensureCatalog()
        let grant = try #require(device.session.members.first { $0.id == member }?.grant)
        #expect(grant.namespaces.contains("connections"))
        #expect(grant.namespaces.contains("library"))
        #expect(grant.access.contains(.write))
        let entries = device.medium.snapshot().count

        // Opening again writes nothing.
        try await device.session.ensureCatalog()
        #expect(device.medium.snapshot().count == entries)
        #expect(device.session.phase == .ready, "\(device.session.phase)")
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

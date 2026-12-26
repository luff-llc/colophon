import Foundation
import Testing
import ColophonKeys
import ColophonKitStorage
import ColophonSavedKit
@testable import ColophonSession

@MainActor struct OpeningListingTests {
    /// Opening uses the listing the launch just made instead of walking the folder again. A record written after that
    /// listing still arrives: the folder is looked at once more behind the first rows.
    @Test func aRecordWrittenAfterTheLaunchListingStillArrives() async throws {
        let device = Device()
        await device.session.create()
        _ = try await device.session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/1")), title: "Before"),
                                             observed: device.session.observedRevision)
        let listing = try device.medium.listing()
        await device.session.refresh()
        _ = try await device.session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/2")), title: "After"),
                                             observed: device.session.observedRevision)
        await device.session.lock()

        let opened = device.relaunch()
        opened.openingListing = listing
        await opened.restore()
        #expect(opened.hasItems)
        #expect(opened.openingListing == nil)
        let clock = ContinuousClock(), deadline = clock.now + .seconds(10)
        // A read the recheck lands in answers `staleRevision`: read again.
        var view = Data()
        while view.range(of: Data("After".utf8)) == nil, clock.now < deadline {
            view = (try? await opened.view(namespace: "reading.saved")) ?? view
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(view.range(of: Data("Before".utf8)) != nil)
        #expect(view.range(of: Data("After".utf8)) != nil)
        await opened.lock()
    }
}

/// The apps on a device share one records folder, so another one can write to it, and pack it, between the launch's
/// listing and the open that reads from that listing.
@MainActor struct OpeningListingFolderTests {
    @Test(.enabled(if: FileCoordinationProbe.available, FileCoordinationProbe.reason))
    func recordsAnotherAppPackedAfterTheListingAreStillFound() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = root.appendingPathComponent("library"), privateDir = root.appendingPathComponent("private")
        let member = SoftwareKeys(), owner = SoftwareKeys(), secrets = MemoryDeviceSecrets()
        func session() -> ColophonSession {
            ColophonSession(configuration: .init(memberLabel: "Phone", namespaces: ["reading.saved"], location: .folder(library),
                privateContainer: privateDir, keys: member, ownerController: owner, createWithoutHome: true, deviceSecrets: secrets))
        }
        func save(_ name: String, in session: ColophonSession) async throws {
            _ = try await session.perform(try .saveLink(id: name, url: try #require(URL(string: "https://example.org/\(name)")), title: name),
                                          observed: session.observedRevision)
        }
        let first = session()
        await first.create()
        for name in ["a", "b", "c"] { try await save(name, in: first) }
        await first.saveForNextOpen()

        let listing = try FolderMedium(folder: library).listing()
        let loose = listing.filter { $0.path.hasPrefix("ops/") }.map(\.path)
        #expect(loose.count >= 3)
        // The other app: it writes, then packs the folder, so every record listed as its own file is in a pack now.
        try await save("d", in: first)
        let other = FolderMedium(folder: library)
        #expect(try other.pack(minimumLoose: 1) >= 4)
        for path in loose { #expect(!FileManager.default.fileExists(atPath: library.appendingPathComponent(path).path)) }

        let opened = session()
        opened.openingListing = listing
        await opened.restore()
        #expect(opened.phase == .ready, "\(opened.phase) \(opened.lastError ?? "")")
        let clock = ContinuousClock(), deadline = clock.now + .seconds(10)
        var total: Int?
        while total != 4, clock.now < deadline {
            total = try? await SavedStore(session: opened).load(ItemsQuery(limit: 10)).get().total
            if total != 4 { try await Task.sleep(for: .milliseconds(20)) }
        }
        #expect(total == 4, "the three listed as files and the one written since, all read from the pack")
        // The look at the folder behind the open may still run, and a read it refused leaves its message until it ends.
        await opened.flushExternalChanges()
        #expect(opened.phase == .ready && opened.lastError == nil, "\(opened.phase) \(opened.lastError ?? "")")
        await opened.lock()
        await first.lock()
    }
}

struct PackWaitTests {
    private actor Count {
        var reads = 0
        let grows: Bool
        init(grows: Bool) { self.grows = grows }
        func written() -> Int { reads += 1; return grows ? reads : 1_000 }
    }
    /// Passes that write nothing don't put the packing off, and a library that never goes quiet is packed anyway.
    @Test func aPassThatWroteNothingDoesNotPutThePackingOff() async {
        let quiet = Count(grows: false)
        #expect(await ColophonSession.settled(every: .milliseconds(1), atMost: 4, written: { await quiet.written() }))
        #expect(await quiet.reads == 2, "one wait")
        let busy = Count(grows: true)
        #expect(await ColophonSession.settled(every: .milliseconds(1), atMost: 4, written: { await busy.written() }))
        #expect(await busy.reads == 5, "four waits, then it packs")
        let cancelled = Task { await ColophonSession.settled(every: .seconds(60), atMost: 4, written: { 1 }) }
        cancelled.cancel()
        #expect(await cancelled.value == false)
    }
}

/// The session's packing job over its folder.
@MainActor struct PackJobTests {
    /// Apps that can't read a pack may share the folder, so the job packs no loose record, however many there are.
    @Test func theJobMakesNoPack() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root.appendingPathComponent("library"), coordinated: false)
        let session = ColophonSession(configuration: .init(memberLabel: "Phone", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("private"), keys: SoftwareKeys(), ownerController: SoftwareKeys(), createWithoutHome: true,
            deviceSecrets: MemoryDeviceSecrets()))
        await session.create()
        try #require(session.phase == .ready)
        try medium.write((1 ... 300).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) })
        let loose = try medium.packablePaths()
        #expect(loose.count >= 300)
        await session.worker.packRecords()
        #expect(try medium.packablePaths() == loose)
        #expect(!FileManager.default.fileExists(atPath: medium.folder.appendingPathComponent("packs").path))
        await session.lock()
    }

    /// Packs that were not merged before the library closed are merged by the next job, with next to nothing loose.
    @Test func aMergeCutShortGoesOnWithoutNewRecords() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root.appendingPathComponent("library"), coordinated: false)
        let session = ColophonSession(configuration: .init(memberLabel: "Phone", namespaces: ["reading.saved"], location: .medium(medium),
            privateContainer: root.appendingPathComponent("private"), keys: SoftwareKeys(), ownerController: SoftwareKeys(), createWithoutHome: true,
            deviceSecrets: MemoryDeviceSecrets()))
        await session.create()
        func packs() throws -> Int { try FileManager.default.contentsOfDirectory(atPath: medium.folder.appendingPathComponent("packs").path).count }
        func save(_ name: String) async throws {
            _ = try await session.perform(try .saveLink(id: name, url: try #require(URL(string: "https://example.org/\(name)")), title: name),
                                          observed: session.observedRevision)
        }
        for n in 1 ... 12 {
            try await save("item\(n)")
            #expect(try medium.pack(minimumLoose: 1, maximumPacks: 100) > 0)
        }
        try await save("last")
        let paths = try medium.listing().map(\.path)
        #expect(try packs() == 12)
        await session.worker.packRecords()
        #expect(try packs() == 1)
        #expect(try medium.listing().map(\.path) == paths && !medium.packablePaths().isEmpty, "the few loose ones wait for more")
        await session.refresh()
        #expect(session.phase == .ready && session.lastError == nil)
        #expect(try await SavedStore(session: session).load(ItemsQuery(limit: 100)).get().total == 13)
        await session.lock()
    }
}

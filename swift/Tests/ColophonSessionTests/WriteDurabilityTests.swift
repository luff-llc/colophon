import Foundation
import Testing
import ColophonKeys
import ColophonSavedKit
@testable import ColophonSession

/// Fires once: a folder batch fails after its commit point the first time, and its completion on the next open succeeds.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    func take() -> Bool { lock.withLock { if fired { return false }; fired = true; return true } }
}

/// What a write reports matches what is durable: a write the store completes later is saved, and a receipt names the
/// operation the write made.
@MainActor struct WriteDurabilityTests {
    private struct Injected: Error {}
    private func link(_ id: String) throws -> DomainCommand {
        try .saveLink(id: id, url: URL(string: "https://example.org/\(id)")!, title: id.uppercased())
    }
    private func ids(_ session: ColophonSession) async throws -> [String] {
        try await SavedStore(session: session).load(ItemsQuery(limit: 100)).get().rows.map { $0.id }.sorted()
    }
    private func folderSession(_ medium: FolderMedium, private privateDir: URL, member: SoftwareKeys, owner: SoftwareKeys,
                               secrets: MemoryDeviceSecrets, namespaces: [String] = ["reading.saved"]) -> ColophonSession {
        ColophonSession(configuration: .init(memberLabel: "Mac", namespaces: namespaces, location: .medium(medium), privateContainer: privateDir,
            keys: member, ownerController: owner, createWithoutHome: true, deviceSecrets: secrets))
    }

    /// A folder batch that fails after it is recorded completes on the next open. A single write and a batch over it are
    /// saved, not failed, so nothing is retried into a duplicate, and a new session reads each item once.
    @Test func aWriteThatFailsAfterTheCommitPointIsSavedOnce() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = root.appendingPathComponent("library"), privateDir = root.appendingPathComponent("private")
        let member = SoftwareKeys(), owner = SoftwareKeys(), secrets = MemoryDeviceSecrets()
        let medium = FolderMedium(folder: library, coordinated: false)
        let session = folderSession(medium, private: privateDir, member: member, owner: owner, secrets: secrets)
        await session.create()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")

        let single = Once()
        medium.batchHook = { step in if step == .applied(0), single.take() { throw Injected() } }
        let receipt = try await session.perform(try link("a"), observed: session.observedRevision)
        guard case .saved(let operation) = receipt, !operation.isEmpty else { Issue.record("not saved: \(receipt)"); return }
        #expect(session.phase == .ready, "\(session.phase)")

        let batch = Once()
        medium.batchHook = { step in if step == .applied(0), batch.take() { throw Injected() } }
        let receipts = try await session.perform([try link("b"), try link("c")], observed: session.observedRevision)
        #expect(receipts.count == 2)
        medium.batchHook = nil

        let reopened = folderSession(FolderMedium(folder: library, coordinated: false), private: privateDir, member: member, owner: owner, secrets: secrets)
        await reopened.restore()
        #expect(reopened.phase == .ready, "\(reopened.phase) \(reopened.lastError ?? "")")
        #expect(try await ids(reopened) == ["a", "b", "c"])
    }

    private let listening = "listening.podcasts"
    /// Follows a show and makes an episode's live head with a passive position sample.
    private func play(_ session: ColophonSession) async throws -> Store {
        await session.create()
        try #require(session.phase == .ready)
        try await session.perform(try DomainCommand(namespace: listening, kind: "follow",
            payloadJSON: Data(#"{"id":"show","url":"https://example.org/f","title":"T"}"#.utf8)), observed: session.observedRevision)
        let worker = session.worker, listening = listening
        let engine = try await worker.requireEngine(), custody = try await worker.requireCustody()
        let live = try await engine.run { engine in
            try withEntropy(32) { try engine.beginLiveWrite(namespace: listening, kind: "position",
                payloadJson: #"{"id":"e1","show":"show","seconds":10.0}"#, entropy: $0) }
        }
        let signature = try #require(try await custody.sign([try live.step()]).first)
        let sample = try await engine.run { try $0.finishLiveWrite(live: live, signature: signature) }
        try await worker.persistStores(sample.stores)
        await session.refresh()
        return try #require(sample.stores.last)
    }
    private func seek() throws -> DomainCommand {
        try DomainCommand(namespace: listening, kind: "position", payloadJSON: Data(#"{"id":"e1","show":"show","seconds":50.0,"seek":true}"#.utf8))
    }

    enum Way: CaseIterable { case single, batch, inbox, outbox }
    /// Another program's file is at the path of the head a recorded write retains, and a file beside it is still in
    /// iCloud, so the folder can't be listed. The operation is stored: it is saved, a queued change is not written again,
    /// and the engine that holds the head the folder doesn't is reopened.
    @Test(arguments: Way.allCases) func aWriteBesideAnotherProgramsFileIsSavedOnce(_ way: Way) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = root.appendingPathComponent("library"), medium = FolderMedium(folder: library, coordinated: false)
        let session = folderSession(medium, private: root.appendingPathComponent("private"), member: SoftwareKeys(), owner: SoftwareKeys(),
                                    secrets: MemoryDeviceSecrets(), namespaces: [listening])
        _ = try await play(session)
        let once = Once(), before = Set(try medium.listing(prefix: "ops/").map(\.path)), engine = try await session.worker.requireEngine()
        medium.batchHook = { step in
            guard step == .recorded, once.take() else { return }
            // The first entry of the recorded batch: the retained head.
            let journal = library.appendingPathComponent(".colophon.nosync")
            let name = try #require(FileManager.default.contentsOfDirectory(atPath: journal.path).first { $0.hasSuffix(".batch") })
            let record = Data(try Data(contentsOf: journal.appendingPathComponent("\(name)/record")).dropFirst(64))
            let entries = try #require((PropertyListSerialization.propertyList(from: record, format: nil) as? [String: Any])?["entries"] as? [[String: Any]])
            #expect(entries.count > 1)
            let path = library.appendingPathComponent(try #require(entries.first?["path"] as? String))
            try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("theirs".utf8).write(to: path)
            try Data().write(to: path.deletingLastPathComponent().appendingPathComponent(".other.json.icloud"))
        }
        func arrived() throws {
            for name in FileManager.default.subpaths(atPath: library.path) ?? [] where name.hasSuffix(".icloud") {
                try FileManager.default.removeItem(at: library.appendingPathComponent(name))
            }
        }
        switch way {
        case .single: _ = try await session.perform(seek(), observed: session.observedRevision)
        case .batch:
            // The command after it is not written: the engine to sign it with is gone.
            do { _ = try await session.perform([seek(), seek()], observed: session.observedRevision); Issue.record("not interrupted") }
            catch let stop as BatchInterruption { #expect(stop.receipts.count == 1 && stop.index == 1) }
        case .inbox:
            let inbox = IngressInbox(appGroupContainer: root.appendingPathComponent("group"))
            try await inbox.enqueue(IngressEnvelope(libraryID: try #require(session.libraryID), memberID: try #require(session.memberID), command: seek()))
            let results = try await session.drain(inbox)
            #expect(results.values.allSatisfy { if case .saved = $0 { true } else { false } }, "\(results)")
            #expect(try await inbox.pending().isEmpty)
        case .outbox:
            let outbox = LibraryOutbox(folder: root.appendingPathComponent("outbox"), secrets: MemoryDeviceSecrets())
            let ticket = await outbox.add(try seek())
            await outbox.drain(into: session)
            guard case .applied = await outbox.fate(of: ticket.id) else { Issue.record("not applied"); return }
            try arrived()
            await outbox.drain(into: session)
        }
        medium.batchHook = nil
        #expect(once.take() == false, "the other program's file was put there")
        try arrived()
        await session.refresh()
        await session.flushExternalChanges()
        #expect(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        #expect(try await session.worker.requireEngine() !== engine, "the engine was reopened")
        let new = try medium.listing(prefix: "ops/").map(\.path).filter { !before.contains($0) }
        #expect(new.count == 2, "the other program's file and the new operation: \(new)")
    }

    /// Another program's file is at the path of the queued change's own operation. The change is not stored, so it stays in
    /// its queue, and the next run writes it: the file there is never taken for it.
    @Test(arguments: [Way.inbox, .outbox]) func anotherProgramsFileIsNotTakenForAQueuedChange(_ way: Way) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = root.appendingPathComponent("library"), medium = FolderMedium(folder: library, coordinated: false)
        let session = folderSession(medium, private: root.appendingPathComponent("private"), member: SoftwareKeys(), owner: SoftwareKeys(),
                                    secrets: MemoryDeviceSecrets())
        await session.create()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        let once = Once()
        medium.batchHook = { step in
            guard step == .recorded, once.take() else { return }
            let journal = library.appendingPathComponent(".colophon.nosync")
            let name = try #require(FileManager.default.contentsOfDirectory(atPath: journal.path).first { $0.hasSuffix(".batch") })
            let record = Data(try Data(contentsOf: journal.appendingPathComponent("\(name)/record")).dropFirst(64))
            let entries = try #require((PropertyListSerialization.propertyList(from: record, format: nil) as? [String: Any])?["entries"] as? [[String: Any]])
            let path = try #require(entries.compactMap { $0["path"] as? String }.last { $0.hasPrefix("ops/") })
            let file = library.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("theirs".utf8).write(to: file)
        }
        let inbox = IngressInbox(appGroupContainer: root.appendingPathComponent("group"))
        let outbox = LibraryOutbox(folder: root.appendingPathComponent("outbox"), secrets: MemoryDeviceSecrets())
        let change = try link("a")
        if way == .inbox {
            try await inbox.enqueue(IngressEnvelope(libraryID: try #require(session.libraryID), memberID: try #require(session.memberID), command: change))
            _ = try? await session.drain(inbox)
            #expect(try await inbox.pending().count == 1, "it was not stored")
        } else {
            _ = await outbox.add(change)
            await outbox.drain(into: session)
            #expect(await outbox.waitingCount == 1, "it was not stored")
        }
        #expect(once.take() == false, "the other program's file was put there")
        await session.refresh()
        await session.flushExternalChanges()
        for _ in 0..<2 { if way == .inbox { _ = try await session.drain(inbox) } else { await outbox.drain(into: session) } }
        #expect(try await ids(session) == ["a"])
        #expect(try await inbox.pending().isEmpty)
        #expect(await outbox.waitingCount == 0)
        #expect(try medium.listing(prefix: "ops/").count == 2, "their file and the one operation")
    }

    enum Queue: CaseIterable { case inbox, outbox, fenced }
    /// The app stops while a queued change is stored, or right after it, before the queue hears of it. The next run writes
    /// it once: not again when it is stored, and now when it isn't.
    @Test(arguments: Queue.allCases, [FolderBatchStep.staged(1), .recorded, .recordRemoved])
    func aQueuedChangeIsWrittenOnceAcrossAStop(_ queue: Queue, at stop: FolderBatchStep) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let stopped = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { for folder in [root, stopped] { try? FileManager.default.removeItem(at: folder) } }
        let member = SoftwareKeys(), owner = SoftwareKeys(), secrets = MemoryDeviceSecrets()
        func open(_ root: URL) -> (ColophonSession, FolderMedium, IngressInbox, LibraryOutbox) {
            let medium = FolderMedium(folder: root.appendingPathComponent("library"), coordinated: false)
            return (folderSession(medium, private: root.appendingPathComponent("private"), member: member, owner: owner, secrets: secrets), medium,
                    IngressInbox(appGroupContainer: root.appendingPathComponent("group")), LibraryOutbox(folder: root.appendingPathComponent("outbox"), secrets: secrets))
        }
        func drain(_ session: ColophonSession, _ inbox: IngressInbox, _ outbox: LibraryOutbox) async throws {
            if queue == .inbox { _ = try await session.drain(inbox) } else { await outbox.drain(into: session) }
        }
        let (session, medium, inbox, outbox) = open(root)
        await session.create()
        try #require(session.phase == .ready, "\(session.phase) \(session.lastError ?? "")")
        var waiting: UUID?
        if queue == .inbox {
            try await inbox.enqueue(IngressEnvelope(libraryID: try #require(session.libraryID), memberID: try #require(session.memberID), command: link("a")))
        } else { waiting = await outbox.add(try link("a"), fence: queue == .fenced ? session.observedRevision : nil).id }
        // What the disk holds at that step is what a stop there leaves.
        let once = Once()
        medium.batchHook = { if $0 == stop, once.take() { try FileManager.default.copyItem(at: root, to: stopped) } }
        try await drain(session, inbox, outbox)
        medium.batchHook = nil

        let (next, folder, nextInbox, nextOutbox) = open(stopped)
        await next.restore()
        await next.flushExternalChanges() // the phase to judge is the one the folder's change notices settle on
        try #require(next.phase == .ready, "\(next.phase) \(next.lastError ?? "")")
        for _ in 0..<2 { try await drain(next, nextInbox, nextOutbox) }
        // A fenced change that was never stored is refused after a relaunch: what the person saw is gone.
        let expected = queue == .fenced && stop == .staged(1) ? 0 : 1
        #expect(try folder.listing(prefix: "ops/").count == expected)
        #expect(try await ids(next) == (expected == 1 ? ["a"] : []))
        #expect(try await nextInbox.pending().isEmpty)
        #expect(await nextOutbox.waitingCount == 0)
        if let waiting, expected == 1 {
            guard case .applied = await nextOutbox.fate(of: waiting) else { Issue.record("a stored change is applied, not refused"); return }
        }
    }

    /// A deliberate seek on an episode with a live head retains that head under `ops/` before the new operation. The
    /// receipt names the seek, not the retained head.
    @Test func aReceiptNamesTheNewOperationNotARetainedHead() async throws {
        let device = Device(namespaces: [listening])
        let head = try await play(device.session)
        let receipt = try await device.session.perform(seek(), observed: device.session.observedRevision)
        guard case .saved(let operation) = receipt else { Issue.record("not saved: \(receipt)"); return }
        let files = device.medium.snapshot().filter { $0.key.hasPrefix("ops/") && $0.key.contains("/\(listening)/") }
        let retained = try #require(files.first { $0.value == head.bytes }, "the seek retained the head under ops/")
        #expect(!retained.key.hasSuffix("-\(operation).json"), "the receipt names the retained head: \(retained.key)")
        let named = files.keys.filter { $0.hasSuffix("-\(operation).json") }
        #expect(named.count == 1, "\(files.keys.sorted())")
    }
}

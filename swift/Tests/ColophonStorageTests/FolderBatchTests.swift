import Darwin
import Foundation
import Testing
@testable import ColophonKitStorage

/// The folder medium's batches: all or none across a process kill at every step, across a second process listing
/// while batches publish, and across failures (including a rollback that fails).
@Suite(.serialized) struct FolderBatchTests {
    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("batch-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// The helper executable, built with the tests (`ColophonFolderHelper`).
    static var helper: URL {
        var candidates: [URL] = []
        if let bundle = Bundle.allBundles.first(where: { $0.bundlePath.hasSuffix(".xctest") }) {
            candidates.append(bundle.bundleURL.deletingLastPathComponent().appendingPathComponent("ColophonFolderHelper"))
        }
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        candidates.append(repository.appendingPathComponent(".build/debug/ColophonFolderHelper"))
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0.path) } ?? candidates[candidates.count - 1]
    }

    private func run(_ arguments: [String]) throws -> (status: Int32, reason: Process.TerminationReason, output: String) {
        let process = Process()
        process.executableURL = Self.helper
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, process.terminationReason, String(decoding: output, as: UTF8.self))
    }

    /// The state before the batch: one record and the two live slots the batch replaces.
    private let before: [MediumWrite] = [
        MediumWrite(path: "authority/00000001.json", bytes: Data("{\"seq\":1}".utf8)),
        MediumWrite(path: "state/a/notes/slot.json", bytes: Data("{\"slot\":1}".utf8)),
        MediumWrite(path: "heads/home.json", bytes: Data("{\"head\":1}".utf8)),
    ]
    private let batch: [(String, String)] = [
        ("authority/00000002.json", "{\"seq\":2}"), ("ops/a/notes/000000000002-b.json", "{\"op\":2}"), ("transitions/aa.json", "{\"t\":2}"),
        ("receipts/aa/home.json", "{\"r\":2}"), ("state/a/notes/slot.json", "{\"slot\":2}"), ("heads/home.json", "{\"head\":2}"),
    ]

    private func journalLeftovers(_ root: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent(".colophon.nosync").path).filter { $0 != "lock" }.sorted()
    }

    private struct Stop: Error {}
    private var writes: [MediumWrite] { batch.map { MediumWrite(path: $0.0, bytes: Data($0.1.utf8)) } }
    private func medium(_ root: URL) -> FolderMedium { FolderMedium(folder: root, coordinated: false) }
    /// Writes the batch over the earlier state. `meanwhile` runs at `step`, and with `stop` the writer goes no further.
    /// Returns the folder and the error.
    private func write(at step: FolderBatchStep, stop: Bool, _ meanwhile: @escaping @Sendable (URL) throws -> Void) throws -> (URL, StorageError?) {
        let root = try folder(), writer = medium(root)
        try writer.write(before)
        writer.batchHook = { if $0 == step { try meanwhile(root); if stop { throw Stop() } } }
        do { try writer.write(writes); return (root, nil) } catch let error as StorageError { return (root, error) }
    }
    /// A file of the one recorded batch.
    private func recorded(_ root: URL, _ name: String) throws -> URL {
        let batch = try #require(try journalLeftovers(root).first { $0.hasSuffix(".batch") })
        return root.appendingPathComponent(".colophon.nosync/\(batch)/\(name)")
    }
    private func text(_ root: URL, _ path: String) throws -> String? {
        let medium = medium(root)
        return try medium.listing().contains { $0.path == path } ? String(decoding: medium.read(path), as: UTF8.self) : nil
    }

    /// Killed at every step of a batch, the folder reopens (in this process) to the batch entirely absent before the
    /// commit point and entirely present from it on, with nothing left in the journal.
    @Test func aProcessKilledAtEveryStepLeavesTheBatchAllOrNone() throws {
        let steps = (0..<3).map { "staged:\($0)" } + ["recorded"] + (0..<6).map { "applied:\($0)" } + ["recordRemoved"]
        for step in steps {
            let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
            try FolderMedium(folder: root, coordinated: false).write(before)
            let result = try run(["crash", root.path, step])
            #expect(result.reason == .uncaughtSignal && result.status == SIGKILL, "the helper was killed at \(step): \(result.output)")
            // A batch was left on disk as it was at the kill.
            let reopened = FolderMedium(folder: root, coordinated: false)
            let paths = Set(try reopened.listing().map(\.path))
            let committed = !step.hasPrefix("staged")
            for (path, text) in batch {
                if committed {
                    #expect(try reopened.read(path) == Data(text.utf8), "\(step): \(path) carries the batch's bytes")
                } else if path.hasPrefix("state/") || path.hasPrefix("heads/") {
                    #expect(try reopened.read(path) != Data(text.utf8), "\(step): \(path) keeps its earlier bytes")
                } else {
                    #expect(!paths.contains(path), "\(step): \(path) was not published")
                }
            }
            #expect(try reopened.read("authority/00000001.json") == Data("{\"seq\":1}".utf8))
            #expect(try journalLeftovers(root).isEmpty, "\(step): the journal is clean after the reopen")
        }
    }

    /// Either copy of a batch's record is lost, damaged or another batch's: the next open puts the whole batch in place,
    /// wherever the writer stopped.
    @Test func eitherCopyOfTheRecordCompletesTheBatch() throws {
        let (other, _) = try write(at: .recorded, stop: true) { _ in }
        defer { try? FileManager.default.removeItem(at: other) }
        let foreign = try Data(contentsOf: recorded(other, "record"))
        for step in [FolderBatchStep.recorded] + (0..<6).map({ .applied($0) }) {
            for copy in BatchRecord.copies {
                for bytes in [nil, Data("damaged".utf8), foreign] {
                    let (root, error) = try write(at: step, stop: true) { root in
                        let file = try recorded(root, copy)
                        if let bytes { try bytes.write(to: file) } else { try FileManager.default.removeItem(at: file) }
                    }
                    defer { try? FileManager.default.removeItem(at: root) }
                    guard case .recorded(missing: [], _) = error else { Issue.record("\(String(describing: error))"); continue }
                    for (path, bytes) in batch { #expect(try text(root, path) == bytes, "\(path), \(copy) at \(step)") }
                    #expect(try journalLeftovers(root).isEmpty)
                }
            }
        }
    }

    /// Every file is written before the batch is recorded, so that a full disk fails where nothing is published. The next
    /// open moves them, and writes one again that is lost or damaged.
    @Test func filesAreWrittenBeforeTheCommitPointAndAgainOnlyWhenDamaged() throws {
        let files = batch
        for damage in ["none", "gone", "damaged"] {
            let (root, error) = try write(at: .recorded, stop: true) { root in
                let name = try #require(FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent(".colophon.nosync").path)
                    .first { $0.hasSuffix(".batch") })
                for (index, entry) in files.enumerated() {
                    let file = root.appendingPathComponent(".colophon.nosync/\(name)/file-\(index)")
                    #expect(try Data(contentsOf: file) == Data(entry.1.utf8))
                    if damage == "gone" { try FileManager.default.removeItem(at: file) }
                    if damage == "damaged" { try Data("damaged".utf8).write(to: file) }
                }
            }
            defer { try? FileManager.default.removeItem(at: root) }
            #expect(error == .recorded(missing: [], "Stop()"))
            for (path, bytes) in batch { #expect(try text(root, path) == bytes, "\(path), \(damage)") }
            #expect(try journalLeftovers(root).isEmpty)
        }
        // Failing when the last file is written: nothing is published, now or at the next open.
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let writer = medium(root)
        try writer.write(before)
        writer.batchHook = { if $0 == .staged(2) { throw Stop() } }
        #expect(throws: Stop.self) { try writer.write(writes) }
        #expect(try journalLeftovers(root).isEmpty)
        for (path, bytes) in batch { #expect(try text(root, path) != bytes, "\(path)") }
    }

    /// The journal of a version until December 2026 that stopped after it had put `placed` of the batch's files in place.
    private func earlierJournal(_ root: URL, placed: Int) throws -> (staging: URL, record: URL) {
        let journal = root.appendingPathComponent(".colophon.nosync"), id = UUID().uuidString.lowercased()
        let staging = journal.appendingPathComponent(id), record = journal.appendingPathComponent(id + ".record")
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        var entries: [[String: Any]] = []
        for (index, (path, text)) in batch.enumerated() {
            let bytes = Data(text.utf8), url = root.appendingPathComponent(path)
            try bytes.write(to: staging.appendingPathComponent(String(index)))
            entries.append(["path": path, "staged": String(index), "digest": FolderMedium.digest(bytes), "size": bytes.count,
                            "replace": path.hasPrefix("state/") || path.hasPrefix("heads/")])
            guard index < placed else { continue }
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try bytes.write(to: url)
        }
        try JSONSerialization.data(withJSONObject: ["version": 1, "entries": entries]).write(to: record)
        return (staging, record)
    }

    /// An app stopped inside a batch and was updated before it opened again: the first listing, read or write of this
    /// version completes the batch, wherever the earlier one stopped, also when the first try at that stops itself.
    @Test func aBatchAnEarlierVersionRecordedIsCompleted() throws {
        for placed in 0...batch.count {
            for again in ["first", "copied", "renamed"] {
                let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
                try medium(root).write(before)
                let (staging, record) = try earlierJournal(root, placed: placed)
                if again != "first" { // the new record is half written, or in place with the earlier one still there
                    let id = staging.lastPathComponent
                    let whole = try BatchRecord(id: id, entries: batch.map { .init(path: $0.0, bytes: Data($0.1.utf8)) }).encoded()
                    try (again == "copied" ? whole.prefix(20) : whole).write(to: staging.appendingPathComponent("record"))
                    if again == "renamed" { try FileManager.default.moveItem(at: staging, to: URL(fileURLWithPath: staging.path + ".batch")) }
                }
                #expect(FileManager.default.fileExists(atPath: record.path))
                switch placed % 3 {
                case 0: _ = try medium(root).listing()
                case 1: _ = try medium(root).read("heads/home.json")
                default: try medium(root).write([MediumWrite(path: "ops/later.json", bytes: Data("l".utf8))])
                }
                #expect(try journalLeftovers(root).isEmpty, "\(placed), \(again)")
                for (path, bytes) in batch { #expect(try text(root, path) == bytes, "\(path), \(placed), \(again)") }
            }
        }
    }

    /// What an earlier version staged but had not recorded, or recorded over files that aren't whole, goes without a trace,
    /// as that version did itself.
    @Test(arguments: ["unrecorded", "damaged", "gone", "record"]) func anEarlierBatchThatIsNotWholeIsRemoved(what: String) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        try medium(root).write(before)
        let (staging, record) = try earlierJournal(root, placed: 0)
        switch what {
        case "unrecorded": try FileManager.default.moveItem(at: record, to: URL(fileURLWithPath: record.path + ".tmp"))
        case "damaged": try Data("damaged".utf8).write(to: staging.appendingPathComponent("2"))
        case "gone": try FileManager.default.removeItem(at: staging.appendingPathComponent("2"))
        default: try Data("damaged".utf8).write(to: record)
        }
        #expect(try Set(medium(root).listing().map(\.path)) == Set(before.map(\.path)))
        for item in before { #expect(try medium(root).read(item.path) == item.bytes) }
        #expect(try journalLeftovers(root).isEmpty)
    }

    /// With both copies lost after the writer stopped, the batch is set aside and the library opens and takes writes. A
    /// writer that goes on doesn't need them.
    @Test func aBatchWithoutARecordIsSetAside() throws {
        for stop in [true, false] {
            let (root, error) = try write(at: .recorded, stop: stop) { root in
                for copy in BatchRecord.copies { try Data("damaged".utf8).write(to: recorded(root, copy)) }
            }
            defer { try? FileManager.default.removeItem(at: root) }
            #expect((error == nil) == !stop)
            #expect(try text(root, "heads/home.json") == (stop ? "{\"head\":1}" : "{\"head\":2}"))
            #expect(try journalLeftovers(root).map { $0.hasSuffix(".aside") } == (stop ? [true] : []))
            try medium(root).write([MediumWrite(path: "ops/later.json", bytes: Data("l".utf8))])
            #expect(try text(root, "ops/later.json") == "l")
        }
    }

    /// Another program's file at the path of a permanent record stays, the rest of the recorded batch goes in, and the
    /// error names just that path. So with a directory there, or a file where the record's directory belongs.
    @Test(arguments: ["file", "directory", "parent"]) func anotherProgramsFileStaysAndTheRestGoesIn(kind: String) throws {
        let path = "transitions/aa.json"
        for stop in [false, true] {
            let (root, error) = try write(at: .applied(0), stop: stop) { try Self.put(kind, at: $0, path) }
            defer { try? FileManager.default.removeItem(at: root) }
            #expect(error == (stop ? .recorded(missing: [], "Stop()") : .recorded(missing: [path], "another program's file is there")))
            for (other, bytes) in batch where other != path { #expect(try text(root, other) == bytes, "\(other), \(kind)") }
            #expect(try text(root, kind == "parent" ? "transitions" : path) == (kind == "directory" ? nil : "theirs"))
            #expect(try journalLeftovers(root).isEmpty)
        }
    }
    private static func put(_ kind: String, at root: URL, _ path: String) throws {
        let url = root.appendingPathComponent(path)
        if kind == "parent" {
            // The batch made this folder before its commit point; another program puts its file there instead.
            try FileManager.default.removeItem(at: url.deletingLastPathComponent())
            try Data("theirs".utf8).write(to: url.deletingLastPathComponent())
            return
        }
        try FileManager.default.createDirectory(at: kind == "directory" ? url : url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if kind == "file" { try Data("theirs".utf8).write(to: url) }
    }

    /// A batch that fails at its very end still names the path where another program's file is.
    @Test func aFailureAtTheEndDoesNotHideAConflict() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let writer = medium(root)
        writer.batchHook = { step in
            if step == .recorded { try Self.put("file", at: root, "transitions/aa.json") }
            if step == .recordRemoved { throw Stop() }
        }
        #expect(throws: StorageError.recorded(missing: ["transitions/aa.json"], "Stop()")) { try writer.write(writes) }
    }

    /// A second process lists continuously while this one publishes 40 batches of 8 files: no listing ever holds part
    /// of a batch.
    @Test func aSecondProcessNeverListsHalfABatch() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let stop = root.appendingPathComponent("stop")
        let library = root.appendingPathComponent("library")
        let medium = FolderMedium(folder: library, coordinated: false)
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data("{}".utf8))])
        let process = Process()
        process.executableURL = Self.helper
        process.arguments = ["watch", library.path, stop.path, "8"]
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        // Wait for the watcher to start listing.
        var ready = Data()
        while !String(decoding: ready, as: UTF8.self).contains("ready") { ready += pipe.fileHandleForReading.availableData }
        for index in 0..<40 {
            try medium.write((0..<8).map { MediumWrite(path: "ops/w/b\(index)/f\($0).json", bytes: Data("{\"b\":\(index),\"f\":\($0)}".utf8)) }
                             + [MediumWrite(path: "state/w/slot.json", bytes: Data("{\"b\":\(index)}".utf8))])
        }
        FileManager.default.createFile(atPath: stop.path, contents: Data())
        let rest = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let report = String(decoding: ready + rest, as: UTF8.self)
        let numbers = report.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
        #expect(process.terminationStatus == 0, "\(report)")
        #expect(numbers.count >= 2 && numbers[numbers.count - 1] == 0, "listings with part of a batch: \(report)")
        #expect((numbers.first ?? 0) > 0, "the watcher listed: \(report)")
        #expect(try medium.listing().filter { $0.path.hasPrefix("ops/w/") }.count == 320)
    }

    /// An I/O failure while staging publishes nothing; when removing the staged files fails too, the error says so and
    /// the next open removes them.
    @Test func aRollbackThatFailsIsReportedAndRepairedOnTheNextOpen() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write(before)
        struct Injected: Error {}
        medium.batchHook = { step in if step == .staged(1) || step == .rollback { throw Injected() } }
        let writes = batch.map { MediumWrite(path: $0.0, bytes: Data($0.1.utf8)) }
        do { try medium.write(writes); Issue.record("the injected failure was not reported") }
        catch StorageError.unavailable(let reason) {
            #expect(reason.contains("not published") && reason.contains("could not be removed"), "\(reason)")
        }
        #expect(try !journalLeftovers(root).isEmpty, "the staged files are still there")
        medium.batchHook = nil
        let paths = Set(try medium.listing().map(\.path))
        #expect(!paths.contains("authority/00000002.json") && !paths.contains("transitions/aa.json"))
        #expect(try medium.read("state/a/notes/slot.json") == Data("{\"slot\":1}".utf8))
        #expect(try journalLeftovers(root).isEmpty, "the open removed them")
        // A plain staging failure rolls back without leaving anything.
        medium.batchHook = { step in if step == .staged(1) { throw Injected() } }
        #expect(throws: Injected.self) { try medium.write(writes) }
        #expect(try journalLeftovers(root).isEmpty)
    }

    /// A failure after the commit point is reported as such; the next open (here a new instance, as another process
    /// would be) completes the batch.
    @Test func aFailureAfterTheCommitPointIsCompletedOnTheNextOpen() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write(before)
        struct Injected: Error {}
        let contender = FolderMedium(folder: root, coordinated: false)
        medium.batchHook = { step in
            guard step == .applied(1) else { return }
            // Hold the writer still mid-commit. A second opener must yield for both
            // kinds of lock, without seeing a partial listing or starting a batch.
            #expect(throws: StorageError.busy) { _ = try contender.listing() }
            #expect(throws: StorageError.busy) {
                try contender.write([MediumWrite(path: "ops/other.json", bytes: Data([1]))])
            }
            throw Injected()
        }
        do { try medium.write(batch.map { MediumWrite(path: $0.0, bytes: Data($0.1.utf8)) }); Issue.record("not reported") }
        catch StorageError.recorded(let missing, _) { #expect(missing.isEmpty) }
        let other = FolderMedium(folder: root, coordinated: false)
        // The first two links are already visible on disk. A temporary read failure on the
        // record must block readers without discarding the rest of the commit.
        let leftovers = try journalLeftovers(root)
        let copies = try BatchRecord.copies.map { try recorded(root, $0).path }
        for copy in copies { try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: copy) }
        do { _ = try other.listing(); Issue.record("a partial batch was exposed") }
        catch StorageError.unavailable { }
        #expect(try journalLeftovers(root) == leftovers)
        for copy in copies { try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: copy) }
        for (path, text) in batch { #expect(try other.read(path) == Data(text.utf8), "\(path)") }
        #expect(try contender.listing(prefix: "ops/other.json").isEmpty)
        #expect(try journalLeftovers(root).isEmpty)
    }

    /// A parent directory that is a symbolic link is refused for writes and reads, and nothing lands where it points.
    @Test func aSymlinkedParentIsNeverWrittenThrough() throws {
        let root = try folder(), outside = try folder()
        defer { try? FileManager.default.removeItem(at: root); try? FileManager.default.removeItem(at: outside) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("ops"), withDestinationURL: outside)
        #expect(throws: StorageError.self) { try medium.write([MediumWrite(path: "ops/a/x.json", bytes: Data([1]))]) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: outside.path).isEmpty, "nothing was written through the link")
        try Data([2]).write(to: outside.appendingPathComponent("y.json"))
        #expect(throws: StorageError.self) { _ = try medium.read("ops/y.json") }
        #expect(throws: StorageError.self) { _ = try medium.listing() }
    }
}

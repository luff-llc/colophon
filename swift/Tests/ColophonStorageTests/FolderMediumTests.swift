import Foundation
import Testing
@testable import ColophonKitStorage

struct FolderMediumTests {
    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @Test func writesListsAndReadsAtThePathsTheCoreGives() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        #expect(try medium.listing().isEmpty, "a folder that does not exist yet is an empty store")
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1])),
                          MediumWrite(path: "ops/a/notes/000000000001-b.json", bytes: Data([3])), MediumWrite(path: "blobs/" + String(repeating: "c", count: 64), bytes: Data([4]))])
        let listing = try medium.listing()
        #expect(listing.map(\.path) == ["authority/00000001.json", "blobs/" + String(repeating: "c", count: 64), "ops/a/notes/000000000001-b.json"])
        #expect(listing.allSatisfy { $0.version?.isEmpty == false }, "every path carries a version in the one listing")
        #expect(try medium.read("authority/00000001.json") == Data([1]))
        #expect(try medium.readBlob("blobs/" + String(repeating: "c", count: 64)) == Data([4]))
        #expect(try medium.readBlob("blobs/" + String(repeating: "d", count: 64)).isEmpty, "a chunk that is not held reads empty, not as an error")
        #expect(throws: StorageError.self) { _ = try medium.read("authority/00000009.json") }
        // A changed file gets a new version token.
        let before = try #require(listing.first { $0.path == "state/x" || $0.path == "authority/00000001.json" }?.version)
        try medium.write([MediumWrite(path: "state/a/notes/slot.json", bytes: Data([5]))])
        try medium.write([MediumWrite(path: "state/a/notes/slot.json", bytes: Data([6, 6]))])
        #expect(try medium.read("state/a/notes/slot.json") == Data([6, 6]), "a live slot is replaceable")
        #expect(try medium.listing().first { $0.path == "authority/00000001.json" }?.version == before)
    }

    @Test func packedRecordsListAndReadAsTheyWereWritten() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 300).map { MediumWrite(path: String(format: "ops/a/notes/%012d-b.json", $0), bytes: Data("op \($0)".utf8)) }
        try medium.write(ops + [MediumWrite(path: "state/a/notes/slot.json", bytes: Data([5]))])
        let before = try medium.listing().map(\.path)
        #expect(try medium.pack(minimumLoose: 256) == 300)
        #expect(try medium.pack(minimumLoose: 256) == 0, "nothing is loose any more")
        #expect(try medium.listing().map(\.path) == before, "a pack changes how records are kept, not which")
        #expect(try medium.read(ops[41].path) == ops[41].bytes)
        let some = try medium.read([ops[0].path, ops[299].path, "state/a/notes/slot.json"])
        #expect(some == [ops[0].path: ops[0].bytes, ops[299].path: ops[299].bytes, "state/a/notes/slot.json": Data([5])])
        try medium.write([ops[7]]) // the same bytes again: nothing to do
        #expect(throws: StorageError.conflict(ops[7].path)) {
            try medium.write([MediumWrite(path: ops[7].path, bytes: Data([0]))])
        }
    }

    /// The largest record that fits a pack is packed; one a byte larger stays loose, and the others are packed around it.
    @Test func aRecordTooLargeForAPackStaysLoose() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let overhead = PackFile.encode(records: [("ops/a/b.json", Data())]).count
        let fits = MediumWrite(path: "ops/a/b.json", bytes: Data(repeating: 1, count: RecordPaths.maximumBytes - overhead))
        let tooLarge = MediumWrite(path: "ops/a/c.json", bytes: Data(repeating: 2, count: fits.bytes.count + 1))
        let largest = MediumWrite(path: "ops/a/d.json", bytes: Data(repeating: 3, count: RecordPaths.maximumBytes))
        let small = [MediumWrite(path: "ops/a/a.json", bytes: Data([1])), MediumWrite(path: "ops/a/e.json", bytes: Data([2]))]
        let all = small + [fits, tooLarge, largest]
        for write in all { try medium.write([write]) }
        #expect(try medium.pack(minimumLoose: 1) == 3)
        #expect(try medium.pack(minimumLoose: 1) == 0)
        #expect(try medium.listing().map(\.path) == all.map(\.path).sorted())
        for write in all { #expect(try medium.read(write.path) == write.bytes, "\(write.path)") }
        #expect(try medium.packablePaths() == ["ops/a/c.json", "ops/a/d.json"])
    }

    /// A loose record that another program replaces, or writes into, while it is being packed keeps that program's bytes.
    @Test(arguments: [true, false]) func aRecordChangedWhileItIsPackedStaysLoose(replaced: Bool) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 5).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) }
        try medium.write(ops)
        medium.batchHook = { step in
            guard step == .recorded else { return }
            let file = root.appendingPathComponent("ops/a/3.json")
            if replaced { try Data("xx 3".utf8).write(to: file, options: .atomic) }
            else { let handle = try FileHandle(forWritingTo: file); try handle.write(contentsOf: Data("xx".utf8)); try handle.close() }
        }
        #expect(try medium.pack(minimumLoose: 1) == 5)
        medium.batchHook = nil
        #expect(try medium.read("ops/a/3.json") == Data("xx 3".utf8))
        #expect(try medium.packablePaths() == ["ops/a/3.json"] && medium.listing().count == 5)
        #expect(try medium.read("ops/a/2.json") == ops[1].bytes)
    }

    /// The loose records go only once their pack reads back as it was written.
    @Test func recordsStayLooseWhenTheirPackIsDamaged() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 5).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) }
        try medium.write(ops)
        medium.batchHook = { step in
            guard step == .applied(0) else { return }
            let packs = root.appendingPathComponent("packs")
            let name = try #require(try FileManager.default.contentsOfDirectory(atPath: packs.path).first)
            let handle = try FileHandle(forWritingTo: packs.appendingPathComponent(name))
            try handle.write(contentsOf: Data("x".utf8)); try handle.close()
        }
        #expect(throws: StorageError.self) { try medium.pack(minimumLoose: 1) }
        medium.batchHook = nil
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
        #expect(try medium.packablePaths().count == 5)
        #expect(try medium.pack(minimumLoose: 1) == 5, "the damaged file does not hold the next run up")
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    private func packNames(_ root: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("packs").path).filter { $0.hasSuffix(".pack") }.sorted()
    }

    /// Records that can't be packed do not keep the ones after them from being packed.
    @Test func aRecordTooLargeForAPackDoesNotHoldUpTheRest() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write([MediumWrite(path: "ops/a/1.json", bytes: Data(count: RecordPaths.maximumBytes)), MediumWrite(path: "ops/a/2.json", bytes: Data([2]))])
        #expect(try medium.pack(minimumLoose: 1, maximumMoved: 1) == 1)
        #expect(try medium.packablePaths() == ["ops/a/1.json"] && medium.read("ops/a/2.json") == Data([2]))
    }

    /// A merge whose new pack is damaged keeps the packs it was made from, and trying again gives every record its bytes.
    @Test func aDamagedMergeCanBeTriedAgain() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = [Data("op 1".utf8), Data("op 2".utf8), Data(repeating: 3, count: 16 << 20)].enumerated().map { MediumWrite(path: "ops/a/\($0 + 1).json", bytes: $1) }
        for write in ops { try medium.write([write]); #expect(try medium.pack(minimumLoose: 1) == 1) }
        let names = try packNames(root)
        medium.batchHook = { [self] step in
            guard step == .applied(0) else { return }
            let new = try #require(try packNames(root).first { !names.contains($0) })
            let file = root.appendingPathComponent("packs/" + new)
            var bytes = try Data(contentsOf: file)
            bytes.replaceSubrange(try #require(bytes.range(of: Data("1.json".utf8))), with: Data("3.json".utf8))
            try bytes.write(to: file)
        }
        #expect(throws: StorageError.self) { try medium.pack(maximumPacks: 1) }
        medium.batchHook = nil
        #expect(try packNames(root) == names)
        _ = try medium.pack(maximumPacks: 1)
        #expect(try packNames(root).count == 2 && medium.listing().count == 3)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// One run merges a bounded part of many packs; the next runs do the rest, and every record keeps its bytes.
    @Test func manyPacksAreMergedInSteps() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 9).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data(repeating: UInt8($0), count: 10 << 20)) }
        for write in ops { try medium.write([write]); #expect(try medium.pack(minimumLoose: 1, maximumPacks: 100) == 1) }
        #expect(try medium.pack(maximumPacks: 1) == 6, "six packs of 10 MB are at most two full ones' worth")
        #expect(try packNames(root).count == 5)
        while try medium.pack(maximumPacks: 1) > 0 {}
        #expect(try packNames(root).count <= 4 && medium.listing().count == 9)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// Something other than a file under a new pack's name stays where it is, and so do the loose records.
    @Test func aDirectoryUnderAPacksNameIsLeftAlone() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let op = MediumWrite(path: "ops/a/1.json", bytes: Data("op 1".utf8))
        try medium.write([op])
        let name = FolderMedium.digest(PackFile.encode(records: [(op.path, op.bytes)])) + ".pack"
        let inside = root.appendingPathComponent("packs/" + name + "/theirs.txt")
        try FileManager.default.createDirectory(at: inside.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("theirs".utf8).write(to: inside)
        #expect(throws: StorageError.self) { try medium.pack(minimumLoose: 1) }
        #expect(try Data(contentsOf: inside) == Data("theirs".utf8) && medium.packablePaths() == [op.path])
        #expect(try medium.read(op.path) == op.bytes)
    }

    /// Packs that hold different bytes for one record, and damaged ones, are left as they are by a merge.
    @Test func packsThatDisagreeOrAreDamagedAreNotMerged() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        func add(_ records: [(key: String, value: Data)], damaged: Bool = false) throws -> String {
            let bytes = PackFile.encode(records: records), name = FolderMedium.digest(bytes) + ".pack"
            try FileManager.default.createDirectory(at: root.appendingPathComponent("packs"), withIntermediateDirectories: true)
            try (damaged ? bytes.dropLast() + Data([0]) : bytes).write(to: root.appendingPathComponent("packs/" + name))
            return name
        }
        let kept = try [add([("ops/a.json", Data([1]))]), add([("ops/a.json", Data([2])), ("ops/b.json", Data([3]))]), add([("ops/c.json", Data([4]))], damaged: true)]
        let merged = try [add([("ops/d.json", Data([5]))]), add([("ops/e.json", Data([6]))]), add([("ops/d.json", Data([5])), ("ops/f.json", Data([7]))])]
        let answer = try medium.read("ops/a.json")
        _ = try medium.pack(maximumPacks: 1)
        let names = try packNames(root)
        #expect(names.count == 4 && Set(kept).isSubset(of: names) && Set(merged).isDisjoint(with: names))
        #expect(try medium.read("ops/a.json") == answer && medium.read("ops/f.json") == Data([7]) && medium.listing().count == 6)
    }

    /// The loose records stay when the first of two packs is gone by the time the second is written.
    @Test func looseRecordsStayWhenAnEarlierPackIsGone() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 2).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data(repeating: UInt8($0), count: 20 << 20)) }
        try medium.write(ops)
        let first = FolderMedium.digest(PackFile.encode(records: [(ops[0].path, ops[0].bytes)])) + ".pack"
        medium.batchHook = { [self] step in
            guard step == .applied(0), try packNames(root).count == 2 else { return }
            try FileManager.default.removeItem(at: root.appendingPathComponent("packs/" + first))
        }
        #expect(throws: StorageError.self) { try medium.pack(minimumLoose: 1) }
        medium.batchHook = nil
        #expect(try medium.packablePaths().count == 2 && packNames(root).count == 1)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// Loose records stay beside a pack that was damaged after its list was read.
    @Test func looseRecordsStayBesideADamagedPack() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 2).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("beside \($0)".utf8)) }
        try medium.write(ops)
        _ = try medium.pack(minimumLoose: 1)
        _ = try medium.listing()
        let file = root.appendingPathComponent("packs/" + (try #require(try packNames(root).first)))
        var bytes = try Data(contentsOf: file)
        bytes[bytes.count - 1] ^= 1
        try bytes.write(to: file)
        for write in ops { try write.bytes.write(to: root.appendingPathComponent(write.path)) }
        #expect(try medium.pack(minimumLoose: 1) == 0)
        #expect(try medium.packablePaths().count == 2)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// Packing goes by what the packs hold now, not by a list read while one of them was damaged.
    @Test func packingReadsTheListsOfThePacksAgain() throws {
        func damagedThenRestored(_ root: URL, _ medium: FolderMedium, _ records: [(key: String, value: Data)], _ change: (inout Data) throws -> Void) throws {
            let bytes = PackFile.encode(records: records)
            let file = root.appendingPathComponent("packs/" + FolderMedium.digest(bytes) + ".pack")
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            var damaged = bytes
            try change(&damaged)
            try damaged.write(to: file)
            _ = try medium.listing()
            try bytes.write(to: file)
        }
        // A merge: the damaged list named another record, so the two packs did not seem to share one.
        let one = try folder(); defer { try? FileManager.default.removeItem(at: one) }
        let merging = FolderMedium(folder: one, coordinated: false)
        try damagedThenRestored(one, merging, [("ops/a.json", Data("lists 1".utf8))]) {
            $0.replaceSubrange(try #require($0.range(of: Data("a.json".utf8))), with: Data("x.json".utf8))
        }
        let other = PackFile.encode(records: [("ops/a.json", Data("lists 2".utf8))])
        try other.write(to: one.appendingPathComponent("packs/" + FolderMedium.digest(other) + ".pack"))
        let names = try packNames(one)
        _ = try merging.pack(maximumPacks: 1)
        #expect(try packNames(one) == names, "both hold the only copy of their bytes")

        // A loose copy: the damaged list had the places of two records swapped.
        let two = try folder(); defer { try? FileManager.default.removeItem(at: two) }
        let cleaning = FolderMedium(folder: two, coordinated: false)
        try damagedThenRestored(two, cleaning, [("ops/a.json", Data("swap 1".utf8)), ("ops/b.json", Data("swap 2".utf8))]) {
            $0.replaceSubrange(try #require($0.range(of: Data("a.json".utf8))), with: Data("b.json".utf8))
            $0.replaceSubrange(try #require($0.range(of: Data("b.json".utf8), options: .backwards)), with: Data("a.json".utf8))
        }
        try cleaning.write([MediumWrite(path: "requests/z.json", bytes: Data([1]))])
        try FileManager.default.createDirectory(at: two.appendingPathComponent("ops"), withIntermediateDirectories: true)
        try Data("swap 1".utf8).write(to: two.appendingPathComponent("ops/a.json"))
        #expect(try cleaning.pack(minimumLoose: 1) == 1)
        #expect(try cleaning.read("ops/a.json") == Data("swap 1".utf8) && cleaning.read("ops/b.json") == Data("swap 2".utf8))

        // A record of its own: the damaged list gave its path to another pack's record, which reads must not answer with.
        let three = try folder(); defer { try? FileManager.default.removeItem(at: three) }
        let adding = FolderMedium(folder: three, coordinated: false)
        try damagedThenRestored(three, adding, [("ops/x", Data("X".utf8))]) {
            $0.replaceSubrange(try #require($0.range(of: Data("ops/x".utf8))), with: Data("ops/a".utf8))
        }
        try adding.write([MediumWrite(path: "ops/a", bytes: Data("A".utf8))])
        #expect(try adding.pack(minimumLoose: 1) == 1)
        #expect(try adding.read("ops/a") == Data("A".utf8) && adding.read("ops/x") == Data("X".utf8))
    }

    /// Packing one folder does not change what another one reads, also when they hold a pack of the same name.
    @Test func packingAFolderLeavesTheListsOfOthersAlone() throws {
        let roots = try [folder(), folder()]; defer { for root in roots { try? FileManager.default.removeItem(at: root) } }
        let bytes = PackFile.encode(records: [("ops/a.json", Data("folder 1".utf8)), ("ops/b.json", Data("folder 2".utf8))])
        var swapped = bytes
        swapped.replaceSubrange(try #require(swapped.range(of: Data("a.json".utf8))), with: Data("b.json".utf8))
        swapped.replaceSubrange(try #require(swapped.range(of: Data("b.json".utf8), options: .backwards)), with: Data("a.json".utf8))
        for (root, pack) in zip(roots, [bytes, swapped]) {
            try FileManager.default.createDirectory(at: root.appendingPathComponent("packs"), withIntermediateDirectories: true)
            try pack.write(to: root.appendingPathComponent("packs/" + FolderMedium.digest(bytes) + ".pack"))
        }
        let healthy = FolderMedium(folder: roots[0], coordinated: false)
        #expect(try healthy.read("ops/a.json") == Data("folder 1".utf8))
        _ = try FolderMedium(folder: roots[1], coordinated: false).pack(minimumLoose: 1)
        #expect(try healthy.read("ops/a.json") == Data("folder 1".utf8) && healthy.read("ops/b.json") == Data("folder 2".utf8))
    }

    /// A packed record whose path is a directory now, or lies below a file, is still read.
    @Test func aPackedRecordIsReadBesideOnesNamedBelowIt() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = [MediumWrite(path: "ops/a", bytes: Data([1])), MediumWrite(path: "ops/c/d", bytes: Data([2]))]
        try medium.write(ops)
        #expect(try medium.pack(minimumLoose: 1) == 2)
        try medium.write([MediumWrite(path: "ops/a/b", bytes: Data([3]))])
        try FileManager.default.removeItem(at: root.appendingPathComponent("ops/c"))
        try Data([4]).write(to: root.appendingPathComponent("ops/c"))
        let want = ["ops/a": Data([1]), "ops/a/b": Data([3]), "ops/c": Data([4]), "ops/c/d": Data([2])]
        #expect(try medium.read(Array(want.keys)) == want)
        for (path, bytes) in want { #expect(try medium.read(path) == bytes) }
    }

    /// A named pipe in a record's place is left alone, and does not hold packing up.
    @Test(.timeLimit(.minutes(1))) func aNamedPipeDoesNotHoldPackingUp() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write((1 ... 2).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data([UInt8($0)])) })
        let file = root.appendingPathComponent("ops/a/1.json").path
        medium.batchHook = { step in
            guard step == .recorded else { return }
            #expect(unlink(file) == 0 && mkfifo(file, 0o600) == 0)
        }
        #expect(try medium.pack(minimumLoose: 1) == 2)
        #expect(try medium.read("ops/a/2.json") == Data([2]))
        #expect(access(file, F_OK) == 0)
    }

    /// A pack that can't be opened any more keeps no record of another pack, and no loose one, from being read.
    /// `replaced`: a copy of the pack takes its place, and it is the copy that can't be opened.
    @Test(arguments: [false, true]) func anUnreadablePackDoesNotKeepOtherRecordsFromBeingRead(replaced: Bool) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 3).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("unopened \($0)".utf8)) }
        var names: [String] = []
        for write in ops.prefix(2) {
            try medium.write([write])
            #expect(try medium.pack(minimumLoose: 1) == 1)
            names += try packNames(root).filter { !names.contains($0) }
        }
        try medium.write([ops[2]])
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
        let pack = root.appendingPathComponent("packs/" + names[0])
        if replaced {
            let copy = root.appendingPathComponent("copy")
            try Data(contentsOf: pack).write(to: copy)
            try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: copy.path)
            #expect(rename(copy.path, pack.path) == 0)
        } else {
            try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: pack.path)
        }
        #expect(try medium.read(ops.dropFirst().map(\.path)) == [ops[1].path: ops[1].bytes, ops[2].path: ops[2].bytes])
        #expect(try medium.read(ops[1].path) == ops[1].bytes)
        #expect(try medium.read(ops.map(\.path)).count == 2, "the one that can't be read is left out")
        #expect(throws: StorageError.self) { try medium.read(ops[0].path) }
        let other = MediumWrite(path: "ops/a/4.json", bytes: Data("another".utf8))
        guard replaced else {
            // The list read before is still that file's.
            #expect(try medium.listing().count == 3)
            #expect(throws: StorageError.unavailable("Missing record: ops/a/5.json")) { try medium.read("ops/a/5.json") }
            return
        }
        // What the pack holds isn't known: nothing is taken for missing, listed as if it were all, or written or packed over.
        #expect(throws: StorageError.self) { try medium.listing() }
        #expect(throws: StorageError.self) { try medium.listing(prefix: "ops/") }
        #expect(throws: StorageError.self) { try medium.write([other]) }
        #expect(throws: StorageError.self) { try medium.pack(minimumLoose: 1) }
        #expect { try medium.read("ops/a/5.json") } throws: { !"\($0)".contains("Missing record") }
        #expect(FileManager.default.fileExists(atPath: root.appendingPathComponent(ops[2].path).path))
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: pack.path)
        try medium.write([other])
        #expect(try medium.listing().count == 4 && medium.read(ops[0].path) == ops[0].bytes)
    }

    /// A record that two packs hold is read from the one that can be opened, and a damaged pack in one folder changes
    /// nothing in another folder with a pack of that name.
    @Test func aReadPassesOverAPackThatCannotBeOpened() throws {
        let root = try folder(), elsewhere = try folder()
        defer { try? FileManager.default.removeItem(at: root); try? FileManager.default.removeItem(at: elsewhere) }
        let packs = root.appendingPathComponent("packs"), others = elsewhere.appendingPathComponent("packs")
        for directory in [packs, others] { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        let one = Data("one".utf8)
        let copies = [[("ops/a", one)], [("ops/a", one), ("ops/b", Data("two".utf8))]].map { PackFile.encode(records: $0) }
            .map { (name: FolderMedium.digest($0) + ".pack", bytes: $0) }.sorted { $0.name < $1.name }
        for copy in copies { try copy.bytes.write(to: packs.appendingPathComponent(copy.name)) }
        let medium = FolderMedium(folder: root, coordinated: false)
        #expect(try medium.listing().map(\.path) == ["ops/a", "ops/b"])
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: packs.appendingPathComponent(copies[0].name).path)
        #expect(try medium.read("ops/a") == one && medium.read(["ops/a"]) == ["ops/a": one])

        var damaged = copies[0].bytes
        let name = try #require(damaged.range(of: Data("ops/a".utf8)))
        damaged.replaceSubrange(name, with: Data("ops/x".utf8))
        try damaged.write(to: others.appendingPathComponent(copies[0].name))
        _ = try FolderMedium(folder: elsewhere, coordinated: false).listing()
        #expect(try medium.listing().map(\.path) == ["ops/a", "ops/b"])
    }

    /// Records in a pack lie one after the other: a list that says otherwise is no pack's.
    @Test func aPackWhoseRecordsShareBytesIsNotAPack() throws {
        let bytes = PackFile.encode(records: [("ops/a", Data([1, 2])), ("ops/b", Data([3, 4]))])
        #expect(PackFile.index(bytes, size: bytes.count)?.paths == ["ops/a", "ops/b"])
        #expect(PackFile.index(bytes, size: bytes.count - 1) == nil)
        #expect(PackFile.index(bytes, size: bytes.count + 1)?.paths == ["ops/a", "ops/b"], "bytes after the last record take none away")
        var shared = bytes
        let second = try #require(bytes.range(of: Data("ops/b".utf8))).upperBound, first = try #require(bytes.range(of: Data("ops/a".utf8))).upperBound
        shared.replaceSubrange(second ..< second + 4, with: bytes[first ..< first + 4])
        #expect(PackFile.index(shared, size: shared.count) == nil)
    }

    /// A loose record that can't be read is not answered from a pack: its bytes may be newer.
    @Test func anUnreadableRecordIsNotAnsweredFromAPack() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 2).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data([UInt8($0)])) }
        try medium.write(ops)
        _ = try medium.pack(minimumLoose: 1)
        let file = root.appendingPathComponent(ops[0].path)
        try Data("theirs".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
        #expect(try medium.read(ops.map(\.path)) == [ops[1].path: ops[1].bytes])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        #expect(try medium.read(ops.map(\.path))[ops[0].path] == Data("theirs".utf8))
    }

    @Test func aBatchThatConflictsPublishesNothing() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1]))])
        #expect(throws: StorageError.conflict("authority/00000001.json")) {
            try medium.write([MediumWrite(path: "ops/a/notes/000000000001-b.json", bytes: Data([9])), MediumWrite(path: "authority/00000001.json", bytes: Data([2]))])
        }
        #expect(try medium.listing().map(\.path) == ["authority/00000001.json"], "the first write of the failed batch was not published")
        #expect(try medium.read("authority/00000001.json") == Data([1]), "immutable bytes are never overwritten")
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1]))])
    }

    @Test func aDirectoryPrefixOnlyListsThatSubtree() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium: any RecordMedium = FolderMedium(folder: root, coordinated: false)
        try medium.write([MediumWrite(path: "authority/one.json", bytes: Data([1]))])
        let unrelated = root.appendingPathComponent("authority/.two.json.icloud")
        try Data().write(to: unrelated)
        #expect(try medium.listing(prefix: "requests/").isEmpty)
        try medium.write([
            MediumWrite(path: "requests/z.json", bytes: Data([2])),
            MediumWrite(path: "requests/nested/b.json", bytes: Data([3])),
            MediumWrite(path: "requests/a.json", bytes: Data([4]))
        ])
        let scoped = try medium.listing(prefix: "requests/")
        #expect(scoped.map(\.path) == ["requests/a.json", "requests/nested/b.json", "requests/z.json"])
        #expect(try medium.listing(prefix: "requests") == scoped)
        #expect(try medium.listing(prefix: "requests/nested/").map(\.path) == ["requests/nested/b.json"])
        #expect(throws: StorageError.downloading(1)) { try medium.listing() }

        try FileManager.default.removeItem(at: unrelated)
        #expect(try medium.listing(prefix: "") == medium.listing())
        #expect(try medium.listing(prefix: "requests/a") == Array(scoped.prefix(1)))
        #expect(try medium.listing(prefix: "requests/a.json/").isEmpty)
    }

    @Test func aMaximumLengthNameDoesNotRequireARepresentablePlaceholderName() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let path = "requests/" + String(repeating: "a", count: 255)
        let bytes = Data([1])
        try medium.write([MediumWrite(path: path, bytes: bytes)])
        #expect(try medium.read(path) == bytes)
        #expect(try medium.listing(prefix: path).map(\.path) == [path])
    }

    @Test func aDirectoryPrefixRespectsTheStoredCase() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write([MediumWrite(path: "Requests/a.json", bytes: Data([1]))])
        #expect(try medium.listing(prefix: "requests/").isEmpty)
        #expect(try medium.listing(prefix: "Requests/").map(\.path) == ["Requests/a.json"])
    }

    @Test func aScopedListingRefusesSymlinksAndChecksPlaceholdersOnTheRequestedPath() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let requests = root.appendingPathComponent("requests")
        try FileManager.default.createSymbolicLink(at: requests, withDestinationURL: root)
        #expect(throws: StorageError.invalidPath("requests")) { try medium.listing(prefix: "requests/nested/") }
        try FileManager.default.removeItem(at: requests)
        try Data().write(to: root.appendingPathComponent(".requests.icloud"))
        #expect(throws: StorageError.downloading(1)) {
            try medium.listing(prefix: "requests/nested/")
        }
    }

    @Test func aScopedListingRefusesAnOverlongEmptyDirectory() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let component = String(repeating: "a", count: 255)
        let path = "requests/\(component)/\(component)"
        try FileManager.default.createDirectory(at: root.appendingPathComponent(path), withIntermediateDirectories: true)
        #expect(throws: StorageError.invalidPath(path)) { try medium.listing(prefix: "requests/") }
        #expect(throws: StorageError.invalidPath(path)) { try medium.listing() }
    }

    @Test func pathsThatEscapeOrHideAreRefusedAndSymlinksAreNeverFollowed() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        for bad in ["../x.json", "/abs.json", "a//b.json", ".hidden/x.json", "a/.x.json", "a\\b.json", ""] {
            #expect(throws: StorageError.self, "\(bad)") { try medium.write([MediumWrite(path: bad, bytes: Data([1]))]) }
        }
        let outside = try folder(); defer { try? FileManager.default.removeItem(at: outside) }
        try Data([7]).write(to: outside.appendingPathComponent("target.json"))
        try FileManager.default.createDirectory(at: root.appendingPathComponent("authority"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("authority/00000001.json"), withDestinationURL: outside.appendingPathComponent("target.json"))
        #expect(throws: StorageError.self) { _ = try medium.read("authority/00000001.json") }
        #expect(throws: StorageError.self) { _ = try medium.listing() }
    }

    /// Many paths read in one pass give what reading each alone gives, and nothing a single read would refuse: a
    /// linked file, a file under a linked directory, an iCloud placeholder or an invalid path is left out.
    @Test func readingManyPathsAtOnceKeepsEveryCheck() throws {
        let root = try folder(), outside = try folder()
        defer { try? FileManager.default.removeItem(at: root); try? FileManager.default.removeItem(at: outside) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let good = ["ops/a/n/1.json", "ops/a/n/2.json", "ops/b/n/1.json", "authority/00000001.json"]
        try medium.write(good.map { MediumWrite(path: $0, bytes: Data($0.utf8)) })
        try Data([7]).write(to: outside.appendingPathComponent("target.json"))
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("ops/a/n/3.json"),
                                                   withDestinationURL: outside.appendingPathComponent("target.json"))
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("ops/c"), withDestinationURL: outside)
        try Data().write(to: root.appendingPathComponent("ops/a/n/.4.json.icloud"))
        let asked = good + ["ops/a/n/3.json", "ops/c/target.json", "ops/a/n/4.json", "ops/a/n/missing.json", "../x.json"]
        let found = try medium.read(asked)
        #expect(Set(found.keys) == Set(good))
        for path in good { #expect(found[path] == (try medium.read(path)), "\(path)") }
    }

    /// One listing finds everything iCloud holds, so all of it can be asked for at once. A folder it holds counts as one
    /// until it arrives and shows what is in it. (Placeholders stand in for iCloud: its own "dataless" flag can't be set
    /// by a test.)
    @Test func aListingFindsEveryFileICloudHoldsAtOnce() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write(["authority/00000001.json", "ops/a/n/1.json"].map { MediumWrite(path: $0, bytes: Data($0.utf8)) })
        let held = ["authority/.00000002.json.icloud", "ops/a/n/.2.json.icloud", "ops/a/n/.3.json.icloud", ".receipts.icloud"]
        for path in held { try Data().write(to: root.appendingPathComponent(path)) }
        #expect(throws: StorageError.downloading(4)) { try medium.listing() }
        #expect(throws: StorageError.downloading(2)) { try medium.listing(prefix: "ops/") }
        for path in held.prefix(3) { try FileManager.default.removeItem(at: root.appendingPathComponent(path)) }
        #expect(throws: StorageError.downloading(1)) { try medium.listing() }
        try FileManager.default.removeItem(at: root.appendingPathComponent(held[3]))
        #expect(try medium.listing().map(\.path) == ["authority/00000001.json", "ops/a/n/1.json"])
    }

    @Test func aFolderICloudCallsNotDownloadedStillCountsItsFiles() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write([MediumWrite(path: "ops/a/n/1.json", bytes: Data([1]))])
        let held = root.appendingPathComponent("ops/a/n/.2.json.icloud")
        let second = root.appendingPathComponent("ops/a/n/.3.json.icloud")
        for url in [held, second] { try Data().write(to: url) }
        for status in [URLUbiquitousItemDownloadingStatus.notDownloaded, .downloaded, .current] {
            medium.folderStatus = { status }
            #expect(throws: StorageError.downloading(2)) { try medium.listing() }
        }
        try FileManager.default.removeItem(at: held)
        medium.folderStatus = { .notDownloaded }
        #expect(throws: StorageError.downloading(1)) { try medium.listing() }
        try FileManager.default.removeItem(at: second)
        #expect(throws: StorageError.downloading(1)) { try medium.listing() }
        #expect(throws: StorageError.downloading(1)) { try medium.read("ops/a/n/1.json") }
        medium.folderStatus = { .downloaded }
        #expect(try medium.listing().map(\.path) == ["ops/a/n/1.json"])
        #expect(try medium.read("ops/a/n/1.json") == Data([1]))
    }

    @Test func anICloudPlaceholderIsUnavailableNeverAbsent() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let library = root.appendingPathComponent("library")
        let medium = FolderMedium(folder: library, coordinated: false)
        #expect(try medium.listing().isEmpty)
        try FileManager.default.createDirectory(at: library.appendingPathComponent("authority"), withIntermediateDirectories: true)
        try Data().write(to: library.appendingPathComponent("authority/.00000002.json.icloud"))
        #expect(throws: StorageError.downloading(1)) { _ = try medium.listing() }
        #expect(throws: StorageError.downloading(1)) { _ = try medium.read("authority/00000002.json") }
        #expect(throws: StorageError.downloading(1)) {
            try medium.write([MediumWrite(path: "authority/00000002.json", bytes: Data([2]))])
        }
    }

    @Test(.enabled(if: FileCoordinationProbe.available, FileCoordinationProbe.reason))
    func theCoordinatedPathWorksAndAWriteWakesTheObserver() async throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root)
        var iterator = medium.changes().makeAsyncIterator()
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1]))])
        #expect(await iterator.next() != nil, "a hint arrives after a write")
        #expect(try medium.read("authority/00000001.json") == Data([1]))
    }

    /// A coordinator that is not told about this medium's own presenter waits on it: about half a second per write.
    /// 0.5.3 and earlier paid that on every write while a session watched its folder.
    @Test(.enabled(if: FileCoordinationProbe.available, FileCoordinationProbe.reason))
    func aWriteDoesNotWaitOnThisMediumsOwnPresenter() async throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root)
        let watching = medium.changes()
        var durations: [Duration] = []
        for index in 0..<5 {
            let started = ContinuousClock.now
            try medium.write([MediumWrite(path: "ops/a/listening/\(index)-x.json", bytes: Data([UInt8(index)]))])
            durations.append(ContinuousClock.now - started)
        }
        let median = durations.sorted()[2]
        #expect(median < .milliseconds(200), "a coordinated write waited \(median) with an observer open")
        withExtendedLifetime(watching) {}
    }

    @Test(.enabled(if: FileCoordinationProbe.available, FileCoordinationProbe.reason))
    func everyObserverHearsAWriteAndOneEndingLeavesTheOthers() async throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root)
        var first = medium.changes().makeAsyncIterator()
        var second = medium.changes().makeAsyncIterator()
        let thirdStream = medium.changes()
        let third = Task { for await _ in thirdStream {} }
        try medium.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1]))])
        #expect(await first.next() != nil)
        #expect(await second.next() != nil)
        third.cancel()
        _ = await third.value
        let registered = NSFileCoordinator.filePresenters.contains { $0.presentedItemURL == medium.folder }
        #expect(registered, "the presenter stays registered while other streams are open")
        try medium.write([MediumWrite(path: "authority/00000002.json", bytes: Data([2]))])
        #expect(await first.next() != nil, "the remaining observers still hear writes")
        #expect(await second.next() != nil)
    }

    /// Another writer's change reaches this medium through its presenter, not through `signal()`.
    @Test(.enabled(if: FileCoordinationProbe.available, FileCoordinationProbe.reason), .timeLimit(.minutes(1)))
    func anotherWritersChangeReachesTheObserverThroughThePresenter() async throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let watched = FolderMedium(folder: root)
        try watched.write([MediumWrite(path: "authority/00000001.json", bytes: Data([1]))])
        var hints = watched.changes().makeAsyncIterator()
        try FolderMedium(folder: root).write([MediumWrite(path: "authority/00000002.json", bytes: Data([2]))])
        #expect(await hints.next() != nil, "a write by another medium wakes this medium's observer")
    }
}

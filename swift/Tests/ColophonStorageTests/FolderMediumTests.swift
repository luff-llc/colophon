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

    /// Two apps share the folder: one that heard an older position from a home doesn't write it over the other's newer one.
    @Test func aSlotNeverGoesBackToAnOlderPosition() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let one = FolderMedium(folder: root, coordinated: false), other = FolderMedium(folder: root, coordinated: false)
        let path = "state/a/notes/slot.json"
        func position(_ clock: Int) -> MediumWrite {
            let body = Data(#"{"clock":\#(clock)}"#.utf8).base64EncodedString()
            return MediumWrite(path: path, bytes: Data(#"{"body":"\#(body)","signature":""}"#.utf8))
        }
        try one.write([position(5)])
        try other.write([position(9)])
        try one.write([position(7), MediumWrite(path: "ops/a/notes/000000000001-b.json", bytes: Data([1]))])
        #expect(try one.read(path) == position(9).bytes)
        #expect(try one.read("ops/a/notes/000000000001-b.json") == Data([1]), "the rest of the save is written")
        try one.write([position(10)])
        #expect(try other.read(path) == position(10).bytes)
    }

    /// The many-at-once listing says exactly what one `lstat` for each entry says, over more entries than one answer holds.
    @Test func aFolderListedAtOnceIsTheFolderListedOneByOne() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        for i in 0..<3_000 { try Data(repeating: 1, count: i % 7).write(to: root.appendingPathComponent(String(format: "%012d-é-b.json", i))) }
        try Data().write(to: root.appendingPathComponent(".hidden.icloud"))
        try FileManager.default.createDirectory(at: root.appendingPathComponent("inner"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("link"), withDestinationURL: root.appendingPathComponent("inner"))
        #expect(chflags(root.appendingPathComponent("inner").path, UInt32(UF_HIDDEN)) == 0)
        let directory = try #require(try DirectoryHandle.open(root.path))
        func described(_ entries: [DirectoryHandle.Entry]) -> [String] {
            entries.map { "\($0.name) \($0.isDirectory) \($0.isSymlink) \($0.isRegular) \($0.info.st_ino) \($0.isRegular ? $0.info.st_size : 0) \($0.info.st_mtimespec.tv_sec).\($0.info.st_mtimespec.tv_nsec) \($0.info.st_flags)" }.sorted()
        }
        let all = described(try directory.entries())
        #expect(all.count == 3_003)
        #expect(all == described(try directory.entriesOneByOne()))
        #expect(all == described(try directory.entries()), "a handle lists again from the start")
    }

    /// The call that lists many at once failing in any way, at first or after some answers, changes nothing in the listing.
    @Test(arguments: [EIO, EPERM, ENOTSUP, EINVAL, ERANGE, EDEADLK, -1, -2, -3, -4], [1, 2])
    func aListingThatFailsAtOnceIsMadeOneByOne(code: Int32, call: Int) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        for i in 0..<3_000 { try Data(repeating: 1, count: i % 7).write(to: root.appendingPathComponent(String(format: "%040d.json", i))) }
        let directory = try #require(try DirectoryHandle.open(root.path))
        var calls = 0
        let entries = try directory.entries { fd, wanted, buffer, size, options in
            calls += 1
            guard calls == call else { return getattrlistbulk(fd, wanted, buffer, size, options) }
            if code > 0 { errno = code; return -1 }
            let count = getattrlistbulk(fd, wanted, buffer, size, options)
            switch code {
            case -1: buffer.storeBytes(of: 0, as: UInt32.self) // a record of no length
            case -2: buffer.storeBytes(of: UInt32.max, as: UInt32.self) // one past the buffer
            case -3: // a record without a name
                let given = buffer.loadUnaligned(fromByteOffset: 4, as: UInt32.self)
                buffer.storeBytes(of: given & ~UInt32(ATTR_CMN_NAME), toByteOffset: 4, as: UInt32.self)
            default: buffer.storeBytes(of: Int32.max, toByteOffset: 24, as: Int32.self) // a name somewhere else
            }
            return count
        }
        #expect(calls == call)
        #expect(entries.map(\.name).sorted() == (0..<3_000).map { String(format: "%040d.json", $0) })
        #expect(entries.allSatisfy { $0.isRegular })
    }

    /// When the listing one by one fails too, its error is the one the library reports.
    @Test func aListingThatFailsBothWaysSaysTheRealError() throws {
        let closed = DirectoryHandle(fd: -1)
        #expect(throws: FolderFiles.failure(EBADF, "directory")) { _ = try closed.entries() }
    }

    @Test func onlyPlainRelativePathsAreRecords() {
        for path in ["a", "ops/a/b.json", String(repeating: "a", count: 255), "a.b/c."] { #expect(throws: Never.self) { try RecordPaths.validate(path) } }
        let long = Array(repeating: String(repeating: "a", count: 127), count: 4).joined(separator: "/")
        for path in ["", "/a", "a/", "a//b", ".a", "a/.b", "a\\b", "a\0b", String(repeating: "a", count: 256), long + "/aa"] {
            #expect(throws: StorageError.self) { try RecordPaths.validate(path) }
        }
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

    private func packNames(_ root: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("packs").path).filter { $0.hasSuffix(".pack") }.sorted()
    }

    /// Puts a pack into the folder as another process would; `damage` changes its bytes and not its name.
    @discardableResult private func addPack(_ root: URL, _ records: [(key: String, value: Data)], damage: (inout Data) throws -> Void = { _ in }) throws -> String {
        var bytes = PackFile.encode(records: records)
        let name = FolderMedium.digest(bytes) + ".pack"
        try damage(&bytes)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("packs"), withIntermediateDirectories: true)
        try bytes.write(to: root.appendingPathComponent("packs/" + name))
        return name
    }

    /// What is wrong with a pack, and the words the error has for it.
    enum BadPack: String, CaseIterable { case closed = "can’t be read", damaged = "is damaged", downloading = "iCloud download pending: 1 files" }

    /// A bad pack is never taken for an empty one: whatever it may hold throws, and what is found elsewhere is read. `known`:
    /// its list was read while it was good.
    @Test(arguments: BadPack.allCases, [true, false]) func aBadPackIsReportedAndNeverTakenForEmpty(bad: BadPack, known: Bool) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 3).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("\(bad) \(known) \($0)".utf8)) }
        let name = try addPack(root, [(ops[0].path, ops[0].bytes)])
        try addPack(root, [(ops[1].path, ops[1].bytes)])
        try medium.write([ops[2], MediumWrite(path: "requests/r.json", bytes: Data([1]))])
        if known { #expect(try medium.listing().count == 4) }
        let pack = root.appendingPathComponent("packs/" + name), whole = try Data(contentsOf: pack)
        let held = root.appendingPathComponent("packs/." + name + ".icloud")
        switch bad {
        case .closed: try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: pack.path)
        case .damaged: try whole.dropLast().write(to: pack)
        case .downloading: try FileManager.default.moveItem(at: pack, to: held)
        }

        func reported(_ body: () throws -> Void) {
            #expect { try body() } throws: { error in
                let words = error.localizedDescription
                return words.contains(bad.rawValue) && (bad == .downloading || words.contains(name))
            }
        }
        reported { _ = try medium.listing() }
        reported { _ = try medium.listing(prefix: "ops/") }
        #expect(try medium.listing(prefix: "requests/").map(\.path) == ["requests/r.json"], "no pack holds these")
        for write in ops.dropFirst() { #expect(try medium.read(write.path) == write.bytes) }
        #expect(try medium.read(ops.map(\.path)) == [ops[1].path: ops[1].bytes, ops[2].path: ops[2].bytes])
        reported { _ = try medium.read(ops[0].path) }
        reported { _ = try medium.read("ops/a/4.json") }
        let other = MediumWrite(path: "ops/a/4.json", bytes: Data([4]))
        reported { try medium.write([other]) }
        try medium.write([ops[1], MediumWrite(path: "requests/s.json", bytes: Data([2]))])
        let before = try packNames(root)
        reported { try medium.pack(minimumLoose: 1, maximumPacks: 0) }
        #expect(try packNames(root) == before && FileManager.default.fileExists(atPath: root.appendingPathComponent(ops[2].path).path))

        switch bad {
        case .closed: try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: pack.path)
        case .damaged: try whole.write(to: pack)
        case .downloading: try FileManager.default.moveItem(at: held, to: pack)
        }
        try medium.write([other])
        #expect(try medium.listing().count == 6 && medium.read(ops[0].path) == ops[0].bytes)
    }

    /// Two packs that disagree about a record: the first in name order answers, listed and read, alone or with others.
    /// When it can't be opened any more nothing answers in its place.
    @Test func theFirstOfTwoPacksThatDisagreeAnswersOrNothingDoes() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let one = Data("disagree 1".utf8), two = Data("disagree 2".utf8), both = ["ops/x", "ops/y"]
        let names = try [one, two].map { bytes in
            (bytes, try addPack(root, both.map { ($0, bytes) } + [("ops/" + String(decoding: bytes.suffix(1), as: UTF8.self), bytes)]))
        }.sorted { $0.1 < $1.1 }
        let (first, name) = names[0], second = names[1].0
        let own = "ops/" + String(decoding: second.suffix(1), as: UTF8.self)
        #expect(try medium.listing().filter { both.contains($0.path) }.map(\.version) == ["pack:" + name, "pack:" + name])
        #expect(try medium.read("ops/x") == first && medium.read(both) == ["ops/x": first, "ops/y": first])
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: root.appendingPathComponent("packs/" + name).path)
        #expect(throws: StorageError.self) { try medium.listing() }
        #expect(throws: StorageError.self) { try medium.read("ops/x") }
        #expect(try medium.read(both + [own]) == [own: second])
        #expect(throws: StorageError.self) { try medium.write([MediumWrite(path: "ops/x", bytes: second)]) }
    }

    /// Packs whose details can't be read are bad ones too, and keep no loose record from being read.
    @Test func packsWhoseDetailsCannotBeReadAreReported() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let name = try addPack(root, [("ops/a", Data("details".utf8))])
        try medium.write([MediumWrite(path: "ops/b", bytes: Data([2]))])
        let packs = root.appendingPathComponent("packs").path
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: packs)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: packs) }
        #expect(try medium.read(["ops/a", "ops/b"]) == ["ops/b": Data([2])])
        #expect { try medium.listing() } throws: { $0.localizedDescription.contains(name) }
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: packs)
        #expect(try medium.read(["ops/a", "ops/b"]) == ["ops/b": Data([2])])
        #expect(throws: StorageError.self) { try medium.listing() }
    }

    /// A list that doesn't check out as a whole is no list: one damaged length, a cut or longer file, a count too many.
    @Test func aPacksListChecksOutAsAWholeOrNotAtAll() throws {
        let bytes = PackFile.encode(records: [("ops/a", Data([1, 2])), ("ops/b", Data([3, 4]))])
        #expect(PackFile.index(bytes, size: bytes.count)?.paths == ["ops/a", "ops/b"])
        #expect(PackFile.index(bytes, size: bytes.count - 1) == nil)
        #expect(PackFile.index(bytes, size: bytes.count + 1) == nil)
        let ends = try ["ops/a", "ops/b"].map { try #require(bytes.range(of: Data($0.utf8))).upperBound }
        // Of each record its offset and its length, and the count of all.
        for (at, value) in ends.flatMap({ [($0, UInt8(1)), ($0 + 4, UInt8(1))] }) + [(8, 1), (8, 3), (11, 255)] {
            var damaged = bytes
            damaged[at] = value
            #expect(PackFile.index(damaged, size: damaged.count) == nil, "byte \(at)")
        }
        #expect(PackFile.index(PackFile.encode(records: [("state/a", Data([1]))]), size: 32) == nil, "no pack holds a live slot")
    }

    /// A pack's list is kept for its own folder only: a damaged copy elsewhere changes nothing here.
    @Test func aPacksListIsKeptForItsFolder() throws {
        let root = try folder(), elsewhere = try folder()
        defer { for url in [root, elsewhere] { try? FileManager.default.removeItem(at: url) } }
        let records = [(key: "ops/a", value: Data("kept".utf8))]
        try addPack(elsewhere, records) { $0.replaceSubrange(try #require($0.range(of: Data("ops/a".utf8))), with: Data("ops/x".utf8)) }
        _ = try FolderMedium(folder: elsewhere, coordinated: false).listing()
        try addPack(root, records)
        #expect(try FolderMedium(folder: root, coordinated: false).listing().map(\.path) == ["ops/a"])
    }

    /// A loose record that can't be read is not answered from a pack: its bytes may be other ones.
    @Test func anUnreadableRecordIsNotAnsweredFromAPack() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try addPack(root, [("ops/a/1.json", Data([1])), ("ops/a/2.json", Data([2]))])
        try medium.write([MediumWrite(path: "ops/a/3.json", bytes: Data([3]))])
        let file = root.appendingPathComponent("ops/a/1.json")
        try Data("theirs".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
        #expect(throws: StorageError.self) { try medium.read("ops/a/1.json") }
        #expect(try medium.read((1 ... 3).map { "ops/a/\($0).json" }) == ["ops/a/2.json": Data([2]), "ops/a/3.json": Data([3])])
    }

    /// The largest record that fits a pack is packed; one a byte larger stays loose and holds up none after it.
    @Test func aRecordTooLargeForAPackStaysLoose() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let overhead = PackFile.encode(records: [("ops/a/2.json", Data())]).count
        let fits = MediumWrite(path: "ops/a/2.json", bytes: Data(repeating: 2, count: PackFile.targetBytes - overhead))
        let tooLarge = MediumWrite(path: "ops/a/1.json", bytes: Data(repeating: 1, count: fits.bytes.count + 1))
        let largest = MediumWrite(path: "ops/a/0.json", bytes: Data(repeating: 3, count: RecordPaths.maximumBytes))
        for write in [largest, tooLarge, fits] { try medium.write([write]) }
        #expect(try medium.pack(minimumLoose: 1, maximumMoved: 1) == 1)
        #expect(try medium.pack(minimumLoose: 1) == 0)
        #expect(try medium.packablePaths() == [largest.path, tooLarge.path] && medium.listing().count == 3)
        for write in [largest, tooLarge, fits] { #expect(try medium.read(write.path) == write.bytes, "\(write.path)") }
    }

    /// A loose record that another program replaces, also with the same bytes, or writes into while it is being packed
    /// stays as that program left it.
    @Test(arguments: ["xx 3", "op 3", nil]) func aRecordChangedWhileItIsPackedStaysLoose(replacement: String?) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 5).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) }
        try medium.write(ops)
        medium.batchHook = { step in
            guard step == .recorded else { return }
            let file = root.appendingPathComponent("ops/a/3.json")
            if let replacement { try Data(replacement.utf8).write(to: file, options: .atomic); return }
            let handle = try FileHandle(forWritingTo: file)
            try handle.write(contentsOf: Data("xx".utf8)); try handle.close()
        }
        #expect(try medium.pack(minimumLoose: 1) == 4)
        medium.batchHook = nil
        #expect(try medium.read("ops/a/3.json") == Data((replacement ?? "xx 3").utf8))
        #expect(try medium.packablePaths() == ["ops/a/3.json"] && medium.listing().count == 5)
        #expect(try medium.read("ops/a/2.json") == ops[1].bytes)
    }

    /// Records go from where they were only once their new pack reads back as it was written: loose ones, and merged packs.
    @Test(arguments: [false, true]) func recordsStayWhenTheirNewPackIsDamaged(merging: Bool) throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 5).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) }
        if merging { for write in ops { try addPack(root, [(write.path, write.bytes)]) } } else { try medium.write(ops) }
        let names = merging ? try packNames(root) : []
        medium.batchHook = { [self] step in
            guard step == .applied(0) else { return }
            let new = try #require(try packNames(root).first { !names.contains($0) })
            let handle = try FileHandle(forWritingTo: root.appendingPathComponent("packs/" + new))
            try handle.write(contentsOf: Data("x".utf8)); try handle.close()
        }
        #expect(throws: StorageError.self) { try medium.pack(minimumLoose: 1, maximumPacks: 1) }
        medium.batchHook = nil
        #expect(try packNames(root) == names && medium.listing().count == 5, "the damaged pack is gone")
        #expect(try medium.pack(minimumLoose: 1, maximumPacks: 1) == 5)
        #expect(try packNames(root).count == 1)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// Handed no loose records, a run merges the packs that are there and packs none: apps that can't read a pack may share
    /// the folder (`SessionWorker.makesPacks`). The merged pack is one any build that read the small ones reads.
    @Test func aRunHandedNoLooseRecordsOnlyMerges() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let loose = (1 ... 300).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data("op \($0)".utf8)) }
        try medium.write(loose)
        #expect(!medium.hasPacksToMerge())
        #expect(try medium.pack(minimumLoose: 1, candidates: []) == 0)
        #expect(!FileManager.default.fileExists(atPath: root.appendingPathComponent("packs").path))
        for n in 1 ... 9 { try addPack(root, [("ops/b/\(n).json", Data("packed \(n)".utf8))]) }
        #expect(medium.hasPacksToMerge())
        #expect(try medium.pack(minimumLoose: 1, candidates: []) == 9)
        #expect(try packNames(root).count == 1 && medium.packablePaths().count == 300)
        for n in 1 ... 9 { #expect(try medium.read("ops/b/\(n).json") == Data("packed \(n)".utf8)) }
    }

    /// One run writes one pack, so what it holds in memory is bounded; the next ones go on, with loose records first.
    @Test func aRunWritesOnePackAndTheNextGoesOn() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let ops = (1 ... 8).map { MediumWrite(path: "ops/a/\($0).json", bytes: Data(repeating: UInt8($0), count: 10 << 20)) }
        for write in ops { try medium.write([write]) }
        #expect(try medium.pack(minimumLoose: 1) == 3 && packNames(root).count == 1)
        #expect(try medium.pack(minimumLoose: 1) == 3 && medium.pack(minimumLoose: 1) == 2 && medium.pack(minimumLoose: 1) == 0)
        #expect(try packNames(root).count == 3 && medium.packablePaths().isEmpty)
        for n in 1 ... 7 { try addPack(root, [("ops/b/\(n).json", Data(repeating: UInt8(n), count: 10 << 20))]) }
        #expect(try medium.pack(maximumPacks: 1) == 3 && packNames(root).count == 8)
        while try medium.pack(maximumPacks: 1) > 0 {}
        #expect(try packNames(root).count == 6 && medium.listing().count == 15)
        for write in ops { #expect(try medium.read(write.path) == write.bytes) }
    }

    /// Packs that hold different bytes for one record, and ones whose records are damaged, are left as they are by a merge.
    @Test func packsThatDisagreeOrAreDamagedAreNotMerged() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let kept = try [addPack(root, [("ops/a.json", Data([1]))]), addPack(root, [("ops/a.json", Data([2])), ("ops/b.json", Data([3]))]),
                        addPack(root, [("ops/c.json", Data([4]))]) { $0[$0.count - 1] = 0 }]
        let merged = try [addPack(root, [("ops/d.json", Data([5]))]), addPack(root, [("ops/e.json", Data([6]))]),
                          addPack(root, [("ops/d.json", Data([5])), ("ops/f.json", Data([7]))])]
        let answer = try medium.read("ops/a.json")
        #expect(try medium.pack(maximumPacks: 1) == 3)
        let names = try packNames(root)
        #expect(names.count == 4 && Set(kept).isSubset(of: names) && Set(merged).isDisjoint(with: names))
        #expect(try medium.read("ops/a.json") == answer && medium.read("ops/f.json") == Data([7]) && medium.listing().count == 6)
        #expect(try medium.pack(maximumPacks: 1) == 0)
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
        try FileManager.default.createDirectory(at: root.appendingPathComponent("packs"), withIntermediateDirectories: true)
        let held = ["authority/.00000002.json.icloud", "ops/a/n/.2.json.icloud", "ops/a/n/.3.json.icloud", ".receipts.icloud", "packs/.b.pack.icloud"]
        for path in held { try Data().write(to: root.appendingPathComponent(path)) }
        #expect(throws: StorageError.downloading(5)) { try medium.listing() }
        #expect(throws: StorageError.downloading(2)) { try medium.listing(prefix: "ops/") }
        for path in held.prefix(3) + held.suffix(1) { try FileManager.default.removeItem(at: root.appendingPathComponent(path)) }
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

import Foundation
import Testing
@testable import ColophonKitStorage

/// `RecordMedium.removeBlobs`: the store is listed, the caller chooses and exactly that is deleted, with every other
/// process kept out from the listing to the last deletion.
struct RemoveBlobsTests {
    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("remove-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
    private let record = MediumWrite(path: "ops/a/notes/000000000001-b.json", bytes: Data([1]))
    private let first = MediumWrite(path: "blobs/" + String(repeating: "a", count: 64), bytes: Data([1, 2, 3]))
    private let second = MediumWrite(path: "blobs/" + String(repeating: "b", count: 64), bytes: Data([4, 5]))
    private let third = MediumWrite(path: "blobs/" + String(repeating: "c", count: 64), bytes: Data([6]))

    @Test func exactlyTheChosenChunksAreDeleted() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let media: [any RecordMedium] = [FolderMedium(folder: root, coordinated: false), MemoryMedium()]
        for medium in media {
            try medium.write([record, first, second, third])
            var listed: [String] = []
            let removed = try medium.removeBlobs { held in listed = held; return [third.path, first.path] }
            #expect(listed == [first.path, second.path, third.path, record.path])
            #expect(removed.chunks == 2 && removed.bytes == 4)
            #expect(try medium.listing().map(\.path) == [second.path, record.path])
            let none = try medium.removeBlobs { _ in [] }
            #expect(none.chunks == 0 && none.bytes == 0)
            #expect(try medium.listing().count == 2)
        }
    }

    @Test func aChoiceOfAnythingElseDeletesNothing() throws {
        struct Refused: Error {}
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let media: [any RecordMedium] = [FolderMedium(folder: root, coordinated: false), MemoryMedium()]
        for medium in media {
            try medium.write([record, first])
            #expect(throws: StorageError.invalidPath(record.path)) { _ = try medium.removeBlobs { _ in [first.path, record.path] } }
            #expect(throws: StorageError.invalidPath(second.path)) { _ = try medium.removeBlobs { _ in [first.path, second.path] } }
            #expect(throws: Refused.self) { _ = try medium.removeBlobs { _ in throw Refused() } }
            #expect(try medium.listing().map(\.path) == [first.path, record.path])
        }
    }

    /// Another medium over the folder has its own lock handle, as another process does.
    @Test func nobodyElseWritesBetweenTheListingAndTheDeletion() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false), other = FolderMedium(folder: root, coordinated: false)
        try medium.write([record, first])
        _ = try medium.removeBlobs { _ in
            #expect(throws: StorageError.busy) { try other.write([second]) }
            return [first.path]
        }
        try other.write([second])
        #expect(try medium.listing().map(\.path) == [second.path, record.path])
    }

    @Test func aBatchLeftBehindIsCompletedBeforeTheListing() throws {
        struct Injected: Error {}
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let writer = FolderMedium(folder: root, coordinated: false)
        try writer.write([first])
        writer.batchHook = { step in if step == .recorded { throw Injected() } }
        #expect(throws: (any Error).self) { try writer.write([record, second]) }
        var listed: [String] = []
        _ = try FolderMedium(folder: root, coordinated: false).removeBlobs { held in listed = held; return [first.path] }
        #expect(listed == [first.path, second.path, record.path])
        #expect(try writer.listing().map(\.path) == [second.path, record.path])
    }

    /// The second chunk can't be deleted: the first is gone, the rest is as it was, and the next call goes on.
    @Test func aDeletionCutShortLeavesTheRest() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        let inside = MediumWrite(path: "blobs/x/chunk", bytes: Data([7]))
        try medium.write([record, first, inside])
        let directory = root.appendingPathComponent("blobs/x").path
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory) }
        #expect(throws: StorageError.self) { _ = try medium.removeBlobs { _ in [first.path, inside.path] } }
        let reopened = FolderMedium(folder: root, coordinated: false)
        #expect(try reopened.listing().map(\.path) == [inside.path, record.path])
        #expect(try reopened.read(record.path) == record.bytes)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)
        let rest = try reopened.removeBlobs { _ in [inside.path] }
        #expect(rest.chunks == 1 && rest.bytes == 1)
    }

    /// iCloud still holds part of the library: what uses a chunk may be in it.
    @Test func nothingIsDeletedWhileICloudHoldsAFile() throws {
        let root = try folder(); defer { try? FileManager.default.removeItem(at: root) }
        let medium = FolderMedium(folder: root, coordinated: false)
        try medium.write([record, first])
        try Data().write(to: root.appendingPathComponent("ops/a/notes/.000000000002-b.json.icloud"))
        #expect(throws: StorageError.downloading(1)) { _ = try medium.removeBlobs { _ in Issue.record("asked"); return [first.path] } }
        #expect(try medium.readBlob(first.path) == first.bytes)
    }
}

import Darwin
import Foundation
import Testing
@testable import ColophonKitStorage

@Suite struct LockActivityTests {
    @Test func aHoldStartsAnActivityAndReleaseEndsIt() {
        let state = LockActivity.State()
        #expect(state.snapshot.holds == 0)
        #expect(state.snapshot.activity == nil)
        let token = LockActivity.Token("Single hold", state: state)
        #expect(state.snapshot.holds == 1)
        #expect(state.snapshot.activity != nil)
        token.release()
        #expect(state.snapshot.holds == 0)
        #expect(state.snapshot.activity == nil)
    }

    @Test func nestedHoldsShareAnActivityUntilTheLastRelease() {
        let state = LockActivity.State()
        let outer = LockActivity.Token("Outer hold", state: state)
        let activity = state.snapshot.activity
        let inner = LockActivity.Token("Inner hold", state: state)
        #expect(state.snapshot.holds == 2)
        #expect(state.snapshot.activity === activity)
        inner.release()
        #expect(state.snapshot.holds == 1)
        #expect(state.snapshot.activity === activity)
        outer.release()
        #expect(state.snapshot.holds == 0)
        #expect(state.snapshot.activity == nil)
        let next = LockActivity.Token("Next hold", state: state)
        #expect(state.snapshot.activity !== activity)
        next.release()
    }

    @Test func aDoubleReleaseDoesNotEndAnotherHold() {
        let state = LockActivity.State()
        let first = LockActivity.Token("First hold", state: state)
        let second = LockActivity.Token("Second hold", state: state)
        first.release()
        first.release()
        #expect(state.snapshot.holds == 1)
        #expect(state.snapshot.activity != nil)
        second.release()
        #expect(state.snapshot.holds == 0)
    }

    @Test func deinitReleasesAHold() {
        let state = LockActivity.State()
        var token: LockActivity.Token? = LockActivity.Token("Scoped hold", state: state)
        withExtendedLifetime(token) { #expect(state.snapshot.holds == 1) }
        token = nil
        #expect(state.snapshot.holds == 0)
        #expect(state.snapshot.activity == nil)
    }

    @Test func concurrentHoldsShareAnActivityAndCanReleaseConcurrently() async {
        let state = LockActivity.State()
        let tokens = await withTaskGroup(of: LockActivity.Token.self) { group in
            for _ in 0..<16 {
                group.addTask { LockActivity.Token("Concurrent hold", state: state) }
            }
            var tokens: [LockActivity.Token] = []
            for await token in group { tokens.append(token) }
            return tokens
        }
        #expect(state.snapshot.holds == tokens.count)
        #expect(state.snapshot.activity != nil)
        await withTaskGroup(of: Void.self) { group in
            for token in tokens { group.addTask { token.release() } }
        }
        #expect(state.snapshot.holds == 0)
        #expect(state.snapshot.activity == nil)
    }

    @Test func folderLockReleasesSharedAndExclusiveLocks() throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let opened = try DirectoryHandle.open(root.path)
        let journal = try #require(opened)
        let lockFile = root.appendingPathComponent("lock")
        for exclusive in [false, true] {
            do {
                let lock = try FolderFiles.Lock(journal, exclusive: exclusive)
                try withExtendedLifetime(lock) {
                    let sharedAvailable = try canLock(lockFile, LOCK_SH)
                    let exclusiveAvailable = try canLock(lockFile, LOCK_EX)
                    #expect(sharedAvailable == !exclusive)
                    #expect(!exclusiveAvailable)
                }
            }
            let released = try canLock(lockFile, LOCK_EX)
            #expect(released)
        }
    }

    @Test func folderMediumReadAndWriteReleaseTheirLocks() throws {
        let root = try folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let lockFile = root.appendingPathComponent(FolderMedium.journalName).appendingPathComponent("lock")
        let medium = FolderMedium(folder: root, coordinated: false)
        medium.batchHook = { step in
            if step == .recorded {
                let available = try canLock(lockFile, LOCK_SH)
                #expect(!available)
            }
        }
        let record = MediumWrite(path: "authority/00000001.json", bytes: Data([1]))
        try medium.write([record])
        let afterWrite = try canLock(lockFile, LOCK_EX)
        #expect(afterWrite)
        let read = try medium.read(record.path)
        #expect(read == record.bytes)
        let listing = try medium.listing()
        #expect(listing.count == 1)
        let afterRead = try canLock(lockFile, LOCK_EX)
        #expect(afterRead)
    }

    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("lock-activity-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }
}

private func canLock(_ url: URL, _ mode: Int32) throws -> Bool {
    let fd = Darwin.open(url.path, O_RDWR | O_CLOEXEC)
    guard fd >= 0 else { throw FolderFiles.failure(errno, url.path) }
    defer { close(fd) }
    if flock(fd, mode | LOCK_NB) == 0 { return true }
    let code = errno
    guard code == EWOULDBLOCK else { throw FolderFiles.failure(code, url.path) }
    return false
}

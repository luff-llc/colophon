import CryptoKit
import Foundation
import Testing
@testable import ColophonSession

/// Freeing the space of files nothing uses (`collectBlobGarbage`), and storing the chunks of a published file again. The
/// core's own rules are tested in `v05_engine_unused.rs`; here, what the session and its store do with the answer.
@MainActor struct UnusedFilesTests {
    private let namespace = "reading.saved"
    private func bytes(_ count: Int, seed: UInt8) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ Int(seed)) }) }
    private func chunks(_ medium: MemoryMedium) -> Set<String> { Set(medium.snapshot().keys.filter { $0.hasPrefix("blobs/") }) }

    /// The home, with something that happens once, before it answers the first question about a chunk.
    private actor MeanwhileHome: HomeTransport {
        private let home: SimHome
        private var meanwhile: (@Sendable () async throws -> Void)?
        init(_ home: SimHome) { self.home = home }
        func once(_ event: @escaping @Sendable () async throws -> Void) { meanwhile = event }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            if request.method == .get, request.url.contains("/records/blobs/"), let event = meanwhile {
                meanwhile = nil
                try await event()
            }
            return try await home.send(request)
        }
    }

    private func connected() async throws -> (Device, SimHome, MeanwhileHome) {
        let home = SimHome(), transport = MeanwhileHome(home)
        let make: @Sendable (String) async throws -> Data = { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: Int64(Date().timeIntervalSince1970 * 1000) - 5000)
        }
        let device = Device(homes: [HomeConfiguration(endpoint: URL(string: home.base + "/")!, label: "Home", request: make, transport: transport)],
                            createWithoutHome: false)
        await device.session.create()
        device.session.stopSync()
        try #require(device.session.phase == .ready, "\(device.session.phase) \(device.session.lastError ?? "")")
        return (device, home, transport)
    }

    /// Puts a file of two chunks, releases it and syncs. Returns its descriptor, content and chunks.
    private func unusedFile(_ device: Device, seed: UInt8 = 9) async throws -> (blob: ColophonBlob, content: Data, chunks: Set<String>) {
        let before = chunks(device.medium), content = bytes(70_000, seed: seed)
        let blob = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "image")
        try await device.session.setBlobReference(blob, reference: "image", retain: false)
        try #require(await device.session.syncNow())
        try #require(device.session.homeFaults.isEmpty, "a pass with a fault proves nothing: \(device.session.homeFaults)")
        return (blob, content, chunks(device.medium).subtracting(before))
    }

    @Test func onlyTheChunksOfAnUnusedFileLeaveAndOnlyWhenAsked() async throws {
        let (device, home, _) = try await connected()
        let kept = try await device.session.putBlob(bytes(70_000, seed: 1), namespace: namespace, mediaType: "text/plain", reference: "a")
        let keptChunks = chunks(device.medium)
        #expect(try await device.session.collectBlobGarbage() == BlobCollection(), "everything is in use")
        let file = try await unusedFile(device)
        #expect(file.chunks.count == 2)
        #expect(await device.session.syncNow())
        #expect(chunks(device.medium) == keptChunks.union(file.chunks), "a sync deletes nothing")

        let before = device.medium.snapshot()
        let freed = try await device.session.collectBlobGarbage()
        #expect(freed == BlobCollection(removedChunks: 2, removedBytes: file.chunks.reduce(0) { $0 + (before[$1]?.count ?? 0) }))
        #expect(chunks(device.medium) == keptChunks)
        #expect(Set(before.keys).subtracting(device.medium.snapshot().keys) == file.chunks, "nothing but its chunks was deleted")
        #expect(Set(home.holds(prefix: "blobs/")).isSuperset(of: file.chunks), "the home keeps its copy")
        #expect(await device.session.blobAvailability(namespace: namespace, digest: kept.digest) == .available)
        #expect(try await device.session.collectBlobGarbage() == BlobCollection(), "nothing is left to free")

        try await device.session.setBlobReference(file.blob, reference: "again", retain: true)
        #expect(try await device.session.blobData(namespace: namespace, digest: file.blob.digest) == file.content, "used again, it is downloaded again")
    }

    @Test func aHomeThatLacksAChunkKeepsItHere() async throws {
        let (device, home, _) = try await connected()
        let file = try await unusedFile(device)
        let lost = try #require(file.chunks.sorted().first)
        home.answer = { $0.method == .get && $0.url.hasSuffix(lost) ? HttpAnswer(status: 404, headers: [], body: Data()) : nil }
        #expect(try await device.session.collectBlobGarbage().removedChunks == 1)
        #expect(chunks(device.medium) == [lost], "this can be the last copy")
        home.answer = nil
        #expect(try await device.session.collectBlobGarbage().removedChunks == 1)
        #expect(chunks(device.medium).isEmpty)
    }

    @Test func aHomeThatCannotBeReachedFreesNothing() async throws {
        let (device, home, _) = try await connected()
        let file = try await unusedFile(device)
        home.online = false
        #expect(try await device.session.collectBlobGarbage() == BlobCollection())
        #expect(chunks(device.medium) == file.chunks)
        guard case .offline = device.session.syncState else { Issue.record("expected offline, got \(device.session.syncState)"); return }
    }

    /// The first chunk of a file whose manifest is not published yet looks like this to everyone else.
    @Test func aChunkWrittenDuringTheCheckStays() async throws {
        let (device, _, transport) = try await connected()
        _ = try await unusedFile(device)
        let content = bytes(500, seed: 77)
        let written = "blobs/" + SHA256.hash(data: content).map { String(format: "%02x", $0) }.joined()
        let medium = device.medium
        await transport.once { try medium.write([MediumWrite(path: written, bytes: content)]) }
        #expect(try await device.session.collectBlobGarbage().removedChunks == 2)
        #expect(chunks(device.medium) == [written])
    }

    @Test func aFileAnotherAppUsesAgainDuringTheCheckStays() async throws {
        let (device, _, transport) = try await connected()
        let app = Device(medium: device.medium, owner: device.owner)
        await app.session.restore()
        try await approveByScan(joining: app.session, approving: device.session)
        await app.session.refresh()
        try #require(app.session.phase == .ready, "\(app.session.phase) \(app.session.lastError ?? "")")
        let file = try await unusedFile(device)
        // The other app knows the file is published. Without this it depended on its folder watcher being quick enough.
        await app.session.refresh()
        let other = app.session, content = file.content, namespace = namespace
        await transport.once {
            _ = try await other.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "again")
        }
        #expect(try await device.session.collectBlobGarbage() == BlobCollection())
        #expect(chunks(device.medium) == file.chunks)
        #expect(try await app.session.blobData(namespace: namespace, digest: file.blob.digest) == content)
    }

    @Test func lockingDuringTheCheckDeletesNothing() async throws {
        let (device, _, transport) = try await connected()
        let file = try await unusedFile(device)
        let session = device.session
        await transport.once {
            Task { await session.lock() }
            try await Task.sleep(for: .seconds(60)) // locking cancels the pass
        }
        #expect(try await session.collectBlobGarbage() == BlobCollection())
        await session.lock()
        #expect(chunks(device.medium) == file.chunks)
        await session.unlock()
        #expect(try await session.collectBlobGarbage().removedChunks == 2)
    }

    /// A process that stops between two deletions leaves one chunk of the file.
    @Test func anInterruptedDeletionLeavesALibraryThatOpens() async throws {
        let (device, _, _) = try await connected()
        let file = try await unusedFile(device)
        await device.session.lock()
        device.medium.remove(try #require(file.chunks.sorted().first))
        let again = device.relaunch()
        await again.restore()
        again.stopSync()
        #expect(again.phase == .ready, "\(again.phase) \(again.lastError ?? "")")
        #expect(await again.blobAvailability(namespace: namespace, digest: file.blob.digest) == .missing(presentChunks: 1, totalChunks: 2))
        #expect(try await again.collectBlobGarbage().removedChunks == 1, "the next call finishes it")
        #expect(chunks(device.medium).isEmpty)
    }

    /// The device's key, with something that happens once, right before the next record is signed.
    private actor MeanwhileKeys: AsyncKeyProvider {
        private let keys = SoftwareKeys()
        private var meanwhile: (@Sendable () -> Void)?
        func once(_ event: @escaping @Sendable () -> Void) { meanwhile = event }
        func publicKeys() async throws -> KeyPublicPoints { try await keys.publicKeys() }
        func sign(body: Data) async throws -> Data {
            meanwhile?(); meanwhile = nil
            return try keys.sign(body: body)
        }
        func sharedSecret(peer: Data) async throws -> SecretBytes { try await keys.sharedSecret(peer: peer) }
    }

    /// Freeing space deletes the chunks after `putBlob` saw them and before its reference is written.
    @Test func chunksFreedWhileTheFileIsPutAgainAreStoredAgain() async throws {
        let keys = MeanwhileKeys(), device = Device(keys: keys), content = bytes(70_000, seed: 6)
        await device.session.create()
        let blob = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "a")
        try await device.session.setBlobReference(blob, reference: "a", retain: false)
        let medium = device.medium, freed = chunks(medium)
        #expect(freed.count == 2)
        await keys.once { for path in freed { medium.remove(path) } }
        _ = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "b")
        #expect(chunks(medium) == freed)
        #expect(try await device.session.blobData(namespace: namespace, digest: blob.digest) == content)
    }

    /// Two apps on one folder save the same file. The second one had stored its chunks when the first one's records arrived, and
    /// its write was refused as out of date.
    @Test func aFileAnotherAppPublishesMeanwhileIsSavedOnceMore() async throws {
        let device = Device(), content = bytes(70_000, seed: 8), medium = device.medium
        await device.session.create()
        // The other app works on a copy of the folder, so that what it wrote arrives at once, at a moment this test picks.
        let app = Device(medium: medium.copy(), owner: device.owner)
        await app.session.restore()
        try await approveByScan(joining: app.session, approving: device.session)
        let before = medium.snapshot()
        try app.medium.write(before.map { MediumWrite(path: $0.key, bytes: $0.value) })
        await app.session.refresh()
        try #require(app.session.phase == .ready, "\(app.session.phase) \(app.session.lastError ?? "")")
        let theirs = try await app.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "theirs")
        let written = app.medium.snapshot().filter { before[$0.key] == nil }.map { MediumWrite(path: $0.key, bytes: $0.value) }
        try #require(!written.isEmpty)
        let mine = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "mine") { progress in
            if progress.stage == .storing, progress.completed == progress.total { try? medium.write(written) }
        }
        try #require(written.allSatisfy { medium.snapshot()[$0.path] == $0.bytes }, "the other app's file arrived")
        #expect(mine.digest == theirs.digest)
        #expect(device.session.lastError == nil)
        // Each reference stands on its own: the file stays while one of them does.
        try await device.session.setBlobReference(theirs, reference: "theirs", retain: false)
        #expect(await device.session.blobAvailability(namespace: namespace, digest: mine.digest) == .available)
        #expect(try await device.session.blobData(namespace: namespace, digest: mine.digest) == content)
    }

    @Test func puttingAPublishedFileAgainStoresTheChunksThatAreMissing() async throws {
        let device = Device()
        await device.session.create()
        let content = bytes(200_000, seed: 5)
        let blob = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "a")
        let whole = device.medium.snapshot().filter { $0.key.hasPrefix("blobs/") }
        #expect(whole.count == 4)
        for path in whole.keys.sorted().prefix(2) { device.medium.remove(path) }
        #expect(await device.session.blobAvailability(namespace: namespace, digest: blob.digest) == .missing(presentChunks: 2, totalChunks: 4))
        let again = try await device.session.putBlob(content, namespace: namespace, mediaType: "text/plain", reference: "b")
        #expect(again.digest == blob.digest)
        #expect(device.medium.snapshot().filter { $0.key.hasPrefix("blobs/") } == whole, "exactly the chunks the manifest names")

        for path in whole.keys { device.medium.remove(path) }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try content.write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        _ = try await device.session.putBlob(contentsOf: file, namespace: namespace, mediaType: "text/plain", reference: "c")
        #expect(device.medium.snapshot().filter { $0.key.hasPrefix("blobs/") } == whole)
        #expect(try await device.session.blobData(namespace: namespace, digest: blob.digest) == content)
    }
}

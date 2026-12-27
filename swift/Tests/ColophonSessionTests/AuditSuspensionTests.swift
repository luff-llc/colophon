import Foundation
import Testing
@testable import ColophonSession

/// A medium whose batch reads the app's suspension refuses, as `LockActivity` refuses every new lock once background
/// time has ended (`StorageError.busy` while stopping).
private final class SuspendableMedium: RecordMedium, @unchecked Sendable {
    let base: MemoryMedium
    private let lock = NSLock()
    private var refusing = false
    init(_ base: MemoryMedium) { self.base = base }
    var stopping: Bool { lock.withLock { refusing } }
    func refuse(_ on: Bool) { lock.withLock { refusing = on } }
    func listing() throws -> [MediumEntry] { try base.listing() }
    func read(_ path: String) throws -> Data {
        if stopping { throw StorageError.busy }
        return try base.read(path)
    }
    func read(_ paths: [String]) throws -> [String: Data] {
        if stopping { throw StorageError.busy }
        return try base.read(paths)
    }
    func readBlob(_ path: String) throws -> Data { try base.readBlob(path) }
    func write(_ writes: [MediumWrite]) throws { try base.write(writes) }
    func changes() -> AsyncStream<Void> { base.changes() }
}

/// PR 195's fault: iOS suspends the app during the rolling integrity audit, the read is refused, and the audit took that
/// for an unreadable record, so the engine was poisoned and the library stopped until it was opened again.
@MainActor struct AuditSuspensionTests {
    @Test func anAuditReadRefusedWhileSuspendingKeepsTheEngineAndIsTriedAgain() async throws {
        let device = Device()
        await device.session.create()
        try #require(device.session.phase == .ready)
        let account = try #require(device.session.libraryID)
        let ownerID = try await KeyCustody.keyID(of: device.owner)
        let medium = SuspendableMedium(device.medium)
        let listing = try medium.listing().map { ListedPath(path: $0.path, version: $0.version) }
        let engine = try await ColophonEngine.open(source: MediumSource(medium, stopping: { medium.stopping }), listing: listing,
            identity: AccountIdentity(kind: .controller, id: ownerID), account: account, namespaces: ["reading.saved"],
            deviceKey: try SecretBytes.random(count: 32), nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        let custody = try await KeyCustody([device.owner])
        let slot = try #require(try await engine.run { try $0.slots() }.first { $0.controllers.contains { $0.id == ownerID } })
        let inputs = try await engine.run { try $0.beginUnlockSlot(index: slot.index) }
        _ = try await engine.finishUnlockSlot(index: slot.index, secrets: try await custody.answer(unlock: inputs))
        let held = try await engine.run { try $0.stats().heldPaths }

        medium.refuse(true)
        var refused: ColophonError?
        do { _ = try await engine.run { try $0.verifyBatch(limit: held) } } catch let error as ColophonError { refused = error }
        #expect(refused?.isStorageSuspended == true)
        #expect(ColophonSession.isSuspension(try #require(refused)))
        // The engine still answers: nothing was found wrong.
        #expect(try await engine.run { try $0.stats().heldPaths } == held)

        medium.refuse(false)
        let retry = try await engine.run { try $0.verifyBatch(limit: held) }
        #expect(retry.checked == held)
        #expect(retry.remaining == 0)
        await engine.lock()
    }

    @Test func aBusyLockOutsideSuspensionIsStillAnUnreadableRecord() throws {
        let medium = SuspendableMedium(MemoryMedium())
        medium.refuse(true)
        let source = MediumSource(medium, stopping: { false })
        #expect(throws: StorageError.busy) { _ = try source.readMany(paths: ["ops/a"]) }
        let suspended = MediumSource(medium, stopping: { true })
        var thrown: (any Error)?
        do { _ = try suspended.readMany(paths: ["ops/a"]) } catch { thrown = error }
        #expect(ColophonError.wrap(try #require(thrown)) as? ColophonError == .unavailable(code: "storageSuspended", detail: "storage suspended the audit read"))
    }
}

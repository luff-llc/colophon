import Foundation
import Testing
import ColophonSession

/// The saved state's parts on disk (`CheckpointCache`): a save writes only the parts it made and keeps the earlier ones it
/// still names. A kept part that goes missing or changes between saves costs one cold open, and the next save writes it
/// again; nothing the library holds is lost.
@MainActor struct SavedPartsTests {
    private func partsFolder(_ device: Device, _ account: String) -> URL {
        device.home.appendingPathComponent("Checkpoints/\(account)/parts")
    }
    private func files(_ folder: URL) -> [String: Data] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        var out: [String: Data] = [:]
        for name in names where !name.hasPrefix(".") { out[name] = FileManager.default.contents(atPath: folder.appendingPathComponent(name).path) }
        return out
    }
    private func save(_ session: ColophonSession, _ title: String) async throws {
        let url = try #require(URL(string: "https://example.org/\(title)"))
        _ = try await session.perform(.saveLink(url: url, title: title), observed: session.observedRevision)
        try await session.flushCheckpoint()
    }
    private func holds(_ session: ColophonSession, _ titles: [String]) async throws -> Bool {
        let view = try await session.view(namespace: "reading.saved")
        return titles.allSatisfy { view.range(of: Data($0.utf8)) != nil }
    }

    @Test func aKeptPartThatIsMissingOrChangedOpensColdOnceAndIsWrittenAgain() async throws {
        let device = Device()
        await device.session.create()
        let account = try #require(device.session.libraryID)
        try await save(device.session, "First")
        let folder = partsFolder(device, account)
        let afterFirst = files(folder)
        try #require(!afterFirst.isEmpty)
        try await save(device.session, "Second")
        let afterSecond = files(folder)
        // Parts the second save still names from the first: kept, never rewritten.
        let kept = afterSecond.keys.filter { afterFirst[$0] != nil && afterFirst[$0] == afterSecond[$0] }.sorted()
        try #require(!kept.isEmpty, "a save keeps the earlier parts it still names")
        await device.session.lock()

        // Between saves: one kept part changes on disk, and another (when there is one) goes missing.
        let changed = folder.appendingPathComponent(kept[0])
        try Data("not the part".utf8).write(to: changed)
        if kept.count > 1 { try FileManager.default.removeItem(at: folder.appendingPathComponent(kept[1])) }

        let reopened = device.relaunch()
        await reopened.restore()
        #expect(reopened.phase == .ready)
        #expect(try await holds(reopened, ["First", "Second"]), "the cold open reads everything from the records")
        try await save(reopened, "Third")
        let afterThird = files(folder)
        #expect(afterThird[kept[0]] != Data("not the part".utf8), "the changed part is gone or written again")
        await reopened.lock()

        let again = device.relaunch()
        await again.restore()
        #expect(again.phase == .ready)
        #expect(try await holds(again, ["First", "Second", "Third"]))
        await again.lock()
    }
}

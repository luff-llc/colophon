@testable import ColophonHosts
import ColophonSession
import Foundation
import Testing

struct WaitingChangesToldTests {
    private let owner = String(repeating: "2", count: 32)

    @Test func aWaitingChangeIsToldOnceAcrossARelaunch() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json")
        let key = WaitingNotice(id: "k1", keys: true, dueMs: 3_600_000, stoppable: true)
        let access = WaitingNotice(id: "a1", keys: false, dueMs: 7_200_000, stoppable: true)
        let told = WaitingChangesTold(file: file)
        #expect(told.untold([key, access], library: "one") == [key, access])
        try told.mark(key.id, library: "one")
        let push = WaitingChangesTold.Push(token: Data([1, 2]), topic: "org.example.app", development: true, reaches: "iPhone")
        try told.setPush(push, library: "one")
        // A relaunch remembers, and another library's changes are its own.
        let relaunched = WaitingChangesTold(file: file)
        #expect(relaunched.untold([key, access], library: "one") == [access])
        #expect(relaunched.untold([key], library: "two") == [key])
        #expect(relaunched.push(library: "one") == push && relaunched.push(library: "two") == nil)
    }

    /// Changes of law and the key changes of an older library are both told of, in words that fit what this device can do.
    @Test func everyKindOfWaitingChangeHasItsWords() throws {
        let transition = Pending(digest: "t1", by: owner, signers: [], issuedMs: 0, anchorSeq: 1, firstSeenSeq: 1, dueMs: nil, vetoDeadlineMs: nil,
                                 fullSet: false, components: ["controllers"], removes: [], adds: [], vetoes: [], vetoable: true)
        let lets = WaitingChange(id: "l1", by: owner, issuedMs: 0, dueMs: 5_000, admits: [.init(id: owner, label: "Tablet")])
        let drops = WaitingChange(id: "l2", by: owner, issuedMs: 0, dueMs: 5_000, dropsKeys: [owner])
        let notices = SessionNotices(notices: Notices(pending: [transition], activations: [], owed: [], controllersWithoutSlot: [],
                                                      vaultRetiring: false, noHome: false), waiting: [lets, drops])
        let before = WaitingNotice.list(notices, now: Date(timeIntervalSince1970: 1)), after = WaitingNotice.list(notices, now: Date(timeIntervalSince1970: 9))
        #expect(before.map(\.id) == ["t1", "l1", "l2"])
        #expect(before[0].title == before[2].title && before[1].title != before[2].title)
        #expect(before[0].message == "Open the app to stop it if it isn't yours.")
        #expect(before[1].message.hasPrefix("It takes effect ") && before[1].message.hasSuffix("on a device that manages the library."))
        #expect(after[1].message.hasPrefix("It is about to take effect."), "the home may have recorded it later than it was signed")
    }
}

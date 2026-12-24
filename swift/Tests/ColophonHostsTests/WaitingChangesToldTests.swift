@testable import ColophonHosts
import ColophonSession
import Foundation
import Testing

struct WaitingChangesToldTests {
    @Test func aWaitingChangeIsToldOnceAndNotAtAllWhileAHomePushes() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json")
        let now = Date()
        func change(_ id: String, in seconds: Int64, drops: [String] = []) -> WaitingChange {
            WaitingChange(id: id, by: "owner", issuedMs: 0, dueMs: (Int64(now.timeIntervalSince1970) + seconds) * 1000, dropsKeys: drops)
        }
        let key = change("k1", in: 3600, drops: ["old"]), access = change("a1", in: 7200), past = change("p1", in: -60)
        #expect(key.title != access.title)

        let told = WaitingChangesTold(file: file)
        #expect(told.untold([key, access, past], library: "one", now: now) == [key, access])
        try told.mark(key, library: "one")
        // A relaunch remembers, and another library's changes are its own.
        let relaunched = WaitingChangesTold(file: file)
        #expect(relaunched.untold([key, access], library: "one", now: now) == [access])
        #expect(relaunched.untold([key], library: "two", now: now) == [key])
        try relaunched.setPushed(true, library: "one")
        #expect(relaunched.untold([access], library: "one", now: now).isEmpty)
        try relaunched.setPushed(false, library: "one")
        #expect(relaunched.untold([access], library: "one", now: now) == [access])
    }
}

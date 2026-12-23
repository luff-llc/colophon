@testable import ColophonHosts
@testable import ColophonSession
import Foundation
import Testing

struct WaitingChangesToldTests {
    @Test func aWaitingChangeIsToldOnceAndNotAtAllWhileAHomePushes() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json")
        let now = Date()
        let key = WaitingChange(id: "k1", kind: .keys, due: now.addingTimeInterval(3600))
        let access = WaitingChange(id: "a1", kind: .access, due: nil)
        let past = WaitingChange(id: "p1", kind: .access, due: now.addingTimeInterval(-1))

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

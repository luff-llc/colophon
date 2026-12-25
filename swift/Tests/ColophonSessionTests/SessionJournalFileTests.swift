import Foundation
import Testing
@testable import ColophonSession

/// The session's own small file, which an earlier version of the app may have written or may read next.
struct SessionJournalFileTests {
    /// Every field the versions up to 0.8 refuse to go without. A field is never taken out of this list.
    private let expected: Set<String> = ["left", "shownSeq", "shownTransitions", "seenActivations", "routes", "signedChanges",
                                         "answeredRemovals", "ingress"]

    @Test func earlierVersionsFindEveryFieldTheyNeed() throws {
        let bytes = try JSONEncoder().encode(SessionJournalFile())
        let fields = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let missing = expected.subtracting(fields.keys)
        #expect(missing.isEmpty)
    }

    @Test func aFileWithoutSomeFieldsIsRead() throws {
        let file = try JSONDecoder().decode(SessionJournalFile.self, from: Data(#"{"account":"a","left":true}"#.utf8))
        #expect(file.account == "a")
        #expect(file.left)
        #expect(file.signedChanges.isEmpty)
        #expect(file.ingress?.isEmpty == true)
        #expect(file.queued?.isEmpty == true)
    }

    @Test func whatAnEarlierVersionSignedIsKept() throws {
        var file = SessionJournalFile()
        file.signedChanges = ["digest": "change"]
        let again = try JSONDecoder().decode(SessionJournalFile.self, from: JSONEncoder().encode(file))
        #expect(again.signedChanges == ["digest": "change"])
    }
}

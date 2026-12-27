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

    /// The file is read field by field, so a new field must be read there too: it fails here until it is, and until it
    /// has a value below.
    @Test func everyFieldComesBack() throws {
        let file = SessionJournalFile(account: "a", left: true, shownSeq: 4, shownTransitions: ["t"], seenActivations: [5],
                                      routes: ["home": true], signedChanges: ["digest": "change"], answeredRemovals: [6],
                                      refused: [.init(seq: 7, digest: "d")],
                                      heldOff: [.init(what: "upkeep", head: "h", until: Date(timeIntervalSince1970: 8), code: "c")],
                                      queued: [UUID(): .init(path: "p", digest: "q", at: Date(timeIntervalSince1970: 9))],
                                      ingress: [UUID(): "operation"], bringIn: ["key"])
        func fields(_ file: SessionJournalFile) throws -> NSDictionary {
            try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(file)) as? NSDictionary)
        }
        let before = try fields(file)
        let after = try fields(try JSONDecoder().decode(SessionJournalFile.self, from: JSONEncoder().encode(file)))
        #expect(before == after)
        #expect(before.count == Mirror(reflecting: file).children.count)
        // Each field is given something else than it starts with, or one that isn't read would pass.
        let empty = try fields(SessionJournalFile())
        for case let (key as String, value as NSObject) in before { #expect(empty[key] as? NSObject != value, "\(key)") }
    }
}

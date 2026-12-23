import Foundation
import Testing
@testable import ColophonSession

@Suite struct LibrarySuccessorTests {
    private func successor(at: String) throws -> LibrarySuccessor {
        let json = #"{"into":"a","address":"b","at":"\#(at)","label":null}"#
        return try JSONDecoder().decode(LibrarySuccessor.self, from: Data(json.utf8))
    }

    @Test func readsTheDateWithAndWithoutFractionalSeconds() throws {
        let whole = try successor(at: "2026-12-13T08:00:00Z").combinedAt
        let fraction = try successor(at: "2026-12-13T08:00:00.250Z").combinedAt
        let expected = Date(timeIntervalSince1970: 1_797_148_800)
        #expect(whole == expected)
        let gap = fraction.map { $0.timeIntervalSince(expected) }
        #expect(gap.map { abs($0 - 0.25) < 0.001 } == true)
    }

    @Test func anUnreadableDateIsNil() throws {
        let date = try successor(at: "yesterday").combinedAt
        #expect(date == nil)
    }
}

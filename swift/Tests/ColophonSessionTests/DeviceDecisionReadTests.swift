import Foundation
import Testing
@testable import ColophonSession

/// A device record that couldn't be read is not a record that isn't there. A read refused by a refresh was taken for
/// "nothing recorded", and the person was asked again what they had already decided.
@MainActor @Suite(.serialized) struct DeviceDecisionReadTests {
    #if DEBUG
    @Test func aReadThatFailedIsNotAMissingRecord() async throws {
        let device = Device(namespaces: ["notes", ColophonSession.deviceNamespace])
        await device.session.create()
        let session = device.session, library = try #require(session.libraryID)
        let pair = LibraryPair(source: library, kept: String(repeating: "a", count: 64))
        #expect(try await session.pairDecisions(pair) == nil)
        let asked = PairDecisions(choice: .notNow, working: .earlier)
        try #require(await session.keepPairDecisions(asked, pair: pair, declaring: true))

        ColophonSession.deviceReadRefusalsForTests[library] = 5
        #expect(try await session.pairDecisions(pair) == asked)
        #expect(ColophonSession.deviceReadRefusalsForTests[library] == 0)
        ColophonSession.deviceReadRefusalsForTests[library] = .max
        await #expect(throws: SessionError.staleRevision) { _ = try await session.pairDecisions(pair) }
        await #expect(throws: SessionError.staleRevision) { _ = try await session.deviceNudge() }
        ColophonSession.deviceReadRefusalsForTests[library] = nil
        await session.lock()
        await #expect(throws: (any Error).self) { _ = try await session.pairDecisions(pair) }
    }
    #endif

    /// A record that is here and can't be made out, or that holds a choice of a later version, is unread too.
    @Test func aRecordThatCannotBeMadeOutIsNotAMissingOne() throws {
        let member = String(repeating: "b", count: 32)
        let pair = LibraryPair(source: String(repeating: "c", count: 64), kept: String(repeating: "a", count: 64))
        func record(_ fields: [String: Any]) -> [String: Any] {
            ["kind": "pair", "id": "pair:\(member):\(pair.source):\(pair.kept)", "author": member, "fields": fields.merging(["earlier": pair.source]) { own, _ in own }]
        }
        func read(_ record: [String: Any]) throws -> PairDecisions? { try ColophonSession.pairDecisions(pair, member: member, in: record) }
        #expect(try read(record(["choice": "notNow", "working": "earlier"])) == PairDecisions(choice: .notNow, working: .earlier))
        // What every version has written for a pair without a choice.
        #expect(try read(record(["bringing": false, "broughtIn": false])) == nil)
        #expect(try read(record(["bringing": false, "broughtIn": false, "working": "earlier"])) == nil)
        #expect(try read(record([:])) == nil)
        for choice in ["notNow", "separate", "bringIn"] {
            #expect(try read(record(["choice": choice, "bringing": false, "broughtIn": false]))?.choice?.rawValue == choice)
        }
        #expect(throws: (any Error).self) { _ = try read(record(["choice": "later"])) }
        #expect(throws: (any Error).self) { _ = try read(record(["choice": ["kind": "later"]])) }
        #expect(throws: (any Error).self) { _ = try read(["kind": "pair", "id": 4]) }
    }
}

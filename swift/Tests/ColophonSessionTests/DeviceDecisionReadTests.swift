import Foundation
import Testing
@testable import ColophonSession

/// A recorded decision is found although the library moves while it is read. The refused read was taken for "nothing
/// recorded", and the person was asked again what they had already decided.
@MainActor @Suite(.serialized) struct DeviceDecisionReadTests {
    @Test func aDecisionIsFoundWhileTheLibraryMoves() async throws {
        let device = Device(namespaces: ["notes", ColophonSession.deviceNamespace])
        await device.session.create()
        let session = device.session
        let pair = LibraryPair(source: try #require(session.libraryID), kept: String(repeating: "a", count: 64))
        let asked = PairDecisions(choice: .notNow, working: .earlier)
        try #require(await session.keepPairDecisions(asked, pair: pair, declaring: true))

        let other = LibraryPair(source: pair.source, kept: String(repeating: "b", count: 64))
        var reads = 0
        session.afterQueryForTests = {
            reads += 1
            guard reads == 1 else { return }
            _ = await session.keepPairDecisions(asked, pair: other, declaring: false)
        }
        #expect(await session.pairDecisions(pair) == asked)
        #expect(reads == 2)

        // A library that never stops moving is given up on, not read for ever.
        reads = 0
        session.afterQueryForTests = {
            reads += 1
            _ = await session.keepPairDecisions(PairDecisions(choice: reads % 2 == 0 ? .notNow : .separate, working: .earlier),
                                                pair: other, declaring: false)
        }
        #expect(await session.pairDecisions(pair) == nil)
        #expect(reads == 4)
        session.afterQueryForTests = nil
    }
}

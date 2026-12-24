import Foundation
import Testing
@testable import ColophonSession

/// A device record that couldn't be read is not a record that isn't there. A read refused by a refresh was taken for
/// "nothing recorded", and the person was asked again what they had already decided.
@MainActor @Suite(.serialized) struct DeviceDecisionReadTests {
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
}

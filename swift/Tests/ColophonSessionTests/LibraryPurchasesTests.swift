import Foundation
import Testing
@testable import ColophonSession

/// A proof of purchase written by one app is read back by any app that reads `library.purchases`.
@MainActor struct LibraryPurchasesTests {
    @Test func aKeptProofIsReadBack() async throws {
        let device = Device(namespaces: ["reading.saved", "library.purchases"])
        await device.session.create()
        try #require(device.session.phase == .ready, "\(device.session.phase)")
        try await device.session.ensureCatalog()
        let proof = LibraryPurchaseProof(id: "2000000123", app: "org.luff.taupe", product: "org.luff.taupe.tunnel.yearly", jws: "header.payload.signature")
        try await device.session.perform(try .libraryPurchase(proof), observed: device.session.observedRevision)
        let proofs = try await device.session.purchaseProofs()
        #expect(proofs == [proof])
    }
}

struct LibraryToolsHiddenTests {
    @Test func chatAppsNeverSeePurchaseTools() throws {
        let tools = Data(#"[{"name":"library.purchases__list"},{"name":"reading.books__list"},{"name":"library__get"}]"#.utf8)
        let kept = try JSONSerialization.jsonObject(with: try LibraryTools.withoutHidden(tools)) as? [[String: Any]]
        let names = kept?.compactMap { $0["name"] as? String } ?? []
        #expect(names == ["reading.books__list", "library__get"])
    }
}

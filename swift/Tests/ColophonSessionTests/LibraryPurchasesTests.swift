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

/// Only proofs a paid service would take are sent: live ones, and lapsed ones only while billing grace lasts.
struct LibraryPurchasesToSendTests {
    private static func jws(_ claims: [String: Double]) throws -> String {
        let payload = try JSONSerialization.data(withJSONObject: claims).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "header.\(payload).signature"
    }

    private static func ms(_ date: Date) -> Double { date.timeIntervalSince1970 * 1000 }

    @Test func aLapsedProofIsSentOnlyWhileItsGraceLasts() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let day: TimeInterval = 86_400
        let lapsed = try Self.jws(["expiresDate": Self.ms(now - day), "signedDate": Self.ms(now - 30 * day)])
        let live = LibraryPurchaseProof(id: "live", app: "a", product: "p",
                                        jws: try Self.jws(["expiresDate": Self.ms(now + day), "signedDate": Self.ms(now - 2 * day)]))
        let inGrace = LibraryPurchaseProof(id: "grace", app: "a", product: "p", jws: lapsed,
                                           renewal: try Self.jws(["gracePeriodExpiresDate": Self.ms(now + day)]))
        let graceOver = LibraryPurchaseProof(id: "over", app: "a", product: "p", jws: lapsed,
                                             renewal: try Self.jws(["gracePeriodExpiresDate": Self.ms(now - 1)]))
        let noGrace = LibraryPurchaseProof(id: "none", app: "a", product: "p", jws: lapsed,
                                           renewal: try Self.jws(["signedDate": Self.ms(now - day)]))
        let expired = LibraryPurchaseProof(id: "expired", app: "a", product: "p", jws: lapsed)
        let sent = LibraryPurchaseProof.toSend([graceOver, expired, inGrace, noGrace, live], now: now).map(\.id)
        let expected = ["live", "grace"]
        #expect(sent == expected)
    }
}

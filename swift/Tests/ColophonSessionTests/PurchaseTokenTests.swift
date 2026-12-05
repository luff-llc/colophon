import Foundation
import Testing
import ColophonSession

/// The token an app sets as `appAccountToken`: the same library gives the same UUID on every device and in every app, and
/// paid services (luff.works, the relay, a home) compute it the same way.
struct PurchaseTokenTests {
    @Test func theTokenIsTheLibrarysFirstSixteenHashBytes() {
        let token = HomeProvisioning.purchaseToken(libraryID: String(repeating: "a", count: 64))
        #expect(token.uuidString == "6D707EDE-3BF6-3393-6B8F-6FC2BB768AED")
    }
}

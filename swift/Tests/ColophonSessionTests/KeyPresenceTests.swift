import Foundation
import Security
import Testing
@testable import ColophonSession

struct KeyPresenceTests {
    @Test func onlyAMissingItemIsAbsent() {
        #expect(KeychainKeys.keyPresence { nil } == .absent)
        for status in [errSecInteractionNotAllowed, errSecAuthFailed, errSecDecode] {
            let result = KeychainKeys.keyPresence { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
            #expect(result == .unreadable)
        }
        let malformed: [[UInt8]] = [[], [1, 1], [1, 77, 0, 0, 0, 0], [1, 1, 0, 1, 1, 0, 1, 2]]
        for bytes in malformed {
            #expect(KeychainKeys.keyPresence { SecretBytes(copying: bytes) } == .unreadable)
        }
    }

    #if DEBUG || targetEnvironment(simulator)
    @Test func decodesBothStoredSoftwareKeys() {
        var item = [UInt8](repeating: 0, count: 70)
        item[0] = 1; item[1] = 1
        item[3] = 32; item[35] = 1
        item[37] = 32; item[69] = 2
        #expect(KeychainKeys.keyPresence { SecretBytes(copying: item) } == .present)
        item[69] = 0
        #expect(KeychainKeys.keyPresence { SecretBytes(copying: item) } == .unreadable)
    }
    #endif
}

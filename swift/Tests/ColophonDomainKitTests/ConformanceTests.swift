import CryptoKit
import Foundation
import Testing
import ColophonBooksKit
import ColophonListeningKit
import ColophonSavedKit
import ColophonNotesKit

let domainRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
func fixture(_ path: String) throws -> Data { try Data(contentsOf: domainRoot.appendingPathComponent(path)) }
func jsonData(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes]) }
func object(_ data: Data) throws -> [String: Any] { try #require(JSONSerialization.jsonObject(with: data) as? [String: Any]) }
func syntheticKeys(_ seed: UInt8) throws -> SoftwareKeys {
    let key = SymmetricKey(data: Data(repeating: seed, count: 32))
    func scalar(_ n: UInt8) -> Data {
        let value = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, salt: Data("colophon/entropy/3".utf8), info: Data(repeating: 0, count: 7) + Data([n]), outputByteCount: 32)
        return value.withUnsafeBytes { Data($0) }
    }
    return try SoftwareKeys(signingPrivateKey: scalar(0), agreementPrivateKey: scalar(1))
}

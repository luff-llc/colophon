import ColophonKit
import ColophonKitStorage
import CryptoKit
import Foundation

/// What an app shows while its library opens: the first rows of its first screen, as the app last had them. The app makes
/// it and reads it; the SDK keeps it beside the saved state it belongs to and hands it back only for that state.
///
/// It is a picture, never the library: nothing may be decided from it or written against it.
public struct OpeningScreen: Sendable, Equatable {
    /// The app's own encoding of the rows. More than `maximumBytes` is not kept.
    public var bytes: Data
    /// The namespace revisions the rows were read at: kept only beside a saved state at exactly these.
    public var revisions: [String: UInt64]
    public init(bytes: Data, revisions: [String: UInt64]) { self.bytes = bytes; self.revisions = revisions }
    public static let maximumBytes = 64 * 1024
}

/// The seal of an `OpeningScreen`: AES-256-GCM under a key derived from the device-held key, naming the library, this
/// device's identity, the scope and the saved state it stands beside. Anything else than exactly those opens as nil.
enum OpeningScreenSeal {
    private static let purpose = "colophon/opening-screen/1"
    struct Binding: Encodable {
        let library: String, member: String, scope: [String], state: String, purpose = OpeningScreenSeal.purpose
        /// `checkpoint`: the saved state's sealed header, or only its end. Its seal's tag (the last 16 bytes) names one
        /// saving of one state exactly.
        init(library: String, member: String, scope: [String], checkpoint: Data) {
            self.library = library; self.member = member; self.scope = Set(scope).sorted()
            state = checkpoint.suffix(16).map { String(format: "%02x", $0) }.joined()
        }
        var bytes: Data {
            get throws {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
                return try encoder.encode(self)
            }
        }
    }
    private static func key(_ device: SecretBytes) -> SymmetricKey {
        device.withUnsafeBytes {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: $0), info: Data(purpose.utf8), outputByteCount: 32)
        }
    }
    static func seal(_ bytes: Data, for binding: Binding, key device: SecretBytes) throws -> Data {
        guard bytes.count <= OpeningScreen.maximumBytes else { throw StorageError.limitExceeded }
        guard let sealed = try AES.GCM.seal(bytes, using: key(device), authenticating: binding.bytes).combined else {
            throw StorageError.unavailable("seal")
        }
        return sealed
    }
    static func open(_ sealed: Data, for binding: Binding, key device: SecretBytes) -> Data? {
        guard let box = try? AES.GCM.SealedBox(combined: sealed), let aad = try? binding.bytes else { return nil }
        return try? AES.GCM.open(box, using: key(device), authenticating: aad)
    }
}

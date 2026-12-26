import CryptoKit
import Foundation
import Security
import ColophonKeys
import ColophonKit

/// Device-local Keychain identity. Never replaces an unreadable or invalid existing key.
///
/// Production keys are Secure Enclave keys: the item holds the enclave's two encrypted key handles (not scalars;
/// useless off this device's enclave). A shared key that works only while the device is unlocked has a second item beside it
/// with its two public keys, so that its ID is known while it can't be used. Shared items are read again on each operation
/// so removal is visible to other apps.
///
/// The software backend exists only in debug builds and simulator builds (`#if DEBUG || targetEnvironment(simulator)`):
/// a release build for a real device has no way to create or read one. Its item holds the two raw P-256 scalars in a
/// fixed binary layout (never JSON), written from `SecretBytes` without a copy; every operation reads the item again
/// into `SecretBytes`, builds the CryptoKit key in place and drops both. Nothing decoded is cached. The copies it
/// cannot reach are those of `KeychainSecret` (the `CFData` a read returns, the Keychain's own buffers) and CryptoKit's
/// key storage for the duration of one operation (zeroed by CryptoKit on release).
public actor KeychainKeys: AsyncKeyProvider {
    public enum Backend: String, Sendable {
        case secureEnclave
        #if DEBUG || targetEnvironment(simulator)
        /// Simulator and tests only. Compiled out of release builds for devices.
        case software
        #endif
    }
    private let item: KeychainItem
    private let items: any KeychainItemStore
    private let backend: Backend
    /// For a key made here. One already stored keeps what it was made with.
    private let use: SecureEnclaveKeys.Use
    private var enclave: SecureEnclaveKeys?
    public init(service: String, account: String = "member", accessGroup: String? = nil, backend: Backend = .secureEnclave,
                use: SecureEnclaveKeys.Use = .afterFirstUnlock) {
        self.init(service: service, account: account, accessGroup: accessGroup, backend: backend, use: use, items: KeychainSecret())
    }

    init(service: String, account: String, accessGroup: String?, backend: Backend, use: SecureEnclaveKeys.Use = .afterFirstUnlock,
         items: any KeychainItemStore) {
        item = KeychainItem(service: service, account: account, accessGroup: accessGroup)
        self.backend = backend; self.use = use; self.items = items
    }

    // Layout: [version 1][backend: 0 enclave, 1 software][u16 length][signing][u16 length][agreement], lengths big-endian.
    private static let version: UInt8 = 1

    private func loadKey() throws -> any AsyncKeyProvider {
        if let enclave { return enclave }
        return try key(in: try storedItem())
    }

    /// The key's item, made first when there is none.
    private func storedItem() throws -> SecretBytes {
        if let stored = try items.read(item) { return stored }
        try create()
        guard let stored = try items.read(item) else { throw StorageError.unavailable("Keychain: the new key is not there") }
        return stored
    }

    private func key(in stored: SecretBytes) throws -> any AsyncKeyProvider {
        let parts = try Self.parse(stored)
        switch parts.backend {
        case 0:
            let keys = try stored.withUnsafeBytes { bytes in
                try SecureEnclaveKeys(signingReference: Data(bytes[parts.signing]), agreementReference: Data(bytes[parts.agreement]))
            }
            if item.accessGroup == nil { enclave = keys }
            return keys
        case 1:
            #if DEBUG || targetEnvironment(simulator)
            guard item.accessGroup == nil || backend == .software else { throw KeyError.secureEnclaveUnavailable }
            let keys = try stored.withUnsafeBytes { bytes in
                try SoftwareKeys(signingPrivateKey: UnsafeRawBufferPointer(rebasing: bytes[parts.signing]),
                                 agreementPrivateKey: UnsafeRawBufferPointer(rebasing: bytes[parts.agreement]))
            }
            return keys
            #else
            throw KeyError.secureEnclaveUnavailable
            #endif
        default:
            throw StorageError.unavailable("Keychain: an identity item of an unknown form")
        }
    }

    private func create() throws {
        let item: SecretBytes
        switch backend {
        case .secureEnclave:
            let keys = try SecureEnclaveKeys(use: use)
            guard let signing = keys.signingReference, let agreement = keys.agreementReference else { throw KeyError.secureEnclaveUnavailable }
            item = try Self.encode(backend: 0, signing.count, agreement.count) { s, a in
                signing.withUnsafeBytes { s.copyMemory(from: $0) }; agreement.withUnsafeBytes { a.copyMemory(from: $0) }
            }
        #if DEBUG || targetEnvironment(simulator)
        case .software:
            item = try Self.encode(backend: 1, 32, 32) { s, a in
                try Self.fillScalar(s); try Self.fillScalar(a)
            }
        #endif
        }
        let created = items.add(self.item, secret: item, tag: nil)
        guard created == errSecSuccess || created == errSecDuplicateItem else { throw StorageError.unavailable("Keychain: \(created)") }
    }

    private static func encode(backend: UInt8, _ signingCount: Int, _ agreementCount: Int,
                               fill: (UnsafeMutableRawBufferPointer, UnsafeMutableRawBufferPointer) throws -> Void) throws -> SecretBytes {
        guard signingCount <= Int(UInt16.max), agreementCount <= Int(UInt16.max) else { throw KeyError.secureEnclaveUnavailable }
        return try SecretBytes(count: 6 + signingCount + agreementCount) { buffer in
            buffer[0] = version; buffer[1] = backend
            buffer[2] = UInt8(signingCount >> 8); buffer[3] = UInt8(signingCount & 0xff)
            let agreementLength = 4 + signingCount
            buffer[agreementLength] = UInt8(agreementCount >> 8); buffer[agreementLength + 1] = UInt8(agreementCount & 0xff)
            try fill(UnsafeMutableRawBufferPointer(rebasing: buffer[4..<agreementLength]),
                     UnsafeMutableRawBufferPointer(rebasing: buffer[(agreementLength + 2)...]))
        }
    }

    private static func parse(_ item: SecretBytes) throws -> (backend: UInt8, signing: Range<Int>, agreement: Range<Int>) {
        try item.withUnsafeBytes { bytes in
            guard bytes.count >= 6, bytes[0] == version else { throw StorageError.unavailable("Keychain: an identity item of an unknown form") }
            let signingCount = Int(bytes[2]) << 8 | Int(bytes[3])
            let at = 4 + signingCount
            guard bytes.count >= at + 2 else { throw StorageError.unavailable("Keychain: a truncated identity item") }
            let agreementCount = Int(bytes[at]) << 8 | Int(bytes[at + 1])
            guard bytes.count == at + 2 + agreementCount else { throw StorageError.unavailable("Keychain: a truncated identity item") }
            return (bytes[1], 4..<at, (at + 2)..<(at + 2 + agreementCount))
        }
    }

    #if DEBUG || targetEnvironment(simulator)
    /// A valid P-256 scalar written straight into `target` (retried in the negligible case it is out of range).
    private static func fillScalar(_ target: UnsafeMutableRawBufferPointer) throws {
        guard let address = target.baseAddress else { return }
        for _ in 0..<16 {
            let status = SecRandomCopyBytes(kSecRandomDefault, target.count, address)
            guard status == errSecSuccess else { throw KeyError.randomGenerationFailed(status) }
            if (try? SoftwareKeys(signingPrivateKey: UnsafeRawBufferPointer(target), agreementPrivateKey: UnsafeRawBufferPointer(target))) != nil { return }
        }
        throw KeyError.randomGenerationFailed(errSecParam)
    }
    #endif

    public func publicKeys() async throws -> KeyPublicPoints {
        guard use == .whileUnlocked, item.accessGroup != nil, backend == .secureEnclave else { return try await loadKey().publicKeys() }
        let stored = try storedItem()
        if let known = knownPublicKeys(of: stored) { return known }
        let points = try await key(in: stored).publicKeys()
        try? keepPublicKeys(points, of: stored)
        return points
    }

    // The public keys beside a key: [SHA-256 of the key's item][signing, 65 bytes][agreement, 65 bytes]. The digest ties
    // them to that very key: those of one that another app deleted or replaced count for nothing. They are an aid only: the
    // key's own item stays as every version reads it, and when they can't be kept, the key answers while it can.
    static func publicAccount(_ account: String) -> String { account + ".public" }
    private var publicItem: KeychainItem {
        KeychainItem(service: item.service, account: item.account.map { Self.publicAccount($0) }, accessGroup: item.accessGroup)
    }
    private func knownPublicKeys(of stored: SecretBytes) -> KeyPublicPoints? {
        guard let beside = try? items.read(publicItem) else { return nil }
        let digest = Self.digest(stored)
        return beside.withUnsafeBytes { bytes in
            guard bytes.count == 32 + 2 * 65, bytes.prefix(32).elementsEqual(digest) else { return nil }
            return KeyPublicPoints(signing: Data(bytes[32..<97]), agreement: Data(bytes[97..<162]))
        }
    }
    private func keepPublicKeys(_ points: KeyPublicPoints, of stored: SecretBytes) throws {
        guard points.signing.count == 65, points.agreement.count == 65 else { return }
        try items.remove(publicItem)
        var beside = Self.digest(stored)
        beside.append(points.signing); beside.append(points.agreement)
        _ = items.add(publicItem, secret: SecretBytes(copying: beside), tag: nil)
    }
    private static func digest(_ stored: SecretBytes) -> Data { stored.withUnsafeBytes { Data(SHA256.hash(data: $0)) } }

    public func sign(body: Data) async throws -> Data {
        do { return try await loadKey().sign(body: body) } catch { throw refusal(error) }
    }
    public func sharedSecret(peer: Data) async throws -> SecretBytes {
        do { return try await loadKey().sharedSecret(peer: peer) } catch { throw refusal(error) }
    }
    /// What the system says of a key it doesn't let be used while the device is locked, in the word the apps' screens
    /// answer with "unlock this device". An invalid or missing key stays what it is.
    private func refusal(_ error: any Error) -> any Error {
        use == .whileUnlocked && KeyProviderError.map(error) == .presenceFailed ? KeyProviderError.presenceFailed : error
    }
}

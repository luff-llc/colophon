import CryptoKit
import Foundation
import Security

/// Public P-256 points returned by a key provider.
public struct KeyPublicPoints: Sendable {
    public let signing: Data
    public let agreement: Data

    public init(signing: Data, agreement: Data) {
        self.signing = signing
        self.agreement = agreement
    }
}

/// Async providers can suspend for authentication, a KMS, or platform key-store work.
/// Raw signatures use r || s; WebAuthn assertions retain DER and original signed bytes.
/// Public points use X9.63 and raw ECDH returns 32 bytes.
///
/// Secrets come back as `SecretBytes` (memory the SDK owns and zeroes): a provider takes a platform
/// secret into one at the moment the platform hands it over, inside the platform's own `withUnsafeBytes`.
public protocol AsyncKeyProvider: Sendable {
    /// Select raw ES256 or WebAuthn get assertions.
    var form: SignForm { get }
    /// Whether a WebAuthn get can also evaluate a PRF salt on this provider.
    var supportsPRF: Bool { get }
    /// Restrict get to this provider's credential and optionally evaluate the exact salt.
    func assert(challenge: String, prfSalt: Data?) async throws -> KeyAssertion?
    /// Evaluate an existing route; nil explicitly means unsupported or missing output.
    func prf(salt: Data) async throws -> SecretBytes?
    func publicKeys() async throws -> KeyPublicPoints
    func sign(body: Data) async throws -> Data
    /// Raw 32-byte ECDH with this provider's agreement key.
    func sharedSecret(peer: Data) async throws -> SecretBytes
    /// The key as the protocol writes it (spec §3.1), the form every 0.5 export takes. Raw keys are
    /// described by `publicKeys()`; a passkey provider overrides it with its `rp`, credential and origins.
    func keyDescriptor() async throws -> KeyDescriptorView
}

/// A WebAuthn get result: the signed bytes exactly as the authenticator returned them, and the PRF
/// output (`results.first`) when a salt was evaluated, held as `SecretBytes`.
public struct KeyAssertion: Sendable {
    public let signature: Data
    public let authenticatorData: Data
    public let clientData: Data
    public let prf: SecretBytes?
    public init(signature: Data, authenticatorData: Data, clientData: Data, prf: SecretBytes?) {
        self.signature = signature; self.authenticatorData = authenticatorData; self.clientData = clientData; self.prf = prf
    }
    /// The assertion without its PRF output, as a signature step takes it.
    public var signatureValue: Signature { Signature(signature: signature, authenticatorData: authenticatorData, clientData: clientData) }
}

extension AsyncKeyProvider {
    public func keyDescriptor() async throws -> KeyDescriptorView {
        let keys = try await publicKeys()
        return KeyDescriptorView(form: .raw, signing: keys.signing, agreement: keys.agreement.isEmpty ? nil : keys.agreement,
                                 rp: nil, credential: nil, origins: [], authorityOrigins: [])
    }
}

extension AsyncKeyProvider {
    /// Raw providers need no WebAuthn ceremony.
    public var form: SignForm { .raw }
    public var supportsPRF: Bool { false }
    /// Unsupported assertions are explicit; callers must not derive a fallback secret.
    public func assert(challenge: String, prfSalt: Data?) async throws -> KeyAssertion? { nil }
    /// Exact WebAuthn results.first for an existing slot; nil means unsupported.
    public func prf(salt: Data) async throws -> SecretBytes? { nil }
}

public enum KeyError: Error, Sendable {
    case secureEnclaveUnavailable
    case randomGenerationFailed(Int32)
}

/// Software keys: CryptoKit P-256 keys in process memory, for tests, previews and the simulator.
/// Production member and owner keys are Secure Enclave keys (`SecureEnclaveKeys`, `SecureEnclaveOwnerKey`).
/// No accessor exports a private scalar; a host that must persist one (only `KeychainKeys` in a debug or
/// simulator build does) creates the scalar itself as `SecretBytes` and passes it in.
public final class SoftwareKeys: AsyncKeyProvider, Sendable {
    private let signing: P256.Signing.PrivateKey
    private let agreement: P256.KeyAgreement.PrivateKey

    public init() {
        signing = P256.Signing.PrivateKey()
        agreement = P256.KeyAgreement.PrivateKey()
    }

    /// Builds the keys from raw 32-byte scalars, read in place (pass `SecretBytes`; CryptoKit copies them into its own
    /// storage, which it zeroes when the key is released).
    public init<S: ContiguousBytes, A: ContiguousBytes>(signingPrivateKey: S, agreementPrivateKey: A) throws {
        signing = try P256.Signing.PrivateKey(rawRepresentation: signingPrivateKey)
        agreement = try P256.KeyAgreement.PrivateKey(rawRepresentation: agreementPrivateKey)
    }

    public func publicKeys() async throws -> KeyPublicPoints {
        KeyPublicPoints(signing: try signingPublicKey(), agreement: try agreementPublicKey())
    }

    public func signingPublicKey() throws -> Data { signing.publicKey.x963Representation }
    public func agreementPublicKey() throws -> Data { agreement.publicKey.x963Representation }
    public func sign(body: Data) throws -> Data {
        try signing.signature(for: body).rawRepresentation
    }
    public func sharedSecret(peer: Data) async throws -> SecretBytes {
        SecretBytes(copying: try sharedSecretValue(peer: peer))
    }
    private func sharedSecretValue(peer: Data) throws -> SharedSecret {
        try agreement.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer))
    }
}

/// Hardware-backed keys. Software fallback must be explicitly requested at construction.
///
/// `Use` fixes when the enclave answers, for the life of the key: it is part of the key's access control and can't be
/// changed later. A restored key keeps the use it was made with.
public final class SecureEnclaveKeys: AsyncKeyProvider, Sendable {
    public enum Fallback: Sendable { case never, software }
    /// When the key can sign and open.
    public enum Use: Sendable, Equatable {
        /// Only while the device is unlocked: a key that changes who holds the library.
        case whileUnlocked
        /// From the first unlock after a restart, the screen locked or not: a device's own key, which records everyday
        /// changes such as listening while the phone is in a pocket.
        case afterFirstUnlock

        var accessibility: CFString {
            switch self {
            case .whileUnlocked: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            case .afterFirstUnlock: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            }
        }
    }
    private enum Storage: Sendable {
        case enclave(SecureEnclave.P256.Signing.PrivateKey, SecureEnclave.P256.KeyAgreement.PrivateKey)
        case software(SoftwareKeys)
    }
    private let storage: Storage

    /// `use` holds for enclave keys only: a key made by the `.software` fallback answers whenever the app runs.
    public init(use: Use = .afterFirstUnlock, fallback: Fallback = .never) throws {
        guard SecureEnclave.isAvailable else {
            guard fallback == .software else { throw KeyError.secureEnclaveUnavailable }
            storage = .software(SoftwareKeys())
            return
        }
        // A hardware creation error is propagated; fallback is only for unavailable hardware.
        // CryptoKit's own default is `AfterFirstUnlockThisDeviceOnly`: a key that must need an unlocked device has to say so.
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, use.accessibility, .privateKeyUsage, &error) else {
            throw error?.takeRetainedValue() ?? KeyError.secureEnclaveUnavailable
        }
        storage = .enclave(try SecureEnclave.P256.Signing.PrivateKey(accessControl: access),
                           try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access))
    }

    /// Restore opaque, device-bound CryptoKit key references from host-protected storage.
    public init(signingReference: Data, agreementReference: Data) throws {
        guard SecureEnclave.isAvailable else { throw KeyError.secureEnclaveUnavailable }
        storage = .enclave(
            try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: signingReference),
            try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: agreementReference))
    }

    /// Present only after explicit software fallback. It is never persisted by the SDK.
    public var softwareFallbackKeys: SoftwareKeys? {
        if case .software(let keys) = storage { keys } else { nil }
    }

    public var isHardwareBacked: Bool {
        if case .enclave = storage { true } else { false }
    }
    /// Nil when explicit software fallback was used. A reference is the enclave's encrypted handle, not a scalar:
    /// it is useless off this device's Secure Enclave.
    public var signingReference: Data? {
        if case .enclave(let key, _) = storage { key.dataRepresentation } else { nil }
    }
    public var agreementReference: Data? {
        if case .enclave(_, let key) = storage { key.dataRepresentation } else { nil }
    }
    public func publicKeys() async throws -> KeyPublicPoints {
        KeyPublicPoints(signing: try signingPublicKey(), agreement: try agreementPublicKey())
    }

    public func signingPublicKey() throws -> Data {
        switch storage {
        case .enclave(let key, _): key.publicKey.x963Representation
        case .software(let keys): try keys.signingPublicKey()
        }
    }
    public func agreementPublicKey() throws -> Data {
        switch storage {
        case .enclave(_, let key): key.publicKey.x963Representation
        case .software(let keys): try keys.agreementPublicKey()
        }
    }
    public func sign(body: Data) throws -> Data {
        switch storage {
        case .enclave(let key, _): try key.signature(for: body).rawRepresentation
        case .software(let keys): try keys.sign(body: body)
        }
    }
    public func sharedSecret(peer: Data) async throws -> SecretBytes {
        switch storage {
        case .enclave(_, let key):
            return SecretBytes(copying: try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer)))
        case .software(let keys): return try await keys.sharedSecret(peer: peer)
        }
    }
}

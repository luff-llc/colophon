import CryptoKit
import Foundation

/// One WebAuthn get, as a platform passkey API returns it: the credential's raw ID and the exact signed bytes (DER
/// signature, authenticator data, client data JSON).
public struct PasskeyGet: Sendable {
    public let credential: Data
    public let signature: Data
    public let authenticatorData: Data
    public let clientData: Data
    public init(credential: Data, signature: Data, authenticatorData: Data, clientData: Data) {
        self.credential = credential; self.signature = signature; self.authenticatorData = authenticatorData; self.clientData = clientData
    }
}

/// The passkeys of one relying party, for a device that may not know their public keys yet (Colophon 0.5.7): a joining
/// or recovering device that holds no history. Apple platforms: `DiscoverablePasskeys` in ColophonKeys.
public protocol PasskeyAuthenticator: Sendable {
    /// The relying-party ID the passkeys belong to.
    var rp: String { get }
    /// A WebAuthn get over `challenge` (unpadded base64url), user verification required: for any passkey of `rp` (a
    /// discoverable get) when `credential` is nil, else only that credential.
    func get(challenge: String, credential: Data?) async throws -> PasskeyGet
}

/// Evidence from a discoverable assertion whose challenge was SHA-256 of `body`.
/// The user handle is an optional lookup hint. History verification establishes the account and controller.
public struct PasskeyIdentification: Sendable {
    public let credentialID: Data
    public let userHandle: Data?
    package enum Evidence: Sendable {
        case assertion(body: Data, PasskeyGet)
        case signingKey(Data)
    }
    package let evidence: Evidence

    public init(body: Data, assertion: PasskeyGet, userHandle: Data? = nil) {
        self.credentialID = assertion.credential
        self.evidence = .assertion(body: body, assertion)
        self.userHandle = userHandle
    }

    /// Use a previously selected credential and its known uncompressed P-256 public point.
    public init(credentialID: Data, signingKey: Data, userHandle: Data? = nil) {
        self.credentialID = credentialID
        self.evidence = .signingKey(signingKey)
        self.userHandle = userHandle
    }

    package static func localChallenge() throws -> (body: Data, challenge: Data) {
        let body = try SecretBytes.random(count: 32).withUnsafeBytes { Data($0) }
        return (body, Data(SHA256.hash(data: body)))
    }
}

/// A check that did not complete never proves that a credential is absent.
public enum PasskeyPresence: Sendable {
    case credential(PasskeyIdentification)
    case notCompleted(Reason)

    public enum Reason: Sendable, Equatable {
        /// The platform cannot distinguish dismissal from an unavailable credential. Neither means no passkey exists.
        case noResponse
        /// Another ceremony holds the presentation context.
        case busy
        case failed
    }
}

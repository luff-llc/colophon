import Foundation

/// The host's key custody for one engine operation: the providers the host holds, found by key ID.
///
/// The engine never calls a key provider (docs/bindings-05.md §8). It returns exact bodies to sign,
/// PRF requests, unlock inputs and epoch agreements, and the host answers them. This type does the
/// answering through `AsyncKeyProvider`s, so that raw keys (device keys, Secure Enclave keys, a
/// recovery kit) and WebAuthn passkeys are driven the same way.
public struct KeyCustody: Sendable {
    /// Providers by key ID (the first 32 hex characters of SHA-256 of the signing point).
    public let providers: [String: any AsyncKeyProvider]
    private let possessionPRF: TransitionPossessionPRF?

    public init(providers: [String: any AsyncKeyProvider]) {
        self.init(providers: providers, possessionPRF: nil)
    }

    package init(providers: [String: any AsyncKeyProvider], possessionPRF: TransitionPossessionPRF?) {
        self.providers = providers
        self.possessionPRF = possessionPRF
    }

    /// Reads each provider's public key to find its ID.
    public init(_ list: [any AsyncKeyProvider]) async throws {
        var byId: [String: any AsyncKeyProvider] = [:]
        for provider in list { byId[try await Self.keyID(of: provider)] = provider }
        self.init(providers: byId)
    }

    public static func keyID(of spec: ControllerSpec) throws -> String { try accountKeyId(signing: spec.key.signing) }

    public static func keyID(of provider: any AsyncKeyProvider) async throws -> String {
        try accountKeyId(signing: try await provider.publicKeys().signing)
    }

    public func provider(for id: String) throws -> any AsyncKeyProvider {
        guard let provider = providers[id] else { throw KeyCustodyError.noKey(id) }
        return provider
    }
    public func holds(_ id: String) -> Bool { providers[id] != nil }
    /// These keys, and `others` where this has none by that ID.
    package func keeping(_ others: KeyCustody) -> KeyCustody {
        KeyCustody(providers: providers.merging(others.providers) { held, _ in held }, possessionPRF: possessionPRF)
    }

    /// One signature per step, in order: raw `r||s` from `sign(body:)`, or the WebAuthn assertion for
    /// the step's challenge. A step whose signer is not held is `KeyCustodyError.noKey`.
    public func sign(_ steps: [AccountSigningStep]) async throws -> [Signature] {
        var out: [Signature] = []
        for step in steps {
            try Task.checkCancellation()
            out.append(try await sign(step.body, by: step.signer, form: step.form,
                                      challenge: step.challenge, possession: step.role == .possession))
        }
        return out
    }

    package func sign(_ body: Data, by signer: String, form: SignForm, challenge: String?,
                      possession: Bool = false) async throws -> Signature {
        let provider = try provider(for: signer)
        switch form {
        case .raw:
            return Signature(signature: try await provider.sign(body: body), authenticatorData: nil, clientData: nil)
        case .webauthn:
            guard let challenge else { throw KeyCustodyError.missingChallenge }
            let result: KeyAssertion?
            if let possessionPRF, possession, signer == possessionPRF.controller {
                result = try await possessionPRF.sign(challenge: challenge, with: provider)
            } else {
                result = try await provider.assert(challenge: challenge, prfSalt: nil)
            }
            guard let result else { throw KeyCustodyError.unsupported }
            return result.signatureValue
        case .unknown:
            throw KeyCustodyError.unsupported
        }
    }

    /// One assertion per request, evaluating the request's salt: `results.first` is the PRF output.
    public func answer(_ requests: [PrfRequest]) async throws -> [HostPrfAnswer] {
        var out: [HostPrfAnswer] = []
        for request in requests {
            try Task.checkCancellation()
            if let answer = await possessionPRF?.takeAnswer(for: request) {
                out.append(answer)
                continue
            }
            let provider = try provider(for: request.controller)
            let challenge = Self.base64url(request.challenge)
            guard let result = try await provider.assert(challenge: challenge, prfSalt: request.salt),
                  let prf = result.prf, prf.count == 32 else { throw KeyCustodyError.unsupported }
            out.append(HostPrfAnswer(authenticatorData: result.authenticatorData, clientData: result.clientData,
                                     signature: result.signature, output: prf))
        }
        return out
    }

    /// The raw results of a slot's routes, in input order: ECDH against `enc`, or the PRF of `salt`.
    public func answer(unlock inputs: [UnlockInput]) async throws -> [HostUnlockSecret] {
        var out: [HostUnlockSecret] = []
        for input in inputs {
            try Task.checkCancellation()
            let provider = try provider(for: input.controller)
            switch input.kind {
            case .ecdh: out.append(HostUnlockSecret(kind: .ecdh, secret: try await provider.sharedSecret(peer: input.enc)))
            case .prf:
                guard let prf = try await provider.prf(salt: input.salt), prf.count == 32 else { throw KeyCustodyError.unsupported }
                out.append(HostUnlockSecret(kind: .prf, secret: prf))
            }
        }
        return out
    }

    /// The ECDH results a member's host performs to open its epoch shares.
    public func answer(epochs agreements: [EpochAgreement]) async throws -> [HostEpochAnswer] {
        var out: [HostEpochAnswer] = []
        for agreement in agreements {
            try Task.checkCancellation()
            let provider = try provider(for: agreement.recipient)
            out.append(HostEpochAnswer(namespace: agreement.namespace, epoch: agreement.epoch,
                                       shared: try await provider.sharedSecret(peer: agreement.peer)))
        }
        return out
    }

    static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// One appointment's in-memory PRF evidence, consumed by the matching slot request.
package actor TransitionPossessionPRF {
    let controller: String
    private let salt: Data
    private var cached: (challenge: Data, answer: HostPrfAnswer)?

    package init(controller: String) throws {
        self.controller = controller
        salt = try withEntropy(32) { bytes in bytes.withUnsafeBytes { Data($0) } }
    }

    func sign(challenge: String, with provider: any AsyncKeyProvider) async throws -> KeyAssertion? {
        let encoded = challenge.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let bytes = Data(base64Encoded: encoded + "="), bytes.count == 32 else {
            throw KeyCustodyError.missingChallenge
        }
        let result = try await provider.assert(challenge: challenge, prfSalt: salt)
        if let result, let output = result.prf, output.count == 32 {
            cached = (bytes, HostPrfAnswer(authenticatorData: result.authenticatorData, clientData: result.clientData,
                                          signature: result.signature, output: output))
        }
        return result
    }

    package func input() -> (salt: Data, challenge: Data)? {
        cached.map { (salt, $0.challenge) }
    }

    func takeAnswer(for request: PrfRequest) -> HostPrfAnswer? {
        guard let cached, request.controller == controller, request.salt == salt,
              request.challenge == cached.challenge else { return nil }
        self.cached = nil
        return cached.answer
    }
}

public enum KeyCustodyError: Error, Equatable, Sendable {
    /// The engine asked for a key this host does not hold (its ID is the payload; an ID is public).
    case noKey(String)
    case missingChallenge
    /// The provider cannot do what was asked (no PRF, no assertion, an unknown signing form).
    case unsupported
}
extension KeyCustodyError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .noKey(let id): "This device does not hold the key \(id)."
        case .missingChallenge: "A WebAuthn step carried no challenge."
        case .unsupported: "This key cannot perform the requested ceremony."
        }
    }
}

/// The host's answer to a `PrfRequest`, its output held as `SecretBytes` until the one export call that takes it.
public struct HostPrfAnswer: Sendable, CustomStringConvertible {
    public let authenticatorData: Data
    public let clientData: Data
    public let signature: Data
    public let output: SecretBytes
    public init(authenticatorData: Data, clientData: Data, signature: Data, output: SecretBytes) {
        self.authenticatorData = authenticatorData; self.clientData = clientData; self.signature = signature; self.output = output
    }
    public var description: String { "HostPrfAnswer(redacted)" }
}

/// One slot route's raw secret, held as `SecretBytes` until `finish_unlock_slot`.
public struct HostUnlockSecret: Sendable, CustomStringConvertible {
    public let kind: UnlockKind
    public let secret: SecretBytes
    public init(kind: UnlockKind, secret: SecretBytes) { self.kind = kind; self.secret = secret }
    public var description: String { "HostUnlockSecret(redacted)" }
}

/// One epoch share's ECDH result, held as `SecretBytes` until `finish_unlock_epochs`.
public struct HostEpochAnswer: Sendable, CustomStringConvertible {
    public let namespace: String
    public let epoch: UInt64
    public let shared: SecretBytes
    public init(namespace: String, epoch: UInt64, shared: SecretBytes) { self.namespace = namespace; self.epoch = epoch; self.shared = shared }
    public var description: String { "HostEpochAnswer(redacted)" }
}

/// Lending the secrets to the generated records for exactly one export call. The records refer to the owned memory
/// (no Swift copy); they must not escape `body`.
extension Array where Element == HostPrfAnswer {
    public func withRecords<R>(_ body: ([PrfAnswer]) throws -> R) throws -> R {
        try withUnsafeData(map(\.output)) { outputs in
            try body(zip(self, outputs).map { PrfAnswer(authenticatorData: $0.authenticatorData, clientData: $0.clientData, signature: $0.signature, output: $1) })
        }
    }
}
extension Array where Element == HostUnlockSecret {
    public func withRecords<R>(_ body: ([UnlockSecret]) throws -> R) throws -> R {
        try withUnsafeData(map(\.secret)) { secrets in try body(zip(self, secrets).map { UnlockSecret(kind: $0.kind, secret: $1) }) }
    }
}
extension Array where Element == HostEpochAnswer {
    public func withRecords<R>(_ body: ([EpochAnswer]) throws -> R) throws -> R {
        try withUnsafeData(map(\.shared)) { shares in try body(zip(self, shares).map { EpochAnswer(namespace: $0.namespace, epoch: $0.epoch, shared: $1) }) }
    }
}

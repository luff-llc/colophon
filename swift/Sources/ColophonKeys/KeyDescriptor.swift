import ColophonKit
import Foundation

/// A WebAuthn descriptor for a controller; contains no private material.
public struct KeyDescriptor: Sendable, Equatable {
    /// Uncompressed P-256 signing point.
    public let signing: Data
    /// Caller-selected relying party.
    public let relyingParty: String
    /// Credential lookup identifier; the core verifies signatures independently of this hint.
    public let credential: Data
    /// The origins this credential's authority ceremonies may come from (spec §3.1 `authorityOrigins`):
    /// 1 to 32, distinct, strictly ascending. Hosts that follow §18 set the authority-ceremony origin,
    /// the bare `rp` origin and the app's platform origin. Empty means the field is absent.
    public let authorityOrigins: [String]
    /// Other origins the credential may be used from (spec §3.1 `origins`), ascending. Usually empty.
    public let origins: [String]

    /// Extracts the public key from a registration for this relying party.
    /// A verified assertion is still required to prove possession.
    public init(registration: Registration, relyingParty: String) throws {
        let json = try parseRegistration(attestationObject: registration.attestationObject, rp: relyingParty)
        try self.init(stored: Data(json.utf8))
        guard credential == registration.credentialID else { throw KeyProviderError.credentialMissing }
    }

    /// The passkey of a controller a joining device read from the history it accepted
    /// (`AdmittedHistory.ownerDescriptor(keyID:)`).
    public init(passkey: OwnerPasskey) throws {
        try self.init(view: passkey.view)
    }

    /// Uses a WebAuthn descriptor from verified library history.
    package init(view: KeyDescriptorView) throws {
        guard let rp = view.rp, let credential = view.credential else { throw KeyProviderError.unsupportedHere }
        signing = view.signing
        relyingParty = rp
        self.credential = credential
        authorityOrigins = view.authorityOrigins
        origins = view.origins
    }

    /// A stable serialization for this device's own storage, with keys sorted.
    /// `init(stored:)` reads it back.
    public var stored: Data {
        get throws {
            var fields: [String: Any] = ["form": "webauthn", "signing": signing.base64EncodedString(), "rp": relyingParty,
                                         "credential": credential.base64EncodedString()]
            if !origins.isEmpty { fields["origins"] = origins }
            if !authorityOrigins.isEmpty { fields["authorityOrigins"] = authorityOrigins }
            return try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        }
    }

    /// Restores a descriptor from `stored`, at every launch of a device that joined as a passkey owner. Only for a
    /// descriptor this device stored after an accepted join (`init(passkey:)`); never for data received from elsewhere.
    /// The authority verifier still checks every signature the key makes.
    public init(stored: Data) throws {
        struct Fields: Decodable {
            let form: String; let signing: Data; let rp: String; let credential: Data
            let origins: [String]?; let authorityOrigins: [String]?
        }
        let f = try JSONDecoder().decode(Fields.self, from: stored)
        guard f.form == "webauthn", f.signing.count == 65 else { throw KeyProviderError.unsupportedHere }
        signing = f.signing
        relyingParty = f.rp
        credential = f.credential
        origins = f.origins ?? []
        authorityOrigins = f.authorityOrigins ?? []
    }

    /// The descriptor in the protocol form every 0.5 export takes (`ControllerSpec.key`).
    public var view: KeyDescriptorView {
        KeyDescriptorView(form: .webauthn, signing: signing, agreement: nil, rp: relyingParty, credential: credential,
                          origins: origins, authorityOrigins: authorityOrigins)
    }
}

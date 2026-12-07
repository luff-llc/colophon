import CryptoKit
import Foundation

/// A reference home's own provisioning API: libraries live at `<origin>/v1/libraries/<library>`, and
/// `POST <origin>/v1/provision` asks the home to make a library's slot. The answer is the home's signed
/// request, which the library flow hands on as is before it registers a passkey.
public struct HomeProvisioning: Sendable {
    public let origin: URL
    /// Sent as `Authorization: Bearer` when the home's door is gated. Apps pass one only in debug builds.
    public let bearerToken: String?
    /// The library's proof of purchase (an App Store transaction JWS), sent as `X-Colophon-Entitlement` so a paid home
    /// can check, through luff.works, that the library is covered. Opaque here; called on each request.
    public let entitlement: (@Sendable () async -> String?)?

    public init(origin: URL, bearerToken: String? = nil, entitlement: (@Sendable () async -> String?)? = nil) {
        self.origin = origin
        self.bearerToken = bearerToken
        self.entitlement = entitlement
    }

    /// The `appAccountToken` an app sets on a purchase made for `libraryID`, so a paid service can tell which library a
    /// purchase covers without trusting the device: the first 16 bytes of SHA-256("luff-library:" + libraryID).
    public static func purchaseToken(libraryID: String) -> UUID {
        let d = Array(SHA256.hash(data: Data(("luff-library:" + libraryID).utf8)))
        return UUID(uuid: (d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]))
    }

    /// The prefix every library's home address on this home starts with; the library's ID follows it.
    public var libraries: URL { origin.appending(path: "v1/libraries/", directoryHint: .isDirectory) }

    /// The home refused (any answer but 200), or was asked for an address that is not one of its libraries.
    public struct Refused: Error, Sendable, Equatable {
        public let status: Int?
    }

    /// Asks the home to make the slot for `account` at `home` and returns the home's signed answer.
    public func request(account: String, home: URL) async throws -> Data {
        var base = home.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        guard base == libraries.absoluteString + account else { throw Refused(status: nil) }
        var request = URLRequest(url: origin.appending(path: "v1/provision"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearerToken, !bearerToken.isEmpty {
            request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        if let entitlement, let jws = await entitlement(), !jws.isEmpty {
            request.setValue(jws, forHTTPHeaderField: "X-Colophon-Entitlement")
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: ["slot": account, "base": base, "account": account])
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        let (data, response) = try await URLSession(configuration: configuration).data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode
        guard status == 200 else { throw Refused(status: status) }
        return data
    }

    /// Where a library this service hosts lives: `POST <origin>/v1/locate {library}` answers the homes the library has
    /// a place at, a location and nothing more. Nil when the service doesn't know the library, has no such door (a
    /// self-hosted home) or can't be reached; the caller then tries its default home. Not trusted: the history read
    /// from the answer is verified with the person's passkey, so a wrong answer only fails to open.
    public func locate(account: String) async -> URL? {
        guard let data = await ask(locate: ["library": account]) else { return nil }
        return Self.located(data, account: account)?.home
    }

    /// Every https place the service names for `account`, in its order; empty when it doesn't know the library.
    public func locateHomes(account: String) async -> [URL] {
        guard let data = await ask(locate: ["library": account]) else { return [] }
        return Self.places(data, account: account)
    }

    /// The library a purchase pays for, or a rented home's setup code sets up, and its place: the way back in for someone
    /// whose passkey isn't on this device. With no setup code, the app's purchase (`entitlement`) is the proof.
    public func locate(setupCode: String?) async -> (account: String, home: URL)? {
        let proof: [String: String]
        if let setupCode = setupCode?.trimmingCharacters(in: .whitespacesAndNewlines), !setupCode.isEmpty {
            proof = ["store": "site", "siteGrant": setupCode]
        } else if let entitlement, let jws = await entitlement(), !jws.isEmpty {
            proof = ["store": "appstore", "signedTransaction": jws]
        } else {
            return nil
        }
        guard let data = await ask(locate: ["proof": proof]) else { return nil }
        return Self.located(data, account: nil)
    }

    private func ask(locate body: [String: Any]) async -> Data? {
        var request = URLRequest(url: origin.appending(path: "v1/locate"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        guard let bytes = try? JSONSerialization.data(withJSONObject: body) else { return nil }
        request.httpBody = bytes
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        guard let (data, response) = try? await URLSession(configuration: configuration).data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return data
    }

    /// The https places in a locate answer for `account`.
    static func places(_ data: Data, account: String) -> [URL] {
        guard let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              answer["found"] as? Bool == true, let library = answer["library"] as? String,
              library.lowercased() == account.lowercased(), let homes = answer["homes"] as? [String] else { return [] }
        return homes.compactMap { URL(string: $0) }.filter { $0.scheme == "https" && $0.host() != nil }
    }

    /// The library and its first https home in a locate answer; when `account` is given, only if it is that library.
    static func located(_ data: Data, account: String?) -> (account: String, home: URL)? {
        guard let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              answer["found"] as? Bool == true, let library = answer["library"] as? String,
              library.count == 64, library.allSatisfy(\.isHexDigit), account == nil || library == account,
              let homes = answer["homes"] as? [String],
              let home = homes.lazy.compactMap({ URL(string: $0) }).first(where: { $0.scheme == "https" && $0.host() != nil })
        else { return nil }
        return (library.lowercased(), home)
    }
}

public extension LibraryFlowSettings {
    /// Settings whose default home is a reference home at `home.origin`, provisioned through its own API.
    init(appName: String, home: HomeProvisioning, homeLabel: String, relyingParty: String, otherApps: [String] = [],
         itemCount: (@MainActor @Sendable (ColophonSession) -> Int)? = nil) {
        self.init(appName: appName, defaultHomeBase: home.libraries, defaultHomeLabel: homeLabel,
                  relyingParty: relyingParty, otherApps: otherApps, itemCount: itemCount,
                  homeRequest: { account, url in try await home.request(account: account, home: url) },
                  locate: { account in await home.locate(account: account) },
                  findHosted: { code in await home.locate(setupCode: code) },
                  locateHomes: { account in await home.locateHomes(account: account) })
    }
}

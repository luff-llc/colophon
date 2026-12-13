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
        /// The `result` the home named (`notSubscribed`, `lapsed`, `boundElsewhere`, `overQuota`, with or without
        /// `refused:`), when it is a short plain word. Nothing else of the body is kept.
        public var result: String? = nil
        /// The home's `Retry-After`, in seconds.
        public var retryAfterSeconds: Int? = nil

        /// What the refusal means for the person.
        public var reason: Reason {
            switch result.map({ $0.hasPrefix("refused:") ? String($0.dropFirst(8)) : $0 }) {
            case "notSubscribed", "noEntitlement": .needsAccess
            case "lapsed", "subscriptionLapsed": .accessEnded
            case "boundElsewhere": .purchaseUsedElsewhere
            case "overQuota", "historyQuota": retryAfterSeconds == nil ? .full : .busy
            default: status == 429 || status == 503 ? .busy : .other
            }
        }
        public enum Reason: Sendable, Equatable { case needsAccess, accessEnded, purchaseUsedElsewhere, full, busy, other }

        init(status: Int?, body: Data = Data(), headers: [AnyHashable: Any] = [:]) {
            self.status = status
            if body.count <= 4096, let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
               let text = object["result"] as? String, (1...56).contains(text.utf8.count),
               text.allSatisfy({ $0.isASCII && ($0.isLetter || $0 == ":") }) {
                result = text
            }
            let retry = headers.first { ($0.key as? String)?.lowercased() == "retry-after" }?.value as? String
            retryAfterSeconds = retry.flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }.flatMap { (1...86_400).contains($0) ? $0 : nil }
        }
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
        let http = response as? HTTPURLResponse
        guard http?.statusCode == 200 else { throw Refused(status: http?.statusCode, body: data, headers: http?.allHeaderFields ?? [:]) }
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

    /// What looking for a hosted library found, kept apart so each answer gets its own words.
    public enum HostedLookup: Sendable, Equatable {
        case found(account: String, home: URL)
        /// The service answered: no library for this purchase or setup code.
        case notFound
        /// No setup code was given and this app holds no purchase to look with: nothing was asked.
        case noPurchase
        /// The setup code was already used.
        case codeUsed
        /// The service couldn't be reached, or answered nothing usable.
        case unreachable

        /// What `LibraryFlowSettings.findHosted` gives the flow: the library, nil for "none found", or why it couldn't look.
        func library() throws -> (account: String, home: URL)? {
            switch self {
            case .found(let account, let home): return (account, home)
            case .notFound: return nil
            case .noPurchase: throw HomeLookupFailure.noPurchase
            case .codeUsed: throw HomeLookupFailure.codeUsed
            case .unreachable: throw HomeLookupFailure.unreachable
            }
        }
    }

    /// Looks for the library a purchase pays for, or a rented home's setup code sets up. Asking does not use the code up;
    /// whether the service spends it on a lookup is the service's own rule.
    public func find(setupCode: String?) async -> HostedLookup {
        let proof: [String: String]
        if let setupCode = setupCode?.trimmingCharacters(in: .whitespacesAndNewlines), !setupCode.isEmpty {
            proof = ["store": "site", "siteGrant": setupCode]
        } else if let entitlement, let jws = await entitlement(), !jws.isEmpty {
            proof = ["store": "appstore", "signedTransaction": jws]
        } else {
            return .noPurchase
        }
        guard let (status, data) = await answer(locate: ["proof": proof]) else { return .unreachable }
        switch status {
        case 200:
            if let found = Self.located(data, account: nil) { return .found(account: found.account, home: found.home) }
            let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            return answer?["found"] as? Bool == false ? .notFound : .unreachable
        case 404: return .notFound
        case 409, 410:
            let refused = Refused(status: status, body: data)
            return ["used", "spent", "refused:used", "refused:spent"].contains(refused.result ?? "") || status == 410 ? .codeUsed : .notFound
        default: return .unreachable
        }
    }

    private func ask(locate body: [String: Any]) async -> Data? {
        guard let (status, data) = await answer(locate: body), status == 200 else { return nil }
        return data
    }

    private func answer(locate body: [String: Any]) async -> (status: Int, data: Data)? {
        var request = URLRequest(url: origin.appending(path: "v1/locate"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        guard let bytes = try? JSONSerialization.data(withJSONObject: body) else { return nil }
        request.httpBody = bytes
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        guard let (data, response) = try? await URLSession(configuration: configuration).data(for: request),
              let http = response as? HTTPURLResponse else { return nil }
        return (http.statusCode, data)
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
        // Only an app that sells access (it hands over its purchase) offers to find a library by it.
        var findHosted: (@Sendable (_ setupCode: String?) async throws -> (account: String, home: URL)?)?
        if home.entitlement != nil {
            findHosted = { code in try await home.find(setupCode: code).library() }
        }
        self.init(appName: appName, defaultHomeBase: home.libraries, defaultHomeLabel: homeLabel,
                  relyingParty: relyingParty, otherApps: otherApps, itemCount: itemCount,
                  homeRequest: { account, url in try await home.request(account: account, home: url) },
                  locate: { account in await home.locate(account: account) },
                  findHosted: findHosted)
    }
}

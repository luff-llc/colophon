import Foundation

/// A reference home's own provisioning API: libraries live at `<origin>/v1/libraries/<library>`, and
/// `POST <origin>/v1/provision` asks the home to make a library's slot. The answer is the home's signed
/// request, which the library flow hands on as is before it registers a passkey.
public struct HomeProvisioning: Sendable {
    public let origin: URL
    /// Sent as `Authorization: Bearer` when the home's door is gated. Apps pass one only in debug builds.
    public let bearerToken: String?

    public init(origin: URL, bearerToken: String? = nil) {
        self.origin = origin
        self.bearerToken = bearerToken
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
        request.httpBody = try JSONSerialization.data(withJSONObject: ["slot": account, "base": base, "account": account])
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        let (data, response) = try await URLSession(configuration: configuration).data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode
        guard status == 200 else { throw Refused(status: status) }
        return data
    }
}

public extension LibraryFlowSettings {
    /// Settings whose default home is a reference home at `home.origin`, provisioned through its own API.
    init(appName: String, home: HomeProvisioning, homeLabel: String, relyingParty: String, otherApps: [String] = [],
         itemCount: (@MainActor @Sendable (ColophonSession) -> Int)? = nil) {
        self.init(appName: appName, defaultHomeBase: home.libraries, defaultHomeLabel: homeLabel,
                  relyingParty: relyingParty, otherApps: otherApps, itemCount: itemCount,
                  homeRequest: { account, url in try await home.request(account: account, home: url) })
    }
}

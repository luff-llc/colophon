import Foundation

/// What this app last asked of push at this launch: its address at Apple's push service, or none (turned off). Kept in
/// memory only, since the system gives a token at each launch. The form is the home's (docs/colophon-0.6-stream.md §6).
package struct PushRoute: Equatable, Sendable {
    /// The app's bundle ID: what Apple calls the topic, and what a home lists when it can push to the app.
    let app: String
    let route: DeliveryRoute?

    /// `token` nil: no pushes for this app.
    package init(app: String, token: Data?, development: Bool = PushRoute.isDevelopment) {
        self.app = app
        route = token.map {
            DeliveryRoute(kind: .push, address: "apns:\(development ? "development" : "production"):\(app):\(SessionWorker.hex($0))",
                          reaches: Self.reaches(app))
        }
    }

    /// The label of this app's routes. The apps of one publisher share the device's key, and a home lists routes without
    /// their address: the label tells this app's from another's. A home takes at most 128 bytes.
    private static func reaches(_ app: String) -> String { String(app.prefix(128)) }

    /// Whether the home's answer for its base names this app among those it can push to.
    func isListed(in base: Data) -> Bool {
        let push = (try? JSONSerialization.jsonObject(with: base) as? [String: Any])?["push"] as? [String: Any]
        return (push?["apns"] as? [String])?.contains(app) == true
    }

    /// The IDs of the routes `member` registered for this app, from the home's list. Nil when it isn't a list of routes.
    func ids(in list: Data, by member: String) -> [String]? {
        guard let object = try? JSONSerialization.jsonObject(with: list) as? [String: Any],
              let rows = object["routes"] as? [[String: Any]] else { return nil }
        return rows.compactMap { row in
            guard row["kind"] as? String == "push", row["by"] as? String == "member:" + member,
                  row["reaches"] as? String == Self.reaches(app) else { return nil }
            return (row["id"] as? String).flatMap(Self.checkedID)
        }
    }

    /// A route's ID as a home gives one: 64 lowercase hex characters. Anything else never becomes part of a path.
    static func checkedID(_ text: String) -> String? {
        text.utf8.count == 64 && text.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } ? text : nil
    }

    // MARK: Apple's two push services

    /// Whether this build's tokens belong to Apple's development service: the app's provisioning profile says so. A build
    /// from the App Store or TestFlight carries no profile, and its tokens are for production.
    package static var isDevelopment: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        let app = Bundle.main.bundleURL
        for place in ["embedded.mobileprovision", "Contents/embedded.provisionprofile"] {
            if let profile = try? Data(contentsOf: app.appendingPathComponent(place)) { return namesDevelopment(profile) }
        }
        return false
        #endif
    }

    /// A profile is a signed envelope around a property list, which lies in it as plain text.
    static func namesDevelopment(_ profile: Data) -> Bool {
        guard let start = profile.range(of: Data("<?xml".utf8)),
              let end = profile.range(of: Data("</plist>".utf8), in: start.lowerBound..<profile.endIndex),
              let list = try? PropertyListSerialization.propertyList(from: profile.subdata(in: start.lowerBound..<end.upperBound), format: nil) as? [String: Any],
              let entitlements = list["Entitlements"] as? [String: Any] else { return false }
        return ["aps-environment", "com.apple.developer.aps-environment"].contains { entitlements[$0] as? String == "development" }
    }
}

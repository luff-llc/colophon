import Foundation

/// An app the library knows (`library.app`): its record ID, the name and publisher shown to the person, and the link
/// template that opens one of its records (`SCHEME://record/{namespace}/{kind}/{id}?anchor={anchor}`).
public struct LibraryApp: Sendable, Equatable, Decodable {
    public let id: String
    public let name: String
    public let publisher: String
    public let link: String

    public init(id: String, name: String, publisher: String, link: String) {
        self.id = id; self.name = name; self.publisher = publisher; self.link = link
    }
    /// Whether `link` can be followed (`recordLink`, which also makes the link of a record): it comes from the library, so
    /// one that runs a script or names a file is refused.
    var opens: Bool { recordLink(template: link, refJson: #"{"id":"a","kind":"note","namespace":"notes"}"#) != nil }
}

extension ColophonSession {
    /// Nil means the library has no selection. If the catalog or the chosen app is
    /// unavailable, callers must not substitute a different app.
    public func defaultApp(for namespace: String) async throws -> LibraryApp? {
        let lease = context
        let revision = namespaceRevisions["library"]
        guard let chosen = try await selectedAppID(for: namespace) else { return nil }
        let app = try await libraryApp(id: chosen)
        guard context == lease, namespaceRevisions["library"] == revision else { throw SessionError.staleRevision }
        guard let app, !app.name.isEmpty, !app.link.isEmpty else { throw SessionError.notReady }
        return app
    }

    /// The `library.app` record `id`, or nil.
    public func libraryApp(id: String) async throws -> LibraryApp? {
        guard namespaceRevisions["library"] != nil, let value = try await libraryRecord(kind: "app", id: id),
              let name = value["name"] as? String, let publisher = value["publisher"] as? String,
              let link = value["link"] as? String else { return nil }
        return LibraryApp(id: id, name: name, publisher: publisher, link: link)
    }

    /// A routing preference, independent of the app's permission to write.
    public func isDefault(appID: String, for namespace: String) async throws -> Bool {
        guard let chosen = try await selectedAppID(for: namespace) else { return true }
        return chosen == appID
    }

    /// The chosen ID remains available even while its app description is missing.
    public func selectedAppID(for namespace: String) async throws -> String? {
        guard namespaceRevisions["library"] != nil else { throw SessionError.notReady }
        guard let record = try await libraryRecord(kind: "default", id: namespace) else { return nil }
        guard let id = record["app"] as? String, !id.isEmpty else { throw SessionError.notReady }
        return id
    }

    private func libraryRecord(kind: String, id: String) async throws -> [String: Any]? {
        let arguments = try JSONSerialization.data(withJSONObject: ["kind": kind, "id": id])
        let data = try await query(namespace: "library", name: "get", arguments: arguments)
        let result = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        if result is NSNull { return nil }
        guard let record = result as? [String: Any], let value = record["value"] as? [String: Any] else {
            throw SessionError.notReady
        }
        return value
    }
}

extension DomainCommand {
    /// This app's own `library.app` record. Only the owner's own device writes one; any other app suggests it (`propose`).
    public static func libraryApp(_ app: LibraryApp) throws -> Self {
        let payload = ["id": app.id, "name": app.name, "publisher": app.publisher, "link": app.link]
        return try Self(namespace: "library", kind: "app", payloadJSON: try JSONSerialization.data(withJSONObject: payload))
    }

    /// Makes `appID` the default app for `namespace`. Changes no access by itself: the app also needs write on the
    /// namespace, given on the approve card. Written by the owner's own device, or suggested.
    public static func libraryDefault(for namespace: String, app appID: String) throws -> Self {
        let payload = ["id": namespace, "app": appID]
        return try Self(namespace: "library", kind: "default", payloadJSON: try JSONSerialization.data(withJSONObject: payload))
    }
}

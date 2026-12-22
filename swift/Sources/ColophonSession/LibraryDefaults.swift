import Foundation

/// An app the library knows (`library.app`): its record ID, the name and publisher shown to the person, and the link
/// template that opens one of its records (`SCHEME://record/{namespace}/{kind}/{id}?anchor={anchor}`).
public struct LibraryApp: Sendable, Equatable {
    public let id: String
    public let name: String
    public let publisher: String
    public let link: String

    public init(id: String, name: String, publisher: String, link: String) {
        self.id = id; self.name = name; self.publisher = publisher; self.link = link
    }
}

extension ColophonSession {
    /// The app the person made the default for `namespace` (`library.default`, record ID = the namespace), with its
    /// `library.app` record. Nil when no default is recorded, when the default names an app the library has no record
    /// of, or when this session does not read `library` (list it in the session's namespaces to read it).
    public func defaultApp(for namespace: String) async throws -> LibraryApp? {
        guard namespaceRevisions["library"] != nil else { return nil }
        guard let chosen = try await libraryRecord(kind: "default", id: namespace)?["app"] as? String else { return nil }
        return try await libraryApp(id: chosen)
    }

    /// The `library.app` record `id`, or nil.
    public func libraryApp(id: String) async throws -> LibraryApp? {
        guard namespaceRevisions["library"] != nil, let value = try await libraryRecord(kind: "app", id: id),
              let name = value["name"] as? String, let publisher = value["publisher"] as? String,
              let link = value["link"] as? String else { return nil }
        return LibraryApp(id: id, name: name, publisher: publisher, link: link)
    }

    /// Whether `appID` may write `namespace` on this device: no default is recorded for it, or the default is `appID`.
    /// An app that is not the default reads the namespace and opens its records in the default app instead.
    public func isDefault(appID: String, for namespace: String) async throws -> Bool {
        guard namespaceRevisions["library"] != nil else { return true }
        guard let chosen = try await libraryRecord(kind: "default", id: namespace)?["app"] as? String else { return true }
        return chosen == appID
    }

    private func libraryRecord(kind: String, id: String) async throws -> [String: Any]? {
        let arguments = try JSONSerialization.data(withJSONObject: ["kind": kind, "id": id])
        let data = try await query(namespace: "library", name: "get", arguments: arguments)
        let record = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? [String: Any]
        return record?["value"] as? [String: Any]
    }
}

extension DomainCommand {
    /// Writes this app's own `library.app` record.
    public static func libraryApp(_ app: LibraryApp) throws -> Self {
        let payload = ["id": app.id, "name": app.name, "publisher": app.publisher, "link": app.link]
        return try Self(namespace: "library", kind: "app", payloadJSON: try JSONSerialization.data(withJSONObject: payload))
    }

    /// Makes `appID` the default app for `namespace`. Changes no access by itself: the app also needs write on the
    /// namespace, given on the approve card.
    public static func libraryDefault(for namespace: String, app appID: String) throws -> Self {
        let payload = ["id": namespace, "app": appID]
        return try Self(namespace: "library", kind: "default", payloadJSON: try JSONSerialization.data(withJSONObject: payload))
    }
}

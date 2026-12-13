import Foundation

/// The app's own kinds of data are its everyday use: open, play, save a place, sync, a widget, all without a person.
///
/// The library's law says so with one `app.add` act: an app entry whose everyday key is this device's key, writing
/// the app's own namespaces at the use level. The flow writes it without a question whenever this device can sign it
/// at once (it holds a key of the library and the law makes no change wait). Nobody is asked to let an app use what
/// it owns. Where this device can't sign it, nothing breaks: the app's session is still open and writes as a device of
/// the library; only the law doesn't list the app yet, and the next key of the library that opens it here writes it.
extension DeviceLibraryFlow {
    /// The act's arguments for this app on this device: `keys` the member key the session writes with, `nonce` the
    /// app's name (so the same app on the same key always names the same entry), `scope` what that key has now.
    ///
    /// The scope is the key's whole access, not only the app's collections: on a phone one device key serves every
    /// LUFF app, and an app entry that listed only its own collections would take the rest away from that key.
    nonisolated static func everydayUseArguments(member: String, app: String, scope: [String: String]) throws -> Data {
        let object: [String: Any] = ["keys": [member], "nonce": app.lowercased(), "scope": scope]
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    /// A key's access as the act's scope: write where it writes, propose where it only proposes, read elsewhere.
    nonisolated static func everydayScope(_ grant: AccountGrant) -> [String: String] {
        var scope: [String: String] = [:]
        for namespace in Set(grant.namespaces + grant.readable + grant.writable + grant.proposalOnly) {
            scope[namespace] = grant.writable.contains(namespace) ? "write"
                : grant.proposalOnly.contains(namespace) ? "propose" : "read"
        }
        return scope
    }

    /// What a preview says the act would end: anything at all means it isn't everyday use.
    private struct EverydayPreview: Decodable {
        let endsMembership: Bool?
        let endsReading: [String]?
        let endsWriting: [[String: String]]?
        var takesNothing: Bool { endsMembership != true && (endsReading ?? []).isEmpty && (endsWriting ?? []).isEmpty }
    }

    /// Writes the app's everyday use once per library and key, when it's missing and this device can sign it at once.
    /// Called from the key watch, so it runs at open, after a join or a bring-in, and when this device becomes a key.
    func keepEverydayUse(_ session: ColophonSession) async {
        guard allowsDeviceLibraryActions, let library = session.libraryID, let member = session.memberID,
              session.hasUsableContent, !session.staysOpen, canChangeKeys else { return }
        let namespaces = session.worker.configuration.namespaces
        guard !namespaces.isEmpty else { return }
        let attempt = "\(library) \(member)"
        // One attempt per library and key in this process: a second caller waits for the first.
        if let running = everydayUseTried[attempt] { await running.value; return }
        let app = settings.appName
        let task = Task { @MainActor [weak self] in
            do {
                // A law with a delay would make this a proposal someone has to enact: not an everyday step.
                guard try await session.worker.lawDelay() == 0 else {
                    Self.log.notice("everyday use not written: the library's rules make changes wait")
                    return
                }
                guard let grant = session.members.first(where: { $0.id == member && $0.revokedAt == nil })?.grant else {
                    Self.log.notice("everyday use not written: this device's access isn't known")
                    return
                }
                let scope = Self.everydayScope(grant)
                guard namespaces.allSatisfy({ scope[$0] == "write" }) else {
                    Self.log.notice("everyday use not written: this device doesn't write all of the app's collections")
                    return
                }
                let arguments = try Self.everydayUseArguments(member: member, app: app, scope: scope)
                // Only an act that takes nothing away from anyone is written without a person.
                let preview = try JSONDecoder().decode(EverydayPreview.self, from: try await session.previewAct("app.add", arguments: arguments))
                guard preview.takesNothing else {
                    Self.log.notice("everyday use not written: it would end some access")
                    return
                }
                guard self?.session === session else { return }
                try await session.performAct("app.add", arguments: arguments)
                Self.log.notice("everyday use written for \(namespaces.count, privacy: .public) collections")
            } catch {
                // Refused (a library with no law of its own, or rules that hold app changes back): the session stays
                // open and writes as a device; only the law doesn't name the app.
                Self.log.notice("everyday use not written: \(String(describing: type(of: error)), privacy: .public)")
            }
        }
        everydayUseTried[attempt] = task
        await task.value
    }
}

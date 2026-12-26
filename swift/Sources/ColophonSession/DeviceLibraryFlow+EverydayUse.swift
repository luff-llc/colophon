import ColophonKit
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

    /// The scope that keeps an app's existing entry in step with its key's access, or nil when the entry already covers
    /// it. Each namespace keeps the wider of the two levels, so the result only ever grows the entry: a namespace the key
    /// lost stays listed (the key's own terms still hold it back), and narrowing an app is a person's change.
    nonisolated static func everydayAccessScope(entry: [String: String], key: [String: String]) -> [String: String]? {
        let rank = ["read": 0, "propose": 1, "write": 2]
        var merged = entry
        for (namespace, level) in key where (rank[level] ?? -1) > (rank[entry[namespace] ?? ""] ?? -1) {
            merged[namespace] = level
        }
        return merged == entry ? nil : merged
    }

    /// `app.access`'s arguments: the app's account and the scope it holds from now on.
    nonisolated static func everydayAccessArguments(account: String, scope: [String: String]) throws -> Data {
        let object: [String: Any] = ["account": account, "scope": scope]
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    /// What a preview says the act would end: anything at all means it isn't everyday use.
    private struct EverydayPreview: Decodable {
        let endsMembership: Bool?
        let endsReading: [String]?
        let endsWriting: [[String: String]]?
        var takesNothing: Bool { endsMembership != true && (endsReading ?? []).isEmpty && (endsWriting ?? []).isEmpty }
    }

    /// What this device was let in with, as an act's scope. Unlike `everydayScope`, it still lists what the library's rules
    /// no longer let the key use.
    nonisolated static func declaredScope(_ grant: AccountGrant) -> [String: String] {
        var scope = everydayScope(grant)
        for namespace in grant.declaredWritable { scope[namespace] = "write" }
        return scope
    }

    public var ownAccessEnded: LibraryOwnAccessEnded? {
        // Only what the library itself says: not while it opens, and not before its home was heard.
        guard case .open = state, let session, session.ownAccess != nil,
              [.ready, .refreshing, .denied].contains(session.phase),
              !session.hasConfiguredHomes || (session.lastSynced != nil && !isOffline) else { return nil }
        return LibraryOwnAccessEnded(removed: true, since: nil, canGiveBack: canChangeKeys)
    }

    /// The same act everyday use writes, asked for by the person: the app's entry with everything this device was let in
    /// with, so the key's other apps lose nothing. An entry that is still there is widened: a second `app.add` is refused.
    public func giveOwnAccessBack() async {
        guard ownAccessEnded?.canGiveBack == true else { return unavailableAction() }
        await manage { [self] session in
            guard let member = session.memberID,
                  let grant = session.members.first(where: { $0.id == member && $0.revokedAt == nil })?.grant
            else { throw SessionError.notReady }
            let app = settings.appName, scope = Self.declaredScope(grant)
            let act: String, arguments: Data
            if let entry = try await session.worker.lawApp(nonce: app.lowercased()) {
                guard let wider = Self.everydayAccessScope(entry: entry.scope, key: scope) else { throw SessionError.invalidCommand }
                act = "app.access"; arguments = try Self.everydayAccessArguments(account: entry.account, scope: wider)
            } else {
                act = "app.add"; arguments = try Self.everydayUseArguments(member: member, app: app, scope: scope)
            }
            let preview = try JSONDecoder().decode(EverydayPreview.self, from: try await session.previewAct(act, arguments: arguments))
            guard preview.takesNothing else { throw SessionError.invalidCommand }
            let delay = await session.changeDelay()
            try await session.performAct(act, arguments: arguments)
            if session.hasConfiguredHomes { await session.syncNow() }
            if delay > 0 {
                notice = LibraryNotice(kind: .accessWaiting(name: app, until: settings.now().addingTimeInterval(delay)))
            }
        }
    }

    /// Widens this app's existing entry to `scope` (the key's whole access) with `app.access`, only growing it and only
    /// when a preview says the change ends nothing. Nil when the app has no entry on this key yet (`app.add` is next);
    /// true when the entry is in step afterwards, false when it was left as it is.
    func keepEverydayEntryInStep(_ session: ColophonSession, app: String, scope: [String: String]) async throws -> Bool? {
        guard let entry = try await session.worker.lawApp(nonce: app.lowercased()) else { return nil }
        guard let wider = Self.everydayAccessScope(entry: entry.scope, key: scope) else { return true }
        let access = try Self.everydayAccessArguments(account: entry.account, scope: wider)
        let check = try JSONDecoder().decode(EverydayPreview.self, from: try await session.previewAct("app.access", arguments: access))
        guard check.takesNothing else {
            Self.log.notice("everyday use not widened: it would end some access")
            everydayUseWhyNot = "it would end some access"
            return false
        }
        guard self.session === session else { return false }
        try await LeavingBehindWord.withheld { try await session.performAct("app.access", arguments: access) }
        Self.log.notice("everyday use widened to \(wider.count, privacy: .public) collections")
        everydayUseWhyNot = nil
        return true
    }

    /// Writes the app's everyday use once per library and key, when it's missing and this device can sign it at once, and
    /// widens an existing entry to the key's access when the key was given more since (`app.access`).
    /// Called from the key watch, so it runs at open, after a join or a bring-in, and when this device becomes a key.
    func keepEverydayUse(_ session: ColophonSession) async {
        guard allowsDeviceLibraryActions, let library = session.libraryID, let member = session.memberID,
              session.phase != .locked, session.hasUsableContent, !session.staysOpen, canChangeKeys else { return }
        // The device's own decisions (`library.devices`) aren't the app's data: a device let in before the catalog had
        // them keeps them in memory, and that never holds back the app's everyday use.
        let namespaces = session.worker.configuration.namespaces.filter { $0 != ColophonSession.deviceNamespace }
        guard !namespaces.isEmpty else { return }
        // One attempt at a time per library and key: a second caller waits for any attempt already running (the open's
        // starts before the catalog grows the key's access), then reads the access again.
        let base = "\(library) \(member) "
        var waited: Set<String> = []
        while let earlier = everydayUseTried.first(where: { $0.key.hasPrefix(base) && !waited.contains($0.key) }) {
            waited.insert(earlier.key)
            _ = await earlier.value.value
        }
        // One attempt per library, key and access in this process. Access the key is given while the app runs is a new
        // attempt, so the app's entry follows it without a relaunch.
        let known = session.members.first(where: { $0.id == member && $0.revokedAt == nil })?.grant.map(Self.everydayScope) ?? [:]
        let attempt = base + known.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        if let running = everydayUseTried[attempt] { _ = await running.value; return }
        let app = settings.appName
        let task = Task { @MainActor [weak self] () -> Bool in
            do {
                // A law with a delay would make this a proposal someone has to enact: not an everyday step.
                guard try await session.worker.lawDelay() == 0 else {
                    Self.log.notice("everyday use not written: the library's rules make changes wait")
                    self?.everydayUseWhyNot = "the library's rules make changes wait"
                    return false
                }
                // The open declares the shared catalog in the background, and that grows this key's access: wait for
                // it, so the scope read next is the whole access and not what it was a moment before.
                do { try await session.ensureCatalog() }
                catch { Self.log.notice("everyday use: catalog not declared first: \(Self.kind(of: error), privacy: .public)") }
                guard let grant = session.members.first(where: { $0.id == member && $0.revokedAt == nil })?.grant else {
                    Self.log.notice("everyday use not written: this device's access isn't known")
                    self?.everydayUseWhyNot = "this device's access isn't known"
                    return false
                }
                let scope = Self.everydayScope(grant)
                guard namespaces.allSatisfy({ scope[$0] == "write" }) else {
                    Self.log.notice("everyday use not written: this device doesn't write all of the app's collections")
                    self?.everydayUseWhyNot = "this device doesn't write all of the app's collections"
                    return false
                }
                // The app already has an entry on this key: a second `app.add` is refused, so the entry follows the key's
                // access through `app.access` (a section the key was given after the entry was written), and only grows.
                if let kept = try await self?.keepEverydayEntryInStep(session, app: app, scope: scope) { return kept }
                let arguments = try Self.everydayUseArguments(member: member, app: app, scope: scope)
                // Only an act that takes nothing away from anyone is written without a person.
                let preview = try JSONDecoder().decode(EverydayPreview.self, from: try await session.previewAct("app.add", arguments: arguments))
                guard preview.takesNothing else {
                    Self.log.notice("everyday use not written: it would end some access")
                    self?.everydayUseWhyNot = "it would end some access"
                    return false
                }
                guard self?.session === session else { return false }
                do {
                    try await LeavingBehindWord.withheld { try await session.performAct("app.add", arguments: arguments) }
                } catch SessionError.invalidCommand {
                    // The key's access grew between the read and the act (the shared catalog added at open): the act
                    // would then narrow it. Read the access again and write once more, still only if it ends nothing.
                    _ = await session.syncNow()
                    guard let fresh = session.members.first(where: { $0.id == member && $0.revokedAt == nil })?.grant else { throw SessionError.notReady }
                    let again = try Self.everydayUseArguments(member: member, app: app, scope: Self.everydayScope(fresh))
                    let check = try JSONDecoder().decode(EverydayPreview.self, from: try await session.previewAct("app.add", arguments: again))
                    guard check.takesNothing else {
                        self?.everydayUseWhyNot = "it would end some access"
                        return false
                    }
                    try await LeavingBehindWord.withheld { try await session.performAct("app.add", arguments: again) }
                }
                Self.log.notice("everyday use written for \(namespaces.count, privacy: .public) collections")
                return true
            } catch let error where SessionWorker.leavesOut(error) {
                // Nobody asked for it, so nobody is left behind for it; the next attempt finds out again.
                Self.log.notice("everyday use left out: a device or a home couldn't follow the library after it")
                self?.everydayUseWhyNot = "a device or a home couldn't follow the library after it"
                return false
            } catch {
                // Refused (a library with no law of its own, or rules that hold app changes back): the session stays
                // open and writes as a device; only the law doesn't name the app.
                Self.log.notice("everyday use not written: \(String(describing: type(of: error)), privacy: .public)")
                self?.everydayUseWhyNot = String(describing: error)
                return false
            }
        }
        everydayUseTried[attempt] = task
        // Only a written one is remembered: an attempt that found the access not yet known (members not read at open)
        // or the act refused is tried again at the next call, not never again in this process.
        if await task.value == false { everydayUseTried[attempt] = nil }
    }
}

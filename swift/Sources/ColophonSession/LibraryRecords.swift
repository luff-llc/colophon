import ColophonKit
import CryptoKit
import Foundation

/// The records here don't tell how much of its history the library's home had. This device then can't ask from them; once
/// it left the library, it asks as any new device does.
struct HistoryUnclear: Error {}

struct LibraryRecords: Sendable {
    let account: String?
    let verifiedHead: String?
    let hasRecords: Bool
    let unsentItems: Int
    let unsentItemsKnown: Bool
    /// The records name no home: nothing outside this device ever held the library.
    let localOnly: Bool
    /// The history here can be read and yet isn't one: its first entry is missing, or doesn't verify. Never for one that a
    /// later version wrote.
    let damaged: Bool

    @concurrent static func inspect(_ location: StorageLocation, now: Date) async throws -> Self {
        try await inspectListed(location, now: now).records
    }

    /// Also the listing it read, for the open that follows at once.
    @concurrent static func inspectListed(_ location: StorageLocation, now: Date) async throws -> (records: Self, listing: [MediumEntry]) {
        let medium = try location.resolve()
        let entries = try await OpenTiming.measure("inspect.listing") { try medium.listing() }
        let files = try await OpenTiming.measure("inspect.read") { try DeviceAuthorityCopy.files(in: medium, entries: entries) }
        let report = try await OpenTiming.measure("inspect.verify") { try DeviceAuthorityCopy.verify(files, now: now) }
        let items = itemCount(entries)
        let localOnly = report?.account != nil && files.keys.allSatisfy {
            !$0.hasPrefix("heads/") && !$0.hasPrefix("receipts/")
        } && files.filter { $0.key.hasPrefix("authority/") }.values.allSatisfy(noHomeAppointment)
        // This device's own join request (`requests/`) is not a library's records: a device waiting for approval has only that.
        let hasRecords = entries.contains { !$0.path.hasPrefix("requests/") }
        let head = report?.kind == .ok && report?.rollback == false ? report?.branch.last : nil
        let damaged = report.map { $0.account == nil && $0.kind != .newerFormat && $0.kind != .unavailable && $0.kind != .held } ?? false
        let records = Self(account: report?.account, verifiedHead: head, hasRecords: hasRecords, unsentItems: localOnly ? items : 0,
                           unsentItemsKnown: localOnly || (report?.account != nil && items == 0), localOnly: localOnly, damaged: damaged)
        return (records, entries)
    }

    /// How far the history here went at its home, by what the home itself said: the furthest entry it acknowledged to an
    /// app here (`DeviceKeychain.historyMark`) or gave a receipt for, whoever signed it. Who signed an entry says nothing:
    /// one kept while the home was away may never have reached it. A home that serves less of the history, or another one,
    /// isn't believed. Where no app here noted what the home had, it is all of the history here: the home has to have the
    /// rest of it before it is believed, what this device signed while the home was away included. It throws when that can't
    /// be told, and when the history here isn't the one the home had.
    @concurrent static func knownHead(_ location: StorageLocation, account: String, keychain: DeviceKeychain, now: Date) async throws -> KnownHead? {
        let kept = try keychain.historyMark(of: account)
        let medium = try location.resolve()
        let files = try DeviceAuthorityCopy.files(in: medium, entries: medium.listing())
        guard let report = try DeviceAuthorityCopy.verify(files, now: now), report.kind == .ok, report.account == account else {
            if let kept { return kept }
            throw HistoryUnclear()
        }
        guard let kept else {
            // An entry that doesn't go on from the others is left out of the history, and nobody knows what the home had of it.
            let last = files.keys.compactMap(DeviceAuthorityCopy.entrySeq).max() ?? 0
            // One that came to the home too late goes on from them, and the home doesn't have it.
            let read = try DeviceAuthorityCopy.verify(files, now: now, takenBack: true)?.branch.count ?? 0
            guard !report.rollback, last <= UInt64(max(read, report.branch.count)) else { throw HistoryUnclear() }
            return report.branch.last.map { KnownHead(seq: UInt64(report.branch.count), digest: $0) }
        }
        if kept.seq > 0, kept.seq <= UInt64(report.branch.count), report.branch[Int(kept.seq) - 1] != kept.digest { throw HistoryUnclear() }
        let receipted = Set(files.filter { $0.key.hasPrefix("receipts/") }.values.compactMap { body($0)?["object"] as? String })
        guard let index = report.branch.lastIndex(where: receipted.contains) else { return kept }
        let served = KnownHead(seq: UInt64(index) + 1, digest: report.branch[index])
        return KnownHead.further(kept, served)
    }

    /// The credential IDs of the passkeys of `rp` that this device's copy of the library history names as current
    /// controllers. The device needs no key to read them: the history is public within the library and verified here
    /// by the core. Empty when there are none or the history does not verify, so the caller falls back to offering
    /// every passkey.
    @concurrent static func passkeyCredentials(_ location: StorageLocation, rp: String, now: Date) async -> [Data] {
        guard let medium = try? location.resolve(), let listing = try? medium.listing(),
              let files = try? DeviceAuthorityCopy.files(in: medium, entries: listing) else { return [] }
        let (authority, receipts) = DeviceAuthorityCopy.history(files)
        let entries = authority + receipts + DeviceAuthorityCopy.heads(files)
        // The entries only suggest which key IDs to ask about; whether each is a current controller, and its
        // credential, comes from the verified history.
        var ids: [String] = []
        for entry in authority {
            for signing in webAuthnSignings(in: body(entry.bytes), rp: rp) {
                let id = SHA256.hash(data: signing).prefix(16).map { String(format: "%02x", $0) }.joined()
                if !ids.contains(id) { ids.append(id) }
            }
        }
        let nowMs = Int64((now.timeIntervalSince1970 * 1000).rounded())
        var credentials: [Data] = []
        for id in ids {
            guard let view = try? accountCurrentWebauthnController(entries: entries, id: id, nowMs: nowMs),
                  view.rp == rp, let credential = view.credential, !credentials.contains(credential) else { continue }
            credentials.append(credential)
        }
        return credentials
    }

    /// Signing points of WebAuthn key descriptors for `rp` anywhere in an entry body, including inside the signed
    /// transition an activation carries.
    private static func webAuthnSignings(in value: Any?, rp: String) -> [Data] {
        switch value {
        case let fields as [String: Any]:
            var found: [Data] = []
            if fields["form"] as? String == "webauthn", fields["rp"] as? String == rp,
               let text = fields["signing"] as? String, let signing = base64(text), signing.count == 65 {
                found.append(signing)
            }
            for (key, inner) in fields {
                if key == "transition", let text = inner as? String, let bytes = base64(text) {
                    found += webAuthnSignings(in: body(bytes), rp: rp)
                } else {
                    found += webAuthnSignings(in: inner, rp: rp)
                }
            }
            return found
        case let list as [Any]:
            return list.flatMap { webAuthnSignings(in: $0, rp: rp) }
        default:
            return []
        }
    }

    private static func base64(_ text: String) -> Data? {
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        return Data(base64Encoded: standard)
    }

    /// Whether the history in `medium` names the key `member` anywhere, as it does once that key was let in. Read without
    /// checking the history: an answer for this app's note of the device's keys alone.
    static func names(_ member: String, in medium: any RecordMedium) throws -> Bool {
        // What a request or a waiting change says stands in an entry as base64.
        func inside(_ value: Any?, _ depth: Int) -> Bool {
            switch value {
            case let fields as [String: Any]: return fields[member] != nil || fields.values.contains { inside($0, depth) }
            case let list as [Any]: return list.contains { inside($0, depth) }
            case let text as String:
                if text == member { return true }
                guard depth < 6, text.count > member.count, let bytes = base64(text) else { return false }
                return inside(try? JSONSerialization.jsonObject(with: bytes), depth + 1)
            default: return false
            }
        }
        for entry in try medium.listing(prefix: "authority/") {
            if inside(try? JSONSerialization.jsonObject(with: try medium.read(entry.path)), 0) { return true }
        }
        return false
    }

    static func itemCount(_ entries: [MediumEntry]) -> Int {
        entries.count { $0.path.hasPrefix("ops/") || $0.path.hasPrefix("state/") }
    }

    static func creationDate(in location: StorageLocation) -> Date? {
        guard let bytes = try? location.resolve().read("authority/00000001.json"),
              let issued = body(bytes)?["issued"] as? String else { return nil }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions.insert(.withFractionalSeconds)
        return formatter.date(from: issued) ?? ISO8601DateFormatter().date(from: issued)
    }

    private static func body(_ envelope: Data) -> [String: Any]? {
        guard let fields = try? JSONSerialization.jsonObject(with: envelope) as? [String: Any],
              let encoded = fields["body"] as? String, let bytes = Data(base64Encoded: encoded) else { return nil }
        return try? JSONSerialization.jsonObject(with: bytes) as? [String: Any]
    }

    private static func noHomeAppointment(_ data: Data) -> Bool {
        guard let entry = body(data), let kind = entry["kind"] as? String else { return false }
        // A change of law names a home by the member it lets in to serve as one.
        if kind == "law" { return !letsInHome(entry) }
        guard kind == "activate" else { return true }
        guard let encoded = entry["transition"] as? String, let bytes = Data(base64Encoded: encoded),
              let change = body(bytes)?["change"] as? [String: Any] else { return false }
        return change["homes"] == nil
    }

    private static func letsInHome(_ value: Any) -> Bool {
        switch value {
        case let fields as [String: Any]:
            (fields["serves"] as? [Any])?.contains { $0 as? String == "home" } == true || fields.values.contains(where: letsInHome)
        case let list as [Any]: list.contains(where: letsInHome)
        default: false
        }
    }

    /// What is in the library on this device, by part, for the confirmation shown before it is set aside: the saved
    /// changes in each namespace, from every app on the device (the records are shared), never only this app's.
    @concurrent static func contents(_ location: StorageLocation) async throws -> [String: Int] {
        var parts: [String: Int] = [:]
        for entry in try location.resolve().listing() {
            // `ops/<author>/<namespace>/<clock>-<id>.json` and `state/<author>/<namespace>/<slot>.json`.
            let segments = entry.path.split(separator: "/")
            guard segments.count == 4, segments[0] == "ops" || segments[0] == "state" else { continue }
            parts[String(segments[2]), default: 0] += 1
        }
        return parts
    }

    @discardableResult
    @concurrent static func setAside(_ location: StorageLocation, privateContainer: URL, now: Date,
                                     keepingSource: Bool = false, finish: @Sendable () throws -> Void = {}) async throws -> SetAsideRecords {
        guard let medium = try location.resolve() as? FolderMedium else { throw SessionError.invalidCommand }
        let timestamp = ISO8601DateFormatter().string(from: now).replacingOccurrences(of: ":", with: "-")
        let suffix = " set aside " + timestamp + " " + UUID().uuidString
        let source = medium.folder
        let destination = source.deletingLastPathComponent().appendingPathComponent(source.lastPathComponent + suffix)
        let journal = privateContainer.appendingPathComponent("session.json")
        let savedJournal = privateContainer.appendingPathComponent("session" + suffix + ".json")
        let files = FileManager.default
        if keepingSource {
            // The old session still needs this store to admit the shared identity.
            do {
                try files.copyItem(at: source, to: destination)
                try finish()
            } catch {
                try? files.removeItem(at: destination)
                throw error
            }
            return SetAsideRecords(folder: destination.lastPathComponent, journal: nil)
        }
        // Stopped after this, the next open reads every record of the copy that is still in place.
        try CheckpointCache.setAside(privateContainer: privateContainer, label: suffix)
        let journalMovesWithRecords = journal.standardizedFileURL.path.hasPrefix(source.standardizedFileURL.path + "/")
        let moveJournal = !journalMovesWithRecords && files.fileExists(atPath: journal.path)
        if moveJournal { try files.moveItem(at: journal, to: savedJournal) }
        do {
            try files.moveItem(at: source, to: destination)
            do { try finish() }
            catch {
                try files.moveItem(at: destination, to: source)
                throw error
            }
        } catch {
            if moveJournal { try files.moveItem(at: savedJournal, to: journal) }
            throw error
        }
        return SetAsideRecords(folder: destination.lastPathComponent, journal: moveJournal ? savedJournal.lastPathComponent : nil)
    }

    /// Puts back records `setAside` moved, when the join they were set aside for failed or was stopped. What stands in
    /// their place may only be this device's request to join the other library (`requests/`), never records someone
    /// wrote: anything else is left alone and the call throws.
    /// `discarding`: more prefixes the given-up join may have left there (a passkey sign-in stores the other library's
    /// verified history before it opens it). Never `ops/` or `state/`: records someone wrote are never removed.
    @concurrent static func putBack(_ aside: SetAsideRecords, to location: StorageLocation, privateContainer: URL,
                                    discarding: [String] = []) async throws {
        let discardable = ["requests/"] + discarding.filter { !$0.hasPrefix("ops/") && !$0.hasPrefix("state/") }
        guard let medium = try location.resolve() as? FolderMedium else { throw SessionError.invalidCommand }
        let source = medium.folder
        let files = FileManager.default
        guard aside.folder.hasPrefix(source.lastPathComponent + " set aside "), !aside.folder.contains("/") else {
            throw SessionError.destinationChanged
        }
        let folder = source.deletingLastPathComponent().appendingPathComponent(aside.folder)
        guard files.fileExists(atPath: folder.path) else { throw SessionError.destinationChanged }
        if files.fileExists(atPath: source.path) {
            guard try medium.listing().allSatisfy({ entry in discardable.contains { entry.path.hasPrefix($0) } }) else {
                throw SessionError.destinationChanged
            }
            try files.removeItem(at: source)
        }
        try files.moveItem(at: folder, to: source)
        guard let saved = aside.journal else { return }
        guard saved.hasPrefix("session set aside "), !saved.contains("/") else { return }
        let journal = privateContainer.appendingPathComponent("session.json")
        let savedJournal = privateContainer.appendingPathComponent(saved)
        guard files.fileExists(atPath: savedJournal.path) else { return }
        // The journal in its place belongs to the join that was given up.
        if files.fileExists(atPath: journal.path) { try files.removeItem(at: journal) }
        try files.moveItem(at: savedJournal, to: journal)
    }
}

/// Where `LibraryRecords.setAside` put a library's records: the set-aside folder beside the records folder, and the
/// session journal saved beside it, by name. Kept with a join's note so a failed or stopped join can put them back.
struct SetAsideRecords: Codable, Sendable, Equatable {
    let folder: String
    let journal: String?
}

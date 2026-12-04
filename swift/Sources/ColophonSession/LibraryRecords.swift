import ColophonKit
import CryptoKit
import Foundation

struct LibraryRecords: Sendable {
    let account: String?
    let hasRecords: Bool
    let unsentItems: Int
    let unsentItemsKnown: Bool
    /// The records name no home: nothing outside this device ever held the library.
    let localOnly: Bool

    @concurrent static func inspect(_ location: StorageLocation, now: Date) async throws -> Self {
        let medium = try location.resolve()
        let (entries, files) = try await downloading {
            let entries = try medium.listing()
            return (entries, try DeviceAuthorityCopy.files(in: medium, entries: entries))
        }
        let report = try DeviceAuthorityCopy.verify(files, now: now)
        let items = itemCount(entries)
        let localOnly = report?.account != nil && files.keys.allSatisfy {
            !$0.hasPrefix("heads/") && !$0.hasPrefix("receipts/")
        } && files.filter { $0.key.hasPrefix("authority/") }.values.allSatisfy(noHomeAppointment)
        return Self(account: report?.account, hasRecords: !entries.isEmpty, unsentItems: localOnly ? items : 0,
                    unsentItemsKnown: localOnly || (report?.account != nil && items == 0), localOnly: localOnly)
    }

    enum SharedHistoryError: Error {
        case fork
    }

    /// Before trusting an iCloud copy, bind it to the ID from the passkey. A partial, conflicted, or
    /// malformed history must never look like an absent library.
    @concurrent static func sharedHistory(_ location: StorageLocation, for account: String, now: Date,
                                          matching expected: [String: Data]? = nil) async throws -> [String: Data]? {
        let medium = try location.resolve()
        let paths = try await downloading { try medium.listing(prefix: "authority/") }
        guard !paths.isEmpty else { return nil }
        let files = try await downloading { try DeviceAuthorityCopy.files(in: medium, entries: medium.listing()) }
        guard let report = try DeviceAuthorityCopy.verify(files, now: now),
              !report.rollback else { throw SessionError.notReady }
        guard report.account == account else {
            // An invalid copy is not an absent library and must not trigger a home lookup.
            guard report.kind == .ok else { throw SessionError.destinationChanged }
            return nil
        }
        if report.code == "refused:fork" { throw SharedHistoryError.fork }
        guard report.kind == .ok else { throw JoinError.rejected(code: report.code, detail: report.detail ?? "") }
        guard files.keys.allSatisfy({ !$0.hasPrefix("heads/") && !$0.hasPrefix("receipts/") }),
              files.filter({ $0.key.hasPrefix("authority/") }).values.allSatisfy(noHomeAppointment)
        else { throw SessionError.destinationChanged }
        if let expected, expected != files {
            if let previous = try DeviceAuthorityCopy.verify(expected, now: now),
               previous.account == account, previous.kind == .ok, !previous.rollback,
               zip(previous.branch, report.branch).contains(where: { $0.0 != $0.1 }) {
                throw SharedHistoryError.fork
            }
            throw SessionError.destinationChanged
        }
        return files
    }

    private static func downloading<T: Sendable>(_ work: @Sendable () throws -> T) async throws -> T {
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(8)
        while true {
            try Task.checkCancellation()
            do { return try work() }
            catch StorageError.downloading(_) where clock.now < deadline {
                try await clock.sleep(for: .milliseconds(250))
            }
        }
    }

    /// The credential IDs of the passkeys of `rp` that this device's copy of the library history names as current
    /// controllers. The device needs no key to read them: the history is public within the library and verified here
    /// by the core. Empty when there are none or the history does not verify, so the caller falls back to offering
    /// every passkey.
    @concurrent static func passkeyCredentials(_ location: StorageLocation, rp: String, now: Date) async -> [Data] {
        guard let medium = try? location.resolve(), let listing = try? medium.listing(),
              let files = try? DeviceAuthorityCopy.files(in: medium, entries: listing) else { return [] }
        let authority = files.filter { $0.key.hasPrefix("authority/") }.sorted { $0.key < $1.key }
        let entries = authority.map { ByteString(bytes: $0.value) }
        // The entries only suggest which key IDs to ask about; whether each is a current controller, and its
        // credential, comes from the verified history.
        var ids: [String] = []
        for (_, envelope) in authority {
            for signing in webAuthnSignings(in: body(envelope), rp: rp) {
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
        guard kind == "activate" else { return true }
        guard let encoded = entry["transition"] as? String, let bytes = Data(base64Encoded: encoded),
              let change = body(bytes)?["change"] as? [String: Any] else { return false }
        return change["homes"] == nil
    }

    /// Leaving a shared library only moves this app's journal. Other devices keep the records.
    @concurrent static func setAsideJournal(privateContainer: URL, finish: @Sendable () throws -> Void) async throws {
        let journal = privateContainer.appendingPathComponent("session.json")
        let saved = privateContainer.appendingPathComponent("session set aside " + UUID().uuidString + ".json")
        let files = FileManager.default
        let exists = files.fileExists(atPath: journal.path)
        if exists { try files.moveItem(at: journal, to: saved) }
        do { try finish() }
        catch {
            if exists { try files.moveItem(at: saved, to: journal) }
            throw error
        }
    }

    @concurrent static func setAside(_ location: StorageLocation, privateContainer: URL, now: Date, finish: @Sendable () throws -> Void = {}) async throws {
        guard let medium = try location.resolve() as? FolderMedium else { throw SessionError.invalidCommand }
        let timestamp = ISO8601DateFormatter().string(from: now).replacingOccurrences(of: ":", with: "-")
        let suffix = " set aside " + timestamp + " " + UUID().uuidString
        let source = medium.folder
        let destination = source.deletingLastPathComponent().appendingPathComponent(source.lastPathComponent + suffix)
        let journal = privateContainer.appendingPathComponent("session.json")
        let savedJournal = privateContainer.appendingPathComponent("session" + suffix + ".json")
        let files = FileManager.default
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
    }
}

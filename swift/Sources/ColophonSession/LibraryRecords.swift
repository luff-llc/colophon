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
        let entries = try medium.listing()
        let files = try DeviceAuthorityCopy.files(in: medium, entries: entries)
        let report = try DeviceAuthorityCopy.verify(files, now: now)
        let items = itemCount(entries)
        let localOnly = report?.account != nil && files.keys.allSatisfy {
            !$0.hasPrefix("heads/") && !$0.hasPrefix("receipts/")
        } && files.filter { $0.key.hasPrefix("authority/") }.values.allSatisfy(noHomeAppointment)
        return Self(account: report?.account, hasRecords: !entries.isEmpty, unsentItems: localOnly ? items : 0,
                    unsentItemsKnown: localOnly || (report?.account != nil && items == 0), localOnly: localOnly)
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

import CryptoKit
import Foundation

/// A committed snapshot of the authority objects needed to open a library without a home.
struct DeviceAuthorityCopy: Codable, Sendable, Equatable {
    let digest: String
    let size: Int

    // Keychain is small-item storage. Bound the whole snapshot as well as each value.
    private static let chunkSize = 2_048
    private static let maximumSize = 256 * 1_024

    static func contains(_ path: String) -> Bool {
        path.hasPrefix("authority/") || path.hasPrefix("transitions/") || path.hasPrefix("vetoes/")
            || path.hasPrefix("receipts/") || path.hasPrefix("heads/")
    }

    /// The place in the history of the entry that stands in this file; nil for any other file, such as an entry that lost
    /// its place to another (`authority/00000002-<digest>.json`).
    static func entrySeq(_ path: String) -> UInt64? {
        let name = path.dropFirst("authority/".count)
        guard path.hasPrefix("authority/"), name.hasSuffix(".json"), name.utf8.count == 13,
              name.utf8.prefix(8).allSatisfy({ (48...57).contains($0) }) else { return nil }
        return UInt64(name.prefix(8))
    }

    static func files(in medium: any RecordMedium, entries: [MediumEntry]) throws -> [String: Data] {
        try Dictionary(uniqueKeysWithValues: entries.filter { contains($0.path) }.map { ($0.path, try medium.read($0.path)) })
    }

    private static func objects(_ prefix: String, in files: [String: Data]) -> [ByteString] {
        files.filter { $0.key.hasPrefix(prefix) }.sorted { $0.key < $1.key }.map { ByteString(bytes: $0.value) }
    }

    /// The core selects the receipts that record changes of law on this branch.
    static func history(_ files: [String: Data]) -> (entries: [ByteString], receipts: [ByteString]) {
        // Not what an interrupted write or the system left beside them.
        (objects("authority/", in: files.filter { $0.key.hasSuffix(".json") }), objects("receipts/", in: files))
    }

    /// The heads kept beside the history: they say which entries of it came to the home too late.
    static func heads(_ files: [String: Data]) -> [ByteString] { objects("heads/", in: files) }

    /// `takenBack`: whether a change counts that this device took back because it came to the home too late.
    static func verify(_ files: [String: Data], now: Date, takenBack: Bool = false) throws -> HistoryReport? {
        let (entries, receipts) = history(files)
        guard !entries.isEmpty else { return nil }
        let pending = objects("transitions/", in: files) + objects("vetoes/", in: files) + receipts
        let held = AuthorityObjects(entries: entries, pending: pending, heads: heads(files))
        let nowMs = Int64((now.timeIntervalSince1970 * 1000).rounded())
        return try takenBack ? accountVerifyHistory(objects: held, nowMs: nowMs) : accountVerifyDeviceHistory(objects: held, nowMs: nowMs)
    }

    static func save(_ files: [String: Data], to keychain: DeviceKeychain) throws -> Self {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let bytes = try encoder.encode(files)
        guard bytes.count <= maximumSize else { throw StorageError.limitExceeded }
        let digest = hash(bytes)
        for (index, start) in stride(from: 0, to: bytes.count, by: chunkSize).enumerated() {
            let end = min(start + chunkSize, bytes.count)
            try keychain.writeHistoryChunk(digest, index, bytes: bytes.subdata(in: start..<end))
        }
        return Self(digest: digest, size: bytes.count)
    }

    func load(from keychain: DeviceKeychain) throws -> [String: Data] {
        guard (1...Self.maximumSize).contains(size), digest.utf8.count == 64 else { throw StorageError.limitExceeded }
        var bytes = Data(capacity: size)
        for (index, start) in stride(from: 0, to: size, by: Self.chunkSize).enumerated() {
            let chunk = try keychain.readHistoryChunk(digest, index)
            guard chunk.count == min(size - start, Self.chunkSize) else { throw StorageError.limitExceeded }
            bytes.append(chunk)
        }
        guard Self.hash(bytes) == digest else { throw SessionError.destinationChanged }
        let files = try PropertyListDecoder().decode([String: Data].self, from: bytes)
        guard files.keys.allSatisfy(Self.contains) else { throw SessionError.destinationChanged }
        return files
    }

    private static func hash(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
}

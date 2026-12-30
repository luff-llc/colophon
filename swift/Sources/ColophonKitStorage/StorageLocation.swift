import Foundation

public enum StorageLocation: Sendable {
    case privateContainer(URL)
    case iCloud(container: String, libraryName: String)
    case folder(URL)
    case memory(MemoryMedium)
    /// A host-provided medium (a custom store, or a test's instrumented one). It must honour the `RecordMedium` contract.
    case medium(any RecordMedium)

    /// Establishes this process's container access before using a persisted location. A failure never
    /// falls back to a private empty library.
    public func resolve() throws -> any RecordMedium {
        switch self {
        case .memory(let medium): return medium
        case .medium(let medium): return medium
        case .privateContainer(let home): return FolderMedium(folder: home.appendingPathComponent("Library"))
        case .folder(let url): return FolderMedium(folder: url)
        case .iCloud(let container, let name):
            try validateName(name)
            guard let root = FileManager.default.url(forUbiquityContainerIdentifier: container) else {
                throw StorageError.unavailable("iCloud container is inaccessible")
            }
            return FolderMedium(folder: root.appendingPathComponent("Documents").appendingPathComponent(name))
        }
    }
    private func validateName(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\\") else { throw StorageError.invalidPath(name) }
    }
}

/// Opaque saved-state bytes the host keeps between sessions (the sealed caches `AccountEngine.save`
/// returns). This folder must be in the app's private container, never the library or an App Group.
/// A cache is never an authority: a missing or wrong one makes the engine replay the history.
///
/// One folder per saved state (`Checkpoints/<library>[.reader]/`): `verifier` and `checkpoint` (small, written each
/// save) and one file per part under `parts/`. Every part name ends in an ID made from its content, so a save writes only
/// the parts this folder does not hold yet (the tail that arrived since) and removes the ones the state no longer
/// names. New parts are written before the header, so a save cut short leaves a state that still opens.
///
/// `verifier` alone is a state too: the history this app verified and how far each home had it. The engine then reads every
/// record again.
public actor CheckpointCache {
    private let folder: URL
    public init(privateContainer: URL) { folder = privateContainer.appendingPathComponent("Checkpoints") }

    /// A saved state as stored: the verifier, the checkpoint header and the named parts.
    public struct Stored: Sendable, Equatable {
        public var verifier: Data
        public var checkpoint: Data
        public var parts: [String: Data]
        /// From a save: the parts held from before that the state still names (kept on disk). Empty from a load.
        public var kept: [String]
        public init(verifier: Data, checkpoint: Data, parts: [String: Data], kept: [String] = []) {
            self.verifier = verifier; self.checkpoint = checkpoint; self.parts = parts; self.kept = kept
        }
    }
    static let maximumBytes = 256 * 1024 * 1024

    /// `part` names a second saved state of one library (the whole-library reader a narrower session opens for a
    /// bring-in); nil is the session's own.
    public func load(libraryID: String, part: String? = nil) throws -> Stored? {
        let dir = try location(libraryID, part: part)
        guard let verifier = try readIfPresent(dir.appendingPathComponent("verifier")) else { return nil }
        guard let checkpoint = try readIfPresent(dir.appendingPathComponent("checkpoint")) else {
            return Stored(verifier: verifier, checkpoint: Data(), parts: [:])
        }
        var parts: [String: Data] = [:]
        let partsDir = dir.appendingPathComponent("parts")
        let names = (try? FileManager.default.contentsOfDirectory(atPath: partsDir.path)) ?? []
        for file in names where !file.hasPrefix(".") {
            guard let bytes = try readIfPresent(partsDir.appendingPathComponent(file)) else { continue }
            parts[Self.partName(file)] = bytes
        }
        return Stored(verifier: verifier, checkpoint: checkpoint, parts: parts)
    }

    public func save(_ stored: Stored, libraryID: String, part: String? = nil) throws {
        let total = stored.verifier.count + stored.checkpoint.count + stored.parts.values.reduce(0) { $0 + $1.count }
        guard total <= Self.maximumBytes else { throw StorageError.limitExceeded }
        let dir = try location(libraryID, part: part)
        let partsDir = dir.appendingPathComponent("parts")
        try FileManager.default.createDirectory(at: partsDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutable = dir
        try? mutable.setResourceValues(values)
        let held = Set(((try? FileManager.default.contentsOfDirectory(atPath: partsDir.path)) ?? []).filter { !$0.hasPrefix(".") })
        // (1) The parts this save made, every one (a held file of that name may be one the open refused as changed),
        // (2) the header, durably, (3) only then the files the state names in neither: a cut at any step still opens.
        let made = Dictionary(uniqueKeysWithValues: stored.parts.map { (Self.fileName($0.key), $0.value) })
        for (file, bytes) in made {
            try AtomicFile.write(bytes, to: partsDir.appendingPathComponent(file))
        }
        try AtomicFile.write(stored.verifier, to: dir.appendingPathComponent("verifier"))
        try AtomicFile.write(stored.checkpoint, to: dir.appendingPathComponent("checkpoint"))
        let named = Set(made.keys).union(stored.kept.map(Self.fileName))
        for file in held where !named.contains(file) {
            try? FileManager.default.removeItem(at: partsDir.appendingPathComponent(file))
        }
    }

    /// Before this app's records are set aside with `label`: what the engine had read of them goes beside too, for it says
    /// nothing of the records that come in their place. Each `verifier` stays, so a home that shows less of the history than
    /// this app knows still isn't believed.
    public static func setAside(privateContainer: URL, label: String) throws {
        let files = FileManager.default
        let folder = privateContainer.appendingPathComponent("Checkpoints")
        guard files.fileExists(atPath: folder.path) else { return }
        var beside = privateContainer.appendingPathComponent("Checkpoints" + label)
        for state in try files.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            for name in ["checkpoint", "parts", screenFile] {
                let from = state.appendingPathComponent(name)
                guard files.fileExists(atPath: from.path) else { continue }
                let to = beside.appendingPathComponent(state.lastPathComponent)
                try files.createDirectory(at: to, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try? beside.setResourceValues(values)
                try files.moveItem(at: from, to: to.appendingPathComponent(name))
            }
        }
    }

    /// Removes every saved state of the library.
    public func remove(libraryID: String) throws {
        for part in [nil, Self.readerPart] {
            let url = try location(libraryID, part: part)
            if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
        }
    }
    public static let readerPart = "reader"

    /// The app's sealed first screen, beside the session's own saved state (`saveScreen` after `save`).
    private static let screenFile = "screen"
    public func saveScreen(_ sealed: Data, libraryID: String) throws {
        try AtomicFile.write(sealed, to: location(libraryID, part: nil).appendingPathComponent(Self.screenFile))
    }
    public func removeScreen(libraryID: String) throws {
        let url = try location(libraryID, part: nil).appendingPathComponent(Self.screenFile)
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }
    /// The sealed first screen, and the end of the saved state's header it must name. Nil when either is missing.
    public func loadScreen(libraryID: String, maximumBytes: Int) throws -> (sealed: Data, checkpointEnd: Data)? {
        let dir = try location(libraryID, part: nil)
        let screen = dir.appendingPathComponent(Self.screenFile), header = dir.appendingPathComponent("checkpoint")
        guard FileManager.default.fileExists(atPath: screen.path), FileManager.default.fileExists(atPath: header.path) else { return nil }
        let handle = try FileHandle(forReadingFrom: header)
        defer { try? handle.close() }
        let size = try handle.seekToEnd()
        guard size >= 16 else { return nil }
        try handle.seek(toOffset: size - 16)
        guard let end = try handle.read(upToCount: 16), end.count == 16 else { return nil }
        return (try AtomicFile.read(screen, maximumBytes: maximumBytes), end)
    }

    private func readIfPresent(_ url: URL) throws -> Data? {
        do { return try AtomicFile.read(url, maximumBytes: Self.maximumBytes) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile { return nil }
    }
    /// A part name as a file name: its `/` become `~`, which no part name holds.
    static func fileName(_ part: String) -> String { part.replacingOccurrences(of: "/", with: "~") }
    static func partName(_ file: String) -> String { file.replacingOccurrences(of: "~", with: "/") }
    private func location(_ id: String, part: String?) throws -> URL {
        guard id.count == 64, id.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else { throw StorageError.invalidPath(id) }
        guard part == nil || part == Self.readerPart else { throw StorageError.invalidPath(part ?? "") }
        return folder.appendingPathComponent(id + (part.map { "." + $0 } ?? ""))
    }
}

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
public actor CheckpointCache {
    private let folder: URL
    public init(privateContainer: URL) { folder = privateContainer.appendingPathComponent("Checkpoints") }
    /// `part` names a second saved state of one library (the whole-library reader a narrower session opens for a
    /// bring-in); nil is the session's own.
    public func load(libraryID: String, part: String? = nil) throws -> Data? {
        let url = try location(libraryID, part: part)
        do { return try AtomicFile.read(url, maximumBytes: 64 * 1024 * 1024) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile { return nil }
    }
    public func save(_ bytes: Data, libraryID: String, part: String? = nil) throws {
        guard bytes.count <= 64 * 1024 * 1024 else { throw StorageError.limitExceeded }
        let url = try location(libraryID, part: part)
        try AtomicFile.write(bytes, to: url)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutable = url
        try mutable.setResourceValues(values)
    }
    /// Removes every saved state of the library.
    public func remove(libraryID: String) throws {
        for part in [nil, Self.readerPart] {
            let url = try location(libraryID, part: part)
            if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
        }
    }
    public static let readerPart = "reader"
    private func location(_ id: String, part: String?) throws -> URL {
        guard id.count == 64, id.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else { throw StorageError.invalidPath(id) }
        guard part == nil || part == Self.readerPart else { throw StorageError.invalidPath(part ?? "") }
        return folder.appendingPathComponent(id + (part.map { "." + $0 } ?? "") + ".checkpoint")
    }
}

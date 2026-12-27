import Foundation

/// A path the medium holds and the provider's content-version token for it (nil: no cheap version).
public struct MediumEntry: Equatable, Hashable, Sendable {
    public let path: String
    public let version: String?
    public init(path: String, version: String?) { self.path = path; self.version = version }
}

/// Exact bytes to store at a path.
public struct MediumWrite: Equatable, Sendable {
    public let path: String
    public let bytes: Data
    public init(path: String, bytes: Data) { self.path = path; self.bytes = bytes }
}

public enum StorageError: Error, Equatable, Sendable {
    /// The medium cannot answer now (a container that is inaccessible, a read that failed). Never read as "empty".
    case unavailable(String)
    /// iCloud holds this many of the library's files (at least) and this device doesn't: they were asked for. Never
    /// read as "empty", and nothing is written while files are missing.
    case downloading(Int)
    /// The folder lock stayed busy. A write returning this error has not started its batch.
    case busy
    /// Background activity expired before storage access was admitted.
    case suspended
    case invalidPath(String)
    /// Immutable bytes already exist at the path and differ.
    case conflict(String)
    case limitExceeded
    /// The write failed after its batch was recorded. Every write of the batch is stored, or will be at the next open,
    /// except the ones at the paths in `missing`: another program's file is there, and they are not stored. (What is still
    /// to be put in place gives way too, if another program puts a file of its own at that path before the next open. And
    /// a batch the next open completes looks at every path again: it stores a missing one where that file is gone by then.)
    case recorded(missing: [String], String)
}
extension StorageError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .unavailable(let reason): reason
        case .downloading(let files): "iCloud download pending: \(files) files"
        case .busy: "The library is busy. Try again."
        case .suspended: "The library is suspending. Try again when it resumes."
        case .invalidPath(let path): "Invalid record path: \(path)"
        case .conflict(let path): "Immutable record conflict: \(path)"
        case .limitExceeded: "Storage limit exceeded"
        case .recorded(let missing, let reason):
            missing.isEmpty ? "Recorded, and completed the next time the library opens: \(reason)"
                : "Recorded, except \(missing.joined(separator: ", ")): \(reason)"
        }
    }
}

/// Where an account's records live: the host's record store of docs/bindings-05.md.
///
/// All calls are synchronous: the engine's `HostSource` callbacks run on the engine's queue and need
/// the bytes at once, and a medium is thread-safe. A medium must not call into the engine.
public protocol RecordMedium: Sendable {
    /// Every path held, with versions, in one batch. A listing that cannot be completed throws: an
    /// error is never an empty store.
    func listing() throws -> [MediumEntry]
    func listing(prefix: String) throws -> [MediumEntry]
    /// The exact bytes at `path`. Missing or unreadable throws `StorageError.unavailable`.
    func read(_ path: String) throws -> Data
    /// The bytes at each of `paths` that can be read now, in one pass where the medium can (one lock, one check of
    /// the folder): a path missing or unreadable is left out, and reading it alone gives its error.
    func read(_ paths: [String]) throws -> [String: Data]
    /// A blob chunk's ciphertext; empty means "not held here" (the engine fetches it from a home).
    func readBlob(_ path: String) throws -> Data
    /// Stores every write, in order, or none. Exact duplicates are idempotent; different bytes at an existing path are
    /// `conflict` except at a replaceable path (`state/`, `heads/`). `StorageError.recorded` is the only error after
    /// which anything of the batch is stored, and it says what isn't; after any other nothing is, now or later.
    func write(_ writes: [MediumWrite]) throws
    /// Deletes blob chunks, and is the only call that does. `choose` gets every path held and answers with the chunks to
    /// delete: exactly those go. From the listing to the last deletion no other process writes, so `choose` must be short
    /// and must not use the medium. An answer that names anything but held chunks is `invalidPath`, and nothing is
    /// deleted. Each deletion stands alone: one cut short leaves the rest of the chunks as they were.
    func removeBlobs(_ choose: ([String]) throws -> [String]) throws -> (chunks: Int, bytes: Int)
    /// Wake-up hints when something changes (including this process's own writes). A hint carries
    /// nothing: the consumer lists again.
    func changes() -> AsyncStream<Void>
    /// Whether this process is packing the medium's records now. While it is, a single read can wait on the pack's
    /// lock, so optional reads (the rolling audit) wait for their next turn.
    var isPacking: Bool { get }
}

public extension RecordMedium {
    var isPacking: Bool { false }
    func removeBlobs(_ choose: ([String]) throws -> [String]) throws -> (chunks: Int, bytes: Int) {
        throw StorageError.unavailable("This store does not delete chunks")
    }
    func listing(prefix: String) throws -> [MediumEntry] {
        try listing().filter { $0.path.hasPrefix(prefix) }
    }
    func read(_ paths: [String]) throws -> [String: Data] {
        var found: [String: Data] = [:]
        for path in paths {
            do { found[path] = try read(path) } catch StorageError.suspended { throw StorageError.suspended } catch {}
        }
        return found
    }
}

public enum RecordPaths {
    /// The maximum size of one stored object (docs/bindings-05.md §5: a request or entry blob is 40 MiB).
    public static let maximumBytes = 40 * 1024 * 1024

    /// A relative path of at most 512 bytes, in components that are neither empty nor hidden.
    public static func validate(_ path: String) throws {
        // One pass and no copy: a listing asks this for every file of the library.
        var part = 0, total = 0
        for byte in path.utf8 {
            total += 1
            if byte == 47 {
                guard part > 0 else { throw StorageError.invalidPath(path) }
                part = 0
            } else {
                guard byte != 0, byte != 92, part > 0 || byte != 46 else { throw StorageError.invalidPath(path) }
                part += 1
            }
            guard part <= 255, total <= 512 else { throw StorageError.invalidPath(path) }
        }
        guard part > 0 else { throw StorageError.invalidPath(path) }
    }
    /// Live slots and head marks are replaced by newer bytes; everything else is immutable.
    public static func isReplaceable(_ path: String) -> Bool { path.hasPrefix("state/") || path.hasPrefix("heads/") }
    public static func isBlob(_ path: String) -> Bool { path.hasPrefix("blobs/") }
    /// The answer of a `removeBlobs` choice, in path order, once all of it is held chunks.
    static func chunks(_ chosen: [String], of held: [String]) throws -> [String] {
        let held = Set(held)
        for path in chosen where !isBlob(path) || !held.contains(path) { throw StorageError.invalidPath(path) }
        return Set(chosen).sorted()
    }
}

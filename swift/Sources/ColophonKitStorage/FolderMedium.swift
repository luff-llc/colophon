import CryptoKit
import Darwin
import Foundation

/// The file-backed record medium: a folder in the app's private container, an App Group or iCloud.
///
/// **All or none, for every process.** One `write` is a batch, published through a journal in the library
/// folder (`.colophon.nosync/`, which iCloud does not sync):
///
/// 1. under an exclusive lock (`flock` on `.colophon.nosync/lock`, inside `NSFileCoordinator` when coordinated),
///    any batch an earlier process left behind is completed or discarded, and every conflict is checked;
/// 2. every file of the batch is written (0600) and synchronised in a staging directory `.colophon.nosync/<id>/`;
/// 3. a batch record naming each path, its staged file, digest and size is written, synchronised and renamed to
///    `<id>.record`, and the journal directory is synchronised: this is the commit point;
/// 4. each file moves into place (`linkat` for an immutable record, `renameat` of a fresh link for a live slot,
///    so the staged copy stays until the end), each parent directory synchronised;
/// 5. the record is removed, then the staging directory.
///
/// On every later open (the first listing, read or write of any process), a record whose staged files are all
/// present and match their digests is completed; a record that does not is discarded with its staged files;
/// staging directories without a record (a batch that failed or died before its commit point) are removed.
/// A failure before the commit point removes the staged files and throws; if that removal fails too, the error
/// says so and the next open removes them. A failure after the commit point throws `unavailable` and leaves the
/// record: the next open of any process completes the batch. An immutable file that appears with other bytes while
/// a recorded batch moves into place (only a writer outside this protocol can do that) is a `conflict`: the
/// entries this batch linked are unlinked again and the batch is discarded.
///
/// **Readers never see half a batch.** Listings and reads take the same lock, shared: they wait while a batch
/// moves into place, and a reader that finds a batch record completes it (exclusively) before it reads.
///
/// **Links are never followed.** Every path is resolved one component at a time from a directory handle with
/// `openat(…, O_NOFOLLOW)`; a symbolic link anywhere below the folder is `invalidPath`, and because the check is
/// the open there is no gap in which one can be swapped in. iCloud placeholders and dataless ubiquitous items
/// start a download and answer `unavailable` (never absence); an `NSFilePresenter` gives wake-up hints.
///
/// **Settled records are packed.** A record arrives as its own file (the exchange unit with homes and sibling apps).
/// [`pack()`](FolderMedium/pack(minimumLoose:maximumPacks:)) moves the loose immutable records into one immutable pack
/// file under `packs/` (format in `PackFile`), published through the journal like any record, then removes the loose
/// copies. Listings and reads see a packed record at its own path, so the engine never knows; a path held both loose
/// and packed (a pack run cut short) is listed once. Opening a library reads a few packs, not one file per change.
public final class FolderMedium: RecordMedium, @unchecked Sendable {
    public let folder: URL
    private let coordinated: Bool
    private let lock = NSLock()
    /// One presenter for the whole medium, registered while any `changes()` stream is open. Coordinated writes name it
    /// as their own presenter, so the coordinator never waits on this process's presenter for this process's writes.
    private var presenter: FolderPresenter?
    private var observers: [UUID: AsyncStream<Void>.Continuation] = [:]
    /// Serialises registering and removing the presenter, so `changes()` returns only once it is registered. The
    /// presenter's callbacks never take it (they take `lock`), so Foundation can call them while it is held.
    private let registration = NSLock()
    private var hook: (@Sendable (FolderBatchStep) throws -> Void)?
    private var statusOverride: (@Sendable () -> URLUbiquitousItemDownloadingStatus?)?
    /// The folder (device and inode) last found not to be an iCloud item: its ubiquity resource values need not be
    /// read again while the same folder is there. Placeholders and dataless flags are still checked on every open.
    private var localFolder: FileIdentity?
    /// The journal directory (device and inode) this medium last gave its file protection class.
    private var protectedJournal: FileIdentity?
    /// The index of each pack file read, for the process: every `FolderMedium` over a folder (a launch resolves several)
    /// reads each header once. An index is good for the version of the file it was read from.
    private static let packIndexCache = PackIndexCache()
    private static let packing = FolderClaims()
    /// When each missing item was last asked for from iCloud.
    private var askedFor: [URL: ContinuousClock.Instant] = [:]
    private static let askAgainAfter = Duration.seconds(30)
    static let journalName = ".colophon.nosync"
    /// Whether a pack of this folder is running in this process.
    public var isPacking: Bool { Self.packing.isHeld(folder.path) }
    static let packsName = "packs"

    public init(folder: URL) {
        self.folder = Self.canonical(folder); coordinated = true
    }
    /// Test seam for restricted hosts without `filecoordinationd`. Never a production fallback: the journal and its
    /// lock still make every batch all or none for every process; only the iCloud coordination is skipped.
    package init(folder: URL, coordinated: Bool) {
        self.folder = Self.canonical(folder); self.coordinated = coordinated
    }

    /// Called at each step of a batch (tests: a crash helper kills the process there; a fault test throws).
    package var batchHook: (@Sendable (FolderBatchStep) throws -> Void)? {
        get { lock.withLock { hook } }
        set { lock.withLock { hook = newValue } }
    }
    /// Tests: the folder's iCloud status, which a test can't set on a real folder.
    package var folderStatus: (@Sendable () -> URLUbiquitousItemDownloadingStatus?)? {
        get { lock.withLock { statusOverride } }
        set { lock.withLock { statusOverride = newValue } }
    }
    private func step(_ step: FolderBatchStep) throws { try batchHook?(step) }

    /// The real path of `url`, resolving every symbolic link of the part that exists (`resolvingSymlinksInPath` turns
    /// `/private/var` into `/var`, which is not what the file system reports back). A folder that does not exist
    /// yet keeps its remaining components.
    static func canonical(_ url: URL) -> URL {
        var tail: [String] = []
        var base = url.standardizedFileURL
        while true {
            if let resolved = realpath(base.path, nil) {
                defer { free(resolved) }
                return tail.reversed().reduce(URL(fileURLWithPath: String(cString: resolved))) { $0.appendingPathComponent($1) }
            }
            guard base.path != "/" else { return url }
            tail.append(base.lastPathComponent)
            base = base.deletingLastPathComponent()
        }
    }

    deinit {
        if let presenter { NSFileCoordinator.removeFilePresenter(presenter) }
        for continuation in observers.values { continuation.finish() }
    }

    // MARK: Reading

    public func listing() throws -> [MediumEntry] {
        try listing(prefix: "")
    }

    /// A directory prefix opens that subtree directly. Other prefixes match the start of each record path.
    public func listing(prefix: String) throws -> [MediumEntry] {
        let directoryPrefix = prefix.hasSuffix("/") ? String(prefix.dropLast()) : prefix
        let validDirectory = (try? RecordPaths.validate(directoryPrefix)) != nil
        let entries = try reading(listing: true) { root -> [MediumEntry] in
            var result: [MediumEntry] = []
            if validDirectory {
                // Walk only the requested directory. Each component is checked without following links.
                let (parent, leaf) = try resolveParent(root, directoryPrefix, create: false, allowNonDirectory: true)
                if let parent, let child = try childDirectory(parent, leaf, path: directoryPrefix, create: false, allowNonDirectory: true) {
                    // APFS may open a differently cased name. Report paths with their stored spelling.
                    let componentCount = directoryPrefix.split(separator: "/").count
                    let actual = child.openPath()?.split(separator: "/").suffix(componentCount).joined(separator: "/")
                    if actual == nil || actual == directoryPrefix {
                        try listComplete(child, prefix: (actual ?? directoryPrefix) + "/", into: &result)
                        try addPacked(root, prefix: (actual ?? directoryPrefix) + "/", into: &result)
                        return result.sorted { $0.path < $1.path }
                    }
                }
                if prefix.hasSuffix("/") {
                    try addPacked(root, prefix: prefix, into: &result)
                    return result.sorted { $0.path < $1.path }
                }
            }
            try listComplete(root, prefix: "", into: &result)
            try addPacked(root, prefix: "", into: &result)
            if !prefix.isEmpty { result = result.filter { $0.path.hasPrefix(prefix) } }
            return result.sorted { $0.path < $1.path }
        }
        return entries ?? []
    }

    /// Lists the subtree, or throws naming everything in it that iCloud still holds, so one listing asks for it all.
    private func listComplete(_ directory: DirectoryHandle, prefix: String, into result: inout [MediumEntry]) throws {
        var missing: [URL] = []
        try list(directory, prefix: prefix, into: &result, missing: &missing)
        if !missing.isEmpty { throw DownloadPending(urls: missing) }
    }

    /// A folder iCloud holds hides what is in it: it counts as one missing item until it arrives.
    private func list(_ directory: DirectoryHandle, prefix: String, into result: inout [MediumEntry], missing: inout [URL]) throws {
        for entry in try directory.entries() {
            let name = entry.name
            if name.hasPrefix(".") {
                if name.hasSuffix(".icloud") {
                    let path = prefix + String(name.dropFirst().dropLast(7))
                    missing.append(folder.appendingPathComponent(path))
                }
                continue // the journal, Finder's files, a 0.4 stage file: never records
            }
            let path = prefix + name
            if prefix.isEmpty, name == Self.packsName { continue } // listed record by record, below
            if entry.isSymlink { throw StorageError.invalidPath(path) }
            guard entry.isDirectory || entry.isRegular else { continue }
            // Bound recursion using the same path limit imposed on stored records.
            try RecordPaths.validate(path)
            let info = entry.info
            if Self.isDataless(info) {
                missing.append(folder.appendingPathComponent(path))
                continue
            }
            if entry.isDirectory {
                guard let child = try directory.directory(name, create: false) else { continue }
                try list(child, prefix: path + "/", into: &result, missing: &missing)
                continue
            }
            let modified = Double(info.st_mtimespec.tv_sec) + Double(info.st_mtimespec.tv_nsec) / 1e9
            result.append(MediumEntry(path: path, version: "\(info.st_ino):\(info.st_size):\(modified)"))
        }
    }

    public func read(_ path: String) throws -> Data {
        try RecordPaths.validate(path)
        let found = try reading { root -> Data? in
            do { if let bytes = try readFile(root, path, maximumBytes: RecordPaths.maximumBytes) { return bytes } } catch {
                guard Self.isPackable(path), isNotLoose(root, path) else { throw error }
            }
            guard Self.isPackable(path) else { return nil }
            let packed = try readPacked(root, [path])
            if let unreadable = packed.unreadable { throw unreadable }
            return packed.found[path]
        }
        guard let bytes = found ?? nil else { throw StorageError.unavailable("Missing record: " + path) }
        return bytes
    }

    /// Every path under one shared lock, after one availability and journal check: each file still has its own
    /// placeholder, link and size checks. A path that fails them, or isn't there, is left out.
    public func read(_ paths: [String]) throws -> [String: Data] {
        let valid = paths.filter { (try? RecordPaths.validate($0)) != nil }
        guard !valid.isEmpty else { return [:] }
        let found = try reading { root -> [String: Data] in
            var found: [String: Data] = [:]
            var failed: Set<String> = [] // there, but not readable: a packed copy may hold other bytes
            // Each directory is resolved (and checked) once for the paths in it, not once per file.
            var parents: [Substring: DirectoryHandle?] = [:]
            for path in valid {
                guard let slash = path.lastIndex(of: "/") else {
                    do { found[path] = try readFile(root, path, maximumBytes: RecordPaths.maximumBytes) } catch { if !isNotLoose(root, path) { failed.insert(path) } }
                    continue
                }
                let directory = path[..<slash]
                let leaf = String(path[path.index(after: slash)...])
                if parents[directory] == nil {
                    do { parents[directory] = .some(try resolveParent(root, path, create: false).0) } catch { if !isNotLoose(root, path) { failed.insert(path) }; continue }
                }
                guard let parent = parents[directory] ?? nil else { continue }
                do {
                    found[path] = try autoreleasepool {
                        try checkPlaceholder(parent, leaf, path)
                        return try readRecord(parent, leaf, path, maximumBytes: RecordPaths.maximumBytes)
                    }
                } catch { if !isNotLoose(root, path) { failed.insert(path) } }
            }
            // What is not loose is read from the packs, each pack opened once.
            let rest = valid.filter { found[$0] == nil && !failed.contains($0) && Self.isPackable($0) }
            if !rest.isEmpty { found.merge(try readPacked(root, rest).found) { loose, _ in loose } }
            return found
        }
        return found ?? [:]
    }

    public func readBlob(_ path: String) throws -> Data {
        guard RecordPaths.isBlob(path) else { throw StorageError.invalidPath(path) }
        try RecordPaths.validate(path)
        let found = try reading { root -> Data? in try readFile(root, path, maximumBytes: 1 << 20) }
        return (found ?? nil) ?? Data()
    }

    /// True when no file is at `path`: a directory is there, or a file where one of its directories would be. A packed
    /// record can have such a path. False when that can't be told.
    private func isNotLoose(_ root: DirectoryHandle, _ path: String) -> Bool {
        var parent = root
        let names = path.split(separator: "/").map(String.init)
        do {
            for (at, name) in names.enumerated() {
                try checkPlaceholder(parent, name, path)
                guard let info = try parent.info(name) else { return true }
                let isDirectory = info.st_mode & S_IFMT == S_IFDIR
                if at == names.count - 1 { return isDirectory }
                if info.st_mode & S_IFMT == S_IFREG { return true }
                guard isDirectory, let next = try parent.directory(name, create: false) else { return false }
                parent = next
            }
        } catch {}
        return false
    }

    private func readFile(_ root: DirectoryHandle, _ path: String, maximumBytes: Int) throws -> Data? {
        let (parent, leaf) = try resolveParent(root, path, create: false)
        guard let parent else { return nil }
        try checkPlaceholder(parent, leaf, path)
        return try readRecord(parent, leaf, path, maximumBytes: maximumBytes)
    }

    private func readRecord(_ parent: DirectoryHandle, _ leaf: String, _ path: String, maximumBytes: Int) throws -> Data? {
        if let info = try parent.info(leaf) {
            if info.st_mode & S_IFMT == S_IFLNK { throw StorageError.invalidPath(path) }
            try checkDataless(info, path)
        }
        return try parent.read(leaf, maximumBytes: maximumBytes)
    }

    /// Runs `body` with the folder's handle under the shared lock, after completing any batch left behind. Nil when
    /// the folder does not exist yet (an empty store).
    ///
    /// `listing`: iCloud can call the folder itself not downloaded while it lists here, with files still to come. A
    /// listing then goes ahead, so what is missing is counted file by file, and the folder is asked for with them.
    private func reading<T>(listing: Bool = false, _ body: (DirectoryHandle) throws -> T) throws -> T? {
        // The folder can be created or evicted after initialization. Read fresh resource values before taking flock.
        try downloadAfterUnlock {
            let root = URL(fileURLWithPath: folder.path)
            let status = try checkAvailability(root)
            // `.downloaded` has every byte here and may be behind the server, as any device can be: it opens.
            let held = status == .notDownloaded
            if held, !listing { throw DownloadPending(urls: [root]) }
            do {
                let result = try lockedRead(body)
                if held { throw DownloadPending(urls: [root]) }
                return result
            } catch let pending as DownloadPending where status == .notDownloaded || status == .downloaded {
                throw DownloadPending(urls: pending.urls, folder: root)
            }
        }
    }

    private func lockedRead<T>(_ body: (DirectoryHandle) throws -> T) throws -> T? {
        guard let root = try DirectoryHandle.open(folder.path) else { return nil }
        let journal = try openJournal(root)
        do {
            let shared = try FolderFiles.Lock(journal, exclusive: false)
            let clean = try !hasLeftovers(journal)
            if clean { return try withExtendedLifetime(shared) { try body(root) } }
        }
        // A batch was left behind: complete or discard it under the exclusive lock, then read under that lock.
        // Completing it changes the folder, and this medium's own presenter is not told: wake the observers.
        defer { signal() }
        return try coordinate { () -> T in
            let exclusive = try FolderFiles.Lock(journal, exclusive: true)
            return try withExtendedLifetime(exclusive) {
                try recover(root, journal)
                return try body(root)
            }
        }
    }

    // MARK: Packs

    /// Settled immutable records: what a pack holds. Live slots, head marks, blobs and requests stay files.
    static func isPackable(_ path: String) -> Bool {
        ["ops/", "authority/", "transitions/", "vetoes/", "receipts/", "history/"].contains { path.hasPrefix($0) }
    }

    private typealias Packs = [(name: String, index: PackFile.Index)]

    /// The packs in the folder with their indexes (read once per version of a pack and kept), in name order. `fresh`
    /// reads them again. Throws when one can't be opened, for its records would be missing from the answer.
    private func packs(_ root: DirectoryHandle, fresh: Bool = false) throws -> Packs {
        let (packs, unreadable) = try readablePacks(root, fresh: fresh)
        if let unreadable { throw unreadable }
        return packs
    }

    /// The packs that can be opened, and the error of one that can't.
    private func readablePacks(_ root: DirectoryHandle, fresh: Bool = false) throws -> (packs: Packs, unreadable: StorageError?) {
        try checkPlaceholder(root, Self.packsName, Self.packsName)
        guard let dir = try root.directory(Self.packsName, create: false), let info = try root.info(Self.packsName) else { return ([], nil) }
        let kept = Self.packIndexCache[FileIdentity(info)]
        var keep: PackIndexCache.Indexes = [:]
        var out: Packs = []
        var unreadable: StorageError?
        for entry in try dir.entries() where entry.isRegular && entry.name.hasSuffix(PackFile.suffix) {
            let path = Self.packsName + "/" + entry.name
            try checkPlaceholder(dir, entry.name, path)
            try checkDataless(entry.info, path)
            let size = Int(entry.info.st_size)
            let version = FileVersion(entry.info)
            let known = fresh ? nil : kept[entry.name]
            if let known, known.version == version {
                out.append((entry.name, known.index))
                keep[entry.name] = known
                continue
            }
            // Only the header is read: the records stay on disk until someone asks for one.
            let header: Data?
            do { header = try packHeader(dir, entry.name, size: size) } catch {
                // Only its permissions changed: the list read before still says which records it holds.
                if let known, known.version.hasSameContents(as: version) {
                    out.append((entry.name, known.index))
                    keep[entry.name] = known
                } else {
                    unreadable = .unavailable("A pack can’t be read, so it isn’t known which records it holds: \(Self.describe(error))")
                }
                continue
            }
            guard let header, let index = PackFile.index(header, size: size) else { continue } // not a pack: never a record
            if try dir.info(entry.name).map(FileVersion.init) == version { keep[entry.name] = (version, index) }
            out.append((entry.name, index))
        }
        Self.packIndexCache[FileIdentity(info)] = keep // a pack that is gone goes from here too
        return (out.sorted { $0.name < $1.name }, unreadable)
    }

    /// The first part of a pack, its list; nil when the file does not start as a pack does.
    private func packHeader(_ dir: DirectoryHandle, _ name: String, size: Int) throws -> Data? {
        guard size <= PackFile.maximumBytes, let first = try dir.readRange(name, offset: 0, length: min(8, size)),
              let length = PackFile.headerLength(first), length <= size else { return nil }
        return try dir.readRange(name, offset: 0, length: length)
    }

    /// Adds the packed records under `prefix` that are not loose too (each path once).
    private func addPacked(_ root: DirectoryHandle, prefix: String, into result: inout [MediumEntry]) throws {
        var seen = Set(result.map(\.path))
        for (name, index) in try packs(root) {
            for path in index.paths where path.hasPrefix(prefix) && seen.insert(path).inserted {
                result.append(MediumEntry(path: path, version: "pack:" + name))
            }
        }
    }

    /// The bytes of each of `paths` that a pack holds, each pack read once. A pack that can't be read is passed over:
    /// `unreadable` is its error when a path was found in no other, which is then not known to be missing.
    private func readPacked(_ root: DirectoryHandle, _ paths: [String], in known: (packs: Packs, unreadable: StorageError?)? = nil) throws
        -> (found: [String: Data], unreadable: StorageError?) {
        var (all, unreadable) = try known ?? readablePacks(root)
        var found: [String: Data] = [:]
        guard let dir = try root.directory(Self.packsName, create: false) else { return (found, unreadable) }
        var wanted = Set(paths)
        for (name, index) in all where !wanted.isEmpty {
            let here = wanted.filter { index.entries[$0] != nil }
            guard !here.isEmpty else { continue }
            do {
                if here.count == 1, let path = here.first, let at = index.entries[path] {
                    if let bytes = try dir.readRange(name, offset: at.offset, length: at.length) { found[path] = bytes }
                } else if let bytes = try dir.read(name, maximumBytes: PackFile.maximumBytes), bytes.count == index.size {
                    for path in here {
                        guard let at = index.entries[path] else { continue }
                        found[path] = bytes.subdata(in: at.offset ..< at.offset + at.length)
                    }
                }
            } catch { unreadable = .unavailable("A pack can’t be read, and it holds the record: \(Self.describe(error))") }
            wanted.subtract(found.keys)
        }
        return (found, wanted.isEmpty ? nil : unreadable)
    }

    /// The loose settled records, in path order: one walk of the folder, for a caller packing in several runs. One too
    /// large for a pack is among them, and stays loose.
    public func packablePaths() throws -> [String] {
        guard let root = try DirectoryHandle.open(folder.path) else { return [] }
        var listed: [MediumEntry] = []
        try listComplete(root, prefix: "", into: &listed)
        return listed.map(\.path).filter(Self.isPackable).sorted()
    }

    /// Moves loose settled records into new packs when at least `minimumLoose` are loose, and merges the small packs
    /// when there are more than `maximumPacks` of them, at most two full packs' worth in one run. Each pack is published through the journal (all or none, for
    /// every process); only when all of them read back whole are the loose copies and the packs they replace removed. A
    /// record too large for a pack stays loose, and so does one that a writer outside this protocol changed: one whose
    /// packed copy holds other bytes, or that no longer holds the bytes that were packed. A pack that is damaged, or
    /// that disagrees with another about a record, is never merged. Only Colophon writes pack files. Returns how many loose records and small packs it put into new ones.
    /// A background job runs it; it never changes what a listing or a read answers. One run moves at most `maximumMoved`
    /// records, so the folder's lock is held for a short batch (readers wait at most a second for it): call it again
    /// while it moves something.
    /// `candidates`: the loose paths from one earlier walk (`packablePaths`); a path gone since is skipped. Nil walks
    /// the folder now.
    @discardableResult
    public func pack(minimumLoose: Int = 256, maximumPacks: Int = 8, maximumMoved: Int = 1_000,
                     candidates: ArraySlice<String>? = nil) throws -> Int {
        // One pack of a folder at a time in this process: several sessions over one folder (an app's library and the
        // readers a bring-in opens) each ran their own, three at once, every batch listing and reading the same files.
        guard Self.packing.claim(folder.path) else { return 0 }
        defer { Self.packing.release(folder.path) }
        defer { signal() }
        return try downloadAfterUnlock {
            try coordinate {
                guard let root = try DirectoryHandle.open(folder.path) else { return 0 }
                let journal = try openJournal(root)
                // The folder is listed before the lock: at 40,000 loose records the walk alone took most of a second, which
                // every reader would wait out. Under the lock a record listed here and gone since is skipped (`readFile`).
                let packable: [String]
                if let candidates { packable = candidates.filter(Self.isPackable) } else {
                    var listed: [MediumEntry] = []
                    try listComplete(root, prefix: "", into: &listed)
                    packable = listed.map(\.path).filter(Self.isPackable).sorted()
                }
                let exclusive = try FolderFiles.Lock(journal, exclusive: true)
                return try withExtendedLifetime(exclusive) { () throws -> Int in
                    try recover(root, journal)
                    let existing = try packs(root, fresh: true)
                    // Any two of them fit into one, and the smallest go first.
                    let small = existing.filter { $0.index.size < PackFile.targetBytes / 2 - 4096 }.sorted { $0.index.size < $1.index.size }
                    var sources = small.count > maximumPacks ? try mergeable(root, small, among: existing) : [:]
                    let merge = sources.count > 1
                    guard packable.count >= minimumLoose || merge else { return 0 }
                    var records: [String: Data] = [:]
                    if merge { for source in sources.values { records.merge(source.records) { same, _ in same } } }
                    sources = sources.mapValues { ([:], $0.version) }

                    var holders: [String: String] = [:] // the pack a read of the path answers from
                    for (name, index) in existing { for path in index.paths where holders[path] == nil { holders[path] = name } }
                    var held: [String: [String: String]] = [:] // by whole pack that holds a loose record already, its records' digests
                    var relied: Set<String> = []
                    var loose: [(path: String, digest: String)] = [] // copies to remove once their packs are in place
                    for path in packable where loose.count < maximumMoved {
                        let (parent, leaf) = try resolveParent(root, path, create: false)
                        guard let parent else { continue }
                        try checkPlaceholder(parent, leaf, path)
                        guard let info = try parent.info(leaf), PackFile.canHold(path, size: Int(info.st_size)) else { continue }
                        try checkDataless(info, path)
                        guard let bytes = try parent.read(leaf, maximumBytes: RecordPaths.maximumBytes) else { continue }
                        let digest = Self.digest(bytes)
                        if let holder = holders[path] { // packed already (an earlier run cut short)
                            if held[holder] == nil { held[holder] = try wholePack(root, holder)?.records.mapValues(Self.digest) ?? [:] }
                            guard held[holder]?[path] == digest else { continue }
                            relied.insert(holder)
                        } else {
                            // Two spellings of one path (Unicode) are one record in a pack: the second stays loose.
                            guard PackFile.canHold(path, size: bytes.count), records[path] == nil else { continue }
                            records[path] = bytes
                        }
                        loose.append((path, digest))
                    }
                    held = [:]

                    // New packs of at most the target size, in path order.
                    var batch: [(key: String, value: Data)] = []
                    var size = 0
                    var written: Set<String> = []
                    func flush() throws {
                        guard !batch.isEmpty else { return }
                        let bytes = PackFile.encode(records: batch)
                        let name = Self.digest(bytes) + PackFile.suffix
                        // A damaged file under this pack's name would keep these records from ever being packed.
                        if try wholePack(root, name) == nil { try setPackAside(root, name) }
                        try publish([MediumWrite(path: Self.packsName + "/" + name, bytes: bytes)], root: root, journal: journal)
                        written.insert(name)
                        batch = []
                        size = 0
                    }
                    for (path, bytes) in records.sorted(by: { $0.key < $1.key }) {
                        if size + bytes.count + path.utf8.count + 10 > PackFile.targetBytes - 4096 { try flush() }
                        batch.append((path, bytes))
                        size += bytes.count + path.utf8.count + 10
                    }
                    try flush()

                    // Nothing goes before every pack that replaces it reads back whole, and all of them are still there.
                    var intact = true
                    var replacing: [String: FileVersion] = [:]
                    for name in written.union(relied) {
                        if let version = try wholePack(root, name)?.version { replacing[name] = version; continue }
                        if written.contains(name) { try setPackAside(root, name) }
                        intact = false
                    }
                    let dir = try root.directory(Self.packsName, create: false)
                    // By the listing readers go by: on a volume that ignores case, another spelling answers to the name too.
                    let listed = try dir?.entries().filter { $0.isRegular && $0.name.hasSuffix(PackFile.suffix) } ?? []
                    for (name, version) in replacing where !listed.contains(where: { $0.name == name && FileVersion($0.info) == version }) {
                        if written.contains(name), try wholePack(root, name) == nil { try setPackAside(root, name) }
                        intact = false
                    }
                    guard intact else { throw StorageError.unavailable("A pack does not read back as it was written: its records stay where they were") }

                    if merge, let dir = try root.directory(Self.packsName, create: false) {
                        for (name, source) in sources where !written.contains(name) {
                            guard let info = try dir.info(name), FileVersion(info) == source.version else { continue }
                            try dir.remove(name)
                        }
                        try dir.sync()
                    }
                    var parents: [String: DirectoryHandle] = [:]
                    for (path, digest) in loose {
                        let (parent, leaf) = try resolveParent(root, path, create: false)
                        guard let parent, let now = try? parent.file(leaf, maximumBytes: RecordPaths.maximumBytes), Self.digest(now.bytes) == digest,
                              try parent.info(leaf).map(FileVersion.init) == now.version else { continue }
                        try parent.remove(leaf)
                        parents[String(path.dropLast(leaf.count))] = parent
                    }
                    for parent in parents.values { try parent.sync() }
                    return loose.count + (merge ? sources.keys.filter { !written.contains($0) }.count : 0)
                }
            }
        }
    }

    private typealias WholePack = (records: [String: Data], version: FileVersion)

    /// A pack read from the disk, not through the kept index; nil when it is absent or its bytes are not what its name says.
    private func wholePack(_ root: DirectoryHandle, _ name: String) throws -> WholePack? {
        let path = Self.packsName + "/" + name
        guard let dir = try root.directory(Self.packsName, create: false) else { return nil }
        try checkPlaceholder(dir, name, path)
        guard let info = try dir.info(name), info.st_mode & S_IFMT == S_IFREG, info.st_size <= off_t(PackFile.maximumBytes) else { return nil }
        try checkDataless(info, path)
        guard let (bytes, version) = try dir.file(name, maximumBytes: PackFile.maximumBytes),
              Self.digest(bytes) + PackFile.suffix == name, let index = PackFile.index(bytes, size: bytes.count) else { return nil }
        return (index.entries.mapValues { bytes.subdata(in: $0.offset ..< $0.offset + $0.length) }, version)
    }

    /// The small packs one run merges: whole ones, whose records no other pack holds with other bytes. The rest stay.
    private func mergeable(
        _ root: DirectoryHandle, _ small: Packs, among all: Packs
    ) throws -> [String: WholePack] {
        var once: Set<String> = [], shared: Set<String> = []
        for (_, index) in all { for path in index.paths where !once.insert(path).inserted { shared.insert(path) } }
        var first: [String: String] = [:] // the digest of a shared record in the first pack that holds it
        var differ: Set<String> = []
        for (name, index) in all {
            let here = shared.intersection(index.paths)
            guard !here.isEmpty else { continue }
            // Its list is the one the shared records were found by, or it is left alone.
            guard let pack = try wholePack(root, name), Set(pack.records.keys) == Set(index.paths) else { differ.formUnion(here); continue }
            for path in here {
                let digest = pack.records[path].map(Self.digest) ?? ""
                if first[path, default: digest] != digest { differ.insert(path) }
                first[path] = digest
            }
        }
        // One pack is in memory at a time until here; what a run merges is bounded.
        var sources: [String: WholePack] = [:]
        var size = 0
        for (name, index) in small where size + index.size <= 2 * PackFile.targetBytes && differ.isDisjoint(with: index.paths) {
            guard let pack = try wholePack(root, name), Set(pack.records.keys) == Set(index.paths) else { continue }
            sources[name] = pack
            size += index.size
        }
        return sources
    }

    /// Keeps a damaged file out of the packs, without deleting it. Nothing there, or something other than a file, is left.
    private func setPackAside(_ root: DirectoryHandle, _ name: String) throws {
        guard let dir = try root.directory(Self.packsName, create: false), let info = try dir.info(name), info.st_mode & S_IFMT == S_IFREG
        else { return }
        let aside = name + "." + UUID().uuidString.lowercased() + ".damaged"
        if renameatx_np(dir.fd, name, dir.fd, aside, UInt32(RENAME_EXCL)) != 0, errno != ENOENT { throw FolderFiles.failure(errno, name) }
        try dir.sync()
    }

    // MARK: Writing

    public func write(_ writes: [MediumWrite]) throws {
        for item in writes {
            guard item.bytes.count <= RecordPaths.maximumBytes else { throw StorageError.limitExceeded }
            try RecordPaths.validate(item.path)
        }
        guard !writes.isEmpty else { return }
        // Also after a failure: recovering an earlier batch may have changed the folder before this one failed.
        defer { signal() }
        try downloadAfterUnlock {
            try coordinate {
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                guard let root = try DirectoryHandle.open(folder.path) else { throw StorageError.unavailable("Cannot open the library folder") }
                let journal = try openJournal(root)
                let exclusive = try FolderFiles.Lock(journal, exclusive: true)
                try withExtendedLifetime(exclusive) {
                    try recover(root, journal)
                    try publish(writes, root: root, journal: journal)
                }
            }
        }
    }

    private func publish(_ writes: [MediumWrite], root: DirectoryHandle, journal: DirectoryHandle) throws {
        // Nothing is staged until no write conflicts.
        // A path written twice keeps its last bytes, at the position of its last write. Superseded slots are
        // emptied in place (found through `slot`) and dropped at the end, so this stays linear in the batch.
        var slots: [(path: String, bytes: Data, replace: Bool)?] = []
        var slot: [String: Int] = [:]
        var pending: [String: Data] = [:]
        var packed: (packs: Packs, unreadable: StorageError?)? // listed once per batch, when first needed
        for item in writes {
            var previous = pending[item.path]
            if previous == nil { previous = try readFile(root, item.path, maximumBytes: RecordPaths.maximumBytes) }
            if previous == nil, Self.isPackable(item.path), !item.path.hasPrefix(Self.packsName + "/") {
                if packed == nil { packed = try readablePacks(root) }
                let earlier = try readPacked(root, [item.path], in: packed)
                if let unreadable = earlier.unreadable { throw unreadable } // it may hold other bytes at this path
                previous = earlier.found[item.path]
            }
            if previous == item.bytes { continue }
            if previous != nil, !RecordPaths.isReplaceable(item.path) { throw StorageError.conflict(item.path) }
            if let index = slot[item.path] { slots[index] = nil }
            slot[item.path] = slots.count
            slots.append((item.path, item.bytes, RecordPaths.isReplaceable(item.path))); pending[item.path] = item.bytes
        }
        let plan = slots.compactMap { $0 }
        guard !plan.isEmpty else { return }
        let id = UUID().uuidString.lowercased()
        var record = BatchRecord(entries: [])
        do {
            guard let staging = try journal.directory(id, create: true) else { throw StorageError.unavailable("Cannot create the batch staging directory") }
            var entries: [BatchRecord.Entry] = []
            for (index, item) in plan.enumerated() {
                let name = String(index)
                try staging.create(name, bytes: item.bytes)
                entries.append(BatchRecord.Entry(path: item.path, staged: name, digest: Self.digest(item.bytes), size: item.bytes.count, replace: item.replace))
                try step(.staged(index))
            }
            try staging.sync()
            record = BatchRecord(entries: entries)
            let encoded = try JSONEncoder().encode(record)
            try journal.remove(id + ".record.tmp")
            try journal.create(id + ".record.tmp", bytes: encoded)
            guard renameat(journal.fd, id + ".record.tmp", journal.fd, id + ".record") == 0 else { throw FolderFiles.failure(errno, "batch record") }
            try journal.sync()
        } catch {
            // Before the commit point: nothing is published. Remove what was staged.
            do {
                try step(.rollback)
                try journal.remove(id + ".record.tmp")
                try journal.remove(id + ".record")
                try journal.removeDirectory(id)
            } catch let cleanup {
                throw StorageError.unavailable("The batch was not published (\(Self.describe(error))), and its staged files could not be removed (\(Self.describe(cleanup))); the next open removes them")
            }
            throw error
        }
        try step(.recorded)
        do { try complete(id, record, root: root, journal: journal) }
        catch StorageError.conflict(let path) { throw StorageError.conflict(path) }
        catch let pending as DownloadPending { throw pending }
        catch { throw StorageError.unavailable("The batch is recorded and will be completed on the next open: \(Self.describe(error))") }
    }

    /// Moves every entry of a recorded batch into place, then removes the record and the staging directory.
    /// Idempotent: an entry already in place with its bytes is left as it is. A conflicting immutable file undoes the
    /// links this call made, discards the batch and throws `conflict`.
    private func complete(_ id: String, _ record: BatchRecord, root: DirectoryHandle, journal: DirectoryHandle) throws {
        guard let staging = try journal.directory(id, create: false) else { throw StorageError.unavailable("The staging directory of batch \(id) is missing") }
        var linked: [(DirectoryHandle, String)] = []
        // Each parent directory is synchronised once, after every entry is in place and before the record is removed
        // (the batch stays recorded until then, so an interrupted batch is completed on the next open).
        var parents: [String] = []
        var parentHandles: [String: DirectoryHandle] = [:]
        for (index, entry) in record.entries.enumerated() {
            let (parentHandle, leaf) = try resolveParent(root, entry.path, create: true)
            guard let parent = parentHandle else { throw StorageError.unavailable("Cannot create the directory of \(entry.path)") }
            if entry.replace {
                let moving = entry.staged + ".move"
                try staging.remove(moving)
                guard linkat(staging.fd, entry.staged, staging.fd, moving, 0) == 0 else { throw FolderFiles.failure(errno, entry.path) }
                guard renameat(staging.fd, moving, parent.fd, leaf) == 0 else { throw FolderFiles.failure(errno, entry.path) }
            } else if linkat(staging.fd, entry.staged, parent.fd, leaf, 0) == 0 {
                linked.append((parent, leaf))
            } else {
                guard errno == EEXIST else { throw FolderFiles.failure(errno, entry.path) }
                // Only a verified mismatch is a conflict. A failed read (or a file that
                // disappeared since linkat) must leave this batch recorded for retry.
                guard let bytes = try readRecord(parent, leaf, entry.path, maximumBytes: RecordPaths.maximumBytes) else {
                    throw StorageError.unavailable("Cannot confirm the existing record at \(entry.path)")
                }
                guard bytes.count == entry.size, Self.digest(bytes) == entry.digest else {
                    for (directory, name) in linked.reversed() { try directory.remove(name); try directory.sync() }
                    try journal.remove(id + ".record")
                    try journal.sync()
                    try? journal.removeDirectory(id)
                    throw StorageError.conflict(entry.path)
                }
            }
            let parentPath = String(entry.path.dropLast(leaf.count))
            if parentHandles.updateValue(parent, forKey: parentPath) == nil { parents.append(parentPath) }
            try step(.applied(index))
        }
        for parentPath in parents { try parentHandles[parentPath]?.sync() }
        try journal.remove(id + ".record")
        try journal.sync()
        try step(.recordRemoved)
        // The batch is complete; leftover staged files are garbage the next open removes.
        try? journal.removeDirectory(id)
    }

    /// Completes or discards every batch an earlier process left, and removes staging that never reached a record.
    private func recover(_ root: DirectoryHandle, _ journal: DirectoryHandle) throws {
        let entries = try journal.entries()
        for entry in entries where entry.name.hasSuffix(".record") && entry.isRegular {
            let id = String(entry.name.dropLast(7))
            let bytes = try journal.read(entry.name, maximumBytes: 16 * 1024 * 1024)
            if let bytes, let record = try? JSONDecoder().decode(BatchRecord.self, from: bytes), record.version == 1,
               try stagedFilesAreValid(record, id: id, journal: journal) {
                do { try complete(id, record, root: root, journal: journal) }
                catch StorageError.conflict { continue } // discarded by `complete`: another writer's bytes are there
            } else {
                try journal.removeDirectory(id)
                try journal.remove(entry.name)
                try journal.sync()
            }
        }
        for entry in try journal.entries() {
            if entry.isDirectory, !(try journalHasRecord(journal, entry.name)) { try journal.removeDirectory(entry.name) }
            else if entry.name.hasSuffix(".record.tmp") { try journal.remove(entry.name) }
        }
    }

    private func journalHasRecord(_ journal: DirectoryHandle, _ id: String) throws -> Bool {
        try journal.info(id + ".record") != nil
    }

    // Missing or corrupt bytes invalidate the batch. An I/O error leaves its validity unknown.
    private func stagedFilesAreValid(_ record: BatchRecord, id: String, journal: DirectoryHandle) throws -> Bool {
        guard let staging = try journal.directory(id, create: false) else { return false }
        for entry in record.entries {
            guard (try? RecordPaths.validate(entry.path)) != nil, !entry.staged.contains("/"), !entry.staged.hasPrefix("."),
                  let bytes = try staging.read(entry.staged, maximumBytes: RecordPaths.maximumBytes),
                  bytes.count == entry.size, Self.digest(bytes) == entry.digest else { return false }
        }
        return true
    }

    /// Anything in the journal besides its lock: a record, a staging directory, a temporary record.
    private func hasLeftovers(_ journal: DirectoryHandle) throws -> Bool {
        try journal.entries().contains { $0.name != "lock" }
    }

    private func openJournal(_ root: DirectoryHandle) throws -> DirectoryHandle {
        guard let journal = try root.directory(Self.journalName, create: true) else { throw StorageError.unavailable("Cannot open the batch journal") }
        #if os(iOS) || os(visionOS)
        // Once per journal directory: when it is created, or when this medium first meets it (an existing journal
        // keeps or regains the class). A journal replaced since then has another inode and is protected again.
        let identity = FileIdentity(fd: journal.fd)
        if identity == nil || lock.withLock({ protectedJournal }) != identity {
            do {
                try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                                                      ofItemAtPath: folder.appendingPathComponent(Self.journalName).path)
                lock.withLock { protectedJournal = identity }
            } catch {
                // As before: a journal that cannot take the class is still usable; the next open tries again.
            }
        }
        #endif
        return journal
    }

    /// The directory that holds `path` and the last component, walked from `root` without following any link.
    private func resolveParent(
        _ root: DirectoryHandle, _ path: String, create: Bool, allowNonDirectory: Bool = false
    ) throws -> (DirectoryHandle?, String) {
        let components = path.split(separator: "/").map(String.init)
        guard let leaf = components.last else { throw StorageError.invalidPath(path) }
        var current = root
        var prefix = ""
        for component in components.dropLast() {
            let componentPath = prefix + component
            guard let next = try childDirectory(current, component, path: componentPath, create: create, allowNonDirectory: allowNonDirectory) else {
                return (nil, leaf)
            }
            current = next
            prefix = componentPath + "/"
        }
        return (current, leaf)
    }

    private func childDirectory(
        _ parent: DirectoryHandle, _ name: String, path: String, create: Bool, allowNonDirectory: Bool
    ) throws -> DirectoryHandle? {
        try checkPlaceholder(parent, name, path)
        if let info = try parent.info(name) {
            let kind = info.st_mode & S_IFMT
            if kind == S_IFLNK { throw StorageError.invalidPath(path) }
            try checkDataless(info, path)
            if allowNonDirectory && kind != S_IFDIR { return nil }
        }
        return try parent.directory(name, create: create)
    }

    private func checkPlaceholder(_ directory: DirectoryHandle, _ name: String, _ path: String) throws {
        let placeholder = "." + name + ".icloud"
        var info = stat()
        if fstatat(directory.fd, placeholder, &info, AT_SYMLINK_NOFOLLOW) == 0 {
            throw DownloadPending(urls: [folder.appendingPathComponent(path)])
        }
    }

    private func checkDataless(_ info: stat, _ path: String) throws {
        if Self.isDataless(info) { throw DownloadPending(urls: [path.isEmpty ? folder : folder.appendingPathComponent(path)]) }
    }
    private static func isDataless(_ info: stat) -> Bool { info.st_flags & UInt32(SF_DATALESS) != 0 }

    /// `urls` are counted; `folder` is asked for with them and not counted.
    private struct DownloadPending: Error {
        let urls: [URL]
        var folder: URL?
    }

    /// The lock and any file coordination have unwound before the download requests reach FileProvider. Everything found
    /// missing is asked for at once; an item asked for lately is not asked for again on each recheck.
    private func downloadAfterUnlock<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch let pending as DownloadPending {
            let now = ContinuousClock.now
            let due = lock.withLock { () -> [URL] in
                let due = (pending.urls + [pending.folder].compactMap(\.self)).filter { url in askedFor[url].map { now - $0 > Self.askAgainAfter } ?? true }
                for url in due { askedFor[url] = now }
                return due
            }
            for url in due { try? FileManager.default.startDownloadingUbiquitousItem(at: url) }
            throw StorageError.downloading(pending.urls.count)
        }
    }

    private func coordinate<T>(_ body: () throws -> T) throws -> T {
        guard coordinated else { return try body() }
        var coordinationError: NSError?
        var result: Result<T, any Error>?
        // Name this medium's own presenter: a coordinator that does not know it waits on it (about half a second per
        // write on macOS and iOS). Observers still hear about this write, from `signal()` after it.
        let own = lock.withLock { presenter }
        NSFileCoordinator(filePresenter: own).coordinate(writingItemAt: folder, options: [], error: &coordinationError) { _ in
            result = Result { try body() }
        }
        if let coordinationError { throw StorageError.unavailable("File coordination is unavailable: " + coordinationError.localizedDescription) }
        guard let result else { throw StorageError.unavailable("File coordination did not run the write") }
        return try result.get()
    }

    static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private static func describe(_ error: any Error) -> String { (error as? LocalizedError)?.errorDescription ?? String(describing: error) }

    // MARK: Change hints

    public func changes() -> AsyncStream<Void> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        registration.withLock {
            let added: FolderPresenter? = lock.withLock {
                observers[id] = continuation
                guard presenter == nil else { return nil }
                let created = FolderPresenter(folder: folder) { [weak self] in self?.signal() }
                presenter = created
                return created
            }
            // Outside `lock`: the presenter's callbacks take it.
            if let added { NSFileCoordinator.addFilePresenter(added) }
        }
        continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            self.registration.withLock {
                let removed: FolderPresenter? = self.lock.withLock {
                    self.observers.removeValue(forKey: id)
                    guard self.observers.isEmpty, let current = self.presenter else { return nil }
                    self.presenter = nil
                    return current
                }
                if let removed { NSFileCoordinator.removeFilePresenter(removed) }
            }
        }
        return stream
    }
    private func signal() { for continuation in lock.withLock({ Array(observers.values) }) { continuation.yield(()) } }

    /// The folder's download status, nil when it isn't an iCloud item. Throws when nothing in it can be listed.
    private func checkAvailability(_ url: URL) throws -> URLUbiquitousItemDownloadingStatus? {
        let name = url.lastPathComponent
        let placeholder = url.deletingLastPathComponent().appendingPathComponent("." + name + ".icloud")
        if name.hasSuffix(".icloud") || FileManager.default.fileExists(atPath: placeholder.path) {
            throw DownloadPending(urls: [url])
        }
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, url.path)
        }
        if info.st_mode & S_IFMT == S_IFLNK { throw StorageError.invalidPath(url.path) }
        try checkDataless(info, "")
        // A folder already found not to be an iCloud item has no download status to read.
        let identity = FileIdentity(info)
        if let folderStatus { return folderStatus() }
        if lock.withLock({ localFolder }) == identity { return nil }
        do {
            let values = try url.resourceValues(forKeys: [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey])
            switch values.isUbiquitousItem {
            case true?:
                return values.ubiquitousItemDownloadingStatus ?? .notDownloaded
            case false?:
                lock.withLock { localFolder = identity }
            case nil:
                break // undetermined: nothing is remembered, and the next open asks again
            }
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return nil
        }
        return nil
    }
}

/// A file's device and inode: the same item while both match.
private struct FileIdentity: Hashable {
    let device: dev_t
    let inode: ino_t
    init(_ info: stat) { device = info.st_dev; inode = info.st_ino }
    init?(fd: Int32) {
        var info = stat()
        guard fstat(fd, &info) == 0 else { return nil }
        self.init(info)
    }
}

/// Immutable callback bridge. Foundation owns scheduling; no mutable state is shared.
private final class FolderPresenter: NSObject, NSFilePresenter, Sendable {
    let presentedItemURL: URL?
    let presentedItemOperationQueue: OperationQueue
    private let changed: @Sendable () -> Void
    init(folder: URL, changed: @escaping @Sendable () -> Void) {
        presentedItemURL = folder
        self.changed = changed
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        presentedItemOperationQueue = queue
    }
    func presentedItemDidChange() { changed() }
    func presentedSubitemDidAppear(at url: URL) { changed() }
    func presentedSubitemDidChange(at url: URL) { changed() }
    func accommodatePresentedSubitemDeletion(at url: URL, completionHandler: @escaping (Error?) -> Void) {
        changed(); completionHandler(nil)
    }
}

/// The process's pack indexes (`FolderMedium.readablePacks`), behind a lock: for each packs directory, those of the packs
/// that were in it at the last look, by name. A look replaces them all.
private final class PackIndexCache: @unchecked Sendable {
    typealias Indexes = [String: (version: FileVersion, index: PackFile.Index)]
    private let lock = NSLock()
    private var folders: [FileIdentity: Indexes] = [:]
    subscript(folder: FileIdentity) -> Indexes {
        get { lock.withLock { folders[folder] ?? [:] } }
        set { lock.withLock { folders[folder] = newValue.isEmpty ? nil : newValue } }
    }
}

/// The folders a pack is running in, in this process.
private final class FolderClaims: @unchecked Sendable {
    private let lock = NSLock()
    private var held: Set<String> = []
    func claim(_ path: String) -> Bool { lock.withLock { held.insert(path).inserted } }
    func release(_ path: String) { lock.withLock { _ = held.remove(path) } }
    func isHeld(_ path: String) -> Bool { lock.withLock { held.contains(path) } }
}

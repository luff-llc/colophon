import CryptoKit
import Darwin
import Foundation
import os

/// The file-backed record medium: a folder in the app's private container, an App Group or iCloud.
///
/// **All or none, for every process.** One `write` is a batch, published through a journal in the library
/// folder (`.colophon.nosync/`, which iCloud does not sync):
///
/// 1. under an exclusive lock (`flock` on `.colophon.nosync/lock`, inside `NSFileCoordinator` when coordinated),
///    any batch an earlier process left behind is completed or set aside, and every conflict is checked;
/// 2. every file of the batch is written (0600) and synchronised in a staging directory `.colophon.nosync/<id>/`;
/// 3. a batch record naming each path, its staged file, digest and size is written, synchronised and renamed to
///    `<id>.record`, and the journal directory is synchronised: this is the commit point;
/// 4. each file moves into place (`linkat` for an immutable record, `renameat` of a fresh link for a live slot,
///    so the staged copy stays until the end), each parent directory synchronised;
/// 5. the record is removed, then the staging directory.
///
/// On every later open (the first listing, read or write of any process), a record whose staged files are all
/// present and match their digests is completed; a damaged one is set aside with its staged files (`<id>.aside`), never deleted;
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
    /// The index of each pack read, by file name. A pack never changes (its name is the digest of its bytes), so an
    /// index is good for as long as a file of that name and size is there.
    /// Pack indexes by pack name, for the process: a pack is named by the digest of its bytes, so a name's index never
    /// changes, and every `FolderMedium` over the folder (a launch resolves several) reads each header once.
    private static let packIndexCache = PackIndexCache()
    private static let packing = FolderClaims()
    /// When each missing item was last asked for from iCloud.
    private var askedFor: [URL: ContinuousClock.Instant] = [:]
    private static let askAgainAfter = Duration.seconds(30)
    static let journalName = ".colophon.nosync"
    /// Whether a pack of this folder is running in this process.
    public var isPacking: Bool { Self.packing.isHeld(folder.path) }
    static let packsName = "packs"
    private static let asideSuffix = ".aside"
    private static let beforeSuffix = ".before"
    private static let log = Logger(subsystem: "works.luff.colophon", category: "storage")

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
            if let bytes = try readFile(root, path, maximumBytes: RecordPaths.maximumBytes) { return bytes }
            return Self.isPackable(path) ? try readPacked(root, [path])[path] : nil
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
            // Each directory is resolved (and checked) once for the paths in it, not once per file.
            var parents: [Substring: DirectoryHandle?] = [:]
            for path in valid {
                guard let slash = path.lastIndex(of: "/") else {
                    if let bytes = try? readFile(root, path, maximumBytes: RecordPaths.maximumBytes) { found[path] = bytes }
                    continue
                }
                let directory = path[..<slash]
                let leaf = String(path[path.index(after: slash)...])
                if parents[directory] == nil {
                    parents[directory] = .some((try? resolveParent(root, path, create: false))?.0 ?? nil)
                }
                guard let parent = parents[directory] ?? nil else { continue }
                let bytes = try? autoreleasepool(invoking: { () throws -> Data? in
                    try checkPlaceholder(parent, leaf, path)
                    return try readRecord(parent, leaf, path, maximumBytes: RecordPaths.maximumBytes)
                })
                if let bytes = bytes ?? nil { found[path] = bytes }
            }
            // What is not loose is read from the packs, each pack opened once.
            let rest = valid.filter { found[$0] == nil && Self.isPackable($0) }
            if !rest.isEmpty { found.merge(try readPacked(root, rest)) { loose, _ in loose } }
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
        // A batch was left behind: complete it or set it aside under the exclusive lock, then read under that lock.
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

    /// The packs in the folder with their indexes (read once per pack and kept), in name order.
    private func packs(_ root: DirectoryHandle) throws -> [(name: String, index: PackFile.Index)] {
        try checkPlaceholder(root, Self.packsName, Self.packsName)
        guard let dir = try root.directory(Self.packsName, create: false) else { return [] }
        var out: [(String, PackFile.Index)] = []
        for entry in try dir.entries() where entry.isRegular && entry.name.hasSuffix(PackFile.suffix) {
            let path = Self.packsName + "/" + entry.name
            try checkPlaceholder(dir, entry.name, path)
            try checkDataless(entry.info, path)
            let size = Int(entry.info.st_size)
            if let known = Self.packIndexCache[entry.name], known.size == size {
                out.append((entry.name, known))
                continue
            }
            // Only the header is read: the records stay on disk until someone asks for one.
            guard size <= PackFile.maximumBytes, let first = try dir.readRange(entry.name, offset: 0, length: min(8, size)),
                  let length = PackFile.headerLength(first), length <= size,
                  let header = try dir.readRange(entry.name, offset: 0, length: length),
                  let index = PackFile.index(header, size: size) else { continue } // not a pack: never a record
            Self.packIndexCache[entry.name] = index
            out.append((entry.name, index))
        }
        return out.sorted { $0.0 < $1.0 }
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

    /// The bytes of each of `paths` that a pack holds, each pack read once.
    private func readPacked(
        _ root: DirectoryHandle, _ paths: [String], packs known: [(name: String, index: PackFile.Index)]? = nil
    ) throws -> [String: Data] {
        let all = try known ?? packs(root)
        guard !all.isEmpty, let dir = try root.directory(Self.packsName, create: false) else { return [:] }
        var found: [String: Data] = [:]
        var wanted = Set(paths)
        for (name, index) in all where !wanted.isEmpty {
            let here = wanted.filter { index.entries[$0] != nil }
            guard !here.isEmpty else { continue }
            if here.count == 1, let path = here.first, let at = index.entries[path] {
                if let bytes = try dir.readRange(name, offset: at.offset, length: at.length) { found[path] = bytes }
            } else if let bytes = try dir.read(name, maximumBytes: PackFile.maximumBytes), bytes.count == index.size {
                for path in here {
                    guard let at = index.entries[path] else { continue }
                    found[path] = bytes.subdata(in: at.offset ..< at.offset + at.length)
                }
            }
            wanted.subtract(found.keys)
        }
        return found
    }

    /// Moves loose settled records into new packs when at least `minimumLoose` are loose, and merges the small packs
    /// when there are more than `maximumPacks` of them. Each pack is published through the journal (all or none, for
    /// every process); only then are the loose copies and the packs it replaces removed. A loose record whose packed
    /// copy holds other bytes stays loose (only a writer outside this protocol makes one). Returns the records moved.
    /// A background job runs it; it never changes what a listing or a read answers. One run moves at most `maximumMoved`
    /// records, so the folder's lock is held for a short batch (readers wait at most a second for it): call it again
    /// while it moves something.
    @discardableResult
    /// The loose records a pack would move, in path order: one walk of the folder, for a caller packing in several runs.
    public func packablePaths() throws -> [String] {
        guard let root = try DirectoryHandle.open(folder.path) else { return [] }
        var listed: [MediumEntry] = []
        try listComplete(root, prefix: "", into: &listed)
        return listed.map(\.path).filter(Self.isPackable).sorted()
    }

    /// `candidates`: the loose paths from one earlier walk (`packablePaths`); a path gone since is skipped. Nil walks
    /// the folder now.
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
                if let candidates { packable = Array(candidates) } else {
                    var listed: [MediumEntry] = []
                    try listComplete(root, prefix: "", into: &listed)
                    packable = listed.map(\.path).filter(Self.isPackable).sorted()
                }
                let exclusive = try FolderFiles.Lock(journal, exclusive: true)
                return try withExtendedLifetime(exclusive) { () throws -> Int in
                    try recover(root, journal)
                    let loose = Array(packable.prefix(maximumMoved))
                    let existing = try packs(root)
                    let small = existing.filter { $0.index.size < PackFile.targetBytes / 2 }
                    let merge = small.count > maximumPacks
                    guard packable.count >= minimumLoose || merge else { return 0 }
                    var records: [String: Data] = merge ? try readPacked(root, small.flatMap(\.index.paths), packs: small) : [:]
                    let held = try readPacked(root, loose, packs: existing)
                    var stale: [String] = [] // loose copies to remove once their packs are in place
                    for path in loose {
                        guard let bytes = try readFile(root, path, maximumBytes: RecordPaths.maximumBytes) else { continue }
                        if let packed = held[path] {
                            if packed == bytes { stale.append(path) } // packed already (an earlier run cut short)
                            continue
                        }
                        records[path] = bytes
                        stale.append(path)
                    }
                    // New packs of at most the target size, in path order.
                    var batch: [(key: String, value: Data)] = []
                    var size = 0
                    var written: Set<String> = []
                    func flush() throws {
                        guard !batch.isEmpty else { return }
                        let bytes = PackFile.encode(records: batch)
                        let name = Self.digest(bytes) + PackFile.suffix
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
                    if merge, let dir = try root.directory(Self.packsName, create: false) {
                        let gone = small.map(\.name).filter { !written.contains($0) }
                        for name in gone { try dir.remove(name) }
                        try dir.sync()
                        for name in gone { Self.packIndexCache[name] = nil }
                    }
                    var parents: [String: DirectoryHandle] = [:]
                    for path in stale {
                        let (parent, leaf) = try resolveParent(root, path, create: false)
                        guard let parent else { continue }
                        try parent.remove(leaf)
                        parents[String(path.dropLast(leaf.count))] = parent
                    }
                    for parent in parents.values { try parent.sync() }
                    return stale.count
                }
            }
        }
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
        var packed: [(name: String, index: PackFile.Index)]? // listed once per batch, when first needed
        for item in writes {
            var previous = pending[item.path]
            if previous == nil { previous = try readFile(root, item.path, maximumBytes: RecordPaths.maximumBytes) }
            if previous == nil, Self.isPackable(item.path), !item.path.hasPrefix(Self.packsName + "/") {
                if packed == nil { packed = try packs(root) }
                previous = try readPacked(root, [item.path], packs: packed)[item.path]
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
                // The slot it replaces is kept until the batch is complete, so a damaged batch can be taken back.
                if let placed = try parent.info(leaf), let staged = try staging.info(entry.staged), !Self.same(placed, staged) {
                    try staging.remove(entry.staged + Self.beforeSuffix)
                    guard linkat(parent.fd, leaf, staging.fd, entry.staged + Self.beforeSuffix, 0) == 0 else { throw FolderFiles.failure(errno, entry.path) }
                }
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

    /// Completes or sets aside every batch an earlier process left, and removes staging that never reached a record.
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
                // A committed batch that can't be completed as recorded. Its other files may be the only copy of what
                // was written, so they are kept out of the library's way and never deleted. What it had already moved
                // into place comes out again, so no reader sees part of it.
                if let bytes, let record = try? JSONDecoder().decode(BatchRecord.self, from: bytes) { try withdraw(record, id: id, root: root, journal: journal) }
                guard renameat(journal.fd, entry.name, journal.fd, id + Self.asideSuffix) == 0 else { throw FolderFiles.failure(errno, "batch record") }
                try journal.sync()
                Self.log.fault("a recorded batch is damaged and was set aside: \(id, privacy: .public)")
            }
        }
        for entry in try journal.entries() {
            if entry.isDirectory, !(try journalHasRecord(journal, entry.name)) { try journal.removeDirectory(entry.name) }
            else if entry.name.hasSuffix(".record.tmp") { try journal.remove(entry.name) }
        }
    }

    /// Takes back what an interrupted batch had moved into place: a record comes out, a live slot gets the bytes it had
    /// before. The batch's own copy of each stays in the staging directory. A file another writer put there is left.
    private func withdraw(_ record: BatchRecord, id: String, root: DirectoryHandle, journal: DirectoryHandle) throws {
        guard let staging = try journal.directory(id, create: true) else { throw StorageError.unavailable("Cannot open the staging directory of batch \(id)") }
        for entry in record.entries {
            guard (try? RecordPaths.validate(entry.path)) != nil, !entry.staged.contains("/"), !entry.staged.hasPrefix(".") else { continue }
            let (parentHandle, leaf) = try resolveParent(root, entry.path, create: false)
            guard let parent = parentHandle, let placed = try parent.info(leaf) else { continue }
            func intact(_ bytes: Data?) -> Bool { bytes.map { $0.count == entry.size && Self.digest($0) == entry.digest } ?? false }
            let staged = try staging.info(entry.staged)
            if staged.map({ !Self.same(placed, $0) }) ?? true {
                // Not the staged file itself. It is this batch's only when the staged copy is lost and these are its bytes,
                // which are then kept from here.
                guard !intact(try staging.read(entry.staged, maximumBytes: RecordPaths.maximumBytes)),
                      intact(try readRecord(parent, leaf, entry.path, maximumBytes: RecordPaths.maximumBytes)) else { continue }
                let kept = entry.staged + ".placed"
                try staging.remove(kept)
                guard linkat(parent.fd, leaf, staging.fd, kept, 0) == 0 else { throw FolderFiles.failure(errno, entry.path) }
                try staging.sync()
            }
            if entry.replace, try staging.info(entry.staged + Self.beforeSuffix) != nil {
                guard renameat(staging.fd, entry.staged + Self.beforeSuffix, parent.fd, leaf) == 0 else { throw FolderFiles.failure(errno, entry.path) }
            } else {
                try parent.remove(leaf)
            }
            try parent.sync()
        }
    }

    private static func same(_ a: stat, _ b: stat) -> Bool { a.st_ino == b.st_ino && a.st_dev == b.st_dev }

    private func journalHasRecord(_ journal: DirectoryHandle, _ id: String) throws -> Bool {
        try journal.info(id + ".record") != nil || journal.info(id + Self.asideSuffix) != nil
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

    /// Anything in the journal to finish or remove: a record, a staging directory, a temporary record. Not its lock, nor a
    /// batch set aside.
    private func hasLeftovers(_ journal: DirectoryHandle) throws -> Bool {
        let names = try journal.entries().map(\.name)
        let aside = Set(names.filter { $0.hasSuffix(Self.asideSuffix) }.flatMap { [$0, String($0.dropLast(Self.asideSuffix.count))] })
        return names.contains { $0 != "lock" && !aside.contains($0) }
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
private struct FileIdentity: Equatable {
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

/// The process's pack indexes by pack name (`FolderMedium.packs`), behind a lock.
private final class PackIndexCache: @unchecked Sendable {
    private let lock = NSLock()
    private var indexes: [String: PackFile.Index] = [:]
    subscript(name: String) -> PackFile.Index? {
        get { lock.withLock { indexes[name] } }
        set { lock.withLock { indexes[name] = newValue } }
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

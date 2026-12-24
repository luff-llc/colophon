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
///
/// **A pack that can't be used is never taken for an empty one.** It is unreadable (no permission, a disk error, still
/// held by iCloud) or damaged (its index does not check out as a whole). What is found loose or in another pack is read
/// as usual; a listing that could miss a record of it, a read or a write of a path found nowhere, and packing throw an
/// error that says which pack it is and what is wrong. `packs(_:)` decides this, for every caller.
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
    /// Pack indexes, for the process: every `FolderMedium` over a folder (a launch resolves several) reads each header
    /// once. An index is good for the version of the file it was read from.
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
            if prefix.isEmpty, name == Self.packsName { // listed record by record, below
                missing += (Self.problem(packs(directory)) as? DownloadPending)?.urls ?? []
                continue
            }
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
            return Self.isPackable(path) ? try readPacked(root, [path])[path]?.get() : nil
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
            var rest: [String] = [] // not loose; a loose record that can't be read is left out, as a read alone throws
            // Each directory is resolved (and checked) once for the paths in it, not once per file.
            var parents: [Substring: Result<DirectoryHandle?, any Error>] = [:]
            for path in valid {
                guard let slash = path.lastIndex(of: "/") else {
                    if let bytes = try? readFile(root, path, maximumBytes: RecordPaths.maximumBytes) { found[path] = bytes }
                    continue
                }
                let directory = path[..<slash]
                let leaf = String(path[path.index(after: slash)...])
                let resolved = parents[directory] ?? Result { try resolveParent(root, path, create: false).0 }
                parents[directory] = resolved
                let bytes = Result { () throws -> Data? in
                    guard let parent = try resolved.get() else { return nil }
                    return try autoreleasepool {
                        try checkPlaceholder(parent, leaf, path)
                        return try readRecord(parent, leaf, path, maximumBytes: RecordPaths.maximumBytes)
                    }
                }
                if case .success(let bytes) = bytes { if let bytes { found[path] = bytes } else if Self.isPackable(path) { rest.append(path) } }
            }
            if !rest.isEmpty { for (path, bytes) in readPacked(root, rest) { if let bytes = try? bytes.get() { found[path] = bytes } } }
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

    private static let packedFolders = ["ops/", "authority/", "transitions/", "vetoes/", "receipts/", "history/"]
    /// Settled immutable records: what a pack holds. Live slots, head marks, blobs and requests stay files.
    static func isPackable(_ path: String) -> Bool { packedFolders.contains { path.hasPrefix($0) } }

    private struct Pack {
        let name: String
        var version: FileVersion?
        /// Which records it holds. For a pack that can't be used, what the last look before said, if there was one.
        var index: PackFile.Index?
        /// Why the pack can't be used: it is unreadable or damaged.
        var error: (any Error)?
    }

    /// The packs in the folder, in name order, with their indexes (read once per version of a pack and kept). Each is
    /// opened again at every look, so one that can't be read now is never answered for by an index read before.
    private func packs(_ root: DirectoryHandle) -> [Pack] {
        func unreadable(_ error: any Error) -> any Error {
            error is DownloadPending ? error : StorageError.unavailable("A pack of records can’t be read (\(Self.describe(error)))")
        }
        do {
            guard let dir = try childDirectory(root, Self.packsName, path: Self.packsName, create: false, allowNonDirectory: false) else { return [] }
            guard let folder = FileIdentity(fd: dir.fd) else { throw FolderFiles.failure(errno, Self.packsName) }
            let kept = Self.packIndexCache[folder]
            var keep: PackIndexCache.Indexes = [:]
            var out: [Pack] = []
            for file in try dir.names() {
                let held = file.hasPrefix(".") && file.hasSuffix(PackFile.suffix + ".icloud")
                let name = held ? String(file.dropFirst().dropLast(7)) : file
                guard held || (!name.hasPrefix(".") && name.hasSuffix(PackFile.suffix)) else { continue }
                var pack = Pack(name: name, index: kept[name]?.index)
                do {
                    if held { throw DownloadPending(urls: [self.folder.appendingPathComponent(Self.packsName + "/" + name)]) }
                    guard let info = try dir.info(name) else { continue }
                    try checkDataless(info, Self.packsName + "/" + name)
                    let version = FileVersion(info), size = Int(info.st_size)
                    pack.version = version
                    pack.error = StorageError.unavailable("A pack of records is damaged (\(name))") // until its index checks out
                    if info.st_mode & S_IFMT == S_IFREG, size <= PackFile.maximumBytes {
                        // Only the header is read: the records stay on disk until someone asks for one.
                        let first = try dir.readRange(name, version, offset: 0, length: min(8, size))
                        if kept[name]?.version == version { pack.error = nil }
                        else if let length = PackFile.headerLength(first), length <= size,
                                let index = PackFile.index(try dir.readRange(name, version, offset: 0, length: length), size: size) {
                            pack.index = index
                            pack.error = nil
                        }
                    }
                } catch { pack.error = unreadable(error) }
                if pack.error == nil, let version = pack.version, let index = pack.index { keep[name] = (version, index) }
                else { keep[name] = kept[name] }
                out.append(pack)
            }
            Self.packIndexCache[folder] = keep // a pack that is gone goes from here too
            return out.sorted { $0.name < $1.name }
        } catch { return [Pack(name: Self.packsName, error: unreadable(error))] }
    }

    /// Why not every record of `packs` is known; nil when it is. Everything iCloud holds is asked for first, at once.
    private static func problem(_ packs: [Pack]) -> (any Error)? {
        let errors = packs.compactMap(\.error), held = errors.compactMap { ($0 as? DownloadPending)?.urls }.joined()
        return held.isEmpty ? errors.first : DownloadPending(urls: Array(held))
    }

    /// Adds the packed records under `prefix` that are not loose too (each path once).
    private func addPacked(_ root: DirectoryHandle, prefix: String, into result: inout [MediumEntry]) throws {
        guard Self.packedFolders.contains(where: { $0.hasPrefix(prefix) || prefix.hasPrefix($0) }) else { return }
        let packs = packs(root)
        if let problem = Self.problem(packs) { throw problem }
        var seen = Set(result.map(\.path))
        for pack in packs {
            for path in pack.index?.paths ?? [] where path.hasPrefix(prefix) && seen.insert(path).inserted {
                result.append(MediumEntry(path: path, version: "pack:" + pack.name))
            }
        }
    }

    /// The bytes of each of `paths`, from the first pack that holds it and no other: when that one can't be used, or the
    /// record can't be read from it, its error. A path in no pack has no answer, or the error of a pack that may hold it.
    private func readPacked(_ root: DirectoryHandle, _ paths: [String], in known: [Pack]? = nil) -> [String: Result<Data, any Error>] {
        let packs = known ?? packs(root)
        let dir = Result { try root.directory(Self.packsName, create: false) }
        var answers: [String: Result<Data, any Error>] = [:]
        var wanted = Set(paths)
        for pack in packs where !wanted.isEmpty {
            guard let index = pack.index else { continue }
            let here = wanted.filter { index.entries[$0] != nil }
            wanted.subtract(here)
            func read(_ offset: Int, _ length: Int) throws -> Data {
                guard pack.error == nil, let version = pack.version, let dir = try dir.get() else { throw pack.error ?? StorageError.unavailable("Missing pack: \(pack.name)") }
                return try dir.readRange(pack.name, version, offset: offset, length: length)
            }
            // Several records are read as one; if that fails, each alone, as a read of it alone would.
            let whole = here.count > 1 ? try? read(0, index.size) : nil
            for path in here {
                guard let at = index.entries[path] else { continue }
                answers[path] = whole.map { .success($0.subdata(in: at.offset ..< at.offset + at.length)) } ?? Result { try read(at.offset, at.length) }
            }
        }
        if let problem = Self.problem(packs) { for path in wanted { answers[path] = .failure(problem) } }
        return answers
    }

    /// The loose settled records, in path order: one walk of the folder, for a caller packing in several runs. One too
    /// large for a pack is among them, and stays loose.
    public func packablePaths() throws -> [String] {
        try downloadAfterUnlock {
            guard let root = try DirectoryHandle.open(folder.path) else { return [] }
            var listed: [MediumEntry] = []
            try listComplete(root, prefix: "", into: &listed)
            return listed.map(\.path).filter(Self.isPackable).sorted()
        }
    }

    /// Whether `pack` would merge packs with nothing loose to pack.
    package func hasPacksToMerge(maximumPacks: Int = 8) -> Bool {
        ((try? reading { root in
            let packs = packs(root)
            return Self.problem(packs) == nil && Self.small(packs).count > maximumPacks
        }) ?? nil) ?? false
    }

    /// Any two of these fit into one pack; the smallest come first.
    private static func small(_ packs: [Pack]) -> [(name: String, version: FileVersion, index: PackFile.Index)] {
        packs.compactMap { pack in
            guard let version = pack.version, let index = pack.index, index.size <= PackFile.targetBytes / 2 else { return nil }
            return (pack.name, version, index)
        }.sorted { ($0.index.size, $0.name) < ($1.index.size, $1.name) }
    }

    /// Moves loose settled records into a new pack when at least `minimumLoose` are loose, or, when it moves none, merges
    /// small packs into one when there are more than `maximumPacks` of them. A pack is published through the journal (all
    /// or none, for every process); only once it reads back as it was written are the loose copies or the packs it
    /// replaces removed. A record too large for a pack stays loose, and so does one that a writer outside this protocol
    /// made or changed: one whose packed copy holds other bytes, or whose file is not the one that was packed. Packs that
    /// disagree about a record, or whose records are damaged, are not merged. While a pack can't be used it throws
    /// and changes nothing. Returns the loose records or packs it replaced.
    /// A background job runs it; it never changes what a listing or a read answers. One run writes one pack, of at most
    /// `maximumMoved` loose records, so little is held in memory and the folder's lock is held for a short batch (readers
    /// wait at most a second for it): call it again while it moves something.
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
                    let packs = packs(root)
                    if let problem = Self.problem(packs) { throw problem }
                    if packable.count >= minimumLoose {
                        let moved = try packLoose(packable, maximumMoved, packs, root: root, journal: journal)
                        if moved > 0 { return moved }
                    }
                    return try mergePacks(maximumPacks, root: root, journal: journal)
                }
            }
        }
    }

    private func packLoose(_ paths: [String], _ most: Int, _ packs: [Pack], root: DirectoryHandle, journal: DirectoryHandle) throws -> Int {
        var records: [(key: String, value: Data)] = []
        var size = PackFile.emptyBytes
        var copies: [(path: String, version: FileVersion)] = [] // to remove once a pack holds them
        for path in paths where copies.count < most {
            let (parent, leaf) = try resolveParent(root, path, create: false)
            guard let info = try parent?.info(leaf) else { continue }
            let more = PackFile.bytes(for: path, size: Int(info.st_size))
            guard PackFile.emptyBytes + more <= PackFile.targetBytes else { continue }
            guard size + more <= PackFile.targetBytes else { break }
            guard let bytes = try readFile(root, path, maximumBytes: RecordPaths.maximumBytes), bytes.count == Int(info.st_size) else { continue }
            if let packed = try readPacked(root, [path], in: packs)[path]?.get() {
                guard packed == bytes else { continue } // packed already (an earlier run cut short), or another writer's
            } else {
                records.append((path, bytes))
                size += more
            }
            copies.append((path, FileVersion(info)))
        }
        if !records.isEmpty { try publishPack(records, root: root, journal: journal) }
        var parents: [String: DirectoryHandle] = [:]
        var moved = 0
        for (path, version) in copies {
            let (parent, leaf) = try resolveParent(root, path, create: false)
            guard let parent, let info = try parent.info(leaf), FileVersion(info) == version else { continue }
            try parent.remove(leaf)
            moved += 1
            parents[String(path.dropLast(leaf.count))] = parent
        }
        for parent in parents.values { try parent.sync() }
        return moved
    }

    private func mergePacks(_ most: Int, root: DirectoryHandle, journal: DirectoryHandle) throws -> Int {
        let all = packs(root), small = Self.small(all)
        guard small.count > most, let dir = try root.directory(Self.packsName, create: false) else { return 0 }
        var records: [String: Data] = [:]
        var size = 0
        var sources: [(name: String, version: FileVersion)] = []
        for pack in small where size + pack.index.size <= PackFile.targetBytes {
            let bytes = try dir.readRange(pack.name, pack.version, offset: 0, length: pack.index.size)
            guard Self.digest(bytes) + PackFile.suffix == pack.name else { continue }
            let held = pack.index.entries.mapValues { bytes.subdata(in: $0.offset ..< $0.offset + $0.length) }
            let agrees = try all.filter { $0.name != pack.name }.allSatisfy { other in
                try readPacked(root, held.keys.filter { other.index?.entries[$0] != nil }, in: [other]).allSatisfy { try $1.get() == held[$0] }
            }
            guard agrees else { continue }
            records.merge(held) { same, _ in same }
            size += pack.index.size
            sources.append((pack.name, pack.version))
        }
        guard sources.count > 1 else { return 0 }
        let new = try publishPack(records.sorted { $0.key < $1.key }, root: root, journal: journal)
        var merged = 0
        for (name, version) in sources where name != new {
            guard let info = try dir.info(name), FileVersion(info) == version else { continue }
            try dir.remove(name)
            merged += 1
        }
        try dir.sync()
        return merged
    }

    /// Writes a pack and reads it back as readers will. One that doesn't hold what was written is removed again (unless
    /// it was there before), and the error leaves the records where they are.
    @discardableResult
    private func publishPack(_ records: [(key: String, value: Data)], root: DirectoryHandle, journal: DirectoryHandle) throws -> String {
        let bytes = PackFile.encode(records: records)
        let name = Self.digest(bytes) + PackFile.suffix
        guard PackFile.index(bytes, size: bytes.count) != nil else { throw StorageError.unavailable("These records don’t fit into one pack") }
        let isNew = try root.directory(Self.packsName, create: false)?.info(name) == nil
        try publish([MediumWrite(path: Self.packsName + "/" + name, bytes: bytes)], root: root, journal: journal)
        guard let dir = try root.directory(Self.packsName, create: false) else { throw StorageError.unavailable("Missing pack: \(name)") }
        do {
            guard let version = packs(root).first(where: { $0.name == name && $0.error == nil })?.version,
                  try dir.readRange(name, version, offset: 0, length: bytes.count) == bytes else {
                throw StorageError.unavailable("A new pack does not read back as it was written (\(name))")
            }
        } catch {
            if isNew { try dir.remove(name); try dir.sync() }
            throw error
        }
        return name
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
        var packed: [Pack]? // listed once per batch, when first needed
        for item in writes {
            var previous = pending[item.path]
            if previous == nil { previous = try readFile(root, item.path, maximumBytes: RecordPaths.maximumBytes) }
            if previous == nil, Self.isPackable(item.path), !item.path.hasPrefix(Self.packsName + "/") {
                if packed == nil { packed = packs(root) }
                previous = try readPacked(root, [item.path], in: packed)[item.path]?.get()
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

/// The process's pack indexes (`FolderMedium.packs`), behind a lock: by the folder of the packs, then by name.
private final class PackIndexCache: @unchecked Sendable {
    private let lock = NSLock()
    typealias Indexes = [String: (version: FileVersion, index: PackFile.Index)]
    private var folders: [FileIdentity: Indexes] = [:]
    subscript(folder: FileIdentity) -> Indexes {
        get { lock.withLock { folders[folder] ?? [:] } }
        set { lock.withLock { folders[folder] = newValue } }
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

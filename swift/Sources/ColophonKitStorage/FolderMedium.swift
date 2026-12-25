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
///    any batch an earlier process left behind is completed, and every conflict is checked;
/// 2. the batch record, every path with its bytes, is written twice (0600) and synchronised in a directory
///    `.colophon.nosync/<id>/`, and so is each file as it will be moved, after the directory it goes to is made: a full
///    disk fails here, where nothing is published;
/// 3. the directory is renamed to `<id>.batch`: this is the commit point. The journal directory is then synchronised, so
///    that the rename also outlasts a power cut; when that fails, the write says so (`StorageError.recorded`);
/// 4. each file is moved into place (onto a free path for an immutable record, over the earlier file for a live slot),
///    and each parent directory is synchronised;
/// 5. the directory loses its `.batch` name, and is removed.
///
/// **A recorded batch only goes forward.** The next open (the first listing, read or write of any process) puts in place
/// what isn't yet, from either copy of the record (a staged file that isn't whole is written again). Nothing is taken back. An immutable file that appears with other bytes
/// after the batch was recorded (only a writer outside this protocol can do that) stays, and the rest goes in. Only when
/// both copies are lost or damaged can a batch not be completed: its directory is renamed to `<id>.aside` with a fault
/// in the log, and the library opens. A directory without the `.batch` name never reached the commit point, or is
/// complete, and is removed.
///
/// A failure before the commit point removes the directory and throws; if that removal fails too, the error says so and
/// the next open removes it. After the commit point `StorageError.recorded` names what of the batch is not stored: every
/// other write of it is in place, or will be at the next open.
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

    private static let log = Logger(subsystem: "works.luff.colophon", category: "storage")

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

    /// The clock of a live slot's value: a slot never goes back to a lower one. Nil for bytes that are no live value.
    static func liveClock(_ bytes: Data) -> UInt64? {
        struct Envelope: Decodable { let body: Data }
        struct Body: Decodable { let clock: UInt64 }
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: bytes) else { return nil }
        return try? JSONDecoder().decode(Body.self, from: envelope.body).clock
    }

    private func publish(_ writes: [MediumWrite], root: DirectoryHandle, journal: DirectoryHandle) throws {
        // Nothing is staged until no write conflicts.
        // A path written twice keeps its last bytes, at the position of its last write. Superseded slots are
        // emptied in place (found through `slot`) and dropped at the end, so this stays linear in the batch.
        var slots: [BatchRecord.Entry?] = []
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
            if let previous {
                guard RecordPaths.isReplaceable(item.path) else { throw StorageError.conflict(item.path) }
                // Another app sharing the folder may have saved a newer position since this one was read.
                if item.path.hasPrefix("state/"), let held = Self.liveClock(previous), let new = Self.liveClock(item.bytes), held > new { continue }
            }
            if let index = slot[item.path] { slots[index] = nil }
            slot[item.path] = slots.count
            slots.append(.init(path: item.path, bytes: item.bytes)); pending[item.path] = item.bytes
        }
        let plan = slots.compactMap { $0 }
        guard !plan.isEmpty else { return }
        let record = BatchRecord(id: UUID().uuidString.lowercased(), entries: plan)
        let staging: DirectoryHandle
        do {
            guard let made = try journal.directory(record.id, create: true) else { throw StorageError.unavailable("Cannot create the batch staging directory") }
            staging = made
            let encoded = try record.encoded()
            for (index, copy) in BatchRecord.copies.enumerated() {
                try staging.create(copy, bytes: encoded)
                try step(.staged(index))
            }
            for (index, entry) in plan.enumerated() {
                // What is in the way there now is looked at once the batch is recorded (`place`).
                do { _ = try resolveParent(root, entry.path, create: true) } catch StorageError.invalidPath {}
                try staging.create(Self.staged(index), bytes: entry.bytes)
            }
            try step(.staged(BatchRecord.copies.count))
            try staging.sync()
            guard renameat(journal.fd, record.id, journal.fd, record.id + Self.batchSuffix) == 0 else { throw FolderFiles.failure(errno, "batch") }
        } catch {
            // Before the commit point: nothing is published. Remove what was staged.
            do {
                try step(.rollback)
                try journal.removeDirectory(record.id)
            } catch let cleanup {
                throw StorageError.unavailable("The batch was not published (\(Self.describe(error))), and its staged files could not be removed (\(Self.describe(cleanup))); the next open removes them")
            }
            throw error
        }
        var missing: [String] = []
        do {
            try journal.sync()
            try step(.recorded)
            try complete(record, staging, checked: true, root: root, journal: journal, missing: &missing)
        } catch {
            throw StorageError.recorded(missing: missing, error is DownloadPending ? "iCloud download pending" : Self.describe(error))
        }
        if !missing.isEmpty { throw StorageError.recorded(missing: missing, "another program's file is there") }
    }

    private static let batchSuffix = ".batch"
    private static let asideSuffix = ".aside"
    /// The name entry `index` of a batch has until it is moved into place.
    private static func staged(_ index: Int) -> String { "file-\(index)" }

    /// Puts every entry of a recorded batch in place, then retires the batch. Idempotent: an entry already in place with
    /// its bytes is left as it is. `missing` takes the paths where another writer's file stays. `checked`: this
    /// process has just written the staged files; an earlier one's are compared with the record first.
    private func complete(
        _ record: BatchRecord, _ staging: DirectoryHandle, checked: Bool = false, root: DirectoryHandle, journal: DirectoryHandle, missing: inout [String]
    ) throws {
        // Each parent directory is synchronised once, after every entry is in place and before the batch is retired
        // (it stays recorded until then, so an interrupted batch is completed on the next open).
        var parents: [String: DirectoryHandle] = [:]
        for (index, entry) in record.entries.enumerated() {
            if let (parent, leaf) = try place(entry, Self.staged(index), staging, checked: checked, root: root) { parents[String(entry.path.dropLast(leaf.count))] = parent }
            else { missing.append(entry.path) }
            try step(.applied(index))
        }
        for parent in parents.values { try parent.sync() }
        guard renameat(journal.fd, record.id + Self.batchSuffix, journal.fd, record.id) == 0 else { throw FolderFiles.failure(errno, "batch") }
        try journal.sync()
        try step(.recordRemoved)
        // The batch is complete; what is left of it is garbage the next open removes.
        try? journal.removeDirectory(record.id)
    }

    /// Puts one entry in place and returns where; nil when something else is there that a batch never replaces.
    private func place(
        _ entry: BatchRecord.Entry, _ staged: String, _ staging: DirectoryHandle, checked: Bool, root: DirectoryHandle
    ) throws -> (DirectoryHandle, String)? {
        let replace = RecordPaths.isReplaceable(entry.path)
        while true {
            let parent: DirectoryHandle?, leaf: String, held: Data?
            do {
                (parent, leaf) = try resolveParent(root, entry.path, create: true)
                held = try parent.flatMap { try readRecord($0, leaf, entry.path, maximumBytes: RecordPaths.maximumBytes) }
            } catch StorageError.invalidPath { return nil } // a link, a directory, or a file where a directory belongs
            catch StorageError.limitExceeded { return nil }
            guard let parent else { throw StorageError.unavailable("Cannot create the directory of \(entry.path)") }
            if held == entry.bytes { return (parent, leaf) }
            if held != nil, !replace { return nil }
            if !checked, try staging.read(staged, maximumBytes: .max) != entry.bytes {
                try staging.remove(staged)
                try staging.create(staged, bytes: entry.bytes)
            }
            if renameatx_np(staging.fd, staged, parent.fd, leaf, replace ? 0 : UInt32(RENAME_EXCL)) == 0 { return (parent, leaf) }
            // Another writer's file came first: look at it.
            guard errno == EEXIST else { throw FolderFiles.failure(errno, entry.path) }
        }
    }

    /// Completes every batch an earlier process left, and removes what never reached the commit point.
    private func recover(_ root: DirectoryHandle, _ journal: DirectoryHandle) throws {
        for entry in try journal.entries() where Self.isEarlierRecord(entry) { try adopt(entry.name, journal) }
        for entry in try journal.entries() where Self.isLeftover(entry) {
            guard entry.name.hasSuffix(Self.batchSuffix) else { try journal.removeDirectory(entry.name); continue }
            let id = String(entry.name.dropLast(Self.batchSuffix.count))
            guard let staging = try journal.directory(entry.name, create: false) else { continue }
            guard let record = try BatchRecord.read(staging, id: id) else {
                Self.log.fault("A storage batch is set aside: neither copy of its record is whole")
                guard renameat(journal.fd, entry.name, journal.fd, id + Self.asideSuffix) == 0 else { throw FolderFiles.failure(errno, "batch") }
                try journal.sync()
                continue
            }
            try journal.sync() // the process that recorded it may have stopped before it did
            var missing: [String] = []
            try complete(record, staging, root: root, journal: journal, missing: &missing)
            if !missing.isEmpty { Self.log.error("A storage batch was completed except where another writer's files are") }
        }
    }

    /// A batch an app recorded before it was updated to this version: `<id>.record` beside the staged files in `<id>/`.
    /// It is recorded again as this version does, and then completed like any other. Safe to stop at any point: the
    /// earlier record goes only once the new one is stored. A batch whose staged files aren't whole was never recorded
    /// completely, or is complete already: only its record goes here.
    private func adopt(_ name: String, _ journal: DirectoryHandle) throws {
        if name.hasSuffix(EarlierBatchRecord.suffix) {
            let id = String(name.dropLast(EarlierBatchRecord.suffix.count))
            if let staging = try journal.directory(id, create: false), let file = try journal.read(name, maximumBytes: .max),
               let entries = try EarlierBatchRecord.entries(file, staging) {
                let encoded = try BatchRecord(id: id, entries: entries).encoded()
                for copy in BatchRecord.copies {
                    try staging.remove(copy) // an earlier attempt stopped here
                    try staging.create(copy, bytes: encoded)
                }
                try staging.sync()
                guard renameat(journal.fd, id, journal.fd, id + Self.batchSuffix) == 0 else { throw FolderFiles.failure(errno, "batch") }
                try journal.sync()
            }
        }
        try journal.remove(name)
        try journal.sync()
    }
    private static func isEarlierRecord(_ entry: DirectoryHandle.Entry) -> Bool {
        entry.isRegular && (entry.name.hasSuffix(EarlierBatchRecord.suffix) || entry.name.hasSuffix(EarlierBatchRecord.suffix + ".tmp"))
    }

    /// A batch to complete or staging to remove: neither the lock nor a batch set aside.
    private static func isLeftover(_ entry: DirectoryHandle.Entry) -> Bool { entry.isDirectory && !entry.name.hasSuffix(asideSuffix) }

    private func hasLeftovers(_ journal: DirectoryHandle) throws -> Bool {
        try journal.entries().contains { Self.isLeftover($0) || Self.isEarlierRecord($0) }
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

    // MARK: Deleting chunks

    public func removeBlobs(_ choose: ([String]) throws -> [String]) throws -> (chunks: Int, bytes: Int) {
        // Also after a failure: chunks may be gone, and recovering an earlier batch may have changed the folder.
        defer { signal() }
        return try downloadAfterUnlock {
            // While iCloud still holds part of the folder, a listing can miss what is in it.
            let url = URL(fileURLWithPath: folder.path)
            guard try checkAvailability(url) != .notDownloaded else { throw DownloadPending(urls: [url]) }
            return try coordinate { () throws -> (chunks: Int, bytes: Int) in
                guard let root = try DirectoryHandle.open(folder.path) else { return (0, 0) }
                let journal = try openJournal(root)
                let exclusive = try FolderFiles.Lock(journal, exclusive: true)
                return try withExtendedLifetime(exclusive) { () throws -> (chunks: Int, bytes: Int) in
                    try recover(root, journal)
                    var entries: [MediumEntry] = []
                    try listComplete(root, prefix: "", into: &entries)
                    try addPacked(root, prefix: "", into: &entries)
                    let held = entries.map(\.path).sorted()
                    var removed = (chunks: 0, bytes: 0)
                    var parents: [String: DirectoryHandle] = [:]
                    for path in try RecordPaths.chunks(try choose(held), of: held) {
                        let (parent, leaf) = try resolveParent(root, path, create: false)
                        guard let parent, let info = try parent.info(leaf) else { continue }
                        try parent.remove(leaf)
                        removed.chunks += 1
                        removed.bytes += Int(info.st_size)
                        parents[String(path.dropLast(leaf.count))] = parent
                    }
                    for parent in parents.values { try parent.sync() }
                    return removed
                }
            }
        }
    }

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

import Darwin
import Foundation
import os

/// An open directory: every path below it is resolved one component at a time with `openat(…, O_NOFOLLOW)`, so a
/// symbolic link swapped in after a check is never followed (there is no check-then-use gap: the check is the open).
final class DirectoryHandle: @unchecked Sendable {
    let fd: Int32
    init(fd: Int32) { self.fd = fd }
    deinit { close(fd) }

    static func open(_ path: String) throws -> DirectoryHandle? {
        let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, path)
        }
        return DirectoryHandle(fd: fd)
    }

    /// The child directory `name`, created (0700) when `create` is set; nil when it is absent and `create` is not.
    func directory(_ name: String, create: Bool) throws -> DirectoryHandle? {
        var fd = openat(self.fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0, errno == ENOENT, create {
            if mkdirat(self.fd, name, 0o700) != 0, errno != EEXIST { throw FolderFiles.failure(errno, name) }
            fd = openat(self.fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        }
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, name)
        }
        return DirectoryHandle(fd: fd)
    }

    /// The bytes of the regular file `name`; nil when it is absent. A symbolic link or a non-regular file is refused.
    func read(_ name: String, maximumBytes: Int) throws -> Data? {
        let fd = openat(self.fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, name)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw FolderFiles.failure(errno, name) }
        guard (info.st_mode & S_IFMT) == S_IFREG else { throw StorageError.invalidPath(name) }
        guard Int(info.st_size) <= maximumBytes else { throw StorageError.limitExceeded }
        var data = Data(count: Int(info.st_size))
        var offset = 0
        try data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            while offset < buffer.count {
                let got = Darwin.read(fd, base + offset, buffer.count - offset)
                if got < 0 { if errno == EINTR { continue }; throw FolderFiles.failure(errno, name) }
                if got == 0 { break }
                offset += got
            }
        }
        guard offset == data.count else { throw StorageError.unavailable("Short read: \(name)") }
        // A file that grew after fstat is not ours to judge here; one byte more means it changed under us.
        var probe: UInt8 = 0
        guard Darwin.read(fd, &probe, 1) == 0 else { throw StorageError.unavailable("Changed while read: \(name)") }
        return data
    }

    /// `length` bytes at `offset` of the regular file `name` (a record inside a pack); nil when the file is absent.
    func readRange(_ name: String, offset: Int, length: Int) throws -> Data? {
        let fd = openat(self.fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, name)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw FolderFiles.failure(errno, name) }
        guard (info.st_mode & S_IFMT) == S_IFREG else { throw StorageError.invalidPath(name) }
        guard offset >= 0, length >= 0, offset + length <= Int(info.st_size) else {
            throw StorageError.unavailable("Short pack: \(name)")
        }
        var data = Data(count: length)
        var done = 0
        try data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            while done < length {
                let got = pread(fd, base + done, length - done, off_t(offset + done))
                if got < 0 { if errno == EINTR { continue }; throw FolderFiles.failure(errno, name) }
                if got == 0 { break }
                done += got
            }
        }
        guard done == length else { throw StorageError.unavailable("Short read: \(name)") }
        return data
    }

    /// Creates `name` exclusively (0600), writes `bytes`, synchronises it. Never follows a link, never replaces.
    func create(_ name: String, bytes: Data) throws {
        let fd = openat(self.fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw FolderFiles.failure(errno, name) }
        defer { close(fd) }
        try bytes.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let put = Darwin.write(fd, base + offset, buffer.count - offset)
                if put < 0 { if errno == EINTR { continue }; throw FolderFiles.failure(errno, name) }
                offset += put
            }
        }
        guard fsync(fd) == 0 else { throw FolderFiles.failure(errno, name) }
    }

    func sync() throws { guard fsync(fd) == 0 else { throw FolderFiles.failure(errno, "directory") } }

    /// Removes `name` (a file); an absent file is not an error.
    func remove(_ name: String) throws {
        if unlinkat(fd, name, 0) != 0, errno != ENOENT { throw FolderFiles.failure(errno, name) }
    }
    /// Removes the directory `name` and the files directly in it.
    func removeDirectory(_ name: String) throws {
        if let child = try directory(name, create: false) {
            for entry in try child.entries() where !entry.isDirectory { try child.remove(entry.name) }
        }
        if unlinkat(fd, name, AT_REMOVEDIR) != 0, errno != ENOENT { throw FolderFiles.failure(errno, name) }
    }

    struct Entry {
        let name: String, info: stat
        private var kind: mode_t { info.st_mode & S_IFMT }
        var isDirectory: Bool { kind == S_IFDIR }
        var isSymlink: Bool { kind == S_IFLNK }
        var isRegular: Bool { kind == S_IFREG }
    }

    func info(_ name: String) throws -> stat? {
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw FolderFiles.failure(errno, name)
        }
        return info
    }

    func openPath() -> String? {
        var buffer = [UInt8](repeating: 0, count: Int(MAXPATHLEN))
        guard fcntl(fd, F_GETPATH, &buffer) == 0 else { return nil }
        return String(decoding: buffer.prefix(while: { $0 != 0 }), as: UTF8.self)
    }

    /// `ATTR_CMN_OBJTYPE` answers a vnode type (`VREG`, `VDIR`, `VLNK`): <sys/vnode.h>, which the iOS SDK leaves out.
    private static let regular: UInt32 = 1, folder: UInt32 = 2, link: UInt32 = 5
    /// The entries of this directory (not `.` or `..`), with their own (`lstat`) type, inode, size, change time and flags.
    /// The kernel answers for hundreds of entries at a time: a library of 40,000 episodes is about 120,000 files, and one
    /// call for each was most of the time its opening took.
    ///
    /// Speed only: whatever goes wrong with it, the listing starts over one entry at a time, and that way's answer or error
    /// is the one that counts.
    func entries() throws -> [Entry] { try entries(answer: getattrlistbulk) }

    typealias ManyAnswer = (Int32, UnsafeMutableRawPointer, UnsafeMutableRawPointer, Int, UInt64) -> Int32
    /// `answer`: the kernel's call, for the tests to replace.
    func entries(answer: ManyAnswer) throws -> [Entry] {
        do { return try entriesAtOnce(answer) } catch {
            Self.fellBack(error)
            return try entriesOneByOne()
        }
    }

    private static let saidFallback = OSAllocatedUnfairLock(initialState: false)
    /// Once for a process: a launch lists many folders. Names no file.
    private static func fellBack(_ error: any Error) {
        guard saidFallback.withLock({ said in defer { said = true }; return !said }) else { return }
        // An error about one entry carries its name, which stays out of the log.
        var cause = "one entry"
        if case StorageError.unavailable(let what)? = error as? StorageError, what.hasPrefix("directory") { cause = what }
        Logger(subsystem: "works.luff.colophon", category: "storage")
            .error("listing many files at once failed, one by one instead: \(cause, privacy: .public)")
    }

    private func entriesAtOnce(_ answer: ManyAnswer) throws -> [Entry] {
        let own = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard own >= 0 else { throw FolderFiles.failure(errno, "directory") }
        defer { close(own) }
        var wanted = attrlist()
        wanted.bitmapcount = u_short(ATTR_BIT_MAP_COUNT)
        let common = UInt32(ATTR_CMN_NAME) | UInt32(ATTR_CMN_OBJTYPE) | UInt32(ATTR_CMN_MODTIME) | UInt32(ATTR_CMN_FLAGS) | UInt32(ATTR_CMN_FILEID)
        wanted.commonattr = ATTR_CMN_RETURNED_ATTRS | attrgroup_t(ATTR_CMN_ERROR) | common
        wanted.fileattr = attrgroup_t(ATTR_FILE_DATALENGTH)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 256 << 10, alignment: 8)
        defer { buffer.deallocate() }
        guard let base = buffer.baseAddress else { throw StorageError.unavailable("directory: no buffer") }
        let end = base + buffer.count, odd = StorageError.unavailable("directory: an answer of another shape")
        // What follows the name in a record: type, change time, flags, inode.
        let rest = 4 + MemoryLayout<timespec>.size + 4 + 8
        var out: [Entry] = []
        while true {
            let count = answer(own, &wanted, base, buffer.count, 0)
            if count < 0 {
                if errno == EINTR { continue }
                throw FolderFiles.failure(errno, "directory")
            }
            if count == 0 { return out }
            var record = base
            for _ in 0..<count {
                guard end - record >= 4 else { throw odd }
                let length = Int(record.loadUnaligned(as: UInt32.self))
                guard length >= 4 + MemoryLayout<attribute_set_t>.size, length <= end - record else { throw odd }
                defer { record += length }
                var at = record + 4
                func next<T>(_ type: T.Type) -> T { defer { at += MemoryLayout<T>.size }; return at.loadUnaligned(as: type) }
                let got = next(attribute_set_t.self)
                if got.commonattr & attrgroup_t(ATTR_CMN_ERROR) != 0 { _ = next(UInt32.self) }
                guard got.commonattr & attrgroup_t(ATTR_CMN_NAME) != 0, record + length - at >= MemoryLayout<attrreference_t>.size else { throw odd }
                let nameAt = at, reference = next(attrreference_t.self)
                let offset = (nameAt - record) + Int(reference.attr_dataoffset), size = Int(reference.attr_length)
                guard size > 1, offset >= 0, offset + size <= length, record.load(fromByteOffset: offset + size - 1, as: UInt8.self) == 0 else { throw odd }
                let name = String(cString: (record + offset).assumingMemoryBound(to: CChar.self))
                guard got.commonattr & common == common, record + length - at >= rest else {
                    // This entry alone could not be read whole.
                    if let info = try info(name) { out.append(Entry(name: name, info: info)) }
                    continue
                }
                let type = next(UInt32.self)
                var info = stat()
                info.st_mtimespec = next(timespec.self)
                info.st_flags = next(UInt32.self)
                info.st_ino = next(UInt64.self)
                switch type {
                case Self.regular:
                    guard got.fileattr & attrgroup_t(ATTR_FILE_DATALENGTH) != 0, record + length - at >= MemoryLayout<off_t>.size else {
                        if let info = try self.info(name) { out.append(Entry(name: name, info: info)) }
                        continue
                    }
                    info.st_mode = S_IFREG; info.st_size = next(off_t.self)
                case Self.folder: info.st_mode = S_IFDIR
                case Self.link: info.st_mode = S_IFLNK
                default: break
                }
                out.append(Entry(name: name, info: info))
            }
        }
    }

    func entriesOneByOne() throws -> [Entry] {
        let copy = dup(fd)
        guard copy >= 0 else { throw FolderFiles.failure(errno, "directory") }
        guard let stream = fdopendir(copy) else { close(copy); throw FolderFiles.failure(errno, "directory") }
        defer { closedir(stream) }
        rewinddir(stream)
        var out: [Entry] = []
        while true {
            errno = 0
            guard let item = readdir(stream) else {
                if errno != 0 { throw FolderFiles.failure(errno, "directory") }
                break
            }
            let name = withUnsafePointer(to: &item.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
            }
            if name == "." || name == ".." { continue }
            guard let info = try info(name) else { continue }
            out.append(Entry(name: name, info: info))
        }
        return out
    }
}

enum FolderFiles {
    static func failure(_ code: Int32, _ what: String) -> StorageError {
        if code == ELOOP || code == ENOTDIR { return .invalidPath(what) }
        if code == EFBIG { return .limitExceeded }
        return .unavailable("\(what): \(String(cString: strerror(code)))")
    }

    /// An exclusive or shared `flock` on the journal's lock file, through its own open file description (so threads
    /// of one process exclude each other too). Released when the returned handle goes.
    final class Lock {
        private let fd: Int32
        private let activity: LockActivity.Token
        init(_ journal: DirectoryHandle, exclusive: Bool) throws {
            let activity = LockActivity.hold("Colophon library lock")
            // While the app is being suspended no lock is taken: the caller stops between reads.
            try LockActivity.admitLock()
            var admitted = true
            defer { if admitted { LockActivity.releaseLock() } }
            let fd = openat(journal.fd, "lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw FolderFiles.failure(errno, "lock") }
            // A suspended app or extension can keep its lock until foregrounded.
            // Allow short batches to finish, but bound every shared and exclusive wait.
            let deadline = ContinuousClock.now + .seconds(1)
            let mode = (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB
            while flock(fd, mode) != 0 {
                let code = errno
                guard code == EWOULDBLOCK || code == EINTR else {
                    close(fd)
                    throw FolderFiles.failure(code, "lock")
                }
                guard ContinuousClock.now < deadline else {
                    close(fd)
                    throw StorageError.busy
                }
                if code == EWOULDBLOCK { usleep(2_000) }
            }
            self.fd = fd
            self.activity = activity
            admitted = false
        }
        deinit { flock(fd, LOCK_UN); close(fd); LockActivity.releaseLock(); activity.release() }
    }
}

/// What one batch publishes, written and synchronised before anything moves into place (the commit point).
struct BatchRecord: Codable, Equatable {
    struct Entry: Codable, Equatable {
        /// The record path, relative to the library folder.
        let path: String
        /// The staged file's name in the batch's staging directory.
        let staged: String
        /// Lowercase hex SHA-256 and size of the staged bytes.
        let digest: String
        let size: Int
        /// Replaced by rename (a live slot), or published by link (immutable).
        let replace: Bool
    }
    var version = 1
    let entries: [Entry]
}

/// A step of a batch, for the tests' crash and fault hooks.
package enum FolderBatchStep: Equatable, Sendable {
    /// The staged file of entry `n` is written and synchronised.
    case staged(Int)
    /// The batch record is durable: the batch now completes on any later open.
    case recorded
    /// Entry `n` is in place.
    case applied(Int)
    /// The batch record is removed: the batch is complete.
    case recordRemoved
    /// Removing a failed batch's staged files (before the commit point).
    case rollback
}

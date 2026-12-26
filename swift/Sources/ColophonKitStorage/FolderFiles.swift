import Darwin
import Foundation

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
            if mkdirat(self.fd, name, 0o700) == 0 { try sync() } // its name is stored before anything in it counts
            else if errno != EEXIST { throw FolderFiles.failure(errno, name) }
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

    /// `length` bytes at `offset` of the file `name` (a part of a pack), while it is still the `version` that was looked at.
    func readRange(_ name: String, _ version: FileVersion, offset: Int, length: Int) throws -> Data {
        let fd = openat(self.fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw FolderFiles.failure(errno, name) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw FolderFiles.failure(errno, name) }
        guard FileVersion(info) == version else { throw StorageError.unavailable("Changed while read: \(name)") }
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

    struct Entry { let name: String; let isDirectory: Bool; let isSymlink: Bool; let isRegular: Bool; let info: stat }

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

    /// The entries of this directory (not `.` or `..`), with `lstat` information taken relative to the handle.
    func entries() throws -> [Entry] {
        try names().compactMap { name in
            guard let info = try info(name) else { return nil }
            let kind = info.st_mode & S_IFMT
            return Entry(name: name, isDirectory: kind == S_IFDIR, isSymlink: kind == S_IFLNK, isRegular: kind == S_IFREG, info: info)
        }
    }

    func names() throws -> [String] {
        let copy = dup(fd)
        guard copy >= 0 else { throw FolderFiles.failure(errno, "directory") }
        guard let stream = fdopendir(copy) else { close(copy); throw FolderFiles.failure(errno, "directory") }
        defer { closedir(stream) }
        rewinddir(stream)
        var out: [String] = []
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
            out.append(name)
        }
        return out
    }
}

/// A file as it was at one moment: replaced, written into or given other permissions since, it is another version.
struct FileVersion: Equatable {
    private let numbers: [Int]
    init(_ info: stat) {
        numbers = [Int(info.st_dev), Int(bitPattern: UInt(info.st_ino)), Int(info.st_size), info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec,
                   info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec]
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

/// One of the apps that share a folder at a time, for work of several writes, until this is released: the same lock as a
/// batch's, in a folder of its own (created when missing). `StorageError.busy` when another keeps it.
package final class FolderTurn {
    private let held: FolderFiles.Lock
    package init(in folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard let directory = try DirectoryHandle.open(folder.path) else { throw StorageError.unavailable("No folder to lock") }
        held = try FolderFiles.Lock(directory, exclusive: true)
    }
}

/// One batch: its paths with their bytes. It is written whole and twice in the batch's directory, each time after its
/// own digest, before anything moves into place, so either file completes the batch without the other.
struct BatchRecord: Codable, Equatable {
    struct Entry: Codable, Equatable {
        /// The record path, relative to the library folder.
        let path: String
        let bytes: Data
    }
    /// The batch it belongs to, which its directory is named after.
    let id: String
    let entries: [Entry]

    static let copies = ["record", "record.copy"]
    private static let digestLength = 64

    func encoded() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let body = try encoder.encode(self)
        return Data(FolderMedium.digest(body).utf8) + body
    }

    /// The record of batch `id` from the first copy that is whole and its own; nil when neither is. A copy that can't be
    /// read now is an error only when the other doesn't serve: it may be readable later.
    static func read(_ staging: DirectoryHandle, id: String) throws -> BatchRecord? {
        var failure: (any Error)?
        for copy in copies {
            do {
                guard let file = try staging.read(copy, maximumBytes: .max), file.count > digestLength else { continue }
                let body = Data(file.dropFirst(digestLength))
                guard Data(FolderMedium.digest(body).utf8) == file.prefix(digestLength),
                      let record = try? PropertyListDecoder().decode(BatchRecord.self, from: body), record.id == id,
                      record.entries.allSatisfy({ (try? RecordPaths.validate($0.path)) != nil }) else { continue }
                return record
            } catch { failure = error }
        }
        if let failure { throw failure }
        return nil
    }
}

/// How versions until December 2026 recorded a batch: the paths and digests in `<id>.record`, the bytes only in the staged
/// files. Read once, when an app that stopped inside a batch opens again as this version (`FolderMedium.adopt`).
struct EarlierBatchRecord: Codable {
    struct Entry: Codable {
        let path: String
        let staged: String
        let digest: String
        let size: Int
        let replace: Bool
    }
    var version = 1
    let entries: [Entry]

    static let suffix = ".record"

    /// The batch with its bytes, or nil when the record or a staged file isn't whole. A file that can't be read now throws.
    static func entries(_ file: Data, _ staging: DirectoryHandle) throws -> [BatchRecord.Entry]? {
        guard let record = try? JSONDecoder().decode(Self.self, from: file), record.version == 1 else { return nil }
        var entries: [BatchRecord.Entry] = []
        for entry in record.entries {
            guard (try? RecordPaths.validate(entry.path)) != nil, !entry.staged.contains("/"), !entry.staged.hasPrefix("."),
                  let bytes = try staging.read(entry.staged, maximumBytes: RecordPaths.maximumBytes),
                  bytes.count == entry.size, FolderMedium.digest(bytes) == entry.digest else { return nil }
            entries.append(.init(path: entry.path, bytes: bytes))
        }
        return entries
    }
}

/// A step of a batch, for the tests' crash and fault hooks.
package enum FolderBatchStep: Equatable, Sendable {
    /// Copy `n` of the batch record is written and synchronised; the last `n` is for the files to move into place.
    case staged(Int)
    /// The batch is recorded: it now completes on any later open.
    case recorded
    /// Entry `n` is in place.
    case applied(Int)
    /// The batch is complete, and its directory is garbage.
    case recordRemoved
    /// Removing a failed batch's directory (before the commit point).
    case rollback
}

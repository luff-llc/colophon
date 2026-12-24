import Foundation

/// One immutable file holding many settled records, so a library opens by reading a few files instead of one per
/// change. Records keep their own paths and bytes: a pack is only how this device stores them, never what it sends.
///
/// Layout (integers little-endian): `CPK1`, u32 header length (from the start of the file), u32 count, then per record u16 path length, path (UTF-8), u32 offset,
/// u32 length; then the record bytes. Offsets count from the start of the file. The file's name is the SHA-256 of its
/// bytes, so a pack never changes once written and a torn one is never mistaken for another.
enum PackFile {
    static let suffix = ".pack"
    static let magic = Data("CPK1".utf8)
    /// A pack is published through the journal like a record, so it stays under the record limit.
    static let targetBytes = 32 * 1024 * 1024
    static let maximumBytes = RecordPaths.maximumBytes

    struct Index: Sendable {
        var entries: [String: (offset: Int, length: Int)]
        var paths: [String]
        var size: Int
    }

    /// Whether a pack can hold the record at all: alone in one, it stays under the limit.
    static func canHold(_ path: String, size: Int) -> Bool { encode(records: [(path, Data())]).count + size <= maximumBytes }

    static func encode(records: [(key: String, value: Data)]) -> Data {
        let headerSize = magic.count + 8 + records.reduce(0) { $0 + 2 + $1.key.utf8.count + 8 }
        var header = Data(magic)
        append(&header, UInt32(headerSize))
        append(&header, UInt32(records.count))
        var offset = headerSize
        for (path, bytes) in records {
            let name = Data(path.utf8)
            append(&header, UInt16(name.count))
            header.append(name)
            append(&header, UInt32(offset))
            append(&header, UInt32(bytes.count))
            offset += bytes.count
        }
        var out = header
        out.reserveCapacity(offset)
        for (_, bytes) in records { out.append(bytes) }
        return out
    }

    /// The header length a pack's first 8 bytes declare; nil when they are not a pack's.
    static func headerLength(_ first: Data) -> Int? {
        let bytes = [UInt8](first)
        guard bytes.count >= 8, Data(bytes[0 ..< 4]) == magic else { return nil }
        let length = (4 ..< 8).reduce(0) { $0 | Int(bytes[$1]) << (8 * ($1 - 4)) }
        return length >= 12 ? length : nil
    }

    /// The index in a pack's header (`header` holds at least its declared length); nil when it is not well formed.
    /// `size` is the pack file's size: the records lie in it from the header on, one after the other, as `encode` writes
    /// them.
    static func index(_ header: Data, size: Int) -> Index? {
        let bytes = [UInt8](header)
        guard let declared = headerLength(header), declared <= bytes.count, declared <= size else { return nil }
        var at = 8
        func u(_ width: Int) -> Int? {
            guard at + width <= bytes.count else { return nil }
            var value = 0
            for i in 0 ..< width { value |= Int(bytes[at + i]) << (8 * i) }
            at += width
            return value
        }
        guard let count = u(4) else { return nil }
        var entries: [String: (offset: Int, length: Int)] = [:]
        var paths: [String] = []
        var next = declared
        paths.reserveCapacity(min(count, declared / 11)) // a record takes at least 11 bytes of the header
        for _ in 0 ..< count {
            guard let n = u(2), at + n <= bytes.count,
                  let path = String(bytes: bytes[at ..< at + n], encoding: .utf8) else { return nil }
            at += n
            guard let offset = u(4), let length = u(4), offset == next,
                  (try? RecordPaths.validate(path)) != nil, entries[path] == nil else { return nil }
            next += length
            entries[path] = (offset, length)
            paths.append(path)
        }
        guard at == declared, next <= size else { return nil }
        return Index(entries: entries, paths: paths, size: size)
    }

    private static func append<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
        withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
    }
}

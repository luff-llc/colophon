import Foundation

/// A plain snapshot of one kind of data, for an extension that can't run the engine (a widget, a watch complication, a
/// Control Center control): the app writes it, the extension only reads it. Generalises Taupe's Now Playing snapshot.
///
/// A projection is a cache: it is stamped with its format and the build that wrote it, and a reader of another format or
/// build gets nothing (and the next write replaces it), never a value in an old shape. It names the library and the
/// revision it reflects, so a reader can tell it belongs to the library open now. It holds what the extension shows and
/// nothing more: never keys, never another kind's data.
public struct LibraryProjection<Value: Codable & Sendable>: Sendable {
    public struct Snapshot: Codable, Sendable {
        public let format: Int
        public let build: String
        public let library: String
        public let revision: UInt64
        public let written: Date
        public let value: Value
    }

    /// The kind this projection shows (`listening.nowPlaying`); also its file name.
    public let kind: String
    /// Bumped by the app whenever `Value` changes shape.
    public let format: Int
    /// The shared folder (the App Group container's subfolder the app and its extensions both reach).
    public let folder: URL

    public init(kind: String, format: Int, folder: URL) {
        precondition(!kind.isEmpty && !kind.contains("/"), "a projection's kind is a plain name")
        self.kind = kind; self.format = format; self.folder = folder
    }

    /// The build running now (`CFBundleVersion`): the app and its extensions carry the same one.
    public static var build: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0" }

    var file: URL { folder.appendingPathComponent(kind + ".projection.json") }

    /// What the app last wrote, or nil when there is none in this format and build.
    public func read() -> Snapshot? {
        guard let data = try? Data(contentsOf: file),
              let snapshot = try? JSONDecoder().decode(Snapshot.self, from: data),
              snapshot.format == format, snapshot.build == Self.build else { return nil }
        return snapshot
    }

    /// Replaces the projection, atomically. Protected until the first unlock, so a widget reads it on a locked phone.
    public func write(_ value: Value, library: String, revision: UInt64, at date: Date = Date()) throws {
        let snapshot = Snapshot(format: format, build: Self.build, library: library, revision: revision, written: date, value: value)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(snapshot)
        #if os(iOS) || os(visionOS) || os(watchOS) || os(tvOS)
        try data.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: file, options: [.atomic])
        #endif
    }

    /// Removes it (the library was left, or the kind has nothing to show).
    public func remove() { try? FileManager.default.removeItem(at: file) }
}

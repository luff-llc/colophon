import ColophonKit
import ColophonKitStorage
import Foundation

/// What this device wrote before its library removed it, and that never got there (`ColophonSession.unsentChanges`). It
/// stays on the device, also once the person kept it out of the library, until they write it again.
public struct UnsentChanges: Sendable, Equatable {
    /// Oldest first.
    public var changes: [UnsentChange] = []
    /// How many more there are in each section that this device may not read now.
    public var unreadable: [String: Int] = [:]
    /// How many more there are in each section that a home has though the removal didn't keep them, or that may still be
    /// taken.
    public var unsettled: [String: Int] = [:]
    /// How many changes no home has, by the ID of this device's earlier key that wrote them, while the library still lets
    /// that key in, as after a restore from a backup. Whoever has the key may still send them, so they aren't listed.
    /// Removing that device here (`removeDevice`) sends those that lie in the library's folder. What was set aside, or all
    /// of them once another device removed it, is in `changes` then. Too high while a home wasn't asked in full.
    public var waiting: [String: Int] = [:]
    /// Those the person keeps out of the library (`ColophonSession.keepOut`), oldest first. They aren't in `changes`, and
    /// can be written again all the same. One in `changes` may need one of these.
    public var keptOut: [UnsentChange] = []
    /// The person doesn't want to be told of `unreadable` and `unsettled` again (`ColophonSession.stopTelling`), and neither
    /// grew since.
    public var restIsKnown = false

    public init(changes: [UnsentChange] = [], unreadable: [String: Int] = [:], unsettled: [String: Int] = [:], waiting: [String: Int] = [:],
                keptOut: [UnsentChange] = [], restIsKnown: Bool = false) {
        self.changes = changes; self.unreadable = unreadable; self.unsettled = unsettled; self.waiting = waiting
        self.keptOut = keptOut; self.restIsKnown = restIsKnown
    }
}

/// One change this device never sent.
public struct UnsentChange: Sendable, Equatable, Identifiable {
    public let id: String
    /// Its section.
    public let namespace: String
    public let kind: String
    /// What it says (JSON).
    public let payload: Data
    /// It was a suggestion, and will be one again.
    public let isSuggestion: Bool
    /// When it was first written (ISO 8601). Written again, it carries the date of that day.
    public let created: String
    /// The IDs of the changes here that have to go with it.
    public let needs: [String]
    /// What it would go over. Show this before the person says yes.
    public let newer: Newer?
    /// Why it can't be written again now.
    public internal(set) var refusal: Refusal?
    /// Something this device wrote since has no effect for others until this one is picked, or until enough was written
    /// there. Say so when asking.
    public let holdsBack: Bool

    public init(id: String, namespace: String, kind: String, payload: Data, isSuggestion: Bool = false, created: String,
                needs: [String] = [], newer: Newer? = nil, refusal: Refusal? = nil, holdsBack: Bool = false) {
        self.id = id; self.namespace = namespace; self.kind = kind; self.payload = payload; self.isSuggestion = isSuggestion
        self.created = created; self.needs = needs; self.newer = newer; self.refusal = refusal
        self.holdsBack = holdsBack
    }

    /// What someone wrote to the same record since.
    public struct Newer: Sendable, Equatable {
        /// Its operation ID.
        public let operation: String
        public let author: String
        /// The device's or app's own name for itself: clean and cut it before showing it.
        public let authorLabel: String
        public let created: String
        /// The fields that would change, with what they say now (a JSON object).
        public let replaces: Data
        /// Names all of it, for `ColophonSession.writeUnsent`: the yes goes over what was shown and nothing else.
        public let mark: String

        public init(operation: String, author: String, authorLabel: String, created: String, replaces: Data, mark: String) {
            self.operation = operation; self.author = author; self.authorLabel = authorLabel; self.created = created
            self.replaces = replaces; self.mark = mark
        }
    }
    public struct Refusal: Sendable, Equatable {
        public enum Reason: String, Sendable {
            /// This device may not write it.
            case notAllowed
            /// The record is another one now.
            case outdated
            /// It breaks a rule of its kind.
            case rule
            /// A change it builds on can't be written.
            case needs
            /// Something newer was written than the person was shown. Show them `newer` and ask again.
            case newer
            /// Its file isn't whole on this device.
            case fileMissing
            /// An answer to a suggestion or an import: that is made anew.
            case libraryAct
            /// The library takes no such record.
            case invalid
        }
        public let reason: Reason
        /// More, for whoever looks into it.
        public let detail: String

        public init(reason: Reason, detail: String) { self.reason = reason; self.detail = detail }
    }
}

private func object(_ value: Any?) throws -> [String: Any] {
    guard let value = value as? [String: Any] else { throw SessionError.notReady }
    return value
}
private func text(_ fields: [String: Any], _ name: String) throws -> String {
    guard let value = fields[name] as? String else { throw SessionError.notReady }
    return value
}

extension UnsentChange.Refusal {
    fileprivate init(fields: [String: Any]) throws {
        let code = try text(fields, "code")
        self.init(reason: Reason(rawValue: code) ?? .invalid, detail: try text(fields, "detail"))
    }

    /// Why each picked change was left, by its ID.
    static func each(json: String) throws -> [String: UnsentChange.Refusal] {
        try object(JSONSerialization.jsonObject(with: Data(json.utf8))).mapValues { try UnsentChange.Refusal(fields: try object($0)) }
    }
}

extension UnsentChanges {
    init(json: String) throws {
        func encoded(_ value: Any?) throws -> Data {
            try JSONSerialization.data(withJSONObject: value ?? NSNull(), options: [.sortedKeys, .fragmentsAllowed])
        }
        let all = try object(JSONSerialization.jsonObject(with: Data(json.utf8)))
        self.init(unreadable: all["unreadable"] as? [String: Int] ?? [:], unsettled: all["unsettled"] as? [String: Int] ?? [:],
                  waiting: all["waiting"] as? [String: Int] ?? [:])
        changes = try (all["changes"] as? [Any] ?? []).map { item in
            let fields = try object(item)
            let newer = try (fields["newer"] as? [String: Any]).map {
                UnsentChange.Newer(operation: try text($0, "operation"), author: try text($0, "author"), authorLabel: try text($0, "authorLabel"),
                                   created: try text($0, "created"), replaces: try encoded($0["replaces"]), mark: try text($0, "mark"))
            }
            let refusal = try (fields["refused"] as? [String: Any]).map { try UnsentChange.Refusal(fields: $0) }
            return UnsentChange(id: try text(fields, "id"), namespace: try text(fields, "namespace"), kind: try text(fields, "kind"),
                                payload: try encoded(fields["payload"]), isSuggestion: fields["suggestion"] as? Bool ?? false,
                                created: try text(fields, "created"), needs: fields["needs"] as? [String] ?? [], newer: newer, refusal: refusal,
                                holdsBack: fields["holdsBack"] as? Bool ?? false)
        }
    }
}

extension UnsentChanges {
    /// What is left, each with why it was refused just now where nothing else is said of it.
    func refused(_ now: [String: UnsentChange.Refusal]) -> Self {
        func saying(_ list: [UnsentChange]) -> [UnsentChange] {
            list.map { change in
                var change = change
                change.refusal = change.refusal ?? now[change.id]
                return change
            }
        }
        var left = self
        left.changes = saying(changes)
        left.keptOut = saying(keptOut)
        return left
    }
}

/// What the person said no to: the IDs of the changes they keep out, and how many they don't want to be told of. It is this
/// app's own. A note that can't be read counts for nothing, so everything is shown again.
struct KeptOut {
    private struct Note: Codable {
        var changes: Set<String> = []
        /// The library the counts are of: they say nothing of another.
        var library: String?
        var unreadable: [String: Int] = [:]
        var unsettled: [String: Int] = [:]
    }
    private let file: URL
    private let library: String
    init(in privateContainer: URL, library: String) { self.library = library; file = privateContainer.appendingPathComponent("library-kept-out.json") }

    private func read() throws -> Note {
        guard FileManager.default.fileExists(atPath: file.path) else { return Note() }
        let held: Data
        do { held = try AtomicFile.read(file, maximumBytes: 8 << 20) } catch StorageError.limitExceeded { return Note() }
        return (try? JSONDecoder().decode(Note.self, from: held)) ?? Note()
    }
    private func change(_ body: (inout Note) -> Void) throws {
        var note = try read()
        body(&note)
        try AtomicFile.write(try JSONEncoder().encode(note), to: file)
    }

    func keepOut(_ changes: [UnsentChange]) throws { try change { $0.changes.formUnion(changes.map(\.id)) } }
    func bringBack(_ changes: [UnsentChange]) throws { try change { $0.changes.subtract(changes.map(\.id)) } }
    func stopTelling(_ shown: UnsentChanges) throws {
        try change { $0.library = library; $0.unreadable = shown.unreadable; $0.unsettled = shown.unsettled }
    }

    /// `all`, with what the person said of it. Where there are fewer now than they knew of, the note goes down with them: more
    /// after that are others, and are told.
    func sort(_ all: UnsentChanges) -> UnsentChanges {
        var note = (try? read()) ?? Note()
        if note.library != library { note.unreadable = [:]; note.unsettled = [:] }
        func known(_ now: [String: Int], _ then: [String: Int]) -> Bool { now.allSatisfy { $0.value <= then[$0.key] ?? 0 } }
        func lowered(_ then: [String: Int], to now: [String: Int]) -> [String: Int] {
            then.reduce(into: [:]) { left, was in
                if let still = now[was.key], still > 0 { left[was.key] = min(was.value, still) }
            }
        }
        var out = all
        out.changes = all.changes.filter { !note.changes.contains($0.id) }
        out.keptOut = all.changes.filter { note.changes.contains($0.id) }
        out.restIsKnown = !(all.unreadable.isEmpty && all.unsettled.isEmpty)
            && known(all.unreadable, note.unreadable) && known(all.unsettled, note.unsettled)
        let unreadable = lowered(note.unreadable, to: all.unreadable), unsettled = lowered(note.unsettled, to: all.unsettled)
        if unreadable != note.unreadable || unsettled != note.unsettled {
            try? change { $0.unreadable = unreadable; $0.unsettled = unsettled }
        }
        return out
    }
}

extension UnsentChange {
    /// The paths of the file chunks that go with it, when it publishes a file.
    var chunks: [String] {
        guard kind == "colophon.blobPublish", let fields = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
              let manifest = fields["manifest"] as? [String: Any], let chunks = manifest["chunks"] as? [[String: Any]] else { return [] }
        return chunks.compactMap { $0["path"] as? String }
    }
}

/// What earlier keys of this device left in the folders `LibraryRecords.setAside` moved, and what of it was written
/// again. All apps of the group share both, as they share the records. A folder there that can't be read, or a record in it,
/// is passed over: it may have been set aside because it was damaged, and the others are still to be found.
struct ApartRecords: Sendable {
    private let kept: [(folder: FolderMedium, chunks: Set<String>)]
    private let written: URL?
    let records: [Store]

    /// `held`: the paths in the library's records now.
    init(beside medium: any RecordMedium, earlier: [String], held: Set<String>) throws {
        guard !earlier.isEmpty, let folder = (medium as? FolderMedium)?.folder else {
            kept = []; records = []; written = nil
            return
        }
        let name = folder.lastPathComponent, parent = folder.deletingLastPathComponent()
        written = parent.appendingPathComponent(name + " written again")
        var folders: [(folder: FolderMedium, chunks: Set<String>)] = [], found: [String: Data] = [:]
        for aside in try FileManager.default.contentsOfDirectory(atPath: parent.path).sorted() where aside.hasPrefix(name + " set aside ") {
            let there = FolderMedium(folder: parent.appendingPathComponent(aside))
            guard let paths = try? there.listing().map(\.path) else { continue }
            for path in paths where !held.contains(path) && found[path] == nil && earlier.contains(where: { path.hasPrefix("ops/\($0)/") }) {
                found[path] = try? there.read(path)
            }
            folders.append((folder: there, chunks: Set(paths.filter { $0.hasPrefix("blobs/") })))
        }
        kept = folders
        records = found.sorted { $0.key < $1.key }.map { Store(path: $0.key, bytes: $0.value) }
    }

    /// `earlier`: the keys this device had before the one it has now, from its own Keychain note.
    func unsent(_ earlier: [String]) throws -> Unsent {
        Unsent(earlier: earlier, apart: records, apartFiles: kept.flatMap { $0.chunks }.sorted(), again: try writtenAgain())
    }

    /// The chunk at `path`, when a folder here has it.
    func chunk(_ path: String) throws -> Data? { try kept.first { $0.chunks.contains(path) }?.folder.read(path) }

    /// The apps here write again one after the other: each reads first what the one before it noted and stored. Nil where
    /// no other app sees the records.
    func turn() throws -> FolderTurn? { try written.map { try FolderTurn(in: $0) } }

    // One small file for each change, named by its old ID (`turn` puts its lock file beside them).
    private func writtenAgain() throws -> [WrittenAgain] {
        guard let written, FileManager.default.fileExists(atPath: written.path) else { return [] }
        return try FileManager.default.contentsOfDirectory(atPath: written.path).sorted().compactMap { old in
            guard Self.isID(old) else { return nil }
            let new = String(decoding: try Data(contentsOf: written.appendingPathComponent(old)), as: UTF8.self)
            return Self.isID(new) ? WrittenAgain(old: old, new: new) : nil
        }
    }

    /// Noted before the write is stored: a run that is cut short goes on where it was.
    func note(_ again: WrittenAgain) throws {
        guard let written, Self.isID(again.old) else { throw SessionError.notReady }
        try FileManager.default.createDirectory(at: written, withIntermediateDirectories: true)
        try Data(again.new.utf8).write(to: written.appendingPathComponent(again.old), options: .atomic)
    }
    private static func isID(_ text: String) -> Bool { !text.isEmpty && text.count <= 64 && text.allSatisfy { $0.isHexDigit } }
}

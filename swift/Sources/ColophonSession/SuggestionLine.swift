import Foundation

/// What a suggested change does, in one plain line naming the thing it changes. The words come only from the payload and
/// from what the library holds now; `DeviceLibraryFlow` reads the second part.
struct SuggestionLine {
    typealias Fields = [String: DomainJSON]

    /// What the library holds about the thing a suggestion changes.
    enum Target: Equatable, Sendable {
        /// The thing as the library has it: its `title`, and for a saved article its `tags`.
        case found(Fields)
        case deleted
        /// Not in this copy of the library, or it could not be read.
        case missing
    }

    let kind: String
    let fields: Fields
    var target = Target.missing
    /// The items in Up Next now, or nil when they could not be read.
    var queue: [String]?
    /// The change that made Up Next what it is now; `.null` when nothing did.
    var queueHead: DomainJSON?

    // MARK: Saved articles

    /// Every field that would change is named. One this version doesn't know is said to be there.
    func saved() -> String? {
        let it = subject(["an", "article"])
        var known: Set<String> = ["id", "expect"]
        var parts: [(String) -> String] = []
        switch kind {
        case "capture":
            known.formUnion(["title", "url", "consumption", "retention"])
            let host = text("url").flatMap { URL(string: $0)?.host() }.map { " from \(Self.clean($0))" } ?? ""
            let name = text("title").map { Self.quoted($0) + host } ?? text("url").map { Self.clean($0) } ?? "an article"
            var line = "Save \(name)"
            // `saved` and unread are what saving means.
            if let retention = text("retention"), retention != "saved" { line += " and \(Self.keep(retention, "it"))" }
            if let state = text("consumption"), state != "notStarted" { line += " and mark it as \(Self.reading(state))" }
            return finish(line, known: known)
        case "setState":
            known.formUnion(["consumption", "retention", "state"])
            if let retention = text("retention") { parts.append { Self.keep(retention, $0) } }
            // `state` is the shorter spelling, and it wins in the library too.
            if let state = text("state") ?? text("consumption") { parts.append { "mark \($0) as \(Self.reading(state))" } }
        case "editMetadata":
            known.formUnion(["title", "creator", "summary", "collection", "tags"])
            if let title = string("title") { parts.append { "rename \($0) to \(Self.quoted(title))" } }
            if let author = string("creator") {
                parts.append { author.isEmpty ? "remove the author of \($0)" : "change the author of \($0) to \(Self.quoted(author))" }
            }
            if let summary = string("summary") {
                parts.append { summary.isEmpty ? "remove the summary of \($0)" : "change the summary of \($0) to \(Self.quoted(summary, 140))" }
            }
            if let collection = string("collection") {
                parts.append { collection.isEmpty ? "take \($0) out of its collection" : "put \($0) in the collection \(Self.quoted(collection))" }
            }
            if let tags = strings("tags") { parts += tagParts(tags) }
        case "setQueue":
            return strings("items").map { finish(upNext($0, it: it, "articles"), known: ["items", "expect"]) }
        case "followFeed":
            let name = text("title") ?? text("url")
            let folders = Self.folders(fields["folders"])
            return finish("Follow \(name.map { Self.quoted($0) } ?? "a feed")" + (folders.isEmpty ? "" : " in \(folders)"),
                          known: known.union(["title", "url", "folders"]))
        case "unfollowFeed": return finish("Stop following \(subject(["a", "feed"]))", known: known)
        case "organizeFeed":
            let folders = Self.folders(fields["folders"])
            let feed = subject(["a", "feed"])
            return finish(folders.isEmpty ? "Take \(feed) out of its folders" : "Move \(feed) to \(folders)", known: known.union(["folders"]))
        case "refreshFeed":
            guard case .array(let entries)? = fields["entries"] else { return nil }
            return finish("Add \(Self.count(entries.count, "article", "articles")) to \(subject(["a", "feed"]))",
                          known: known.union(["entries", "response", "title", "omitted"]))
        default: return nil
        }
        guard !parts.isEmpty else { return finish("Change \(it)", known: known) }
        let words = parts.enumerated().map { $1($0 == 0 ? it : "it") }
        return finish(Self.sentence(words.formatted(.list(type: .and).locale(Self.english))), known: known)
    }

    /// `tags` replaces the whole list, so what goes away is said as well as what comes.
    private func tagParts(_ tags: [String]) -> [(String) -> String] {
        guard case .found(let item) = target else {
            return [{ tags.isEmpty ? "remove every tag from \($0)" : "set the tags of \($0) to \(Self.list(tags))" }]
        }
        var now: [String] = []
        if case .array(let values)? = item["tags"] { now = values.compactMap(Self.string) }
        let added = tags.filter { !now.contains($0) }, removed = now.filter { !tags.contains($0) }
        var parts: [(String) -> String] = []
        if !added.isEmpty { parts.append { "tag \($0) with \(Self.list(added))" } }
        if !removed.isEmpty {
            parts.append { "remove \(removed.count == 1 ? "the tag" : "the tags") \(Self.list(removed)) from \($0)" }
        }
        if parts.isEmpty { parts.append { "keep the tags of \($0) as they are" } }
        return parts
    }

    /// A queue write replaces the whole list. `it` names the item when exactly one is added.
    private func upNext(_ items: [String], it: String, _ plural: String) -> String {
        guard queue != nil, let expected = fields["expect"], let queueHead, expected != queueHead else {
            return upNextNow(items, it: it, plural)
        }
        // It was made for another list, and the library takes it only for that one.
        return "\(upNextNow(items, it: it, plural))\nUp Next has changed since this was suggested."
    }

    private func upNextNow(_ items: [String], it: String, _ plural: String) -> String {
        let single = String(plural.dropLast())
        if items.isEmpty { return "Clear Up Next" }
        guard let queue else { return "Set Up Next to \(Self.count(items.count, single, plural))" }
        let added = items.filter { !queue.contains($0) }.count, removed = queue.filter { !items.contains($0) }.count
        let out = "take \(Self.count(removed, single, plural)) out"
        if added == 0 { return removed == 0 ? "Change the order of Up Next" : Self.sentence("\(out) of Up Next") }
        return "Put \(added == 1 ? it : Self.count(added, single, plural)) in Up Next" + (removed == 0 ? "" : " and \(out)")
    }

    // MARK: Podcasts, notes and connections

    /// One suggested kind: its words, where `{it}` is the thing it changes and `{text}` its own words, and how to find both.
    struct Entry: Sendable {
        let words: String
        /// The payload field that names the thing, and the query that reads it.
        var id = "id", query: String?
        /// What to call it when the library doesn't have it.
        var noun = ["a", "change"]
        /// The payload field with the suggestion's own words. The entry is not used without them.
        var text: String?
    }

    private static func show(_ words: String, id: String = "id", text: String? = nil) -> Entry {
        Entry(words: words, id: id, query: "show", noun: ["a", "podcast"], text: text)
    }
    private static func episode(_ words: String, id: String = "episode", text: String? = nil) -> Entry {
        Entry(words: words, id: id, query: "getEpisode", noun: ["an", "episode"], text: text)
    }
    private static func notebook(_ words: String, id: String = "notebook", text: String? = nil) -> Entry {
        Entry(words: words, id: id, query: "notebook", noun: ["a", "notebook"], text: text)
    }

    /// The other built-in kinds an agent may suggest. A kind that isn't here shows the first text it carries.
    static let table: [String: [String: Entry]] = [
        "listening.podcasts": [
            "unfollow": show("Stop following {it}"),
            "editShow": show("Change the settings of {it}"),
            "setState": episode("Mark {it} as {state}", id: "id"),
            "position": episode("Change your place in {it}", id: "id"),
            "recoverPosition": episode("Change your place in {it}", id: "id"),
            "episode": episode("Change the details of {it}", id: "id"),
            "addNote": episode("Add a note to {it}: {text}", text: "text"),
            "editNote": Entry(words: "Change a note to {text}", text: "text"),
            "resolveNote": Entry(words: "Settle a note’s versions as {text}", text: "text"),
            "deleteNote": Entry(words: "Delete a note"),
            "setSegments": episode("Change what is skipped in {it}"),
            "saveTranscript": episode("Add a transcript to {it}"),
            "supplyTranscript": Entry(words: "Add a transcript"),
            "requestTranscript": episode("Ask for a transcript of {it}"),
            "setChapters": episode("Change the chapters of {it}"),
            "savePlaylist": Entry(words: "Save the playlist {text}", text: "name"),
            "saveAnswer": Entry(words: "Keep an answer to {text}", text: "question"),
        ],
        "notes": [
            "createNotebook": Entry(words: "Make the notebook {text}", text: "title"),
            "renameNotebook": notebook("Rename {it} to {text}", id: "id", text: "title"),
            "putCell": notebook("Write in {it}: {text}", text: "source"),
            "resolveCell": notebook("Settle a passage’s versions in {it} as {text}", text: "source"),
            "moveCell": notebook("Move a passage in {it}"),
            "deleteCell": notebook("Delete a passage from {it}"),
            "recordOutput": notebook("Add a result to {it}"),
            "putEntry": notebook("Change the details of an entry in {it}"),
            "resolveEntry": notebook("Settle an entry’s versions in {it}"),
            "addAttachment": notebook("Add {text} to {it}", text: "name"),
            "proposeEntry": notebook("Organize an entry in {it}: {text}", text: "markdown"),
            "addNote": notebook("Add a note to {it}: {text}", text: "text"),
            "editNote": notebook("Change a note in {it} to {text}", text: "text"),
        ],
        "connections": [:],
    ]

    func other(_ namespace: String) -> String? {
        switch (namespace, kind) {
        case ("connections", "connection"):
            return "Connect two items" + (text("reason").map { ": \(Self.quoted($0, 140))" } ?? "")
        case ("listening.podcasts", "follow"):
            return "Follow \((text("title") ?? text("url")).map { Self.quoted($0) } ?? "a podcast")"
        case ("listening.podcasts", "queue"):
            return strings("episodes").map { upNext($0, it: subject(["an", "episode"]), "episodes") }
        case ("listening.podcasts", "completePlayback"):
            guard case .array(let events)? = fields["events"] else { return nil }
            return "Mark \(Self.count(events.count, "episode", "episodes")) as played"
        case ("notes", "archiveNotebook"):
            guard case .bool(let archived)? = fields["archived"] else { return nil }
            return "\(archived ? "Archive" : "Unarchive") \(subject(["a", "notebook"]))"
        default: break
        }
        guard let entry = Self.table[namespace]?[kind] else { return nil }
        var values = ["it": subject(entry.noun)]
        if let field = entry.text {
            guard let words = text(field) else { return nil }
            values["text"] = Self.quoted(words, 140)
        }
        if entry.words.contains("{state}") {
            guard let state = text("consumption") else { return nil }
            values["state"] = ["notStarted": "not played", "inProgress": "started", "doneEnough": "played enough",
                               "completed": "played", "abandoned": "given up"][state] ?? Self.quoted(state)
        }
        return Self.fill(entry.words, values)
    }

    /// The payload field and query that find the thing this suggestion changes.
    static func reference(_ namespace: String, _ kind: String) -> (field: String, query: String)? {
        switch (namespace, kind) {
        case ("reading.saved", "setState"), ("reading.saved", "editMetadata"): return ("id", "item")
        case ("notes", "archiveNotebook"): return ("id", "notebook")
        default:
            guard let entry = table[namespace]?[kind], let query = entry.query else { return nil }
            return (entry.id, query)
        }
    }

    // MARK: Words

    private static let english = Locale(identifier: "en")

    private func subject(_ noun: [String]) -> String {
        switch target {
        case .found(let thing): Self.string(thing["title"]).flatMap { Self.clean($0).isEmpty ? nil : Self.quoted($0) } ?? noun.joined(separator: " ")
        case .deleted: "a deleted \(noun[1])"
        case .missing: noun.joined(separator: " ")
        }
    }

    /// `retention` as a person knows it: released is the archive.
    private static func keep(_ retention: String, _ it: String) -> String {
        switch retention {
        case "released": "archive \(it)"
        case "saved": "keep \(it) in your list"
        case "chosen": "choose \(it) to read"
        case "resurface": "bring \(it) back later"
        default: "keep \(it) as \(quoted(retention))"
        }
    }

    private static func reading(_ state: String) -> String {
        switch state {
        case "notStarted", "unread": "unread"
        case "inProgress", "reading": "being read"
        case "completed", "read", "done": "read"
        case "doneEnough": "read enough"
        case "abandoned": "given up"
        default: quoted(state)
        }
    }

    private static func folders(_ value: DomainJSON?) -> String {
        guard case .array(let paths)? = value else { return "" }
        return list(paths.map { path in
            guard case .array(let names) = path else { return "" }
            return names.compactMap(string).joined(separator: "/")
        }.filter { !$0.isEmpty })
    }

    private func finish(_ line: String, known: Set<String>) -> String {
        fields.keys.allSatisfy(known.contains) ? line : line + "\nIt also changes details that can’t be shown here."
    }

    private static func count(_ n: Int, _ one: String, _ many: String) -> String { n == 1 ? "1 \(one)" : "\(n) \(many)" }

    private static func sentence(_ words: String) -> String { words.prefix(1).uppercased() + words.dropFirst() }

    private static func list(_ values: [String]) -> String { values.map { clean($0) }.joined(separator: ", ") }

    /// Fills each slot once, so a title that holds a slot's name stays as it is.
    private static func fill(_ words: String, _ values: [String: String]) -> String {
        words.split(separator: "{", omittingEmptySubsequences: false).enumerated().map { at, piece in
            guard at > 0, let end = piece.firstIndex(of: "}") else { return String(piece) }
            return (values[String(piece[..<end])] ?? "") + piece[piece.index(after: end)...]
        }.joined()
    }

    static func quoted(_ text: String, _ limit: Int = 80) -> String { "“\(clean(text, limit))”" }

    /// Someone else's words on one line. They can't close the quotes around them, start a line or turn its direction.
    static func clean(_ text: String, _ limit: Int = 80) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar {
            case "“", "”": scalars.append("'")
            case "\u{202A}"..."\u{202E}", "\u{2066}"..."\u{2069}", "\u{200E}", "\u{200F}", "\u{061C}": continue
            default: scalars.append(scalar.properties.generalCategory == .control ? " " : scalar)
            }
        }
        let line = String(scalars).split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return line.count > limit ? line.prefix(limit - 1) + "…" : line
    }

    // MARK: Values

    static func string(_ value: DomainJSON?) -> String? { if case .string(let text)? = value { text } else { nil } }
    private func string(_ key: String) -> String? { Self.string(fields[key]) }
    /// A string with something in it.
    private func text(_ key: String) -> String? { string(key).flatMap { Self.clean($0).isEmpty ? nil : $0 } }
    private func strings(_ key: String) -> [String]? {
        guard case .array(let values)? = fields[key] else { return nil }
        return values.compactMap(Self.string)
    }
}

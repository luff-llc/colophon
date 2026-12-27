import Foundation

/// The record that suggested a book: an episode in `listening.podcasts`, an item in
/// `reading.saved`, or any other record a `ref` can name. `reading.books` keeps it on the book
/// as `suggestedBy` {ref {namespace, kind, id}, label, url?}. An `unplanned` book added with it
/// is a candidate (`isSuggestion`): the person keeps it (`SetPlan` `wantToRead`) or dismisses it (`DeleteBook`).
///
/// It is the word of whoever wrote it, an agent included, and nothing checks that the record says any such thing: show
/// it with its author (`suggestedByAuthor`).
///
/// Written by hand next to the generated files: the field travels in `additionalFields` of
/// `AddBook`, `EditBook`, `BookRow` and `BookValue`, as `cover` does.
public struct BookSuggestedBy: Equatable, Hashable, Sendable {
    /// The suggesting record's namespace, e.g. `listening.podcasts`.
    public var namespace: String
    /// The record's kind in that namespace, e.g. `episode` or `item`.
    public var kind: String
    /// The record's ID.
    public var record: String
    /// A short label a person can read: the show and episode title, or the article title.
    public var label: String
    /// The record's http(s) address, when it has one.
    public var url: String?

    public init(namespace: String, kind: String, record: String, label: String, url: String? = nil) {
        self.namespace = namespace
        self.kind = kind
        self.record = record
        self.label = label
        self.url = url
    }

    /// A podcast episode (`listening.podcasts`, kind `episode`).
    public static func episode(_ id: String, label: String, url: String? = nil) -> Self {
        Self(namespace: "listening.podcasts", kind: "episode", record: id, label: label, url: url)
    }

    /// A saved article (`reading.saved`, kind `item`).
    public static func savedItem(_ id: String, label: String, url: String? = nil) -> Self {
        Self(namespace: "reading.saved", kind: "item", record: id, label: label, url: url)
    }

    /// Read the field tolerantly: nil unless it has the shape `reading.books` accepts.
    public init?(_ value: DomainJSON?) {
        guard case .object(let fields)? = value,
              case .object(let ref)? = fields["ref"],
              case .string(let namespace)? = ref["namespace"],
              case .string(let kind)? = ref["kind"],
              case .string(let record)? = ref["id"],
              case .string(let label)? = fields["label"],
              !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return nil }
        var url: String?
        if case .string(let address)? = fields["url"] { url = address }
        self.init(namespace: namespace, kind: kind, record: record, label: label, url: url)
    }

    /// The value as `reading.books` stores it.
    public var json: DomainJSON {
        var fields: [String: DomainJSON] = [
            "ref": .object(["namespace": .string(namespace), "kind": .string(kind), "id": .string(record)]),
            "label": .string(label),
        ]
        if let url { fields["url"] = .string(url) }
        return .object(fields)
    }
}

/// Who said what suggested a book, as the row and the book say it beside `suggestedBy`.
private struct SuggestionNote {
    var author: String?
    var candidate = false
    init(_ value: DomainJSON?) {
        guard case .object(let fields)? = value else { return }
        if case .string(let label)? = fields["authorLabel"] { author = label }
        if case .bool(let undecided)? = fields["candidate"] { candidate = undecided }
    }
}

extension BookRow {
    /// The record that suggested this book, if any, as `suggestedByAuthor` says.
    public var suggestedBy: BookSuggestedBy? { BookSuggestedBy(additionalFields["suggestedBy"]) }
    /// The device, app or agent that said so, by the name it goes by in the library.
    public var suggestedByAuthor: String? { SuggestionNote(additionalFields["suggestion"]).author }
    /// Suggested and not yet kept or dismissed. Never a book the person added, whoever names a source for it later.
    public var isSuggestion: Bool { suggestedBy != nil && SuggestionNote(additionalFields["suggestion"]).candidate }
}

extension BookValue {
    /// The record that suggested this book, if any, as `suggestedByAuthor` says.
    public var suggestedBy: BookSuggestedBy? { BookSuggestedBy(additionalFields["suggestedBy"]) }
    /// The device, app or agent that said so, by the name it goes by in the library.
    public var suggestedByAuthor: String? { SuggestionNote(additionalFields["suggestion"]).author }
}

extension AddBook {
    /// Add a book as a candidate suggested by `source`. Its plan starts `unplanned`.
    public static func suggested(id: String, title: String, creator: String, isbn: String? = nil,
                                 by source: BookSuggestedBy) -> AddBook {
        AddBook(creator: creator, id: id, isbn: isbn.map { .value($0) }, title: title,
                additionalFields: ["suggestedBy": source.json])
    }
}

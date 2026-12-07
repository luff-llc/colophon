import ColophonKit
import Foundation

/// A book export (Goodreads, Booklist, a saved Amazon list or cart page, HTML or `.webarchive`) read
/// into what an import screen shows, and the books the person keeps written into `reading.books`.
/// The reading and the rules are Colophon's core (`colophon_core::domains::books::exports`), the
/// same copy `colophon import books` runs: a book the library already has (its own ID, or another
/// source's copy) is never added again or overwritten, and a removed book stays removed.
public enum BooksImport {
    /// One book in an export, as the import screen lists it.
    public struct Candidate: Decodable, Equatable, Sendable, Identifiable {
        public let id: String
        public let row: Int?
        public let title: String
        public let creator: String
        public let isbn: String?
        /// `wantToRead`, `reading`, `finished`, … or `unplanned`.
        public let status: String
        public let started: String?
        public let finished: String?
        /// Notes and highlights that come with it.
        public let notes: Int
        /// The library already has this book; importing it adds nothing.
        public let alreadyInLibrary: Bool
    }

    /// What an export holds, before anything is written.
    public struct Preview: Sendable {
        /// `booklist`, `goodreads`, `amazon`, …
        public let format: String
        public let candidates: [Candidate]
        /// Rows that could not be read, as the core describes them, one line each.
        public let issues: [String]
        /// The core's whole answer, for a screen that shows more.
        public let json: Data
    }

    /// What an apply wrote.
    public struct Result: Equatable, Sendable {
        /// Writes sent: books added, plans and holdings set, notes added.
        public let written: Int
        /// Books added to the library.
        public let added: Int
    }

    /// Reads `data` and marks each book the library already has. Nothing is written.
    @MainActor public static func preview(_ data: Data, in session: ColophonSession) async throws -> Preview {
        let rows = try await libraryRows(session)
        let answer = try booksImportPreview(data: data, libraryRowsJson: rows)
        let bytes = Data(answer.utf8)
        struct Shape: Decodable { let format: String; let candidates: [Candidate] }
        let shape = try JSONDecoder().decode(Shape.self, from: bytes)
        let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any]
        let issues = (object?["issues"] as? [Any] ?? []).map { issue -> String in
            if let text = issue as? String { return text }
            if let dict = issue as? [String: Any] {
                return (dict["detail"] as? String) ?? (dict["reason"] as? String) ?? String(describing: dict)
            }
            return String(describing: issue)
        }
        return Preview(format: shape.format, candidates: shape.candidates, issues: issues, json: bytes)
    }

    /// Writes the books the person kept (`chosen`: candidate IDs, or nil for all), in batches. The library is read
    /// again first, so running it twice adds nothing twice.
    @MainActor public static func apply(_ data: Data, chosen: [String]?, in session: ColophonSession) async throws -> Result {
        let rows = try await libraryRows(session)
        let chosenJSON = try String(decoding: JSONEncoder().encode(chosen), as: UTF8.self)
        let answer = try booksImportWrites(data: data, libraryRowsJson: rows, chosenIdsJson: chosenJSON)
        guard let writes = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [[String: Any]] else {
            throw SessionError.invalidCommand
        }
        let prefix = "reading.books__"
        let commands: [DomainCommand] = try writes.map { write in
            guard let tool = write["tool"] as? String, tool.hasPrefix(prefix), let input = write["input"] as? [String: Any] else {
                throw SessionError.invalidCommand
            }
            return try DomainCommand(namespace: "reading.books", kind: String(tool.dropFirst(prefix.count)),
                                     payloadJSON: JSONSerialization.data(withJSONObject: input))
        }
        let batch = min(256, ColophonSession.maximumBatchCount)
        var written = 0
        var start = 0
        while start < commands.count {
            let end = min(start + batch, commands.count)
            let (_, observed) = try await session.queryObserving(namespace: "reading.books", name: "books",
                                                                 arguments: Data(#"{"limit":1}"#.utf8))
            written += try await session.perform(Array(commands[start..<end]), observed: observed).count
            start = end
        }
        return Result(written: written, added: commands.filter { $0.kind == "addBook" }.count)
    }

    /// Every `reading.books__books` row, all pages, as the JSON array the core reads.
    @MainActor static func libraryRows(_ session: ColophonSession) async throws -> String {
        var rows: [Any] = []
        var cursor: String?
        repeat {
            var arguments: [String: Any] = ["limit": 100]
            if let cursor { arguments["cursor"] = cursor }
            let bytes = try await session.query(namespace: "reading.books", name: "books",
                                                arguments: JSONSerialization.data(withJSONObject: arguments))
            let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any]
            let page = (object?["value"] as? [String: Any]) ?? object
            rows += page?["rows"] as? [Any] ?? []
            cursor = page?["next"] as? String
        } while cursor != nil
        return String(decoding: try JSONSerialization.data(withJSONObject: rows), as: UTF8.self)
    }
}

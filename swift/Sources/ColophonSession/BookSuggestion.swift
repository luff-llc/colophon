import Foundation

// The books kit depends on this module. Read the two bounded detail queries through
// the session, using the same outcome decoder as the kit. Never infer absence from a failed read.
extension LibrarySuggestion {
    private typealias Fields = [String: DomainJSON]

    @MainActor mutating func reviewBook(_ suggestion: Suggestion, in session: ColophonSession) async {
        let action: String = switch suggestion.kind {
        case "addBook": "Add book"
        case "editBook": "Edit book"
        case "addNote": "Add note"
        case "editNote": "Edit note"
        case "setPlan": "Change reading plan"
        case "setHolding": "Change book ownership"
        case "position": "Change reading position"
        case "resolveNote": "Choose a note version"
        case "resolvePlan": "Choose a reading plan"
        default: "Change a book"
        }
        line = "\(action)\nThe full change isn’t available here."
        guard let fields = try? JSONDecoder().decode(Fields.self, from: suggestion.payload),
              case .string(let id) = fields["id"], !id.isEmpty else { return }

        func read(_ name: String, _ id: String) async throws -> Fields {
            let data = try await session.query(namespace: "reading.books", name: name,
                                               arguments: JSONEncoder().encode(["id": id]))
            return try JSONDecoder().decode(DomainQueryResult<Fields>.self, from: data).get()
        }
        func isNew(_ name: String) async -> Bool {
            do { _ = try await read(name, id); return false }
            catch DomainQueryFailure.notFound { return true }
            catch { return false }
        }

        // Keep instructions distinct from literal values, and one field per line.
        func quoted(_ value: String) -> String {
            if value.isEmpty { return "Empty" }
            var text = "\""
            for scalar in value.unicodeScalars {
                switch scalar {
                case "\"": text += "\\\""
                case "\\": text += "\\\\"
                case "\n": text += "\\n"
                case "\r": text += "\\r"
                case "\t": text += "\\t"
                default:
                    switch scalar.properties.generalCategory {
                    case .control, .lineSeparator, .paragraphSeparator:
                        text += "\\u{\(String(scalar.value, radix: 16))}"
                    default:
                        text.unicodeScalars.append(scalar)
                    }
                }
            }
            return text + "\""
        }

        var review = [action]
        var shown: Set<String> = ["id"]
        func show(_ key: String, as label: String) {
            guard let value = fields[key] else { return }
            let text: String
            switch value {
            case .null: text = "Remove"
            case .string(let string): text = quoted(string)
            case .number(let number) where number.rounded() == number: text = String(format: "%.0f", number)
            default: return
            }
            review.append("\(label) — \(text)")
            shown.insert(key)
        }
        if kind == "addBook" {
            guard await isNew("book"), case .string = fields["title"], case .string = fields["creator"] else { return }
        } else {
            let bookID: String
            var note: Fields?
            switch kind {
            case "editNote", "resolveNote":
                guard let detail = try? await read("note", id), case .string(let parent) = detail["book"] else { return }
                bookID = parent
                note = detail
            case "addNote":
                guard case .string(let parent) = fields["book"], await isNew("note") else { return }
                bookID = parent
                shown.insert("book")
            default: bookID = id
            }
            guard let detail = try? await read("book", bookID),
                  case .object(let book) = detail["book"], book["id"] == .string(bookID),
                  case .string(let title) = book["title"], case .string(let author) = book["creator"],
                  case .object(let heads) = detail["heads"], case .string(let metadata) = heads["metadata"] else { return }
            review.append(author.isEmpty ? quoted(title) : "\(quoted(title)) by \(quoted(author))")
            reviewedHeads = [metadata]
            var head: DomainJSON?
            switch kind {
            case "editBook": head = heads["metadata"]
            case "editNote":
                guard let note, case .object(let info) = note["note"], info["id"] == .string(id),
                      case .string(let text) = note["text"] else { return }
                guard note["extensions"] == .object([:]), note["alternativeCount"] == .number(0) else {
                    line = review.joined(separator: "\n") + "\nReview this note in the app where it was written."
                    return
                }
                head = info["revision"]
                review.append("Current note — \(quoted(text))")
            case "setPlan":
                head = heads["plan"]
                guard case .string(let status) = fields["status"],
                      let plan = Self.readingPlans[status] else { return }
                shown.insert("status")
                if case .bool(let reread) = fields["reread"] {
                    if reread { review.append("Start a new reading") }
                    shown.insert("reread")
                }
                review.append(plan)
                show("started", as: "Started")
                show("finished", as: "Finished")
            case "setHolding":
                head = heads["holding"] ?? .null
                show("ownership", as: "Ownership")
                show("format", as: "Format")
                show("via", as: "From")
                show("place", as: "Location")
            case "position":
                head = heads["progress"]
                guard case .number(let fraction) = fields["fraction"] else { return }
                review.append(fraction.formatted(.percent.precision(.fractionLength(0...3))))
                shown.insert("fraction")
                show("page", as: "Page")
            case "addNote": break
            default:
                line = review.joined(separator: "\n") + "\nReview all versions in the books app."
                return
            }
            if kind != "addNote" {
                guard let head, fields["expect"] == nil || fields["expect"] == head else {
                    line = review.joined(separator: "\n") + "\nThe original has changed."
                    return
                }
                if case .string(let revision) = head { reviewedHeads.append(revision) }
                shown.insert("expect")
            }
        }
        if kind == "addBook" || kind == "editBook" {
            show("title", as: "Title")
            show("creator", as: "Author")
            show("isbn", as: "ISBN")
            show("publicationYear", as: "Published")
            show("pages", as: "Pages")
            show("catalogKey", as: "Catalog entry")
            // The record that suggested the book. All of it is said, so nothing is accepted unseen.
            switch fields["suggestedBy"] {
            case .object(let source)?:
                guard source.keys.allSatisfy({ ["ref", "label", "url"].contains($0) }), case .string(let label)? = source["label"],
                      case .object(let ref)? = source["ref"], ref.count == 3, case .string(let from)? = ref["namespace"],
                      case .string(let sort)? = ref["kind"], case .string(let record)? = ref["id"] else { break }
                var said = "Suggested by — \(quoted(label)), \(quoted("\(from) \(sort) \(record)"))"
                if let url = source["url"] {
                    guard case .string(let address) = url else { break }
                    said += " at \(quoted(address))"
                }
                review.append(said)
                shown.insert("suggestedBy")
            case .null? where kind == "editBook":
                review.append("Suggested by — Remove")
                shown.insert("suggestedBy")
            default: break
            }
        } else if kind == "addNote" || kind == "editNote" {
            show("text", as: "New text")
            if kind == "addNote" {
                show("quote", as: "Quote")
                show("location", as: "Location")
            }
        }
        let summary = review.joined(separator: "\n")
        // Only offer the button for complete reviews. Never sign a shortened preview.
        guard fields.keys.allSatisfy(shown.contains), summary.count <= 1200 else { return }
        line = summary
        bookReviewed = true
    }

    private static let readingPlans = [
        "unplanned": "No reading plan", "wantToRead": "Want to read", "reading": "Reading",
        "paused": "Paused", "finished": "Finished", "doneEnough": "Read enough", "abandoned": "Abandoned",
    ]
}

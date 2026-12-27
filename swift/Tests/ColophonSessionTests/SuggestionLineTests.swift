import Foundation
import Testing
@testable import ColophonSession

/// The words a waiting suggestion shows. Each names what would change, and hides nothing it can't show.
struct SuggestionLineTests {
    private func line(_ kind: String, _ payload: String, title: String? = "The night library", tags: [String] = [],
                      deleted: Bool = false, queue: [String]? = nil) throws -> SuggestionLine {
        let fields = try JSONDecoder().decode(SuggestionLine.Fields.self, from: Data(payload.utf8))
        let found = title.map {
            SuggestionLine.Target.found(["title": .string($0), "tags": .array(tags.map { .string($0) })])
        }
        return SuggestionLine(kind: kind, fields: fields, target: deleted ? .deleted : found ?? .missing, queue: queue)
    }

    @Test func savedArticlesReadPlainly() throws {
        let archive = #"{"id":"a","retention":"released","expect":"r"}"#
        #expect(try line("setState", archive).saved() == "Archive “The night library”")
        #expect(try line("setState", archive, title: nil).saved() == "Archive an article")
        #expect(try line("setState", archive, deleted: true).saved() == "Archive a deleted article")
        #expect(try line("setState", #"{"id":"a","state":"done"}"#).saved() == "Mark “The night library” as read")
        #expect(try line("setState", #"{"id":"a","consumption":"completed","retention":"released"}"#).saved()
            == "Archive “The night library” and mark it as read")
        #expect(try line("editMetadata", #"{"id":"a","tags":["research","tools"]}"#).saved()
            == "Tag “The night library” with research, tools")
        #expect(try line("editMetadata", #"{"id":"a","title":"Night"}"#).saved() == "Rename “The night library” to “Night”")
        #expect(try line("capture", #"{"id":"a","title":"Dune","url":"https://example.com/dune"}"#).saved()
            == "Save “Dune” from example.com")
        #expect(try line("followFeed", #"{"id":"f","title":"Example","url":"https://example.com/feed","folders":[["News"]]}"#).saved()
            == "Follow “Example” in News")
    }

    /// `tags` and the queue replace what is there, so what goes away is said too.
    @Test func replacementsSayWhatGoesAway() throws {
        #expect(try line("editMetadata", #"{"id":"a","tags":["tools"]}"#, tags: ["later", "tools"]).saved()
            == "Remove the tag later from “The night library”")
        #expect(try line("editMetadata", #"{"id":"a","tags":["new"]}"#, tags: ["old"]).saved()
            == "Tag “The night library” with new and remove the tag old from it")
        #expect(try line("editMetadata", #"{"id":"a","tags":["new"]}"#, title: nil).saved() == "Set the tags of an article to new")
        let three = #"{"episodes":["a","b","c"],"expect":null}"#
        #expect(try line("queue", three, queue: []).other("listening.podcasts") == "Put 3 episodes in Up Next")
        #expect(try line("queue", three, queue: ["a", "b"]).other("listening.podcasts") == "Put “The night library” in Up Next")
        #expect(try line("queue", three, queue: ["d"]).other("listening.podcasts") == "Put 3 episodes in Up Next and take 1 episode out")
        #expect(try line("queue", three, queue: ["a", "b", "c", "d"]).other("listening.podcasts") == "Take 1 episode out of Up Next")
        #expect(try line("queue", three, queue: ["c", "b", "a"]).other("listening.podcasts") == "Change the order of Up Next")
        #expect(try line("queue", three).other("listening.podcasts") == "Set Up Next to 3 episodes")
        // Made for the list as it was: what it would do now is said, and that the list is another one.
        var late = try line("queue", three, queue: ["d"])
        late.queueHead = .null
        #expect(late.other("listening.podcasts") == "Put 3 episodes in Up Next and take 1 episode out")
        late.queueHead = .string("newer")
        #expect(late.other("listening.podcasts")
            == "Put 3 episodes in Up Next and take 1 episode out\nUp Next has changed since this was suggested.")
        // The queue of saved articles, in the same words.
        let articles = #"{"items":["a","b","c"],"expect":null}"#
        #expect(try line("setQueue", articles, queue: []).saved() == "Put 3 articles in Up Next")
        #expect(try line("setQueue", articles, queue: ["a", "b"]).saved() == "Put “The night library” in Up Next")
        #expect(try line("setQueue", articles, queue: ["c", "b", "a"]).saved() == "Change the order of Up Next")
        #expect(try line("setQueue", articles).saved() == "Set Up Next to 3 articles")
        var older = try line("setQueue", articles, queue: ["d"])
        older.queueHead = .string("newer")
        #expect(older.saved() == "Put 3 articles in Up Next and take 1 article out\nUp Next has changed since this was suggested.")
    }

    @Test func fieldsItCannotShowAreSaidToBeThere() throws {
        let text = try #require(try line("setState", #"{"id":"a","retention":"released","colour":"red"}"#).saved())
        #expect(text == "Archive “The night library”\nIt also changes details that can’t be shown here.")
    }

    /// A title is someone else's text: it stays on one line and inside its quotes.
    @Test func titlesCannotPoseAsInstructions() throws {
        let text = try #require(try line("setState", #"{"id":"a","retention":"released"}"#, title: "A”\nTag “B\u{202E}").saved())
        #expect(text == "Archive “A' Tag 'B”")
        let long = try #require(try line("setState", #"{"id":"a","retention":"released"}"#, title: String(repeating: "x", count: 500)).saved())
        #expect(long.count < 100)
        #expect(try line("addNote", #"{"notebook":"n","text":"see {it}"}"#, title: "{text}").other("notes")
            == "Add a note to “{text}”: “see {it}”")
    }

    @Test func otherPartsUseTheTable() throws {
        #expect(try line("setState", #"{"id":"e","show":"s","consumption":"completed"}"#).other("listening.podcasts")
            == "Mark “The night library” as played")
        #expect(try line("unfollow", #"{"id":"s"}"#, title: nil).other("listening.podcasts") == "Stop following a podcast")
        #expect(try line("follow", #"{"id":"s","url":"https://example.com/feed"}"#).other("listening.podcasts")
            == "Follow “https://example.com/feed”")
        #expect(try line("addNote", #"{"id":"c","notebook":"n","text":"Check this"}"#).other("notes")
            == "Add a note to “The night library”: “Check this”")
        #expect(try line("connection", #"{"id":"c","from":{},"to":{},"reason":"Same idea"}"#).other("connections")
            == "Connect two items: “Same idea”")
        #expect(try line("unheardOf", #"{"id":"c"}"#).other("notes") == nil)
    }
}

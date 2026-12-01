import Foundation
import Testing
import ColophonBooksKit
import ColophonListeningKit
import ColophonSavedKit
import ColophonNotesKit

/// The shared fixtures in conformance/domain-kits, which the Kotlin and TypeScript kit tests read too.
struct DomainValueFixtureTests {
    static func normalize(namespace: String, query: String, result: Data) throws -> Data {
        switch namespace {
        case "reading.books": try BooksTestDispatch.normalize(name: query, result: result)
        case "listening.podcasts": try ListeningTestDispatch.normalize(name: query, result: result)
        case "reading.saved": try SavedTestDispatch.normalize(name: query, result: result)
        default: try NotesTestDispatch.normalize(name: query, result: result)
        }
    }

    static func enumValue(namespace: String, type: String, value: Data) throws -> Data {
        switch namespace {
        case "reading.books": try BooksTestDispatch.enumValue(type: type, value: value)
        case "listening.podcasts": try ListeningTestDispatch.enumValue(type: type, value: value)
        case "reading.saved": try SavedTestDispatch.enumValue(type: type, value: value)
        default: try NotesTestDispatch.enumValue(type: type, value: value)
        }
    }

    @Test func sharedValueFixturesDecodeToTheSameNormalisedValue() throws {
        let document = try object(fixture("conformance/domain-kits/values.json"))
        let accepted = try #require(document["accepted"] as? [[String: Any]])
        for row in accepted {
            let name = try #require(row["name"] as? String)
            let namespace = try #require(row["namespace"] as? String)
            let query = try #require(row["query"] as? String)
            let result = try jsonData(try #require(row["result"]))
            let encoded = try Self.normalize(namespace: namespace, query: query, result: result)
            let actual = try #require(JSONSerialization.jsonObject(with: encoded) as? NSDictionary)
            let expected = try #require((row["normalized"] ?? row["result"]) as? NSDictionary)
            #expect(actual == expected, "\(name)")
        }
        let rejected = try #require(document["rejected"] as? [[String: Any]])
        for row in rejected {
            let namespace = try #require(row["namespace"] as? String)
            let query = try #require(row["query"] as? String)
            let text = Data(try #require(row["text"] as? String).utf8)
            #expect(throws: DecodingError.self) {
                try Self.normalize(namespace: namespace, query: query, result: text)
            }
        }
    }

    @Test func everyEnumCaseDecodesAndAnUnknownCaseIsRefused() throws {
        let document = try object(fixture("conformance/domain-kits/enums.json"))
        for (namespace, types) in document {
            let types = try #require(types as? [String: [String]])
            for (type, values) in types {
                for value in values {
                    let wire = try jsonData(value)
                    let encoded = try Self.enumValue(namespace: namespace, type: type, value: wire)
                    let decoded = try #require(JSONSerialization.jsonObject(with: encoded, options: .fragmentsAllowed) as? String)
                    #expect(decoded == value, "\(type)")
                }
                let unknown = try jsonData("notACase")
                #expect(throws: DecodingError.self) {
                    try Self.enumValue(namespace: namespace, type: type, value: unknown)
                }
            }
        }
    }

    @Test func anOptionalFieldGivenAsNullIsAbsentExceptOnANullablePatchField() throws {
        // `cursor` is optional and not nullable: null reads as absent and is not written again.
        let query = try JSONDecoder().decode(BooksQuery.self, from: Data(#"{"cursor":null}"#.utf8))
        #expect(query.cursor == nil)
        let encoded = try object(JSONEncoder().encode(query))
        #expect(encoded.isEmpty)
        // `isbn` is a nullable patch field on addBook: null clears it and is kept.
        let add = try JSONDecoder().decode(AddBook.self, from: Data(#"{"id":"b","title":"T","creator":"W","isbn":null}"#.utf8))
        #expect(add.isbn == .null)
        let payload = try object(JSONEncoder().encode(add))
        #expect(payload["isbn"] is NSNull)
    }
}

import Foundation
import Testing
@testable import ColophonSession

/// The engine's answer without its `{"ok":true,"value":…}` wrapper, as `DomainQueryResult` decodes it.
struct QueryResultTests {
    private func value(_ text: String) -> String { String(decoding: SessionWorker.queryResult(text), as: UTF8.self) }

    @Test func aSuccessIsItsValueWhateverTheValueHolds() {
        for held in ["{}", "[]", "null", "0", #"{"episodes":[]}"#, #"{"text":"{\"ok\":true,\"value\":1}"}"#,
                     #"{"ok":false,"reason":"notFound"}"#, #"{"text":"é \u0000 }}"}"#] {
            #expect(value(#"{"ok":true,"value":"# + held + "}") == held)
        }
    }

    @Test func aRefusalKeepsItsReason() {
        #expect(value(#"{"ok":false,"reason":"notFound","detail":"{\"ok\":true,\"value\":1}"}"#) == #"{"ok":false,"reason":"notFound"}"#)
        #expect(value(#"{"ok":false,"reason":"somethingElse"}"#) == #"{"ok":false,"reason":"unavailable"}"#)
    }

    @Test func anotherShapeIsParsed() {
        #expect(value(#"{ "value": {"b":1,"a":2}, "ok": true }"#) == #"{"a":2,"b":1}"#)
        #expect(value(#"{"ok":true,"value":"#) == #"{"ok":true,"value":"#)
        #expect(value("not an answer") == "not an answer")
    }
}

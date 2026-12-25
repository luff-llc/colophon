import Foundation
import Testing
import ColophonKit
@testable import ColophonSession

/// A grant narrows the request's own terms (spec §9.1): fields left nil keep the request's, per-namespace access and
/// everything else in the request (kinds, services) survive. Before 0.5.0's final commit the Swift session rebuilt the
/// terms from scratch, widening a mixed request's read namespace to write and dropping kinds, so the core refused the
/// grant after spending the pairing.
struct GrantNarrowingTests {
    private func object(_ json: String) throws -> [String: Any] {
        try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    }
    private let request = #"{"records":[{"access":"read","namespace":"listening.podcasts"},{"access":"write","kinds":["note.put"],"namespace":"notes"}],"services":[{"purposes":["a.b"]}]}"#

    @Test func aBudgetOnlyGrantKeepsEachNamespacesAccessAndTheRest() throws {
        let terms = try object(SessionWorker.narrowed(requestTerms: request, options: RecordGrantOptions(namespaces: nil, access: nil, expires: nil, writeBudget: 5)))
        let records = try #require(terms["records"] as? [[String: Any]])
        #expect(records.map { $0["access"] as? String } == ["read", "write"])
        #expect(records[1]["kinds"] as? [String] == ["note.put"])
        #expect(terms["services"] != nil)
        #expect(terms["writes"] as? Int == 5)
    }

    @Test func namespacesAndReadOnlyNarrow() throws {
        let terms = try object(SessionWorker.narrowed(requestTerms: request, options: RecordGrantOptions(namespaces: ["notes"], access: [.read], expires: "2027-01-01T00:00:00Z", writeBudget: nil)))
        let records = try #require(terms["records"] as? [[String: Any]])
        #expect(records.count == 1)
        #expect(records[0]["namespace"] as? String == "notes" && records[0]["access"] as? String == "read")
        #expect(records[0]["kinds"] as? [String] == ["note.put"])
        #expect(terms["expires"] as? String == "2027-01-01T00:00:00Z")
    }

    /// Starting sessions goes with the services it is for.
    @Test func leavingTheServicesOutLeavesDepthOut() throws {
        let asked = #"{"depth":2,"records":[{"access":"read","namespace":"notes"}],"services":[{"audience":"https://a.test","purposes":["a.b"]}]}"#
        #expect(try object(SessionWorker.narrowed(requestTerms: asked, grant: ServiceGrant(services: []))).keys.sorted() == ["records"])
        #expect(try object(SessionWorker.narrowed(requestTerms: asked, grant: ServiceGrant())).keys.sorted() == ["records"])
        let service = ServiceTerms(audience: "https://a.test", purposes: ["a.b"])
        #expect(try object(SessionWorker.narrowed(requestTerms: asked, grant: ServiceGrant(services: [service]))).keys.sorted() == ["depth", "records", "services"])
        #expect(try object(SessionWorker.narrowed(requestTerms: asked, grant: ServiceGrant(services: [service], sessions: false))).keys.sorted() == ["records", "services"])
    }

    @Test func namingAServiceGivesNoRecordsUnlessTheyAreNamedToo() throws {
        let service = ServiceTerms(audience: "https://a.test", purposes: ["a.b"])
        let asked = #"{"import":true,"records":[{"access":"write","namespace":"notes"},{"access":"read","namespace":"saved"}],"serves":["home"],"services":[{"audience":"https://a.test","purposes":["a.b","a.c"]}]}"#
        func given(_ services: ServiceGrant, _ grant: RecordGrantOptions?) throws -> String {
            try SessionWorker.approvalTerms(requestTerms: asked, services: services, grant: grant)
        }
        let one = ServiceGrant(services: [service])
        let alone = #"{"services":[{"audience":"https://a.test","purposes":["a.b"]}]}"#
        #expect(try given(one, nil) == alone)
        // An end or a write budget names no records, and the budget goes with them.
        #expect(try object(given(one, RecordGrantOptions(namespaces: nil, access: nil, expires: "2027-01-01T00:00:00Z", writeBudget: 5))).keys.sorted() == ["expires", "services"])
        #expect(try given(one, RecordGrantOptions(namespaces: ["notes"], access: nil, expires: nil, writeBudget: nil))
            == #"{"records":[{"access":"write","namespace":"notes"}],"services":[{"audience":"https://a.test","purposes":["a.b"]}]}"#)
        // No service named: the records as asked or as named, and no service.
        #expect(try object(given(ServiceGrant(), nil)).keys.sorted() == ["records"])
        #expect(try given(ServiceGrant(), RecordGrantOptions(namespaces: ["notes"], access: nil, expires: nil, writeBudget: nil))
            == #"{"records":[{"access":"write","namespace":"notes"}]}"#)
        #expect(throws: SessionError.invalidCommand) { try given(one, RecordGrantOptions(namespaces: ["other"], access: nil, expires: nil, writeBudget: nil)) }
        #expect(throws: SessionError.invalidCommand) {
            try given(ServiceGrant(services: [ServiceTerms(audience: "https://a.test", purposes: ["a.z"])]), nil)
        }
    }

    /// Milliseconds are later than none, and three zeros are the same moment.
    @Test func anEndIsComparedAsAMomentNotAsText() throws {
        let asked = #"{"expires":"2026-11-01T00:00:00Z","records":[{"access":"read","namespace":"notes"}]}"#
        func end(_ date: String) throws -> String { try SessionWorker.narrowed(requestTerms: asked, grant: ServiceGrant(expires: date)) }
        #expect(throws: SessionError.invalidCommand) { try end("2026-11-01T00:00:00.500Z") }
        #expect(try object(end("2026-11-01T00:00:00.000Z"))["expires"] as? String == "2026-11-01T00:00:00.000Z")
        #expect(throws: SessionError.invalidCommand) {
            try SessionWorker.checkBounds(requestTerms: asked, options: RecordGrantOptions(namespaces: nil, access: nil, expires: "2026-11-01T00:00:00.500Z", writeBudget: nil))
        }
    }

    @Test func lettingInGrantsRecordsAndTheirLimitsOnly() throws {
        let asked = #"{"depth":2,"expires":"2027-01-01T00:00:00Z","import":true,"records":[{"access":"read","namespace":"notes"}],"serves":["home"],"services":[{"audience":"https://a.test","purposes":["a.b"]}],"writes":5}"#
        #expect(try object(SessionWorker.letInTerms(requestTerms: asked, services: [], grant: nil)).keys.sorted() == ["expires", "records", "writes"])
        #expect(throws: SessionError.invalidCommand) {
            try SessionWorker.letInTerms(requestTerms: #"{"depth":1,"services":[{"audience":"https://a.test","purposes":["a.b"]}]}"#, services: [], grant: nil)
        }
    }
}

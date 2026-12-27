@testable import ColophonSession
import Foundation
import Testing

/// The words for bringing two libraries together, through the library this SDK links: a plan as the core wrote it, what
/// this device decided and who holds the kept library's keys.
struct LibraryMergeOfferTests {
    private let request = CombinePlan.ImportRequest(member: "m", code: nil, due: Date(timeIntervalSince1970: 90_000), state: .pending)
    private let needsAccess: [String: Any] = ["blockers": ["access"], "importAccessNamespaces": ["listening.podcasts"]]

    private func offer(_ fields: [String: Any] = [:], record: PairDecisions? = nil, here: Bool = true,
                       request: CombinePlan.ImportRequest? = nil) throws -> MergeOffer {
        var object: [String: Any] = ["review": "r", "alreadyImported": 0, "conflictsExpected": 0,
                                     "operations": ["listening.podcasts": ["subscription": 6]]]
        object.merge(fields) { $1 }
        var plan = try CombinePlan.read(String(decoding: JSONSerialization.data(withJSONObject: object), as: UTF8.self))
        plan.importRequest = request
        var facts = DeviceLibraryFlow.KeptFacts()
        facts.thisDeviceIsKey = here
        if !here { facts.keyDevices = ["MacBook"] }
        return try MergeOffer.make(.init(earlier: NamedLibrary(name: "Podcasts", holds: "6 shows"),
                                         kept: NamedLibrary(name: "Home", holds: "12 books"), because: .moreApps,
                                         apps: ["Taupe", "Tawny"], asked: false, until: "tomorrow at 9:14 AM"),
                                   plan: plan, record: record, facts: facts, now: Date(timeIntervalSince1970: 1))
    }

    @Test func oneQuestionAndOneButton() throws {
        let shown = try offer()
        #expect(shown.form == .oneTap)
        #expect(shown.title == "Combine your two libraries?")
        #expect(shown.line == "This copies 6 shows from Podcasts into Home, which holds 12 books.")
        #expect(shown.primary == "Combine" && shown.secondary == "Not Now" && shown.separate == "Keep Them Separate")
        #expect(shown.details.contains("Taupe and Tawny will use Home."))
    }

    /// After a wait the copy goes on by itself only when the libraries share nothing (`combineAside`): the words say which.
    @Test func aWaitSaysWhoFinishesIt() throws {
        let chose = PairDecisions(choice: .bringIn, working: .earlier)
        let alone = try offer(needsAccess, record: chose, request: request)
        #expect(alone.form == .waiting)
        #expect(alone.line == "This finishes by itself tomorrow at 9:14 AM. You can stop it until then.")
        let shared = try offer(needsAccess.merging(["itemsPresentInBoth": 3]) { $1 }, record: chose, request: request)
        #expect(shared.line == "From tomorrow at 9:14 AM, you can finish in Settings > Library. You can stop it until then.")
        let elsewhere = try offer(needsAccess, record: chose, here: false, request: request)
        #expect(elsewhere.line == "From tomorrow at 9:14 AM, run the same command on MacBook to finish. You can stop it until then.")
    }

    @Test func theEndOffersTheTextsToChooseFromAndUndo() throws {
        var record = PairDecisions(choice: .bringIn, working: .kept)
        record.broughtIn = true
        let merge = ["inBoth": 6, "newestHere": 1, "newestThere": 1, "fromEach": 0, "queuesJoined": 1, "toPick": 1]
        let shown = try offer(["conflictsExpected": 1, "merge": merge], record: record)
        #expect(shown.form == .done && shown.toPick == 1)
        #expect(shown.primary == "Choose" && shown.secondary == "Undo Combining")
    }
}

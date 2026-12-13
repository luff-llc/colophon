import Foundation
import Observation
import Testing
@testable import ColophonSession

/// A deterministic session source: it never opens a file or a key, it only publishes values.
@Observable @MainActor private final class FakeSession: LibrarySessionSource {
    var phase: SessionPhase
    var notices: SessionNotices = .empty
    var duties: HostDuties = .none
    var vetoed: [String] = []
    var acknowledged = 0
    var unlocked = 0
    var locked = 0
    var refreshed = 0
    var resigned: [String] = []
    var removedFollowUps: [UInt64] = []
    var keptFollowUps: [UInt64] = []
    init(_ phase: SessionPhase) { self.phase = phase }
    func veto(_ transition: String) async throws { vetoed.append(transition) }
    func acknowledgeActivation(seq: UInt64) async { acknowledged += 1; notices = .empty }
    func resign(_ transition: String) async throws -> String { resigned.append(transition); return transition }
    func removeFollowUp(seq: UInt64) async throws { removedFollowUps.append(seq); duties.removals.removeAll { $0.seq == seq } }
    func keepFollowUp(seq: UInt64) async throws { keptFollowUps.append(seq); duties.removals.removeAll { $0.seq == seq } }
    func unlock() async { unlocked += 1; phase = .ready }
    func lock() async { locked += 1; phase = .locked }
    func refresh() async { refreshed += 1 }
}

private func pending(vetoable: Bool = true, digest: String = "ab", vetoes: [String] = []) -> Pending {
    Pending(digest: String(repeating: digest, count: 32), by: "11111111111111111111111111111111",
            signers: [Signer(id: "22222222222222222222222222222222", label: "Laptop")], issuedMs: 1_000, anchorSeq: 4, firstSeenSeq: 4,
            dueMs: 260_000_000, vetoDeadlineMs: 259_000_000, fullSet: false, components: ["homes"], removes: [], adds: [], vetoes: vetoes, vetoable: vetoable)
}
private func activation() -> SeenActivation {
    SeenActivation(seq: 7, transition: String(repeating: "cd", count: 32), signers: ["33333333333333333333333333333333"], components: ["keyring"],
                   receipted: [Receipted(home: "44444444444444444444444444444444", receivedMs: 5)])
}

/// The scene lock and the security notices of an open session.
@MainActor struct SessionNoticeTests {
    /// The gate locks when the scene goes inactive or to the background, by default at once; one value delays or turns
    /// it off; returning unlocks a locked session and refreshes an open one.
    @Test func theSceneDecidesLockAndUnlock() {
        #expect(GateModel.sceneStep(.background, phase: .ready, policy: .immediately) == .lock(after: .zero))
        #expect(GateModel.sceneStep(.inactive, phase: .ready, policy: .immediately) == .lock(after: .zero))
        #expect(GateModel.sceneStep(.inactive, phase: .refreshing, policy: .after(.seconds(30))) == .lock(after: .seconds(30)))
        #expect(GateModel.sceneStep(.background, phase: .ready, policy: .never) == .nothing)
        #expect(GateModel.sceneStep(.background, phase: .ready, policy: .immediately, staysOpen: true) == .nothing)
        #expect(GateModel.sceneStep(.background, phase: .locked, policy: .immediately) == .nothing)
        #expect(GateModel.sceneStep(.active, phase: .locked, policy: .immediately) == .unlock)
        #expect(GateModel.sceneStep(.active, phase: .ready, policy: .immediately) == .refresh)
    }

    /// Every notice control calls the session through `GateModel.perform`, the one function the buttons call: the veto
    /// with the change's digest, acknowledge with the activation's seq, sign again.
    @Test func everyControlReachesTheSession() async throws {
        let session = FakeSession(.ready)
        let model = LibraryActionModel()
        let cards = GateModel.notices(SessionNotices(notices: Notices(pending: [pending()], activations: [activation()], owed: [], controllersWithoutSlot: [],
                                                                    vaultRetiring: false, noHome: false)))
        let veto = try #require(cards.flatMap(\.controls).first { if case .veto = $0.action { true } else { false } })
        #expect(veto.title == "Stop This Change" && veto.weight == .destructive && veto.identifier == "library.notice.veto.abababab")
        await GateModel.perform(veto.action, session: session, model: model)
        #expect(session.vetoed == [pending().digest])
        let seen = try #require(cards.flatMap(\.controls).first { $0.title == "I’ve Seen This" })
        await GateModel.perform(seen.action, session: session, model: model)
        #expect(session.acknowledged == 1)
        await GateModel.perform(.resign("dd"), session: session, model: model)
        #expect(session.resigned == ["dd"])
        #expect(model.error == nil)
    }

    /// The notices a person must see, as values: words, identifiers, controls.
    @Test func noticesSayWhatThePersonMustSeeAndOfferWhatTheyCanDo() {
        let veto = String(repeating: "cd", count: 32)
        let notices = SessionNotices(notices: Notices(pending: [pending(vetoes: [veto]), pending(vetoable: false, digest: "ef")], activations: [activation()], owed: [],
                                                      controllersWithoutSlot: [], vaultRetiring: false, noHome: true))
        var duties = HostDuties()
        duties.soleDevice = true
        duties.homeLabels = ["44444444444444444444444444444444": "My Home"]
        duties.routes = [RouteState(home: "4444", label: "My Home", registered: false, detail: "My Home does not offer notices yet.")]
        duties.submissions = [Submission(object: veto, kind: .veto, receipted: 1, homes: 2, finished: true)]
        let cards = GateModel.notices(notices, duties: duties)
        #expect(cards.map(\.id) == ["library.notice.pending.abababab",
                                     "library.notice.pending.efefefef", "library.notice.activation.7"])
        #expect(!cards.contains { $0.id.contains("noHome") || $0.id.contains("oneDevice") || $0.id.contains("routes") })
        let waiting = cards[0]
        #expect(waiting.lines.contains("Made by “Laptop”."), "named, never by ID: \(waiting.lines)")
        #expect(!waiting.lines.contains { $0.contains("2222") || $0.contains("entry") }, "no IDs or history entries: \(waiting.lines)")
        #expect(waiting.lines.contains { $0.hasPrefix("If this wasn’t you, tap Stop This Change before") } && waiting.lines.last == NoticeWords.waiting)
        #expect(waiting.lines.contains { $0.hasPrefix("It takes effect ") })
        #expect(waiting.lines.contains("1 of 2 homes have your no."))
        #expect(cards[1].lines.contains("1 of 2 homes have your no.") == false)
        // The person's own change says so, and offers no deadline to stop themselves.
        let own = GateModel.notices(notices, duties: duties, mine: ["22222222222222222222222222222222"])
        #expect(own[0].lines.contains(NoticeWords.madeHere) && !own[0].lines.contains { $0.hasPrefix("If this wasn’t you") })
        #expect(cards[1].controls.isEmpty, "a change this device cannot veto offers no veto")
        let took = cards[2]
        #expect(took.lines.contains { $0.hasPrefix("My Home recorded it ") }, "each home's receipt time is shown: \(took.lines)")
        #expect(!took.lines.contains { $0.contains("3333") || $0.hasPrefix("Entry") }, "no IDs or entry numbers: \(took.lines)")
        // A dead transition replaces its pending card, and is offered to be signed again when this device kept it.
        duties.deadTransitions = [DeadTransition(digest: pending().digest, receipted: 0, quorum: 2, canResign: true)]
        let after = GateModel.notices(notices, duties: duties)
        #expect(!after.contains { $0.id == "library.notice.pending.abababab" })
        let dead = after.first { $0.id == "library.notice.dead.abababab" }
        #expect(dead?.lines == [NoticeWords.dead(receipted: 0, quorum: 2)] && dead?.controls.map(\.action) == [.resign(pending().digest)])
    }

    /// The removal follow-up (§17.5): when a controller's removal activated, what it admitted since the anchor is listed,
    /// with one action that removes it all and one that keeps it; each reaches the session with the activation's seq.
    @Test func aRemovalFollowUpListsWhatTheRemovedKeyAdmittedAndOffersOneAction() async throws {
        var duties = HostDuties()
        duties.removals = [RemovalFollowUp(seq: 12, removed: ["66666666666666666666666666666666"],
            members: [.init(id: "77777777777777777777777777777777", label: "Unknown phone")],
            controllers: [.init(id: "88888888888888888888888888888888", label: "Laptop")])]
        let cards = GateModel.notices(.empty, duties: duties)
        let card = try #require(cards.first { $0.id == "library.notice.removal.12" })
        #expect(card.lines.contains("Devices, apps and agents it let in: “Unknown phone”.") && card.lines.contains("Keys it added: “Laptop”."))
        #expect(card.lines.first?.contains("66666666") == false, "the removed key is named, not shown by ID")
        #expect(card.controls.map(\.action) == [.removeFollowUp(12), .keepFollowUp(12)])
        #expect(card.controls[0].weight == .destructive && card.controls[0].identifier == "library.notice.removeFollowUp.12")
        #expect(!GateModel.notices(.empty, duties: .none).contains { $0.id.hasPrefix("library.notice.removal") }, "no removal, no card")
        let session = FakeSession(.ready)
        session.duties = duties
        let model = LibraryActionModel()
        await GateModel.perform(card.controls[0].action, session: session, model: model)
        #expect(session.removedFollowUps == [12] && session.duties.removals.isEmpty)
        session.duties = duties
        await GateModel.perform(card.controls[1].action, session: session, model: model)
        #expect(session.keptFollowUps == [12])
        #expect(model.error == nil)
    }

    @Test func theWordsSayWhatTheSpecificationAsksTheHostToSay() {
        #expect(NoticeWords.waiting.hasPrefix("Waiting protects who holds the keys to your library."))
        #expect(NoticeWords.vetoDeadline(nil) == "If this wasn’t you, stop it now.")
        #expect(NoticeWords.vetoDeadline(259_000_000).hasPrefix("If this wasn’t you, tap Stop This Change before "))
    }
}

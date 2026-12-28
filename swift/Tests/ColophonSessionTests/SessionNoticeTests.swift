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
    var cancelled = 0
    var retried = 0
    var removedFollowUps: [UInt64] = []
    var keptFollowUps: [UInt64] = []
    init(_ phase: SessionPhase) { self.phase = phase }
    func veto(_ transition: String) async throws { vetoed.append(transition) }
    func acknowledgeActivation(seq: UInt64) async { acknowledged += 1; notices = .empty }
    func answerCameSecond(_ changes: [String]) async { acknowledged += changes.count; notices = .empty }
    func writeAgain() async throws { acknowledged += 1 }
    func retryHeldOff() async { retried += 1; notices = .empty }
    /// Other changes wait than were read; what no longer waited.
    var othersWait = false
    var gone: [String] = []
    var isAtHome = true
    var cancelledAll = 0
    func cancelChanges(only: [String]) async throws -> StoppedChanges {
        if othersWait { throw SessionError.waitingChanged }
        cancelled += 1
        return StoppedChanges(gone: gone, isAtHome: isAtHome)
    }
    func cancelAllChanges() async throws -> StoppedChanges { cancelledAll += 1; return StoppedChanges() }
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
private func change(by: String = "22222222222222222222222222222222") -> WaitingChange {
    WaitingChange(id: String(repeating: "ef", count: 32), by: by, issuedMs: 1_000, dueMs: 260_000_000,
                  addsKeys: [.init(id: "55555555555555555555555555555555", label: "Tablet")])
}
private func activation() -> SeenActivation {
    SeenActivation(seq: 7, transition: String(repeating: "cd", count: 32), signers: ["33333333333333333333333333333333"], components: ["keyring"],
                   receipted: [Receipted(home: "44444444444444444444444444444444", receivedMs: 5)])
}

/// The security notices of an open session.
@MainActor struct SessionNoticeTests {
    /// A key change that a version from before libraries had a law signed still shows as waiting after the update.
    @Test func anEarlierVersionsKeyChangeStillShowsAsWaiting() {
        let earlier = Pending(digest: "ab", by: "1", signers: [], issuedMs: 1, anchorSeq: 1, firstSeenSeq: 1, dueMs: 500,
                              vetoDeadlineMs: nil, fullSet: false, components: ["keyring"], removes: ["old"], adds: ["new"],
                              vetoes: [], vetoable: false)
        let notices = SessionNotices(notices: Notices(pending: [earlier], activations: [], owed: [], controllersWithoutSlot: [],
                                                      vaultRetiring: false, noHome: false, cameSecond: nil, heldBack: []), waiting: [change()])
        #expect(notices.addsKeyDue(["new", "other"]) == 500)
        #expect(notices.dropsKeyDue("old") == 500)
        #expect(notices.addsKeyDue(["55555555555555555555555555555555"]) == 260_000_000)
        #expect(notices.addsKeyDue(["none"]) == nil)
        #expect(notices.dropsKeyDue("new") == nil)
        #expect(notices.dropsKey("old"))
        #expect(!notices.dropsKey("new"))
        #expect(notices.earlierAddition(["none"]) == nil)
    }

    private func earlier(_ digest: String = "ab", due: Int64? = 500, vetoes: [String] = [], issued: Int64 = 1) -> Pending {
        Pending(digest: digest, by: "1", signers: [], issuedMs: issued, anchorSeq: 1, firstSeenSeq: 1, dueMs: due, vetoDeadlineMs: nil,
                fullSet: false, components: ["grant"], removes: ["old"], adds: ["new"], vetoes: vetoes, vetoable: false)
    }

    /// What can't take effect any more neither shows as waiting nor keeps the person from asking again.
    @Test func anEarlierChangeThatNeverTakesEffectStopsWaiting() {
        let week: Int64 = 7 * 86_400_000
        #expect(earlier().stillWaits(at: 499))
        #expect(!earlier().stillWaits(at: 500))
        #expect(earlier(due: nil).stillWaits(at: week))
        #expect(!earlier(due: nil).stillWaits(at: week + 1))
        #expect(earlier(due: nil, issued: .max).stillWaits(at: week))
        let vetoed = SessionNotices(notices: Notices(pending: [earlier(vetoes: ["v"])], activations: [], owed: [], controllersWithoutSlot: [],
                                                     vaultRetiring: false, noHome: false, cameSecond: nil, heldBack: []))
        // The veto may have come too late: until the library records it, or the change's time passes, nothing is signed again.
        #expect(earlier(vetoes: ["v"]).stillWaits(at: 499) && !earlier(vetoes: ["v"]).stillWaits(at: 500))
        #expect(vetoed.addsKeyDue(["new"]) == 500)
        #expect(vetoed.dropsKey("old") && vetoed.dropsKeyDue("old") == 500)
        #expect(!vetoed.canFinishAdding("new", at: 499) && vetoed.canFinishAdding("new", at: 500))
        #expect(vetoed.canFinishAdding("another", at: 2))
    }

    /// A bring-in goes on with the permission an earlier version signed for exactly its request, and with no other.
    @Test func aBringInFindsOnlyItsOwnEarlierPermission() {
        let request = Data("request".utf8)
        func change(_ request: Data, import allowed: Bool = true) -> [String: Any] {
            ["grant": ["request": request.base64EncodedString(), "terms": ["import": allowed]]]
        }
        func found(_ pending: Pending, _ stored: [String: Any]?, now: Int64 = 2) -> String? {
            SessionWorker.earlierImport(request, among: [pending], nowMs: now) { $0 == pending.digest ? stored : nil }?.digest
        }
        #expect(found(earlier(), change(request)) == "ab")
        #expect(found(earlier(due: nil), change(request)) == "ab")
        #expect(found(earlier(), change(Data("another".utf8))) == nil)
        #expect(found(earlier(), change(request, import: false)) == nil)
        #expect(found(earlier(), nil) == nil)
        #expect(found(earlier(), change(request), now: 500) == nil)
        #expect(found(earlier(vetoes: ["v"]), change(request)) == "ab")
    }

    /// Every notice control calls the session through `GateModel.perform`, the one function the buttons call: the veto
    /// with the change's digest, acknowledge with the activation's seq, calling off what waits.
    @Test func everyControlReachesTheSession() async throws {
        let session = FakeSession(.ready)
        let model = LibraryActionModel()
        let cards = GateModel.notices(SessionNotices(notices: Notices(pending: [pending()], activations: [activation()], owed: [], controllersWithoutSlot: [],
                                                                    vaultRetiring: false, noHome: false, cameSecond: nil, heldBack: [])), offersStopAll: false)
        let veto = try #require(cards.flatMap(\.controls).first { if case .veto = $0.action { true } else { false } })
        #expect(veto.title == "Stop This Change" && veto.weight == .destructive && veto.identifier == "library.notice.veto.abababab")
        await GateModel.perform(veto.action, session: session, model: model)
        #expect(session.vetoed == [pending().digest])
        let seen = try #require(cards.flatMap(\.controls).first { $0.title == "I’ve Seen This" })
        await GateModel.perform(seen.action, session: session, model: model)
        #expect(session.acknowledged == 1)
        let waiting = GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, waiting: [change()], mayCancelWaiting: true), offersStopAll: false)
        let stop = try #require(waiting.flatMap(\.controls).first)
        #expect(stop.title == "Stop This Change" && stop.weight == .destructive && stop.identifier == "library.notice.cancel.efefefef")
        await GateModel.perform(stop.action, session: session, model: model)
        #expect(session.cancelled == 1)
        #expect(model.error == nil)
        // Calling one off calls them all off, so with two waiting each card says so.
        #expect(!waiting[0].lines.contains(NoticeWords.stopsAll))
        let two = GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, waiting: [change(), change(by: "33333333333333333333333333333333")],
                                                   mayCancelWaiting: true), offersStopAll: false)
        #expect(two.count == 2 && two.allSatisfy { $0.lines.contains(NoticeWords.stopsAll) })
    }

    /// A stop that finds something else waiting says so and stops nothing. The cards then offer to stop everything, which
    /// no new change can hold off.
    @Test func aCardOffersToStopEverythingOnceSomethingElseWaits() async throws {
        let session = FakeSession(.ready), model = LibraryActionModel()
        session.notices = SessionNotices(notices: SessionNotices.empty.notices, waiting: [change()], mayCancelWaiting: true)
        func controls() -> [GateControl] { GateModel.notices(session.notices, offersStopAll: model.offersStopAll).flatMap(\.controls) }
        #expect(controls().map(\.title) == ["Stop This Change"])
        session.othersWait = true
        await GateModel.perform(.cancelAllChanges, session: session, model: model)
        #expect(session.cancelledAll == 0, "not before it is offered")
        await GateModel.perform(try #require(controls().first).action, session: session, model: model)
        #expect(model.error == NoticeWords.waitingChanged && session.cancelled == 0)
        #expect(controls().map(\.title) == ["Stop This Change", "Stop Everything Waiting"])
        #expect(controls().last?.confirmation?.title == LibraryFlowWords.StopAllChanges.title)
        await GateModel.perform(try #require(controls().last).action, session: session, model: model)
        #expect(session.cancelledAll == 1 && model.error == nil && controls().count == 1)

        // One that was read took effect meanwhile: the rest is stopped, and the person is told.
        session.othersWait = false
        session.gone = ["read"]
        session.isAtHome = false
        await GateModel.perform(.cancelChanges(["read", "waits"]), session: session, model: model)
        #expect(session.cancelled == 1 && model.error == nil && model.news == NoticeWords.stopped(StoppedChanges(gone: ["read"], isAtHome: false)))
        // Nothing waits any more: there is nothing to read again.
        session.othersWait = true
        session.notices = .empty
        await GateModel.perform(.cancelChanges(["read"]), session: session, model: model)
        #expect(model.news == NoticeWords.noLongerWaits && model.error == nil && !model.offersStopAll)
        // The offer ends once nothing waits, however that came.
        session.notices = SessionNotices(notices: SessionNotices.empty.notices, waiting: [change()], mayCancelWaiting: true)
        await GateModel.perform(.cancelChanges(["read"]), session: session, model: model)
        #expect(model.offersStopAll)
        session.notices = .empty
        for _ in 0..<1_000 where model.offersStopAll { await Task.yield() }
        #expect(!model.offersStopAll)
    }

    /// A change made here that lost to another device's: who is in still, how much waits, and that it was seen.
    @Test func aChangeThatCameSecondIsTold() async throws {
        func cards(_ second: CameSecond) -> [NoticeCard] {
            GateModel.notices(SessionNotices(notices: Notices(pending: [], activations: [], owed: [], controllersWithoutSlot: [], vaultRetiring: false,
                                                              noHome: false, cameSecond: second, heldBack: [])), names: ["2222": "Laptop"], offersStopAll: false)
        }
        let removal = LostChange(id: "ab", event: "revoked", text: "Phone ended Laptop's access.", tooLate: false)
        let card = try #require(cards(CameSecond(changes: [removal], stillIn: ["2222"], held: 2, waiting: 0, again: 0)).first)
        #expect(card.title == NoticeWords.cameSecond && card.controls.map(\.title) == ["Let Them Stay"])
        #expect(card.lines == [removal.text, "“Laptop” is still in your library.", NoticeWords.held(2), NoticeWords.cameSecondWhy])
        let session = FakeSession(.ready)
        await GateModel.perform(try #require(card.controls.first).action, session: session, model: LibraryActionModel())
        #expect(session.acknowledged == 1)
        let rules = LostChange(id: "cd", event: "law", text: "Phone changed the library's rules.", tooLate: false)
        let told = try #require(cards(CameSecond(changes: [rules], stillIn: [], held: 0, waiting: 1, again: 0)).first)
        #expect(told.controls.map(\.title) == ["I’ve Seen This"] && told.lines == [rules.text, NoticeWords.cameSecondWhy, NoticeWords.waits(1)])
        // One the home got too late says so, and both do where there is one of each.
        let late = LostChange(id: "ef", event: "revoked", text: "Phone ended Tablet's access.", tooLate: true)
        let tooLate = try #require(cards(CameSecond(changes: [late], stillIn: [], held: 0, waiting: 0, again: 0)).first)
        #expect(tooLate.title == NoticeWords.cameSecond && tooLate.lines == [late.text, NoticeWords.cameTooLateWhy])
        let both = try #require(cards(CameSecond(changes: [rules, late], stillIn: [], held: 0, waiting: 0, again: 0)).first)
        #expect(both.lines == [rules.text, late.text, NoticeWords.cameSecondOrTooLateWhy])
        let seen = try #require(cards(CameSecond(changes: [], stillIn: [], held: 0, waiting: 1, again: 0)).first)
        #expect(seen.title == NoticeWords.writingWaits && seen.lines == [NoticeWords.waits(1)] && seen.controls.isEmpty)
        let ready = try #require(cards(CameSecond(changes: [], stillIn: [], held: 0, waiting: 2, again: 1)).first)
        #expect(ready.controls.map(\.title) == ["Write It Again"])
        await GateModel.perform(try #require(ready.controls.first).action, session: session, model: LibraryActionModel())
        #expect(session.acknowledged == 2)
    }

    /// A change the homes refused that the library has after all: that it happened, and that it was seen.
    @Test func aRefusedChangeThatWasMadeIsTold() async throws {
        let made = LostChange(id: "ab", event: "granted", text: "“Phone” let “Notes agent” in.", tooLate: false)
        let card = try #require(GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, madeAfterAll: [made]), offersStopAll: false).first)
        #expect(card.title == NoticeWords.madeAfterAll && card.lines == [made.text, NoticeWords.madeAfterAllWhy] && card.controls.map(\.title) == ["I’ve Seen This"])
        let session = FakeSession(.ready)
        await GateModel.perform(try #require(card.controls.first).action, session: session, model: LibraryActionModel())
        #expect(session.acknowledged == 1)
    }

    /// What this device does by itself and the home refuses is said, with nothing to do about it.
    @Test func whatTheHomeKeepsRefusingIsTold() throws {
        let card = try #require(GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, heldOff: "malformed"), offersStopAll: false).first)
        #expect(card.title == NoticeWords.heldOff && card.lines == [NoticeWords.heldOffWhy] && card.controls.map(\.title) == ["Try Again Now"])
    }

    /// The notices a person must see, as values: words, identifiers, controls.
    @Test func noticesSayWhatThePersonMustSeeAndOfferWhatTheyCanDo() {
        let veto = String(repeating: "cd", count: 32)
        let notices = SessionNotices(notices: Notices(pending: [pending(vetoes: [veto]), pending(vetoable: false, digest: "ef")], activations: [activation()], owed: [],
                                                      controllersWithoutSlot: [], vaultRetiring: false, noHome: true, cameSecond: nil, heldBack: []))
        var duties = HostDuties()
        duties.soleDevice = true
        duties.homeLabels = ["44444444444444444444444444444444": "My Home"]
        duties.routes = [RouteState(home: "4444", label: "My Home", registered: false, detail: "My Home does not offer notices yet.")]
        duties.submissions = [Submission(object: veto, kind: .veto, receipted: 1, homes: 2, finished: true)]
        let cards = GateModel.notices(notices, duties: duties, offersStopAll: false)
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
        let own = GateModel.notices(notices, duties: duties, mine: ["22222222222222222222222222222222"], offersStopAll: false)
        #expect(own[0].lines.contains(NoticeWords.madeWithKeyHeldHere) && !own[0].lines.contains { $0.hasPrefix("If this wasn’t you") })
        #expect(cards[1].controls.isEmpty, "a change this device cannot veto offers no veto")
        let took = cards[2]
        #expect(took.lines.contains { $0.hasPrefix("My Home recorded it ") }, "each home's receipt time is shown: \(took.lines)")
        #expect(!took.lines.contains { $0.contains("3333") || $0.hasPrefix("Entry") }, "no IDs or entry numbers: \(took.lines)")
        // A change of law that waits: what it does, whose it is, until when, and its stop only where a key here may.
        let names = ["22222222222222222222222222222222": "Laptop"]
        let theirs = SessionNotices(notices: SessionNotices.empty.notices, waiting: [change()], mayCancelWaiting: true)
        let card = GateModel.notices(theirs, names: names, offersStopAll: false).first
        #expect(card?.id == "library.notice.waiting.efefefef" && card?.title == NoticeWords.keyBeingAdded)
        #expect(card?.lines.contains("Adds “Tablet” as a key.") == true && card?.lines.contains("Made by “Laptop”.") == true, "\(card?.lines ?? [])")
        #expect(card?.lines.contains { $0.hasPrefix("If this wasn’t you, tap Stop This Change before") } == true)
        #expect(card?.controls.map(\.action) == [.cancelChanges(theirs.waiting.map(\.id))])
        let ours = GateModel.notices(theirs, names: names, mine: ["22222222222222222222222222222222"], offersStopAll: false).first
        #expect(ours?.lines.contains(NoticeWords.madeWithKeyHeldHere) == true && ours?.lines.contains { $0.hasPrefix("If this wasn’t you") } == true,
                "a key held here can sign elsewhere too")
        let here = GateModel.notices(SessionNotices(notices: theirs.notices, waiting: theirs.waiting, mayCancelWaiting: true, madeHere: Set(theirs.waiting.map(\.id))),
                                     names: names, mine: ["22222222222222222222222222222222"], offersStopAll: false).first
        #expect(here?.lines.contains(NoticeWords.madeHere) == true && here?.lines.contains { $0.hasPrefix("If this wasn’t you") } == false)
        #expect(card?.lines.contains(NoticeWords.stopCounts) == true && card?.lines.contains(NoticeWords.stopsAll) == false, "no other change waits")
        // The core proves only a removal of one key to be all a change does. Any other card says that there may be more.
        #expect(card?.lines.contains { $0.hasPrefix("It may change other rules of your library too") } == true)
        let removal = WaitingChange(id: String(repeating: "ab", count: 32), by: "22222222222222222222222222222222", issuedMs: 1_000, dueMs: 260_000_000,
                                    dropsKeys: ["22222222222222222222222222222222"], removesKeyOnly: true)
        let only = GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, waiting: [removal]), names: names, offersStopAll: false).first
        #expect(only?.lines.first == "Removes “Laptop” as a key." && only?.lines.contains { $0.hasPrefix("It may change other rules") } == false)
        let watched = GateModel.notices(SessionNotices(notices: SessionNotices.empty.notices, waiting: [change()]), names: names, offersStopAll: false).first
        #expect(watched?.controls.isEmpty == true, "a device whose key may not call it off offers no stop")
    }

    /// The removal follow-up (§17.5): when a controller's removal activated, what it admitted since the anchor is listed,
    /// with one action that removes it all and one that keeps it; each reaches the session with the activation's seq.
    @Test func aRemovalFollowUpListsWhatTheRemovedKeyAdmittedAndOffersOneAction() async throws {
        var duties = HostDuties()
        duties.removals = [RemovalFollowUp(seq: 12, removed: ["66666666666666666666666666666666"],
            members: [.init(id: "77777777777777777777777777777777", label: "Unknown phone")],
            controllers: [.init(id: "88888888888888888888888888888888", label: "Laptop")])]
        let cards = GateModel.notices(.empty, duties: duties, offersStopAll: false)
        let card = try #require(cards.first { $0.id == "library.notice.removal.12" })
        #expect(card.lines.contains("Devices, apps and agents it let in: “Unknown phone”.") && card.lines.contains("Keys it added: “Laptop”."))
        #expect(card.lines.first?.contains("66666666") == false, "the removed key is named, not shown by ID")
        #expect(card.controls.map(\.action) == [.removeFollowUp(12), .keepFollowUp(12)])
        #expect(card.controls[0].weight == .destructive && card.controls[0].identifier == "library.notice.removeFollowUp.12")
        #expect(!GateModel.notices(.empty, duties: .none, offersStopAll: false).contains { $0.id.hasPrefix("library.notice.removal") }, "no removal, no card")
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

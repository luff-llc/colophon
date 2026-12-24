@testable import ColophonHosts
import ColophonSession
import Foundation
import os
import Testing

/// Waiting changes told of while the app is not in front: once each, whatever happens in between.
struct WaitingChangesToldTests {
    /// The notifications shown, and an app that can come to the front.
    private final class Screen: Sendable {
        private struct State { var shown: [String] = []; var inFront = false; var allowed = true; var times = 0; var comesToFront = false; var visits = false; var fails = false; var interrupts = false }
        private let state = OSAllocatedUnfairLock(initialState: State())
        var shown: [String] { state.withLock { $0.shown } }
        var inFront: Bool { get { state.withLock { $0.inFront } } set { state.withLock { $0.inFront = newValue } } }
        var allowed: Bool { get { state.withLock { $0.allowed } } set { state.withLock { $0.allowed = newValue } } }
        var comesToFront: Bool { get { state.withLock { $0.comesToFront } } set { state.withLock { $0.comesToFront = newValue } } }
        /// The app comes to the front and leaves again while one is shown.
        var visits: Bool { get { state.withLock { $0.visits } } set { state.withLock { $0.visits = newValue } } }
        var fails: Bool { get { state.withLock { $0.fails } } set { state.withLock { $0.fails = newValue } } }
        /// The app comes to the front while the system is asked whether one may be shown.
        var interrupts: Bool { get { state.withLock { $0.interrupts } } set { state.withLock { $0.interrupts = newValue } } }
        func told(_ file: URL) -> WaitingChangesTold {
            WaitingChangesTold(file: file, front: { self.state.withLock { .init(now: $0.inFront, times: $0.times) } }) { identifier, _ in
                try await Task.sleep(for: .milliseconds(5))
                return try self.state.withLock {
                    if $0.fails { throw CocoaError(.fileWriteUnknown) }
                    guard $0.allowed else { return false }
                    if $0.interrupts { $0.inFront = true; $0.times += 1; return false }
                    $0.shown.append(identifier)
                    if $0.comesToFront { $0.inFront = true; $0.times += 1 }
                    if $0.visits { $0.times += 1 }
                    return true
                }
            }
        }
    }
    private static func folder() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString) }
    private static func notices(_ ids: [String], madeHere: Set<String> = []) -> SessionNotices {
        SessionNotices(notices: SessionNotices.empty.notices, waiting: ids.map { WaitingChange(id: $0, by: "k", issuedMs: 0, dueMs: 5_000, homes: true) },
                       mayCancelWaiting: true, madeHere: madeHere)
    }

    @Test func eachChangeIsToldOnceAlsoByTwoSyncsAtOnceAndAfterARelaunch() async {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json"), told = screen.told(file)
        async let first: Void = told.tell(Self.notices(["a", "b"]), library: "one")
        async let second: Void = told.tell(Self.notices(["a", "b"]), library: "one")
        _ = await (first, second)
        #expect(screen.shown == ["colophon.waiting.one.a", "colophon.waiting.one.b"])
        await screen.told(file).tell(Self.notices(["a", "b", "c"]), library: "one")
        #expect(screen.shown.count == 3 && screen.shown.last == "colophon.waiting.one.c")
        await told.tell(Self.notices(["a"]), library: "two")
        #expect(screen.shown.last == "colophon.waiting.two.a", "another library's changes are its own")
    }

    /// A stop after a notification was shown and before it was noted repeats it with the same identifier: it takes the
    /// first one's place.
    @Test func aStopBeforeItIsNotedRepeatsItInItsPlace() async throws {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json")
        await screen.told(file).tell(Self.notices(["a"]), library: "one")
        try FileManager.default.removeItem(at: file)
        await screen.told(file).tell(Self.notices(["a"]), library: "one")
        #expect(screen.shown.count == 2 && Set(screen.shown).count == 1)
    }

    @Test func manyWaitingChangesAreEachToldOnceAndForgottenWhenTheyNoLongerWait() async throws {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("told.json"), told = screen.told(file), ids = (0..<101).map { "c\($0)" }
        for _ in 0..<2 { await told.tell(Self.notices(ids), library: "one") }
        #expect(screen.shown.count == 101)
        await told.tell(Self.notices([]), library: "one")
        #expect(try JSONDecoder().decode([String: Set<String>].self, from: Data(contentsOf: file)).isEmpty)
    }

    /// In front nothing is sent. An app that comes to the front while one is sent hasn't surely shown it: it isn't noted.
    @Test func inFrontNothingCountsAsTold() async {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let told = screen.told(folder.appendingPathComponent("told.json"))
        screen.inFront = true
        await told.tell(Self.notices(["a", "b"]), library: "one")
        #expect(screen.shown.isEmpty)
        screen.inFront = false; screen.comesToFront = true
        await told.tell(Self.notices(["a", "b"]), library: "one")
        #expect(screen.shown == ["colophon.waiting.one.a"])
        screen.inFront = false; screen.comesToFront = false; screen.visits = true
        await told.tell(Self.notices(["a", "b"]), library: "one")
        #expect(screen.shown.count == 3, "back in the background, but it was in front meanwhile: each is tried, none is noted")
        screen.visits = false
        await told.tell(Self.notices(["a", "b"]), library: "one")
        #expect(screen.shown.suffix(2) == ["colophon.waiting.one.a", "colophon.waiting.one.b"] && screen.shown.count == 5)
    }

    /// What the front held back is told of when the app leaves it, where it still waits, and nothing else is.
    @Test func whatTheFrontHeldBackIsToldOnLeavingIt() async {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let told = screen.told(folder.appendingPathComponent("told.json"))
        await told.leftFront(Self.notices(["a"]), library: "one")
        #expect(screen.shown.isEmpty, "no round left it")
        screen.comesToFront = true
        await told.tell(Self.notices(["a", "b", "c"]), library: "one")
        #expect(screen.shown == ["colophon.waiting.one.a"])
        screen.inFront = false; screen.comesToFront = false
        // Meanwhile the person stopped b, and d came without a home's word.
        await told.leftFront(Self.notices(["a", "c", "d"]), library: "one")
        #expect(screen.shown.suffix(2) == ["colophon.waiting.one.a", "colophon.waiting.one.c"] && screen.shown.count == 3)
        await told.leftFront(Self.notices(["a", "c", "d"]), library: "one")
        #expect(screen.shown.count == 3)
        screen.interrupts = true
        await told.tell(Self.notices(["e", "f"]), library: "two")
        #expect(screen.shown.count == 3)
        screen.inFront = false; screen.interrupts = false
        await told.leftFront(Self.notices(["e", "f"]), library: "two")
        #expect(screen.shown.suffix(2) == ["colophon.waiting.two.e", "colophon.waiting.two.f"] && screen.shown.count == 5)
        await told.tell(Self.notices(["a", "c", "d"]), library: "one")
        #expect(screen.shown.count == 6 && screen.shown.last == "colophon.waiting.one.d")
    }

    /// When the file can't be written, this launch still knows what it told.
    @Test func aFailedWriteRepeatsNothingInThisLaunch() async throws {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data().write(to: folder)
        let told = screen.told(folder.appendingPathComponent("told.json"))
        for _ in 0..<2 { await told.tell(Self.notices(["a"]), library: "one") }
        #expect(screen.shown.count == 1)
        // Once there is room again, the next sync saves it for the next launch.
        try FileManager.default.removeItem(at: folder)
        await told.tell(Self.notices(["a"]), library: "one")
        await screen.told(folder.appendingPathComponent("told.json")).tell(Self.notices(["a"]), library: "one")
        #expect(screen.shown.count == 1)
    }

    @Test func withoutPermissionOrWhenShowingFailsNothingIsNoted() async {
        let folder = Self.folder(), screen = Screen()
        defer { try? FileManager.default.removeItem(at: folder) }
        let told = screen.told(folder.appendingPathComponent("told.json"))
        screen.allowed = false
        await told.tell(Self.notices(["a"]), library: "one")
        screen.allowed = true; screen.fails = true
        await told.tell(Self.notices(["a"]), library: "one")
        #expect(screen.shown.isEmpty)
        screen.fails = false
        await told.tell(Self.notices(["a"]), library: "one")
        #expect(screen.shown == ["colophon.waiting.one.a"])
    }

    /// The words name nobody, promise no stop, and carry a date.
    @Test func everyKindOfWaitingChangeHasItsWords() {
        func pending(_ id: String, vetoable: Bool, fullSet: Bool = false) -> Pending {
            Pending(digest: id, by: "Laptop", signers: [Signer(id: "k", label: "Laptop")], issuedMs: 0, anchorSeq: 1, firstSeenSeq: 1, dueMs: 9_000_000,
                    vetoDeadlineMs: 5_000_000, fullSet: fullSet, components: ["controllers"], removes: [], adds: ["k2"], vetoes: [], vetoable: vetoable)
        }
        let changes = [WaitingChange(id: "key", by: "k", issuedMs: 0, dueMs: 7_000_000, addsKeys: [.init(id: "k3", label: "Tablet")]),
                       WaitingChange(id: "drop", by: "k", issuedMs: 0, dueMs: 7_000_000, dropsKeys: ["k3"]),
                       WaitingChange(id: "homes", by: "k", issuedMs: 0, dueMs: 7_000_000, homes: true),
                       WaitingChange(id: "access", by: "k", issuedMs: 0, dueMs: 7_000_000, admits: [.init(id: "m", label: "Phone")]),
                       WaitingChange(id: "mine", by: "k", issuedMs: 0, dueMs: 7_000_000, homes: true)]
        let notices = Notices(pending: [pending("p1", vetoable: true), pending("p2", vetoable: false, fullSet: true)], activations: [], owed: [],
                              controllersWithoutSlot: [], vaultRetiring: false, noHome: false)
        func date(_ seconds: Double) -> String { Date(timeIntervalSince1970: seconds).formatted(date: .abbreviated, time: .shortened) }
        let all = GateModel.waitingNotifications(SessionNotices(notices: notices, waiting: changes, mayCancelWaiting: true, madeHere: ["mine"]))
        let words = Dictionary(uniqueKeysWithValues: all.map { ($0.change, $0) })
        #expect(Set(words.keys) == ["p1", "p2", "key", "drop", "homes", "access"], "the one made here is left out")
        #expect(Set(["key", "drop", "homes", "access"].map { words[$0]?.title }).count == 4)
        #expect(words["p1"]?.body == "It can take effect from about \(date(9_000)). If you don’t know of it, open the app now.")
        #expect(words["homes"]?.body == "It can take effect from about \(date(7_000)). If you don’t know of it, open the app now.")
        let unrecorded = Pending(digest: "p3", by: "k", signers: [], issuedMs: 0, anchorSeq: 1, firstSeenSeq: nil, dueMs: nil, vetoDeadlineMs: nil,
                                 fullSet: nil, components: ["controllers"], removes: [], adds: ["k2"], vetoes: [], vetoable: false)
        #expect(GateModel.waitingNotifications(SessionNotices(notices: Notices(pending: [unrecorded], activations: [], owed: [], controllersWithoutSlot: [],
                                                                               vaultRetiring: false, noHome: false))).isEmpty, "told of once it has a time")
        let ours = GateModel.waitingNotifications(SessionNotices(notices: notices, waiting: changes), mine: ["k2", "k3"])
        #expect(ours.filter { ["p1", "key"].contains($0.change) }.allSatisfy { $0.title == "Your new key is waiting" }, "the card's own title")
        // Only a change of keys is called one.
        for (components, title) in [(["homes", "policy"], "A change to your library is waiting"), (["policy"], "A change to your library is waiting"),
                                    (["homes"], "A change to your library’s homes is waiting"), (["homes", "keyring"], "A change to your library’s keys is waiting")] {
            let change = Pending(digest: "p4", by: "k", signers: [], issuedMs: 0, anchorSeq: 1, firstSeenSeq: 1, dueMs: 1, vetoDeadlineMs: nil,
                                 fullSet: nil, components: components, removes: [], adds: [], vetoes: [], vetoable: false)
            #expect(GateModel.waitingNotifications(SessionNotices(notices: Notices(pending: [change], activations: [], owed: [], controllersWithoutSlot: [],
                                                                                   vaultRetiring: false, noHome: false))).map(\.title) == [title])
        }
        for change in words.values { #expect(!["Laptop", "Tablet", "Phone"].contains { (change.title + change.body).contains($0) }) }
    }
}

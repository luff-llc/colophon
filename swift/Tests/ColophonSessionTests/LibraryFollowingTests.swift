import ColophonKit
import Foundation
import Testing
@testable import ColophonSession

/// Who follows the library, who a change would leave behind, and this app's own access: what the engine's lists mean
/// here, the person's word for a change, and the words.
struct LibraryFollowingTests {
    private let words = LibraryFlowWords(appName: "Tawny", collection: "library", items: "articles", device: "iPhone")
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func grant(_ namespaces: [String], writes: [String], readable: [String], writable: [String],
                       limited: Bool = false) -> AccountGrant {
        AccountGrant(namespaces: namespaces, declaredWritable: writes, limited: limited, readable: readable, writable: writable,
                     proposalOnly: [], expires: nil, writeBudget: nil, import: false)
    }

    // MARK: Followers

    @Test func oneDeviceShowsItsWorstAppAndItsNewestCall() throws {
        let rows = try LibraryFollower.list("""
        [{"id":"m1","key":false,"label":"iPad","app":"Fawn","version":"2.0 (9)","lastMs":3000,"behind":0,"sinceMs":null,"follows":"current"},
         {"id":"m1","key":false,"label":"iPad","app":"Tawny","version":"1.2 (3)","lastMs":2000,"behind":2,"sinceMs":1000,"follows":"needsUpdate"},
         {"id":"k1","key":true,"label":"iPad","app":"","version":"","lastMs":4000,"behind":1,"sinceMs":1500,"follows":"stuck"},
         {"id":"m2","key":false,"label":"Mac","app":"Tawny","version":"","lastMs":500,"behind":1,"sinceMs":400,"follows":"away"}]
        """)
        let iPad = rows.standing(of: ["m1", "k1"])
        #expect(iPad.following == .needsUpdate(since: Date(timeIntervalSince1970: 1)))
        #expect(iPad.app == "Tawny")
        #expect(iPad.lastSeen == Date(timeIntervalSince1970: 4))
        #expect(rows.standing(of: ["k1"]).following == .stopped(since: Date(timeIntervalSince1970: 1.5)))
        #expect(rows.standing(of: ["k1"]).app == nil)
        #expect(rows.standing(of: ["m2"]).following == .away)
        let unknown = rows.standing(of: ["m3"])
        #expect(unknown.following == nil)
        #expect(unknown.lastSeen == nil)
    }

    /// Two apps can stand under one ID, and a device no home has met says nothing about itself.
    @Test func leftBehindRowsKeepAppsApart() throws {
        let shown = try LeftBehindRow.list("""
        [{"id":"m1","label":"iPad","app":"Tawny","version":"1.2 (3)","lastMs":1000},
         {"id":"m1","label":"iPad","app":"Fawn","version":"","lastMs":2000,"follows":true},
         {"id":"m2","label":"Mac","app":"","version":"","lastMs":null},
         {"id":"h1","label":"Attic","app":"","version":"","lastMs":null,"follows":false,"home":true}]
        """).map(\.shown)
        #expect(Set(shown.map(\.id)).count == 4)
        #expect(shown.map(\.isHome) == [false, false, false, true])
        #expect(shown[0].version == "1.2 (3)")
        #expect(shown.map(\.stillFollows) == [false, true, false, false])
        #expect(shown[2] == LibraryLeftBehind(id: "m2", name: "Mac"))
    }

    @Test func versionsNameTheBuild() {
        #expect(SessionConfiguration.appVersion(short: "1.2", build: "34") == "1.2 (34)")
        #expect(SessionConfiguration.appVersion(short: "1.2", build: nil) == "1.2")
        #expect(SessionConfiguration.appVersion(short: nil, build: nil) == "")
    }

    /// Released apps that may share the folder can't read a pack, and an old one may be on no list: turning this on is a
    /// decision of its own, not something `mayPack` brings.
    @Test func noLooseRecordsArePackedYet() {
        #expect(!SessionWorker.makesPacks)
    }

    // MARK: This app's own access

    @Test func ownAccessEndsOnlyWhenTheLibraryTookIt() {
        let own = ["reading.saved", "library", ColophonSession.deviceNamespace]
        let all = ["reading.saved", "library", "notes"]
        let whole = grant(all, writes: all, readable: all, writable: all)
        #expect(OwnAccess(own: own, grant: whole) == nil)
        // Another app's part ended: nothing about this one.
        let others = grant(all, writes: all, readable: ["reading.saved", "library"], writable: ["reading.saved", "library"])
        #expect(OwnAccess(own: own, grant: others) == nil)
        // A part this device was never let in to is not a loss.
        let never = grant(["library"], writes: ["library"], readable: ["library"], writable: ["library"])
        #expect(OwnAccess(own: own, grant: never) == nil)
        // The whole device was limited by a person.
        let limited = grant(all, writes: all, readable: [], writable: [], limited: true)
        #expect(OwnAccess(own: own, grant: limited) == nil)

        let gone = grant(all, writes: all, readable: ["notes"], writable: ["notes"])
        #expect(OwnAccess(own: own, grant: gone) != nil)
        let readOnly = grant(all, writes: all, readable: all, writable: ["notes"])
        #expect(OwnAccess(own: own, grant: readOnly) != nil)
    }

    /// Giving access back lists everything the device was let in with, so its other apps keep theirs.
    @Test func givingBackListsTheWholeDevice() {
        let all = ["reading.saved", "notes", "reading.books"]
        let lost = grant(all, writes: ["reading.saved", "notes"], readable: ["notes"], writable: ["notes"])
        let scope = DeviceLibraryFlow.declaredScope(lost)
        #expect(scope == ["reading.saved": "write", "notes": "write", "reading.books": "read"])
    }

    // MARK: The person's word

    @Test func aWordCoversOnlyTheChangeItWasGivenFor() async {
        let seen = await LeavingBehindWord.$agreed.withValue(["m1"]) { () async -> [Set<String>] in
            let given = LeavingBehindWord.agreed
            let withheld = await LeavingBehindWord.withheld { () async -> Set<String> in LeavingBehindWord.agreed }
            return [given, withheld]
        }
        #expect(seen == [["m1"], []])
        #expect(LeavingBehindWord.agreed.isEmpty)
        let both = await LeavingBehindWord.$agreed.withValue(["m1"]) {
            await LeavingBehindWord.given([LibraryLeftBehind(id: "m2", name: "Mac")]) { () async -> Set<String> in LeavingBehindWord.agreed }
        }
        #expect(both == ["m1", "m2"])
    }

    @MainActor private final class Runs { var agreed: [Set<String>] = [] }

    @Test @MainActor func aChangeThatLeavesDevicesBehindWaitsForTheWord() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let flow = fixture.flow(fixture.app("Maker"), named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let iPad = LibraryLeftBehind(id: "m1/Tawny", name: "iPad", app: "Tawny")
        let runs = Runs()
        func change() async {
            await flow.manage { _ in
                runs.agreed.append(LeavingBehindWord.agreed)
                guard LeavingBehindWord.agreed == [iPad.id] else { throw SessionError.leavesBehind([iPad]) }
            }
        }

        await change()
        #expect(flow.leavingBehind?.who == [iPad])
        #expect(flow.notice == nil)
        #expect(!flow.isWorking)
        flow.keepEveryone()
        #expect(flow.leavingBehind == nil)
        await flow.continueLeavingBehind()
        #expect(runs.agreed == [[]])

        await change()
        await flow.continueLeavingBehind()
        #expect(flow.leavingBehind == nil)
        #expect(flow.notice == nil)
        #expect(runs.agreed == [[], [], [iPad.id]])

        // Nobody to name: an ordinary failure, never an empty question.
        await flow.manage { _ in throw SessionError.leavesBehind([]) }
        #expect(flow.leavingBehind == nil)
        #expect(flow.notice?.kind == .couldNotFinish)
    }

    @MainActor private final class Parts { var first = 0, rest: [Set<String>] = [], left: LibraryNotice? }

    /// Removing a device and then its key are two changes: the word for the second doesn't make the first again.
    @Test @MainActor func theWordForTheRestOfAChangeRunsOnlyTheRest() async throws {
        let fixture = try DeviceLibraryFlowTests.Fixture()
        let flow = fixture.flow(fixture.app("Maker"), named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let home = LibraryLeftBehind(id: "home", name: "Study")
        let parts = Parts()
        await flow.manage { session in
            parts.first += 1
            try await flow.finish(in: session) { _ in
                parts.rest.append(LeavingBehindWord.agreed)
                guard LeavingBehindWord.agreed == [home.id] else { throw SessionError.leavesBehind([home]) }
            }
        }
        #expect(flow.leavingBehind?.who == [home] && flow.notice == nil && !flow.isWorking)
        await flow.continueLeavingBehind()
        #expect(parts.first == 1 && parts.rest == [[], [home.id]])
        #expect(flow.leavingBehind == nil && flow.notice == nil)

        // Another library is open by the time the person answers: nothing runs there, and they are told.
        func ask() async {
            await flow.manage { session in
                try await flow.finish(in: session) { _ in
                    parts.rest.append(LeavingBehindWord.agreed)
                    throw SessionError.leavesBehind([home])
                }
            }
        }
        let other = fixture.flow(fixture.app("Other", items: MemoryKeychainItems()), named: "Other")
        await other.start()
        let elsewhere = try #require(other.session)
        defer { elsewhere.stopSync() }
        try #require(elsewhere.libraryID != session.libraryID)
        await ask()
        flow.session = elsewhere
        await flow.continueLeavingBehind()
        #expect(parts.rest.count == 3 && flow.notice != nil && flow.leavingBehind == nil)
        // No library is open: nothing runs.
        flow.session = session
        await ask()
        flow.session = nil
        await flow.continueLeavingBehind()
        #expect(parts.rest.count == 4 && flow.leavingBehind == nil)
        flow.session = session

        // What stays undone is said once the person keeps everyone, or does something else that says nothing itself; not
        // once it is seen to, nor in another library.
        let left = LibraryNotice(kind: .removedDeviceKeyStays(device: "iPad", key: "iPad", isLastOwner: false))
        parts.left = left
        func askLeaving() async {
            await flow.manage { session in
                try await flow.finish(in: session, undone: { _ in parts.left }) { _ in throw SessionError.leavesBehind([home]) }
            }
        }
        await askLeaving()
        #expect(flow.leavingBehind != nil && flow.notice == nil)
        flow.keepEveryone()
        #expect(flow.leavingBehind == nil && flow.notice == left)
        await askLeaving()
        await flow.manage { _ in }
        #expect(flow.leavingBehind == nil && flow.notice == left)
        await askLeaving()
        await flow.manage { _ in parts.left = nil }
        #expect(flow.leavingBehind == nil && flow.notice == nil)
        parts.left = left
        await askLeaving()
        flow.session = elsewhere
        flow.keepEveryone()
        #expect(flow.notice == nil)
        flow.session = session
        // A failure says it too, instead of only that something failed.
        await flow.manage { session in
            try await flow.finish(in: session, undone: { _ in parts.left }) { _ in throw SessionError.notReady }
        }
        #expect(flow.leavingBehind == nil && flow.notice == left && flow.lastFailure != nil)

        // Any other failure is told as before.
        await flow.manage { session in try await flow.finish(in: session) { _ in throw SessionError.notReady } }
        #expect(flow.leavingBehind == nil && flow.notice != nil)
    }

    // MARK: Words

    @Test func theQuestionNamesWhoAndWhatToDo() {
        let iPad = LibraryLeftBehind(id: "a", name: "Sam’s iPad", app: "Tawny", version: "1.2 (3)", lastSeen: now)
        let agent = LibraryLeftBehind(id: "b", name: "Reading assistant")
        let one = words.leavingBehind(LibraryLeavingBehind(who: [iPad]), now: now)
        #expect(one.title == "“Sam’s iPad” would stop getting changes")
        #expect(one.message.hasPrefix("Tawny 1.2 on “Sam’s iPad” (last seen today) couldn’t read anything new"))
        let two = words.leavingBehind(LibraryLeavingBehind(who: [iPad, agent]), now: now)
        #expect(two.title == "2 devices would stop getting changes")
        #expect(two.message.contains("“Reading assistant”"))
        let many = words.leavingBehind(LibraryLeavingBehind(who: (1...9).map { LibraryLeftBehind(id: "\($0)", name: "Mac \($0)") }), now: now)
        #expect(many.message.contains("5 more"))
        #expect(!many.message.contains("Mac 5"))
    }

    /// A device that goes on following the library is never said to stop.
    @Test @MainActor func aDeviceThatOnlyMissesThisChangeIsToldApart() {
        let iPad = LibraryLeftBehind(id: "a", name: "iPad", app: "Tawny", stillFollows: true)
        let mac = LibraryLeftBehind(id: "b", name: "Mac")
        let one = words.leavingBehind(LibraryLeavingBehind(who: [iPad]), now: now)
        #expect(one.title == "“iPad” won’t show these changes")
        #expect(one.message.hasPrefix("Tawny on “iPad” won’t show these changes until the app there is updated."))
        #expect(!one.message.contains("couldn’t read"))
        let both = words.leavingBehind(LibraryLeavingBehind(who: [iPad, mac]), now: now)
        #expect(both.title == "“Mac” would stop getting changes")
        #expect(both.message.hasPrefix("“Mac” couldn’t read anything new"))
        #expect(both.message.contains("Tawny on “iPad” won’t show these changes"))
        #expect(LibraryActionModel.words(for: SessionError.leavesBehind([iPad])) == NoticeWords.wontShow)
        #expect(LibraryActionModel.words(for: SessionError.leavesBehind([iPad, mac])) == NoticeWords.leavesBehind)
    }

    /// A home that can't take a removal is no device that stops: the person hears what going ahead means.
    @Test @MainActor func aHomeThatCannotTakeARemovalIsNamedAsAHome() {
        let attic = LibraryLeftBehind(id: "h", name: "Attic", isHome: true)
        let asked = words.leavingBehind(LibraryLeavingBehind(who: [attic]), now: now)
        #expect(asked.title == "Go ahead without “Attic”?")
        #expect(asked.message.contains("won’t take this change") && asked.message.contains("may still answer"))
        #expect(LibraryActionModel.words(for: SessionError.leavesBehind([attic])) == NoticeWords.homeNeedsUpdate("Attic"))
    }

    @Test func onlyAppsThatStoppedGetALine() {
        #expect(words.followingLine(nil, app: nil) == nil)
        #expect(words.followingLine(.current, app: "Tawny") == nil)
        #expect(words.followingLine(.away, app: "Tawny") == nil)
        #expect(words.followingLine(.needsUpdate(since: now), app: "Tawny", now: now)
                == "It hasn’t had your library’s changes since today. Update Tawny there.")
        #expect(words.followingLine(.stopped(since: nil), app: nil)?.contains("Open the app there") == true)
    }

    @Test func endedAccessOffersTheWayBackOnlyWithAKey() {
        let here = words.ownAccessEnded(LibraryOwnAccessEnded(removed: true, canGiveBack: true))
        #expect(here.title == "Tawny’s access was removed")
        #expect(here.action == "Give Access Back")
        let elsewhere = words.ownAccessEnded(LibraryOwnAccessEnded(removed: false, canGiveBack: false))
        #expect(elsewhere.title == "Tawny’s access ended or was removed")
        #expect(elsewhere.action == nil)
        #expect(elsewhere.message.contains("On a device that holds a key") && !elsewhere.message.contains("give the access back"))
    }

    @Test func anAppThatCannotFollowSaysUpdateInsteadOfNotSyncing() {
        let home = LibraryHome(name: "Home", address: URL(string: "https://home.example")!, isDefault: true)
        let said = words.cannotFollow(since: now)
        #expect(words.rowStatus(.updateNeeded(lastSynced: now), home: home) == said.title)
        #expect(words.syncLine(.updateNeeded(lastSynced: nil), now: now) == said.message)
        #expect(said.title == "Update Tawny to keep syncing")
    }

    @Test @MainActor func aNoticeCardSaysWhyNothingChanged() {
        #expect(LibraryActionModel.words(for: SessionError.leavesBehind([])) == NoticeWords.leavesBehind)
        #expect(LibraryActionModel.words(for: SessionError.homeNeedsUpdate("Attic")).hasPrefix("“Attic” needs an update first."))
        #expect(DeviceLibraryFlow.notice(for: SessionError.homeNeedsUpdate("Attic")) == .homeNeedsUpdate(name: "Attic"))
    }
}

import ColophonKit
import Foundation
import Testing
@testable import ColophonSession

/// Whether a home, or an app that asks to come in, is new enough for a library: asked before anything is made for the
/// home, and told to the person before they let the app in.
@MainActor struct LibraryReadsTests {
    private final class Asked: @unchecked Sendable {
        private let lock = NSLock()
        private var seen = 0
        var count: Int { lock.withLock { seen } }
        func note() { lock.withLock { seen += 1 } }
    }
    private func configuration(_ home: SimHome, asked: Asked = Asked()) -> HomeConfiguration {
        HomeConfiguration(endpoint: URL(string: home.base + "/")!, label: "Attic", request: { account in
            asked.note()
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: home.now() - 5000)
        }, transport: home)
    }

    @Test(arguments: [nil, "0", "1; colophon/0.8.0"] as [String?])
    func aHomeThatIsTooOldStopsANewLibraryBeforeItIsMade(reads: String?) async {
        let home = SimHome(), asked = Asked()
        home.reads = reads
        let device = Device(homes: [configuration(home, asked: asked)], createWithoutHome: false)
        await device.session.create()
        #expect(device.session.phase == .noLibrary, "\(device.session.phase)")
        #expect(device.session.refusedCreate == .homeNeedsUpdate("Attic"))
        #expect(device.session.lastError?.contains("“Attic” needs an update first") == true)
        #expect(asked.count == 0, "the home was asked to keep nothing")
        #expect(home.requestLog == ["GET /head"])
        #expect(!device.medium.snapshot().keys.contains { $0.hasPrefix("authority/") }, "nothing was made")

        // Once it is updated, the same step goes through.
        home.reads = accountReadsHeader(app: "", version: "")
        await device.session.create()
        defer { device.session.stopSync() }
        #expect(device.session.phase == .ready, "\(device.session.phase)")
        #expect(device.session.refusedCreate == nil)
    }

    @Test func onlyAnAnswerSaysThatAHomeIsTooOld() async throws {
        let home = SimHome()
        let place = configuration(home)
        // It has no such library, and says all the same what it reads.
        try await LibraryReads.require(place, needs: LibraryReads.newLibrary)
        home.reads = "1"
        await #expect(throws: SessionError.homeNeedsUpdate("Attic")) { try await LibraryReads.require(place, needs: LibraryReads.newLibrary) }
        try await LibraryReads.require(place, needs: 1)
        home.reads = nil
        try await LibraryReads.require(place, needs: 0)
        // One that can't be reached is no older for it: the next step says so.
        home.online = false
        try await LibraryReads.require(place, needs: LibraryReads.newLibrary)
    }

    /// The first home that is behind can be one the change already let go: another one after it still stops the change.
    @Test func aHomeThatWasLetGoHidesNoOtherThatIsTooOld() {
        func home(_ id: String, _ label: String) -> Home {
            Home(id: id, label: label, status: .home, statusRaw: nil, endpoints: ["https://\(id).test/"], primary: true)
        }
        let study = home("h", "Study"), attic = home("j", "Attic")
        #expect(SessionWorker.homeBehind(own: [study, attic], heard: [], kept: ["h", "j"]) == "Study")
        #expect(SessionWorker.homeBehind(own: [study, attic], heard: [], kept: ["j"]) == "Attic")
        #expect(SessionWorker.homeBehind(own: [study], heard: [], kept: ["j"]) == nil)
        // One of the same name that stays is another home.
        #expect(SessionWorker.homeBehind(own: [study], heard: [], kept: ["i"]) == nil)
        // What the engine that makes the change heard itself counts too.
        #expect(SessionWorker.homeBehind(own: [study], heard: [attic], kept: ["j"]) == "Attic")
        #expect(SessionWorker.homeBehind(own: [], heard: [attic], kept: []) == "Attic")
    }

    @Test func aHomesAddressIsComparedInOneSpelling() {
        let kept = "https://home.example/v1/libraries/a/"
        for same in ["https://home.example/v1/libraries/a", "https://Home.Example:443/v1/libraries/a/"] {
            #expect(SessionWorker.place(same) == SessionWorker.place(kept), "\(same)")
        }
        for other in ["https://home.example:8443/v1/libraries/a/", "https://home.example/v1/libraries/A/", "http://home.example/v1/libraries/a/"] {
            #expect(SessionWorker.place(other) != SessionWorker.place(kept), "\(other)")
        }
        #expect(SessionWorker.place("https://home.example:8443/a") == SessionWorker.place("https://HOME.example:8443/a/"))
    }

    @Test func theHeaderIsFoundHoweverItIsWritten() {
        #expect(LibraryReads.said(in: [Header(name: "colophon-reads", value: "2; Tawny/1.0")]) == 2)
        #expect(LibraryReads.said(in: [Header(name: "ETag", value: "3")]) == 0)
        #expect(LibraryReads.newLibrary > 0)
    }

    @Test func anAppIsTooOldOnlyWhenItSaysSo() {
        #expect(LibraryAppAge(reads: nil, needs: 0) == .fine)
        #expect(LibraryAppAge(reads: 0, needs: 0) == .fine)
        #expect(LibraryAppAge(reads: 3, needs: 3) == .fine)
        #expect(LibraryAppAge(reads: 4, needs: 3) == .fine)
        #expect(LibraryAppAge(reads: 2, needs: 3) == .tooOld)
        #expect(LibraryAppAge(reads: nil, needs: 3) == .unknown)
    }

    @Test func theScreenWarnsAndStillLetsIn() async throws {
        let words = LibraryFlowWords(appName: "Tawny", collection: "library", items: "articles", device: "iPhone")
        let flow = PreviewLibraryFlow()
        let fine = try #require(await flow.read(code: "preview-request", from: .camera))
        #expect(words.appAge(fine) == nil)
        flow.appAge = .tooOld
        let old = try #require(await flow.read(code: "preview-request", from: .camera))
        #expect(words.appAge(old) == "The app on “Sam’s iPad” is too old for your library. It won’t open your library until it’s updated.")
        #expect(!flow.wasAllowed(old))
        await flow.allow(old)
        #expect(flow.wasAllowed(old))
        var waiting = PreviewLibraryFlow.sampleJoinRequest()
        waiting.appAge = .unknown
        #expect(words.appAge(waiting) == "Make sure the app on “Sam’s iPad” is up to date. An older version can’t open your library.")
    }

    /// A home's inbox: what the app that asks reads goes along with its request, and comes back beside it.
    private final class Inbox: HomeTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var said: [String?] = []
        var headers: [String?] { lock.withLock { said } }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            let body: String
            if request.method == .get, request.url.hasSuffix("/requests") {
                body = #"{"requests":[{"id":"a","request":"e30=","askedMs":1000,"endsMs":2000,"reads":2},"#
                    + #"{"id":"b","request":"e30=","askedMs":1000,"endsMs":2000,"reads":null}]}"#
            } else if request.method == .get {
                body = #"{"label":"iPad","endsMs":2000,"answer":null,"request":"e30=","reads":1}"#
            } else {
                lock.withLock { said.append(request.headers.first { $0.name == LibraryReads.header }?.value) }
                body = #"{"askedMs":1000,"endsMs":2000}"#
            }
            return HttpAnswer(status: 200, headers: [], body: Data(body.utf8))
        }
    }
    @Test func theInboxCarriesWhatTheAppReads() async throws {
        let inbox = Inbox()
        let base = try #require(URL(string: "https://home.example/v1/libraries/a"))
        let reads = accountReadsHeader(app: "Tawny", version: "1.2 (3)")
        _ = try await HomeInbox.post(request: Data(), base: base, transport: inbox, reads: reads)
        _ = try await HomeInbox.post(request: Data(), base: base, transport: inbox)
        try await HomeInbox.deliverMeeting(id: "m", request: Data(), place: "https://home.example/v1/meetings", transport: inbox, reads: reads)
        #expect(inbox.headers == [reads, nil, reads])
        let listed = try await HomeInbox.list(base: base, authorization: "Colophon x", transport: inbox)
        #expect(listed.map(\.reads) == [2, nil])
        let meeting = try await HomeInbox.readMeeting(id: "m", place: "https://home.example/v1/meetings", transport: inbox)
        #expect(meeting.reads == 1)
    }
}

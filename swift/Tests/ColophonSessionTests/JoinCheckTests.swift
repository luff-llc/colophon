import ColophonKeys
import Foundation
import Testing
@testable import ColophonSession

/// The check two devices show when a request to join did not come through the camera: the device that lets the other in
/// approves nothing until the person has said that both show the same.
@MainActor struct JoinCheckTests {
    typealias Fixture = DeviceLibraryFlowTests.Fixture

    /// The homes of a test with the meeting place and the list of requests a real home keeps, which a test can make
    /// answer something else than it was given.
    final class Meetings: HomeTransport, @unchecked Sendable {
        private let homes: [SimHome]
        private let lock = NSLock()
        private var meetings: [String: [String: Any]] = [:]
        private var requests: [String: [String: [String: Any]]] = [:] // by library place, then by device
        private(set) var declined: [String] = []
        /// The request handed to the answering device in place of the one that was sent.
        var otherRequest: Data?
        /// Nothing answers.
        var offline = false
        /// A home at this address holds less of a history than it is asked for.
        var behind: String?
        /// Where that home's own head says its history ends.
        var behindEnds: UInt64 = 1
        /// The library that head is of.
        var behindOf = ""
        var openMeetings: Int { lock.withLock { meetings.count } }
        init(_ homes: SimHome...) { self.homes = homes }

        /// Every open meeting is answered with this library, as a device or a home that is wrong about its place would.
        func answerAll(account: String, home: String) {
            lock.withLock { for id in Array(meetings.keys) { meetings[id]?["answer"] = ["account": account, "home": home, "from": "iPad"] } }
        }

        private func answer(_ status: UInt32, _ value: Any) -> HttpAnswer {
            HttpAnswer(status: status, headers: [], body: (try? JSONSerialization.data(withJSONObject: value)) ?? Data())
        }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            if offline { throw HomeTransportError.offline("test") }
            if let handled = lock.withLock({ meeting(request) ?? inbox(request) }) { return handled }
            if offline { throw HomeTransportError.offline("test") }
            if let behind, request.url.hasPrefix(behind) {
                if request.url.hasSuffix("/head") { return answer(200, ["body": Data(#"{"account":"\#(behindOf)","authority":{"seq":\#(behindEnds)}}"#.utf8).base64EncodedString()]) }
                return answer(403, ["result": "unavailable"])
            }
            guard let home = homes.first(where: { request.url.hasPrefix($0.base) }) else { return answer(404, [String: Any]()) }
            return try await home.send(request)
        }
        private func meeting(_ request: HttpRequest) -> HttpAnswer? {
            guard let at = request.url.range(of: "/v1/meetings/") else { return nil }
            let parts = request.url[at.upperBound...].split(separator: "/").map(String.init)
            let id = parts[0], step = parts.count > 1 ? parts[1] : nil
            let body = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any] ?? [:]
            switch (request.method, step) {
            case (.put, nil):
                meetings[id] = ["label": body["label"] ?? "", "endsMs": Date().addingTimeInterval(600).timeIntervalSince1970 * 1000]
                return answer(201, meetings[id] ?? [:])
            case (.get, _), (.post, "answer"):
                guard meetings[id] != nil else { return answer(404, [String: Any]()) }
                if step == "answer" {
                    meetings[id]?["answer"] = body
                }
                return answer(200, meetings[id] ?? [:])
            case (.post, "request"):
                guard meetings[id] != nil else { return answer(404, [String: Any]()) }
                meetings[id]?["request"] = (otherRequest ?? request.body).base64EncodedString()
                return answer(200, meetings[id] ?? [:])
            default:
                meetings[id] = nil
                return answer(200, [String: Any]())
            }
        }
        private func inbox(_ request: HttpRequest) -> HttpAnswer? {
            guard let at = request.url.range(of: "/requests") else { return nil }
            let place = String(request.url[..<at.lowerBound]), rest = request.url[at.upperBound...].split(separator: "/").map(String.init)
            if request.method == .get, rest.isEmpty { return answer(200, ["requests": requests[place].map { $0.values.filter { $0["declinedMs"] == nil } } ?? []]) }
            if request.method == .post, rest.isEmpty {
                guard let info = try? accountRequestInfo(raw: request.body) else { return answer(422, [String: Any]()) }
                guard let ends = DeviceLibraryFlow.requestEnd(request.body) else { return answer(422, [String: Any]()) }
                let endsMs = ends.timeIntervalSince1970 * 1000, askedMs = endsMs - DeviceLibraryFlow.requestLifetime * 1000
                let row: [String: Any] = ["id": info.member, "request": request.body.base64EncodedString(), "askedMs": askedMs, "endsMs": endsMs]
                if let held = requests[place]?[info.member], held["request"] as? String == row["request"] as? String { return answer(200, held) }
                if let held = requests[place]?[info.member]?["askedMs"] as? Double, askedMs <= held { return answer(409, [String: Any]()) }
                requests[place, default: [:]][info.member] = row
                return answer(201, row)
            }
            if rest.last == "decline" {
                declined.append(rest[0])
                requests[place]?[rest[0]]?["declinedMs"] = Date().timeIntervalSince1970 * 1000
            }
            return requests[place]?[rest[0]].map { answer(200, $0) } ?? answer(404, [String: Any]())
        }
    }

    /// The place comes from the library's record and the home's answer, not from a person: nobody could add it today.
    @Test func aLibraryAtANumberOpensAndIsJoinedByAShortCode() async throws {
        let world = try await World(base: "https://10.1/v1/accounts/joined")
        #expect(world.owner.session?.libraryID == world.library)
        let (asking, waiting) = try await world.meet()
        #expect(asking.check == waiting.check)
    }

    /// The answer to a code names a place where no home can be, or one on this machine, which this app doesn't take.
    @Test(arguments: ["https://h\u{f6}me.example", "http://127.0.0.1:9999"]) func anAnswerWithNoPlaceToJoinEndsTheCode(home: String) async throws {
        let world = try await World()
        await world.joiner.askAnotherDevice()
        try #require(world.joiner.anotherDevice != nil)
        world.place.answerAll(account: world.library, home: home)
        await world.joiner.watchAnotherDevice(every: .milliseconds(20))
        #expect(world.joiner.anotherDevice?.hasEnded == true && world.joiner.session?.libraryID == world.own, "\(world.joiner.state)")
        await world.lock()
    }

    /// A library with a home on one device, and another device with a library and an item of its own.
    @MainActor struct World {
        let fixture: Fixture
        let home: SimHome
        let place: Meetings
        let owner: DeviceLibraryFlow
        let joiner: DeviceLibraryFlow
        let joinerApp: DeviceApp
        let ownerApp: DeviceApp
        let library: String
        let own: String

        init(joinerItems: MemoryKeychainItems = MemoryKeychainItems(), base: String = "https://home.example/v1/accounts/joined") async throws {
            fixture = try Fixture()
            home = SimHome(base: base)
            place = Meetings(home)
            var app = fixture.app("Owner", transport: place)
            app.deviceLabel = "iPad"
            ownerApp = app
            try await fixture.createHostedLibrary(in: ownerApp, withItem: true, home: home)
            owner = fixture.flow(ownerApp, named: "Owner")
            await owner.start()
            _ = try await fixture.publishedAddress(of: owner)
            library = try #require(owner.session?.libraryID)
            app = fixture.app("Joiner", folder: true, items: joinerItems, transport: place)
            app.deviceLabel = "iPhone"
            joinerApp = app
            joiner = fixture.flow(app, named: "Joiner")
            await joiner.start()
            let session = try #require(joiner.session)
            own = try #require(session.libraryID)
            _ = try await session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/mine")), title: "Mine"),
                                          observed: session.observedRevision)
        }

        /// Another app on the joining device: the same keychain, records of its own.
        func sibling() -> DeviceLibraryFlow {
            var app = joinerApp
            let folder = fixture.root.appendingPathComponent("Sibling")
            app.records = .folder(folder.appendingPathComponent("records"))
            app.privateContainer = folder.appendingPathComponent("private")
            return fixture.flow(app, named: "Sibling")
        }

        /// The joining device shows a short code and the other types it: what each then shows.
        func meet() async throws -> (asking: DeviceAsking, waiting: WaitingForDevice) {
            await joiner.askAnotherDevice()
            let code = try #require(joiner.anotherDevice?.code)
            async let asked = owner.letIn(shortCode: code)
            await joiner.watchAnotherDevice(every: .milliseconds(20))
            let asking = try #require(await asked, "\(String(describing: owner.letInProblem))")
            return (asking, try JoinCheckTests.waiting(joiner))
        }
        /// Starts They Match, then `answer` while it is under way, and returns once that answer is noted.
        func whileConfirming(_ asking: DeviceAsking, _ answer: @escaping @MainActor () async -> Void) async
            -> (confirming: Task<DeviceAsking?, Never>, answering: Task<Void, Never>) {
            var finished = false
            let confirming = Task { @MainActor in
                let confirmed = await owner.confirmCheck(of: asking)
                finished = true
                return confirmed
            }
            while !owner.isWorking, !finished { await Task.yield() }
            let answering = Task { @MainActor in await answer() }
            while owner.turnedAway != asking.reviewID, owner.pendingApproval != nil { await Task.yield() }
            return (confirming, answering)
        }
        func lock() async {
            await owner.session?.lock()
            await joiner.session?.lock()
        }
    }
    static func waiting(_ flow: DeviceLibraryFlow, _ line: Int = #line) throws -> WaitingForDevice {
        guard case .waiting(let waiting) = flow.state else {
            Issue.record("line \(line): expected to wait, got \(flow.state), notice \(String(describing: flow.notice))")
            throw SessionError.notReady
        }
        return waiting
    }

    /// A home that can't read the change yet doesn't have it, and reports no fault: the person hears that it wasn't sent.
    @Test func lettingInSaysWhenTheHomeDidNotTakeIt() async throws {
        let world = try await World()
        let (asking, _) = try await world.meet()
        let confirmed = try #require(await world.owner.confirmCheck(of: asking))
        world.home.answer = { request in
            guard request.method == .post, request.url.hasSuffix("/authority") else { return nil }
            return HttpAnswer(status: 422, headers: [], body: refusalBody("newerFormat"))
        }
        await world.owner.allow(confirmed)
        let session = try #require(world.owner.session)
        #expect(session.members.contains { $0.id == asking.id && $0.revokedAt == nil }, "\(String(describing: world.owner.notice))")
        #expect(session.homeFaults.isEmpty, "\(session.homeFaults)")
        #expect(world.owner.notice?.kind == .letInNotSent(name: "iPhone"))
        await world.lock()
    }

    /// By short code: allowed only after They Match, and then the library opens on the joining device.
    @Test func aShortCodeLetsInOnceBothDevicesShowTheSame() async throws {
        let world = try await World()
        let (asking, waiting) = try await world.meet()
        #expect(asking.check == waiting.check && asking.check?.count == 14 && asking.comparesCheck)
        #expect(waiting.check == (try accountRequestCheck(request: try #require(DeviceLibraryFlow.requestEnvelope(waiting.code)))))
        #expect(world.joiner.session == nil)

        await world.owner.allow(asking)
        #expect(world.owner.notice?.kind == .checkNotCompared(name: "iPhone"))
        #expect(!world.owner.devices.contains { $0.id == asking.id })
        await world.joiner.checkAgain()
        #expect(try Self.waiting(world.joiner).check == asking.check)

        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(world.owner.notice == nil && world.owner.devices.contains { $0.id == asking.id })
        // Let in, but the person hasn't said so here: nothing of the library is kept or opened, whatever its home answers.
        await world.joiner.checkAgain()
        let shown = try Self.waiting(world.joiner)
        #expect(shown.wasLetIn && shown.comparesCheck && shown.check == asking.check && world.joiner.session == nil)
        #expect(try world.joiner.keptApp(world.library).records.resolve().listing(prefix: "authority/").isEmpty)
        await world.joiner.joiningCheckMatches(shown)
        // It opened, and offers to bring in what this device had.
        #expect(world.joiner.journey?.pair == LibraryPair(source: world.own, kept: world.library), "\(world.joiner.state)")
        await world.lock()
    }

    /// Answered before the other device lets it in: it opens as soon as it is.
    @Test func theyMatchCountsBeforeBeingLetIn() async throws {
        let world = try await World()
        let (asking, waiting) = try await world.meet()
        #expect(waiting.comparesCheck && !waiting.wasLetIn)
        await world.joiner.joiningCheckMatches(waiting)
        #expect(try !Self.waiting(world.joiner).comparesCheck)
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        await world.joiner.checkAgain()
        #expect(world.joiner.journey?.pair.kept == world.library, "\(world.joiner.state)")
        await world.lock()
    }

    /// They Don't Match on the joining device, also after it was let in: its own library is back, and the next try asks anew.
    @Test(arguments: [true, false]) func theyDontMatchHereOpensNothing(letIn: Bool) async throws {
        let world = try await World()
        let (asking, first) = try await world.meet()
        if letIn {
            await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
            await world.joiner.checkAgain()
        }
        await world.joiner.joiningCheckDiffers(try Self.waiting(world.joiner))
        #expect(world.joiner.session?.libraryID == world.own, "\(world.joiner.state)")
        #expect(world.joiner.notice?.kind == .joiningCheckDiffered(restored: true))
        #expect(try world.joinerApp.keychain.savedLibrary(world.library) == nil)
        #expect(try world.joiner.keptApp(world.library).records.resolve().listing().isEmpty)
        // An answer to the screen that is gone changes nothing.
        await world.joiner.joiningCheckMatches(first)
        #expect(world.joiner.session?.libraryID == world.own)
        await world.lock()
    }

    /// The question outlives the app, also while that home doesn't answer, and Stop Asking still works then.
    @Test(arguments: [true, false]) func theQuestionStaysAfterARelaunch(offline: Bool) async throws {
        let world = try await World()
        let (_, waiting) = try await world.meet()
        world.place.offline = offline
        let again = world.fixture.flow(world.joinerApp, named: "Joiner")
        await again.start()
        let shown = try Self.waiting(again)
        #expect(shown.comparesCheck && shown.code == waiting.code && shown.putsBackLibrary && shown.cannotReachHome == offline)
        await again.stopWaiting()
        #expect(again.session?.libraryID == world.own, "\(again.state)")
        // The first one follows, and doesn't take the library away again.
        await world.joiner.stopWaiting()
        #expect(world.joiner.session?.libraryID == world.own, "\(world.joiner.state)")
        await again.session?.lock()
        await world.lock()
    }

    /// Every app on the joining device shows the one request, and an answer in any of them counts for all.
    @Test(arguments: [true, false]) func theAppsOnTheDeviceShareTheRequest(match: Bool) async throws {
        let world = try await World()
        let (asking, waiting) = try await world.meet()
        let sibling = world.sibling()
        await sibling.start()
        #expect(try Self.waiting(sibling).code == waiting.code)
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        await sibling.checkAgain()
        let shown = try Self.waiting(sibling)
        #expect(shown.wasLetIn && shown.comparesCheck && shown.check == asking.check)
        if match {
            await sibling.joiningCheckMatches(shown)
            #expect(sibling.session?.libraryID == world.library, "\(sibling.state)")
            await world.joiner.checkAgain()
            #expect(world.joiner.journey?.pair.kept == world.library, "\(world.joiner.state)")
        } else {
            await sibling.joiningCheckDiffers(shown)
            await world.joiner.checkAgain()
            #expect(world.joiner.session?.libraryID == world.own, "\(world.joiner.state)")
        }
        await sibling.session?.lock()
        await world.lock()
    }

    /// The device's note, as an app with an earlier version reads it: only the libraries and which one is selected.
    private static var noteItem: KeychainItem {
        KeychainItem(service: "works.luff.colophon.device", account: "account", accessGroup: "test.library-flow")
    }

    /// An app here with an earlier version doesn't know the question. It finds no selected library, so it can't open the
    /// one asked for; and when it writes the note without the question, nothing opens that library either.
    @Test func anEarlierVersionCannotOpenTheLibraryAskedFor() async throws {
        let items = MemoryKeychainItems()
        let world = try await World(joinerItems: items)
        let (asking, waiting) = try await world.meet()
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(try world.joinerApp.keychain.account() == nil && world.joinerApp.keychain.selected()?.account == world.library)

        let item = Self.noteItem
        let stored = try #require(try items.read(item)).withUnsafeBytes { Data($0) }
        var note = try #require(try JSONSerialization.jsonObject(with: stored) as? [String: Any])
        #expect(note["current"] == nil)
        let known = try #require(note["accounts"] as? [[String: Any]])
        #expect(!known.contains { $0["account"] as? String == world.library })

        note["asked"] = nil
        try items.remove(item)
        let revision = Data(try #require(note["revision"] as? String).utf8)
        #expect(items.add(item, secret: SecretBytes(copying: try JSONSerialization.data(withJSONObject: note)), tag: revision) == errSecSuccess)
        await world.joiner.joiningCheckMatches(waiting)
        #expect(world.joiner.session?.libraryID != world.library, "\(world.joiner.state)")
        #expect(try world.joinerApp.keychain.selected()?.account != world.library)
        #expect(try world.joiner.keptApp(world.library).records.resolve().listing(prefix: "authority/").isEmpty)
        await world.lock()
    }

    /// One app says They Match and opens the library; another still shows the question. Its Stop Asking or They Don't Match
    /// then takes nothing away: that app opens the library too.
    @Test(arguments: [true, false]) func aStaleScreenStopsNothing(stop: Bool) async throws {
        let world = try await World()
        let (asking, _) = try await world.meet()
        let sibling = world.sibling()
        await sibling.start()
        let stale = try Self.waiting(sibling)
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        await world.joiner.checkAgain()
        await world.joiner.joiningCheckMatches(try Self.waiting(world.joiner))
        #expect(world.joiner.journey?.pair.kept == world.library, "\(world.joiner.state)")
        if stop { await sibling.stopWaiting() } else { await sibling.joiningCheckDiffers(stale) }
        #expect(try world.joinerApp.keychain.account()?.account == world.library)
        #expect(sibling.session?.libraryID == world.library, "\(sibling.state)")
        await sibling.session?.lock()
        await world.lock()
    }

    /// The request was declined, asked again and let in on one app. Another app here that still shows the declined one
    /// asks for nothing: the library stays open, and nobody is asked about a check no device shows.
    @Test func askingAgainOnAStaleScreenKeepsTheOpenLibrary() async throws {
        let world = try await World()
        let (asking, first) = try await world.meet()
        await world.owner.checkDoesNotMatch(of: asking)
        let sibling = world.sibling()
        await sibling.start()
        await sibling.checkAgain()
        #expect(try Self.waiting(sibling).declined != nil)
        try await Task.sleep(for: .milliseconds(1100)) // a request's time is in whole seconds
        await world.joiner.checkAgain()
        await world.joiner.askAgain()
        let second = try Self.waiting(world.joiner)
        #expect(second.code != first.code)
        await world.joiner.joiningCheckMatches(second)
        let again = try #require(await world.owner.read(code: second.code, from: .relayed), "\(String(describing: world.owner.letInProblem))")
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: again)))
        await world.joiner.checkAgain()
        #expect(world.joiner.journey?.pair.kept == world.library, "\(world.joiner.state)")
        let opened = try #require(try world.joinerApp.keychain.account())
        #expect(opened.joiningRequest == nil && opened.comparedCheck == nil)

        await sibling.askAgain()
        let after = try #require(try world.joinerApp.keychain.account(), "still the library this device is in")
        #expect(after.account == world.library && after.joiningRequest == nil && after.comparesCheck != true)
        #expect(sibling.session?.libraryID == world.library, "\(sibling.state)")
        await sibling.session?.lock()
        await world.lock()
    }

    /// Any app here answers for all of them until the library opens: Stop Asking counts after an early They Match too, and
    /// an answer to a request that isn't asked any more counts for nothing.
    @Test func anyAppStopsAskingUntilTheLibraryOpens() async throws {
        let world = try await World()
        let (asking, waiting) = try await world.meet()
        let sibling = world.sibling()
        await sibling.start()
        await world.joiner.joiningCheckMatches(waiting)
        #expect(try world.joinerApp.keychain.account()?.account == world.library)
        await sibling.stopWaiting()
        #expect(try world.joinerApp.keychain.account()?.account == world.own)
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        await world.joiner.checkAgain()
        #expect(world.joiner.session?.libraryID == world.own, "\(world.joiner.state)")
        await sibling.session?.lock()
        await world.lock()
    }

    /// Let in, and the app is closed before the person compared: the question is still there, and nothing was kept.
    @Test func letInBeforeComparingStillAsksAfterARelaunch() async throws {
        let world = try await World()
        let (asking, _) = try await world.meet()
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        let again = world.fixture.flow(world.joinerApp, named: "Joiner")
        await again.start()
        let shown = try Self.waiting(again)
        #expect(shown.wasLetIn && shown.comparesCheck && shown.check == asking.check && again.session == nil)
        #expect(try again.keptApp(world.library).records.resolve().listing(prefix: "authority/").isEmpty)
        await again.joiningCheckMatches(shown)
        #expect(again.journey?.pair.kept == world.library, "\(again.state)")
        await again.session?.lock()
        await world.lock()
    }

    /// They Match before the other device declined: the request made after that has another check, so it is asked about.
    @Test func askingAgainAfterAnEarlyAnswerAsksAgain() async throws {
        let world = try await World()
        let (asking, first) = try await world.meet()
        await world.joiner.joiningCheckMatches(first)
        #expect(try !Self.waiting(world.joiner).comparesCheck)
        await world.owner.checkDoesNotMatch(of: asking)
        await world.joiner.checkAgain()
        #expect(try Self.waiting(world.joiner).declined != nil)
        try await Task.sleep(for: .milliseconds(1100)) // a request's time is in whole seconds
        await world.joiner.askAgain()
        let second = try Self.waiting(world.joiner)
        #expect(second.comparesCheck && second.code != first.code)
        #expect(try world.joinerApp.keychain.account() == nil)
        await world.lock()
    }

    /// Ask Again makes another request, with another check: the person is asked about that one, and an answer to the
    /// earlier screen doesn't count for it.
    @Test func askingAgainAsksThePersonAgain() async throws {
        let world = try await World()
        let (asking, first) = try await world.meet()
        await world.owner.checkDoesNotMatch(of: asking)
        await world.joiner.checkAgain()
        let declined = try Self.waiting(world.joiner)
        #expect(declined.declined != nil && !declined.comparesCheck)
        try await Task.sleep(for: .milliseconds(1100)) // a request's time is in whole seconds
        await world.joiner.askAgain()
        let second = try Self.waiting(world.joiner)
        #expect(second.comparesCheck && second.declined == nil && second.check != first.check)
        await world.joiner.joiningCheckMatches(first)
        #expect(try Self.waiting(world.joiner).comparesCheck)
        await world.joiner.joiningCheckDiffers(first)
        #expect(try Self.waiting(world.joiner).code == second.code)
        await world.lock()
    }

    /// The joining device still shows its check, the one of the request it stored, after its app is closed.
    @Test func theJoiningDeviceShowsItsCheckAfterARelaunch() async throws {
        let world = try await World()
        let app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: try #require(URL(string: world.home.base)), homeLabel: "Home")
        else { Issue.record("expected to wait"); return }
        let flow = world.fixture.flow(app, named: "Fresh")
        await flow.start()
        let waiting = try Self.waiting(flow)
        #expect(waiting.check == (try accountRequestCheck(request: request.request)))
        let words = LibraryFlowWords(appName: "Fresh", collection: "list", items: "items", device: "iPhone")
        #expect(words.waiting(waiting).lines.contains("This iPhone is \(try #require(waiting.check)). If your other device shows anything else, don’t allow it there."))
        await world.lock()
    }

    /// What the screen doesn't say isn't granted, and a compared request keeps no other one waiting.
    @Test func lettingInGivesTheRecordsShown() async throws {
        let world = try await World()
        func ask(_ terms: [String: Any]) async throws -> String {
            let keys = world.fixture.app("Asking", items: MemoryKeychainItems()).keychain.keys
            let publicKeys = try await keys.publicKeys()
            let spec = RequestSpec(account: world.library, signing: publicKeys.signing, agreement: publicKeys.agreement, label: "Asking",
                                   kind: .device, termsJson: try #require(SessionWorker.canonicalJSON(terms)),
                                   created: try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000) - 1000),
                                   custody: nil, operator: nil, endpoints: [])
            let signed = try AccountRequest.prepare(spec: spec)
            let signature = try await keys.sign(body: try signed.step().body)
            return SessionWorker.base64url(try signed.finish(signature: Signature(signature: signature, authenticatorData: nil, clientData: nil)).raw)
        }
        let services: [[String: Any]] = [["audience": "https://door.test", "purposes": ["door.open"]]]
        let records: [[String: Any]] = [["namespace": "reading.saved", "access": "read"]]
        let first = try #require(await world.owner.read(code: try await ask(["records": records, "services": services, "depth": 1]), from: .relayed))
        _ = try #require(await world.owner.confirmCheck(of: first))
        // Closed here: nothing was let in.
        await world.owner.session?.lock()
        let again = world.fixture.flow(world.ownerApp, named: "Owner")
        await again.start()
        let asking = try #require(await again.read(code: try await ask(["records": records, "services": services, "depth": 1]), from: .relayed),
                                  "\(String(describing: again.letInProblem))")
        await again.allow(try #require(await again.confirmCheck(of: asking)))
        #expect(again.notice?.kind == .letInWithLess(name: "Asking", sent: true), "\(String(describing: again.notice))")
        #expect(again.devices.contains { $0.id == asking.id })
        // As signed, in the library's history: the last entry that names this member's terms.
        let medium = try world.ownerApp.records.resolve()
        let entries = try medium.listing(prefix: "authority/").map { entry -> String in
            let object = try JSONSerialization.jsonObject(with: try medium.read(entry.path)) as? [String: Any]
            return String(decoding: Data(base64Encoded: object?["body"] as? String ?? "") ?? Data(), as: UTF8.self)
        }
        let granting = try #require(entries.last { $0.contains("\"terms\"") && $0.contains(asking.id) })
        #expect(granting.contains("reading.saved") && granting.contains("\"read\"") && !granting.contains("\"write\""), "\(granting)")
        #expect(!entries.contains { $0.contains("\"depth\"") || $0.contains("door.test") })
        await again.session?.lock()
        await world.lock()
    }

    /// The app is closed while two checks are compared. Opened again it reads the next request at once, and the one left
    /// behind stays counted. What an extension, or this run itself, is comparing is left alone.
    @Test func aComparisonTheAppWasClosedInKeepsNoOtherWaiting() async throws {
        let world = try await World()
        let asks = world.fixture.app("Asks", items: MemoryKeychainItems())
        let request = SessionWorker.base64url(try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: world.library,
                                                                        nowMs: Int64(Date().timeIntervalSince1970 * 1000)))
        func opened(_ program: String, isApp: Bool = true) async throws -> DeviceLibraryFlow {
            let flow = world.fixture.flow(world.ownerApp, named: "Owner")
            await flow.start()
            await (try #require(flow.session)).worker.setProgramRunForTests(.init(program: program, isApp: isApp))
            return flow
        }
        let closed = try await opened("app")
        _ = try #require(await closed.read(code: request, from: .relayed))
        let share = try await opened("share", isApp: false)
        #expect(await share.read(code: request, from: .relayed) == nil && share.letInProblem == .comparingAnother)
        for left in 2...5 {
            let again = try await opened("app")
            let asking = try #require(await again.read(code: request, from: .relayed), "\(left): \(String(describing: again.letInProblem))")
            #expect(asking.comparesCheck)
        }
        let spent = try await opened("app")
        #expect(await spent.read(code: request, from: .relayed) == nil && spent.letInProblem == .tooManyTries)
        await world.lock()
    }

    /// What this run itself is comparing, as in another window, is left alone.
    @Test func aComparisonOfThisRunIsLeftAlone() async throws {
        let world = try await World()
        let asks = world.fixture.app("Asks", items: MemoryKeychainItems())
        let request = SessionWorker.base64url(try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: world.library,
                                                                        nowMs: Int64(Date().timeIntervalSince1970 * 1000)))
        let run = SessionWorker.ProgramRun(program: "app", isApp: true)
        await (try #require(world.owner.session)).worker.setProgramRunForTests(run)
        let asking = try #require(await world.owner.read(code: request, from: .relayed))
        let window = world.fixture.flow(world.ownerApp, named: "Owner")
        await window.start()
        await (try #require(window.session)).worker.setProgramRunForTests(run)
        #expect(await window.read(code: request, from: .relayed) == nil && window.letInProblem == .comparingAnother)
        #expect(await world.owner.confirmCheck(of: asking) != nil)
        await window.session?.lock()
        await world.lock()
    }

    @Test func aComparisonOfAnExtensionIsLeftAlone() async throws {
        let world = try await World()
        let asks = world.fixture.app("Asks", items: MemoryKeychainItems())
        let request = SessionWorker.base64url(try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: world.library,
                                                                        nowMs: Int64(Date().timeIntervalSince1970 * 1000)))
        let worker = try #require(world.owner.session).worker
        await worker.setProgramRunForTests(.init(program: "share", isApp: false))
        _ = try #require(await world.owner.read(code: request, from: .relayed))
        let app = world.fixture.flow(world.ownerApp, named: "Owner")
        await app.start()
        await (try #require(app.session)).worker.setProgramRunForTests(.init(program: "app", isApp: true))
        #expect(await app.read(code: request, from: .relayed) == nil && app.letInProblem == .comparingAnother)
        await world.lock()
    }

    /// The home hands over a request that is not the joining device's: the checks differ, and it isn't let in.
    @Test func anotherRequestInItsPlaceIsNotLetIn() async throws {
        let world = try await World()
        let stranger = world.fixture.app("Stranger", items: MemoryKeychainItems())
        let theirs = try await OwnRequest.make(stranger.configuration(home: nil), keys: stranger.keychain.keys, account: world.library,
                                               nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        world.place.otherRequest = theirs
        let (asking, waiting) = try await world.meet()
        #expect(asking.check != nil && waiting.check != nil && asking.check != waiting.check)
        // The caller's own copy never decides.
        var forged = asking
        forged.comparesCheck = false
        await world.owner.allow(forged)
        #expect(world.owner.notice?.kind == .checkNotCompared(name: asking.name))
        await world.owner.checkDoesNotMatch(of: asking)
        #expect(world.owner.notice?.kind == .checkDiffered(name: asking.name, kind: .device))
        await world.owner.allow(asking)
        #expect(await world.owner.confirmCheck(of: asking) == nil)
        let members = try #require(world.owner.session).members
        #expect(!members.contains { $0.id == asking.id })
        await world.lock()
    }

    /// A pasted code, and one from the home's list, count as relayed on the device that lets in.
    @Test(arguments: [true, false]) func aPastedOrListedRequestIsComparedToo(pasted: Bool) async throws {
        let world = try await World()
        await world.joiner.useLibrary(address: try #require(world.owner.libraryAddress))
        let waiting = try Self.waiting(world.joiner)
        #expect(waiting.check != nil)
        await world.owner.refreshRequests()
        let listed = try #require(world.owner.waitingRequests.first)
        let asking = try #require(await world.owner.read(code: pasted ? waiting.code : listed.code, from: .relayed))
        #expect(asking.comparesCheck && asking.check == waiting.check)
        await world.owner.allow(asking)
        #expect(world.owner.notice?.kind == .checkNotCompared(name: "iPhone"))
        await world.owner.allow(try #require(await world.owner.confirmCheck(of: asking)))
        #expect(world.owner.notice == nil)
        await world.joiner.checkAgain()
        #expect(world.joiner.journey?.pair.kept == world.library, "\(world.joiner.state)")
        await world.lock()
    }

    /// The camera read it off the other screen: nothing to compare. They Don't Match turns a listed request away at the home.
    @Test func aScanNeedsNoCheckAndAnAnswerOfDifferentIsKeptAtTheHome() async throws {
        let world = try await World()
        await world.joiner.useLibrary(address: try #require(world.owner.libraryAddress))
        let waiting = try Self.waiting(world.joiner)
        await world.owner.refreshRequests()
        let relayed = try #require(await world.owner.read(code: waiting.code, from: .relayed))
        await world.owner.checkDoesNotMatch(of: relayed)
        #expect(world.place.declined == [relayed.id] && world.owner.waitingRequests.isEmpty)
        let scanned = try #require(await world.owner.read(code: waiting.code, from: .camera))
        #expect(!scanned.comparesCheck && scanned.check == waiting.check, "shown for the other device to compare, not asked here")
        await world.owner.allow(scanned)
        #expect(world.owner.notice == nil && world.owner.devices.contains { $0.id == scanned.id })
        await world.lock()
    }

    /// Answered while the flow is still busy: the answer counts when it is done.
    @Test func anAnswerWhileTheFlowIsBusyIsKept() async throws {
        let world = try await World()
        let (asking, _) = try await world.meet()
        world.owner.isWorking = true
        let answer = Task { await world.owner.confirmCheck(of: asking) }
        try await Task.sleep(for: .milliseconds(120))
        #expect(world.owner.pendingApproval?.asking.comparesCheck == true)
        world.owner.isWorking = false
        #expect(await answer.value?.comparesCheck == false)
        await world.lock()
    }

    /// They Don't Match, chosen while They Match is still under way: the request isn't let in, however fast Allow follows.
    @Test func theyDontMatchWinsOverAConfirmationUnderWay() async throws {
        let world = try await World()
        let (asking, _) = try await world.meet()
        let (confirming, differed) = await world.whileConfirming(asking) { await world.owner.checkDoesNotMatch(of: asking) }
        await world.owner.allow(await confirming.value ?? asking)
        await differed.value
        #expect(world.owner.notice?.kind == .checkDiffered(name: asking.name, kind: .device))
        await world.owner.allow(asking)
        #expect(!world.owner.devices.contains { $0.id == asking.id })
        await world.lock()
    }

    /// Don't Allow, chosen while They Match is still under way, is kept too: from the list or from the request on screen.
    @Test(arguments: [true, false]) func dontAllowWinsOverAConfirmationUnderWay(listed: Bool) async throws {
        let world = try await World()
        await world.joiner.useLibrary(address: try #require(world.owner.libraryAddress))
        await world.owner.refreshRequests()
        let row = try #require(world.owner.waitingRequests.first)
        let asking = try #require(await world.owner.read(code: row.code, from: .relayed))
        let (confirming, refused) = await world.whileConfirming(asking) {
            if listed { await world.owner.dontAllow(row) } else { await world.owner.refuse(asking) }
        }
        await world.owner.allow(await confirming.value ?? asking)
        await refused.value
        await world.owner.allow(asking)
        #expect(!world.owner.devices.contains { $0.id == asking.id })
        #expect(world.place.declined == [asking.id] && world.owner.waitingRequests.isEmpty)
        await world.lock()
    }

    /// An answer for a request that another one replaced changes nothing for the one on screen.
    @Test func aStaleAnswerDoesNotUndoAnother() async throws {
        let world = try await World()
        let (stale, waiting) = try await world.meet()
        let asking = try #require(await world.owner.read(code: waiting.code, from: .relayed))
        let (confirming, answers) = await world.whileConfirming(asking) {
            async let differed: Void = world.owner.checkDoesNotMatch(of: asking)
            async let old: Void = world.owner.checkDoesNotMatch(of: stale)
            _ = await (differed, old)
        }
        await world.owner.allow(await confirming.value ?? asking)
        await answers.value
        await world.owner.allow(asking)
        #expect(!world.owner.devices.contains { $0.id == asking.id })
        await world.lock()
    }

    /// Ten minutes after it was read a request can't be approved any more: They Match and Allow both say to start again.
    @Test(arguments: [true, false]) func aComparisonLastsTenMinutes(confirmed: Bool) async throws {
        let world = try await World()
        var (asking, _) = try await world.meet()
        if confirmed { asking = try #require(await world.owner.confirmCheck(of: asking)) }
        world.owner.reviewStarted -= DeviceLibraryFlow.reviewLasts
        if confirmed { await world.owner.allow(asking) } else { #expect(await world.owner.confirmCheck(of: asking) == nil) }
        #expect(world.owner.notice?.kind == .checkTooLate(name: "iPhone") && world.owner.pendingApproval == nil)
        #expect(!world.owner.devices.contains { $0.id == asking.id })
        await world.lock()
    }

    /// Going to another library gives up the comparison under way, so it keeps no other one waiting back in this one.
    @Test func switchingLibrariesGivesUpTheComparison() async throws {
        let world = try await World()
        await world.joiner.useLibrary(address: try #require(world.owner.libraryAddress))
        let code = try Self.waiting(world.joiner).code
        _ = try #require(await world.owner.read(code: code, from: .relayed))
        await world.owner.switchLibrary(to: (account: world.own, home: try #require(URL(string: "https://elsewhere.example"))), comparesCheck: false)
        #expect(world.owner.pendingApproval == nil)
        if case .waiting = world.owner.state { await world.owner.stopWaiting() }
        #expect(world.owner.session?.libraryID == world.library, "\(world.owner.state)")
        #expect(await world.owner.read(code: code, from: .camera) != nil, "\(String(describing: world.owner.letInProblem))")
        await world.lock()
    }

    /// The preview refuses what the flow does: a request whose check differed isn't let in from an older copy.
    @Test func thePreviewLetsNothingInAfterTheyDontMatch() async throws {
        let flow = PreviewLibraryFlow(journey: .newPerson)
        flow.waitingRequests = [PreviewLibraryFlow.sampleJoinRequest()]
        let asking = try #require(await flow.read(code: "preview-request", from: .relayed))
        await flow.checkDoesNotMatch(of: asking)
        #expect(flow.waitingRequests.isEmpty)
        #expect(await flow.confirmCheck(of: asking) == nil)
        await flow.allow(asking)
        #expect(!flow.devices.contains { $0.id == asking.id })
        // Nor does the older copy count for the next request.
        let next = try #require(await flow.read(code: "preview-request", from: .relayed))
        #expect(await flow.confirmCheck(of: asking) == nil)
        await flow.allow(next)
        #expect(!flow.devices.contains { $0.id == next.id })
        await flow.allow(try #require(await flow.confirmCheck(of: next)))
        #expect(flow.devices.contains { $0.id == next.id })
    }

    /// A name that could draw over the words beside it is refused before anything is compared, and counts for nothing. The
    /// core makes no such request, so it is signed here as another program would.
    @Test(arguments: ["iPad\nThe device that is asking must show AAAA BBBB CCCC", "iPad\u{202e}CCCC", "iPad\u{1b}[2K"])
    func aRequestThatIsNotPlainTextIsRefused(name: String) async throws {
        let world = try await World()
        let asks = world.fixture.app("Asks", items: MemoryKeychainItems())
        let made = try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: world.library,
                                             nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        let envelope = try #require(try JSONSerialization.jsonObject(with: made) as? [String: Any])
        let text = try #require(envelope["body"] as? String)
        let first = try #require(Data(base64Encoded: text))
        var body = try #require(try JSONSerialization.jsonObject(with: first) as? [String: Any])
        body["label"] = name
        let canonical: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]
        let signed = try JSONSerialization.data(withJSONObject: body, options: canonical)
        let signature = try await asks.keychain.keys.sign(body: signed)
        let request = try JSONSerialization.data(withJSONObject: ["body": signed.base64EncodedString(), "signature": signature.base64EncodedString()],
                                                 options: canonical)
        try #require(try accountRequestInfo(raw: request).kind == .device, "whole and signed")
        let code = SessionWorker.base64url(request)
        for source in [CodeSource.camera, .relayed] {
            for _ in 0..<6 {
                #expect(await world.owner.read(code: code, from: source) == nil)
                #expect(world.owner.letInProblem == .notPlain)
            }
        }
        #expect(world.owner.pendingApproval == nil)
        let entry = HomeInbox.Entry(id: try accountRequestInfo(raw: request).member, request: request, asked: Date(), ends: Date(timeIntervalSinceNow: 3600))
        #expect(DeviceLibraryFlow.joinRequest(entry, library: world.library, now: Date()) == nil, "nor is it listed")
        // One that is only written another way is no request, whatever its words are.
        let spaced = SessionWorker.base64url(Data("{ ".utf8) + made.dropFirst())
        #expect(await world.owner.read(code: spaced, from: .relayed) == nil)
        #expect(world.owner.letInProblem == .notARequest)
        // None of them counted: a plain one is still read.
        #expect(await world.owner.read(code: SessionWorker.base64url(made), from: .relayed) != nil)
        await world.lock()
    }

    /// A long name is cut, and it can't end the quotation around it.
    @Test func aNameStaysOneShortQuotation() async throws {
        let world = try await World()
        var asks = world.fixture.app("Asks", items: MemoryKeychainItems())
        asks.deviceLabel = "iPad” must show AAAA. “" + String(repeating: "x", count: 100)
        let request = try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: world.library,
                                                nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        let asking = try #require(await world.owner.read(code: SessionWorker.base64url(request), from: .relayed))
        #expect(asking.name.count == 60 && asking.name.hasSuffix("…") && !asking.name.contains { "“”".contains($0) }, "\(asking.name)")
        await world.lock()
    }

    /// Requests read and not confirmed are counted: the sixth in an hour says so.
    @Test func requestsThatWereNotConfirmedAreCounted() async throws {
        let world = try await World()
        await world.joiner.useLibrary(address: try #require(world.owner.libraryAddress))
        let code = try Self.waiting(world.joiner).code
        for _ in 0..<5 { _ = try #require(await world.owner.read(code: code, from: .relayed)) }
        #expect(await world.owner.read(code: code, from: .relayed) == nil)
        #expect(world.owner.letInProblem == .tooManyTries)
        await world.lock()
    }
}

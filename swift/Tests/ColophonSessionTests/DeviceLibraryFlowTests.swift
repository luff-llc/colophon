import Foundation
import Network
import CryptoKit
import os
import Testing
import ColophonKeys
import ColophonHosts
@testable import ColophonSession

#if DEBUG || targetEnvironment(simulator)
@MainActor struct DeviceLibraryFlowTests {
    @Test func combinePreviewDecodesLabelsAndKeepsUnknownKinds() throws {
        let json = """
            {
              "closingLibraryName": "Reading", "keptLibraryName": "At home",
              "operations": {"notes":{"putCell":1},"reading.books":{"addBook":2,"cards":5},"reading.saved":{"capture":3},
                "listening.podcasts":{"position":4}},
              "knownKinds": {"notes":["putCell"],"reading.books":["addBook"],"reading.saved":["capture"],
                "listening.podcasts":["position"]},
              "itemsPresentInBoth": 2, "conflictsExpected": 1,
              "items": {"listening.podcasts":{"show":2,"episode":9}}, "keptItems": {"notes":{"notebook":1}},
              "keyAccess": ["Mac"], "deviceAccess": ["iPad"], "appAccess": [{"label":"Sepia"}],
              "operationBlockers": [{"namespace":"reading.books","kind":"cards","count":3}]
            }
            """
        let plan = try JSONDecoder().decode(CombinePlan.self, from: Data(json.utf8))
        #expect(plan.closingLibraryName == "Reading")
        #expect(plan.keptLibraryName == "At home")
        #expect(plan.countsByKind.map(\.label) == ["books", "saved items", "notes", "listening positions", "cards"])
        #expect(plan.countsByKind.map(\.count) == [2, 3, 1, 4, 5])
        let changed = json.replacingOccurrences(of: #""conflictsExpected": 1"#, with: #""conflictsExpected": 2"#)
        let newWarnings = try JSONDecoder().decode(CombinePlan.self, from: Data(changed.utf8))
        #expect(!newWarnings.canContinueCopy(reviewed: plan, afterCopy: false))
        #expect(!newWarnings.canContinueCopy(reviewed: plan, afterCopy: true))
        let added = json.replacingOccurrences(of: #""episode":9"#, with: #""episode":10"#)
        let extra = try JSONDecoder().decode(CombinePlan.self, from: Data(added.utf8))
        #expect(extra.items != plan.items)
        #expect(extra.canContinueCopy(reviewed: plan, afterCopy: false))
        #expect(extra.canContinueCopy(reviewed: plan, afterCopy: true))
        #expect(!newWarnings.showsTheSame(as: plan))
        #expect(plan.itemsPresentInBoth == 2)
        #expect(plan.items["listening.podcasts"]?["episode"] == 9)
        #expect(plan.keptItems["notes"]?["notebook"] == 1)
        let shows = LibraryJourneyWords.things("listening.podcasts", ["show": 1, "episode": 9, "queue": 1])
        #expect(shows == "1 show, 9 episodes")
        let none = LibraryJourneyWords.things("listening.podcasts", ["queue": 1])
        #expect(none == nil)
        #expect(plan.conflictsExpected == 1)
        #expect(plan.newAccess == ["Mac", "Sepia", "iPad"])
        #expect(plan.itemsThatCannotBeCarried == [.init(label: "cards", count: 3)])

        let earlier = Data(#"{"into":"kept","address":"https://home.example/kept","at":"2026-12-07T00:00:00Z"}"#.utf8)
        let successor = try JSONDecoder().decode(LibrarySuccessor.self, from: earlier)
        #expect(successor.label == nil)
    }

    /// A library that declares nothing reads as an empty set; an answer that doesn't parse is a failed read.
    @Test func declaredCollectionsTellAbsentFromUnreadable() throws {
        #expect(try SessionWorker.declaredNames("[]").isEmpty)
        #expect(throws: (any Error).self) { try SessionWorker.declaredNames(#"[{"namespace":"other"},{}]"#) }
        #expect(throws: (any Error).self) { try SessionWorker.declaredNames(#"[{"namespace":""}]"#) }
        #expect(try SessionWorker.declaredNames(#"[{"namespace":"library"}]"#) == ["library"])
        #expect(throws: (any Error).self) { try SessionWorker.declaredNames("not json") }
        #expect(throws: (any Error).self) { try SessionWorker.declaredNames(#"{"namespace":"library"}"#) }
    }

    /// The app that makes a library has everyday use of its own collections from the start, with no question: the
    /// session never locks on leaving the front, and a second call writes nothing more.
    @Test func theAppThatMakesALibraryKeepsItsOwnCollectionsOpen() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("Maker"), named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        await flow.keepEverydayUse(session)
        let everyday = Set(session.everydayNamespaces)
        #expect(flow.everydayUseWhyNot == nil, "\(flow.everydayUseWhyNot ?? "")")
        let own = Set(flow.app.namespaces)
        #expect(!own.isEmpty)
        #expect(own.isSubset(of: everyday))
        #expect(session.staysOpen)
        let head = try await session.acceptedAuthorityHead().sequence
        await flow.keepEverydayUse(session)
        let after = try await session.acceptedAuthorityHead().sequence
        #expect(head == after)

        // A second app on the same device key (Sepia after Taupe) writes its own entry; neither loses anything.
        let member = try #require(session.memberID)
        let before = Set(session.everydayNamespaces)
        let grant = try #require(session.members.first { $0.id == member }?.grant)
        let second = try DeviceLibraryFlow.everydayUseArguments(member: member, app: "Sepia", scope: DeviceLibraryFlow.everydayScope(grant))
        let preview = try #require(try JSONSerialization.jsonObject(with: try await session.previewAct("app.add", arguments: second)) as? [String: Any])
        #expect(preview["endsMembership"] as? Bool != true)
        #expect((preview["endsReading"] as? [Any] ?? []).isEmpty, "\(preview["endsReading"] ?? "")")
        #expect((preview["endsWriting"] as? [Any] ?? []).isEmpty, "\(preview["endsWriting"] ?? "")")
        try await session.performAct("app.add", arguments: second)
        #expect(Set(session.everydayNamespaces) == before)
        #expect(Set(session.members.first { $0.id == member }?.grant?.writable ?? []) == Set(grant.writable))
        #expect(session.staysOpen)
    }

    /// Off until the person turns it on, and one switch for every app of the group on the device.
    @Test func followingAlongIsOffUntilThePersonTurnsItOn() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Player")
        let player = fixture.flow(app, named: "Player")
        let reader = fixture.flow(fixture.app("Reader"), named: "Reader")
        await player.start()
        let session = try #require(player.session)
        defer { session.stopSync() }
        // An app that tells nothing has no switch to turn.
        player.setFollowAlong(true)
        #expect(player.followAlong == nil)
        player.offerFollowAlong()
        reader.offerFollowAlong()
        #expect(player.followAlong == false)
        #expect(reader.followAlong == false)
        player.setFollowAlong(true)
        reader.readFollowAlong()
        #expect(reader.followAlong == true)
        reader.setFollowAlong(false)
        player.readFollowAlong()
        #expect(player.followAlong == false)
        // This app still has its library open while the device is in another one, where the person turned it on: their
        // word was for the agents of that one.
        let here = try #require(session.libraryID)
        let device = try #require(try app.keychain.account())
        try app.keychain.setAccount(DeviceAccount(account: "another", home: nil, homeLabel: ""))
        try app.keychain.setFollowsAlong(true)
        #expect(try app.keychain.followsAlong())
        player.readFollowAlong()
        #expect(player.followAlong == false)
        // Turned on here, it is for the library this app shows.
        player.setFollowAlong(true)
        #expect(player.followAlong == true)
        #expect(try app.keychain.followsAlong(in: here))
        #expect(try !app.keychain.followsAlong())
        player.setFollowAlong(false)
        try app.keychain.setAccount(device)
        // Leaving takes it along: the next library on this device starts with it off.
        player.setFollowAlong(true)
        try app.keychain.forget()
        player.readFollowAlong()
        #expect(player.followAlong == false)
    }

    /// Turned off is off, also when the keychain can't let go of it yet.
    @Test func turnedOffIsNotReadBackAsOn() async throws {
        let fixture = try Fixture()
        let items = FaultyKeychainItems()
        var app = fixture.app("Player")
        app.keychain = DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: items)
        let player = fixture.flow(app, named: "Player")
        await player.start()
        let session = try #require(player.session)
        defer { session.stopSync() }
        player.offerFollowAlong()
        player.setFollowAlong(true)
        #expect(player.followAlong == true)
        items.fail("followAlong", .unremovable)
        player.setFollowAlong(false)
        #expect(player.followAlong == false)
        player.readFollowAlong()
        #expect(player.followAlong == false)
        // It is taken away as soon as that works, for the other apps too.
        items.fail("none", .gone)
        player.readFollowAlong()
        #expect(player.followAlong == false)
        #expect(try app.keychain.followsAlong() == false)
    }

    /// An episode suggests a book: Taupe adds it to a collection it doesn't open. The change lands in the one library, the
    /// open session stays the same, and a device that may not change the collection adds nothing.
    @Test func anAppAddsToACollectionItDoesNotOpen() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Adder")
        app.deviceNamespaces = ["reading.saved", "reading.books"]
        app.libraryNamespaces = ["reading.saved", "reading.books", "notes"]
        let flow = fixture.flow(app, named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let context = session.context
        func book(_ id: String) throws -> DomainCommand {
            try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": id, "title": "Middlemarch", "creator": "George Eliot"])
        }
        let first = await flow.add(try book("one"))
        #expect(first == .added)
        // The second is signed after the first, which this device's key wrote from another session.
        let second = await flow.add(try book("two"))
        #expect(second == .added)
        #expect(session.context == context)
        #expect(flow.session === session)
        await flow.adding?.value
        let counts = try await session.worker.operationCounts()
        #expect(counts["reading.books"] == 2)

        let refused = await flow.add(try DomainCommand(namespace: "notes", kind: "putNotebook", payload: ["id": "n"]))
        #expect(refused == .needsAccess(canAllow: true))
        let absent = await flow.add(try DomainCommand(namespace: "example.absent", kind: "thing", payload: ["id": "n"]))
        #expect(absent == .unavailable)
    }

    /// What `add` made while no home took it arrives with a later sync of the app's own library, without another `add`.
    enum NotTaken: CaseIterable, Sendable { case offline, refused, offlineAndRelaunched }
    @Test(arguments: NotTaken.allCases) func whatNoHomeTookOfAnAddArrivesLater(_ how: NotTaken) async throws {
        let fixture = try Fixture()
        var app = fixture.app("Adder", folder: true, transport: fixture.home)
        app.deviceNamespaces = ["reading.saved", "reading.books"]
        app.libraryNamespaces = ["reading.saved", "reading.books"]
        try await fixture.createHostedLibrary(in: app)
        let home = fixture.home
        func books() -> [String] { home.holds(prefix: "ops/").filter { $0.contains("/reading.books/") } }
        var flow = fixture.flow(app, named: "Reader")
        await flow.start()
        var session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        session.stopSync()
        await session.drainSync()
        try #require(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")

        if how == .refused {
            home.answer = { request in
                guard request.method == .put, request.url.contains("/reading.books/") else { return nil }
                return HttpAnswer(status: 507, headers: [], body: Data())
            }
        } else { home.online = false }
        let added = await flow.add(try DomainCommand(namespace: "reading.books", kind: "addBook",
                                                    payload: ["id": "one", "title": "Middlemarch", "creator": "George Eliot"]))
        #expect(added == .added)
        await flow.adding?.value
        #expect(books().isEmpty)

        home.answer = nil
        home.online = true
        if how == .offlineAndRelaunched {
            await session.lock()
            flow = fixture.flow(app, named: "Reader")
            await flow.start()
            session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
            session.stopSync()
            await session.drainSync()
        }
        #expect(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")
        await flow.adding?.value
        #expect(books().count == 1)
        await session.lock()
    }

    /// A collection a home goes on refusing holds up no other: the next one arrives with the same sync.
    @Test func aRefusedAddHoldsUpNoOtherCollection() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Adder", folder: true, transport: fixture.home)
        app.deviceNamespaces = ["reading.saved", "connections", "reading.books"]
        app.libraryNamespaces = ["reading.saved", "connections", "reading.books"]
        try await fixture.createHostedLibrary(in: app)
        let home = fixture.home
        func held(_ space: String) -> Int { home.holds(prefix: "ops/").filter { $0.contains("/\(space)/") }.count }
        func refuse(_ spaces: [String]) {
            home.answer = { request in
                guard request.method == .put, spaces.contains(where: { request.url.contains("/\($0)/") }) else { return nil }
                return HttpAnswer(status: 507, headers: [], body: Data())
            }
        }
        let flow = fixture.flow(app, named: "Reader")
        await flow.start()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        session.stopSync()
        await session.drainSync()
        try #require(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")

        refuse(["connections", "reading.books"])
        let link = Data(#"{"id":"c","from":{"namespace":"reading.saved","kind":"item","id":"a"},"to":{"namespace":"reading.saved","kind":"item","id":"b"}}"#.utf8)
        let first = await flow.add(try DomainCommand(namespace: "connections", kind: "connection", payloadJSON: link))
        #expect(first == .added)
        let second = await flow.add(try DomainCommand(namespace: "reading.books", kind: "addBook",
                                                     payload: ["id": "one", "title": "Middlemarch", "creator": "George Eliot"]))
        #expect(second == .added)
        await flow.adding?.value
        #expect(held("connections") == 0 && held("reading.books") == 0)

        // They are tried in the order of their names, so the refused one comes first.
        refuse(["connections"])
        #expect(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")
        await flow.adding?.value
        #expect(held("connections") == 0)
        #expect(held("reading.books") == 1)
        // Only the refused one waits before it is tried again.
        #expect(flow.addedRefusals.values.map { $0.times } == [1])
        #expect(flow.addingSession == nil)
        await session.lock()
    }

    /// The questions the SDK asked in a test, and the answer the person gives.
    @MainActor private final class Asked {
        var questions: [PersonQuestion] = []
        var answer = false
    }

    /// `askingPerson` is the app's request, never the person's answer: the SDK asks, and only their yes changes what the device
    /// may do. What the app didn't declare, and the library's own records, are refused without a question.
    @Test func onlyThePersonLetsAnAppAddWhereItHasNoAccess() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Asker")
        app.libraryNamespaces = ["reading.saved", "reading.books", "notes", "library.names"]
        let flow = fixture.flow(app, named: "Reader")
        let asked = Asked()
        flow.asksPerson = { question in
            asked.questions.append(question)
            return asked.answer
        }
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        await flow.keepEverydayUse(session)
        func book(_ id: String) throws -> DomainCommand {
            try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": id, "title": "Middlemarch", "creator": "George Eliot"])
        }
        func written() async throws -> Int {
            await flow.adding?.value
            return try await session.worker.operationCounts()["reading.books"] ?? 0
        }

        let unasked = await flow.add(try book("one"))
        #expect(unasked == .needsAccess(canAllow: true))
        #expect(asked.questions.isEmpty)
        let no = await flow.add(try book("one"), askingPerson: true)
        #expect(no == .needsAccess(canAllow: true))
        #expect(asked.questions.count == 1)
        #expect(asked.questions.first?.title == "Let This iPhone Change Your Books?")
        #expect(asked.questions.first?.message.contains("Reader wants to add to your books") == true)
        #expect(asked.questions.first?.message.contains("stays after this") == true)
        #expect(try await written() == 0)
        let still = await flow.add(try book("one"))
        #expect(still == .needsAccess(canAllow: true))

        for space in ["library.names", "library", "library.devices", "listening.podcasts"] {
            let outcome = await flow.add(try DomainCommand(namespace: space, kind: "names", payload: ["id": "names"]), askingPerson: true)
            #expect(outcome == .unavailable, "\(space)")
        }
        #expect(asked.questions.count == 1)

        func access() async throws -> AccountGrant {
            await flow.adding?.value
            await session.refresh()
            return try #require(session.members.first { $0.id == session.memberID }?.grant)
        }
        let before = try await access()
        #expect(!before.namespaces.contains("reading.books"))
        asked.answer = true
        let yes = await flow.add(try book("one"), askingPerson: true)
        #expect(yes == .added)
        // What the yes gave: that collection, and nothing else.
        let after = try await access()
        #expect(Set(after.namespaces) == Set(before.namespaces).union(["reading.books"]))
        #expect(Set(after.readable) == Set(before.readable).union(["reading.books"]))
        #expect(Set(after.writable) == Set(before.writable).union(["reading.books"]))
        #expect(after.proposalOnly == before.proposalOnly && after.expires == before.expires && after.writeBudget == before.writeBudget)
        #expect(after.import == before.import)
        #expect(asked.questions.count == 2)
        #expect(try await written() == 1)
        // The access stays, as the question said: nobody is asked again.
        let later = await flow.add(try book("two"))
        #expect(later == .added)
        #expect(asked.questions.count == 2)
        // That yes was for books alone.
        asked.answer = false
        let other = try DomainCommand(namespace: "notes", kind: "putNotebook", payload: ["id": "n"])
        #expect(await flow.add(other) == .needsAccess(canAllow: true))
        #expect(asked.questions.count == 2)
        #expect(await flow.add(other, askingPerson: true) == .needsAccess(canAllow: true))
        #expect(asked.questions.count == 3)
        #expect(asked.questions.last?.title == "Let This iPhone Change Your Notes?")
    }

    /// The app can lock its library while the question is on screen: the yes then changes nothing, and it can be asked again.
    @Test func aYesAfterTheLibraryWasLockedChangesNothing() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Locked")
        app.libraryNamespaces = ["reading.saved", "reading.books"]
        let flow = fixture.flow(app, named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let book = try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": "one", "title": "Emma", "creator": "Jane Austen"])
        flow.asksPerson = { _ in
            await session.lock()
            return true
        }
        #expect(await flow.add(book, askingPerson: true) == .unavailable)
        await flow.adding?.value
        #expect(flow.addingSession == nil)
        await session.unlock()
        #expect(await flow.add(book) == .needsAccess(canAllow: true))
    }

    /// `.failed` means the person agreed or needn't be asked: what goes wrong before that is `.unavailable`, and a question
    /// that can't be shown is no answer.
    @Test func aFailureBeforeThePersonIsAskedIsNotAFailedAdd() async throws {
        let fixture = try Fixture()
        let items = FaultyKeychainItems()
        var app = fixture.app("Early")
        app.keychain = DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: items)
        app.libraryNamespaces = ["reading.saved", "reading.books"]
        let flow = fixture.flow(app, named: "Reader")
        let asked = Asked()
        asked.answer = true
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let book = try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": "one", "title": "Emma", "creator": "Jane Austen"])

        flow.asksPerson = { question in
            asked.questions.append(question)
            throw CancellationError()
        }
        #expect(await flow.add(book, askingPerson: true) == .needsAccess(canAllow: true))
        #expect(asked.questions.count == 1)

        flow.asksPerson = { question in
            asked.questions.append(question)
            return asked.answer
        }
        items.fail("owner", .unreadable)
        #expect(await flow.add(book, askingPerson: true) == .unavailable)
        #expect(asked.questions.count == 1)
        // What this device may give itself is looked at again after the yes: here its key went while the question was there.
        items.fail("none", .gone)
        flow.asksPerson = { question in
            asked.questions.append(question)
            items.fail("owner", .gone)
            return true
        }
        #expect(await flow.add(book, askingPerson: true) == .needsAccess(canAllow: false))
        #expect(asked.questions.count == 2)
        items.fail("none", .gone)
        flow.asksPerson = { question in
            asked.questions.append(question)
            return asked.answer
        }
        // The yes, then a change the library refuses: that is a failed add, and the access stays.
        let refused = try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": "one"])
        let first = await flow.add(refused, askingPerson: true)
        #expect(first == .failed)
        #expect(asked.questions.count == 3)
        // Also when the yes came while the app's entry was still being written, as here, right after opening.
        let second = await flow.add(book)
        #expect(second == .added, "\(flow.everydayUseWhyNot ?? "")")
        #expect(asked.questions.count == 3)
    }

    /// A change of access that fails leaves no key of the library in the session.
    @Test func theLibrarysKeyIsLetGoWhenTheChangeOfAccessFails() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Widener")
        app.libraryNamespaces = ["reading.saved", "reading.books"]
        let keychain = app.keychain, keys = keychain.ownerKeys
        let flow = fixture.flow(app, named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        await flow.keepEverydayUse(session)
        try await session.holdWrites()
        await #expect(throws: (any Error).self) {
            try await DeviceLibraryFlow.widen(to: "reading.books", in: session, for: "Reader", with: keys)
        }
        #expect(await session.worker.holdsLibraryOwner == false)
        // The probe looks at the key the session signs with: it sees one that stayed.
        await session.worker.useLibraryOwner(keys)
        #expect(await session.worker.holdsLibraryOwner)
        await session.worker.useLibraryOwner(NoOwnerHere())
        await session.releaseWrites()

        // The key got the collection from an app without an entry, and this app's entry didn't: the next yes makes up for it.
        await session.worker.useLibraryOwner(keys)
        try await session.ensureCatalog([CatalogNamespace(namespace: "reading.books", kindsJSON: "[]")], for: "Other")
        await session.worker.useLibraryOwner(NoOwnerHere())
        func grant() throws -> AccountGrant { try #require(session.members.first { $0.id == session.memberID }?.grant) }
        let half = try grant()
        #expect(half.namespaces.contains("reading.books") && !half.writable.contains("reading.books"))
        let more = try await DeviceLibraryFlow.canWiden(to: "reading.books", in: session, for: "Reader", keychain: keychain)
        #expect(more)
        try await DeviceLibraryFlow.widen(to: "reading.books", in: session, for: "Reader", with: keys)
        #expect(await session.worker.holdsLibraryOwner == false)
        #expect(try grant().writable.contains("reading.books"))
        // Nothing is left to give.
        let nothing = try await DeviceLibraryFlow.canWiden(to: "reading.books", in: session, for: "Reader", keychain: keychain)
        #expect(!nothing)
    }

    /// A bring-in doesn't wait for a question nobody answers: it goes away and nothing is added.
    @Test func anUnansweredQuestionEndsWhenTheAppStopsWriting() async throws {
        let fixture = try Fixture()
        var app = fixture.app("Waiter")
        app.libraryNamespaces = ["reading.saved", "reading.books"]
        let flow = fixture.flow(app, named: "Reader")
        flow.asksPerson = { _ in
            try await Task.sleep(for: .seconds(600))
            return true
        }
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let command = try DomainCommand(namespace: "reading.books", kind: "addBook", payload: ["id": "one", "title": "Emma", "creator": "Jane Austen"])
        let adding = Task { await flow.add(command, askingPerson: true) }
        while flow.askingPerson == nil { try await Task.sleep(for: .milliseconds(10)) }
        await flow.finishAdding()
        let outcome = await adding.value
        #expect(outcome == .needsAccess(canAllow: true))
    }

    /// The last word of a collection's name can be another collection's: one this version has no name for is named whole.
    @Test func theQuestionNamesACollectionItDoesNotKnowWhole() {
        let question = DeviceLibraryFlow.question("example.other.books", app: "Reader", device: "iPhone")
        #expect(question.title == "Let This iPhone Change Your Collection “example.other.books”?")
        #expect(question.message.contains("add to your collection “example.other.books”."))
        #expect(LibraryFlowWords.part("example.other.books") == "books")
    }

    @Test func anAppAddsOnlyToWhatItDeclared() {
        let declared = ["reading.books", "library", "library.names", "colophon.x", "librarything"]
        #expect(DeviceLibraryFlow.canAdd(to: "reading.books", declared: declared))
        #expect(DeviceLibraryFlow.canAdd(to: "librarything", declared: declared))
        for space in ["library", "library.names", "colophon.x", "notes"] {
            #expect(!DeviceLibraryFlow.canAdd(to: space, declared: declared), "\(space)")
        }
    }

    /// An app whose entry was written before its key was given more (a section added and granted later) is kept in step
    /// at the next open through `app.access`: a second `app.add` would be refused. The entry only grows, and the key
    /// then writes the new section as everyday use.
    @Test func anExistingEntryFollowsTheKeysWiderAccess() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("Maker"), named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let member = try #require(session.memberID)
        let nonce = flow.settings.appName.lowercased()
        await flow.keepEverydayUse(session)
        let before = try #require(try await session.worker.lawApp(nonce: nonce))
        #expect(before.scope["kitchen"] == nil)
        #expect(!session.everydayNamespaces.contains("kitchen"))

        // A section added later and granted to this key (what `namespace add` and `access --write` do for a member).
        let kitchen = CatalogNamespace(namespace: "kitchen", kindsJSON: #"[{"fields":{"name":{"max":200,"type":"string"}},"maxBytes":2048,"merge":"fields","name":"item","required":["name"],"version":1}]"#)
        try await session.ensureCatalog([kitchen], for: "Other")
        _ = await session.syncNow()
        let grant = try #require(session.members.first { $0.id == member }?.grant)
        // The key was given kitchen, but it runs the app and so may do only what the app's entry says: not yet that.
        #expect(grant.declaredWritable.contains("kitchen") && !grant.writable.contains("kitchen"))
        let whole = before.scope.merging(["kitchen": "write"]) { $1 }
        #expect(try await session.worker.lawApp(nonce: nonce)?.scope["kitchen"] == nil)

        // What the next open does once the app is past its guards (an app that lists kitchen among its collections).
        let kept = try await flow.keepEverydayEntryInStep(session, app: flow.settings.appName)
        #expect(kept == true, "\(flow.everydayUseWhyNot ?? "")")
        let after = try #require(try await session.worker.lawApp(nonce: nonce))
        #expect(after.account == before.account)
        #expect(after.scope == whole)
        #expect(session.members.first { $0.id == member }?.grant?.writable.contains("kitchen") == true)
        #expect(session.staysOpen)

        // In step already: nothing more is written.
        let head = try await session.acceptedAuthorityHead().sequence
        let again = try await flow.keepEverydayEntryInStep(session, app: flow.settings.appName)
        #expect(again == true)
        #expect(try await session.acceptedAuthorityHead().sequence == head)
        // Taking the section out again asks for a home, which this library has none of: what was written there could be lost.
        // That an entry an owner narrowed stays narrowed is the core's (`v05_engine_app_entry`).
        await #expect(throws: SessionError.self) {
            try await session.performAct("app.access", arguments: DeviceLibraryFlow.everydayAccessArguments(account: after.account, scope: before.scope))
        }
        #expect(try await session.worker.lawApp(nonce: nonce)?.scope == whole)
        // An app with no entry on this key yet gets nil: app.add comes next.
        let none = try await flow.keepEverydayEntryInStep(session, app: "Other")
        #expect(none == nil)
    }

    /// A section the app itself adds is in its entry from the first moment. In between, an earlier version of an app would
    /// take the key's wider access for one it lost.
    @Test func anEntryGrowsInOneStepWithTheKeysAccess() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("Maker"), named: "Reader")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        let nonce = flow.settings.appName.lowercased()
        await flow.keepEverydayUse(session)
        let before = try #require(try await session.worker.lawApp(nonce: nonce))
        let kitchen = CatalogNamespace(namespace: "kitchen", kindsJSON: #"[{"fields":{"name":{"max":200,"type":"string"}},"maxBytes":2048,"merge":"fields","name":"item","required":["name"],"version":1}]"#)
        try await session.ensureCatalog([kitchen])
        let grant = try #require(session.members.first { $0.id == session.memberID }?.grant)
        #expect(grant.writable.contains("kitchen"))
        let after = try #require(try await session.worker.lawApp(nonce: nonce))
        #expect(after.account == before.account)
        #expect(after.scope == before.scope.merging(["kitchen": "write"]) { $1 })
        #expect(after.widen == nil)
        // Nothing is left to do, now or at the next open.
        let head = try await session.acceptedAuthorityHead().sequence
        try await session.ensureCatalog([kitchen])
        let kept = try await flow.keepEverydayEntryInStep(session, app: flow.settings.appName)
        #expect(kept == true)
        #expect(try await session.acceptedAuthorityHead().sequence == head)
    }

    /// What a person gives back only grows the entry: a level the key lost stays, a wider one is taken.
    @Test func everydayAccessOnlyGrows() throws {
        let same = DeviceLibraryFlow.everydayAccessScope(entry: ["reading.books": "write"], key: ["reading.books": "write"])
        #expect(same == nil)
        let gained = DeviceLibraryFlow.everydayAccessScope(entry: ["reading.books": "write"],
                                                          key: ["reading.books": "write", "kitchen": "write"])
        #expect(gained == ["reading.books": "write", "kitchen": "write"])
        let lost = DeviceLibraryFlow.everydayAccessScope(entry: ["reading.books": "write", "kitchen": "write"],
                                                        key: ["reading.books": "write"])
        #expect(lost == nil)
        let raised = DeviceLibraryFlow.everydayAccessScope(entry: ["notes": "read", "reading.books": "write"],
                                                          key: ["notes": "propose", "reading.books": "read"])
        #expect(raised == ["notes": "propose", "reading.books": "write"])
    }

    @Test func everydayAccessArgumentsNameTheAccountAndItsScope() throws {
        let data = try DeviceLibraryFlow.everydayAccessArguments(account: "a1", scope: ["kitchen": "write"])
        #expect(String(decoding: data, as: UTF8.self) == #"{"account":"a1","scope":{"kitchen":"write"}}"#)
    }

    @Test func everydayUseKeepsTheKeysWholeAccess() throws {
        let grant = AccountGrant(namespaces: ["listening.podcasts", "notes", "library"], declaredWritable: [], limited: false,
                                 readable: ["listening.podcasts", "notes", "library"], writable: ["listening.podcasts", "library"],
                                 proposalOnly: ["notes"], expires: nil, writeBudget: nil, import: false)
        let scope = DeviceLibraryFlow.everydayScope(grant)
        #expect(scope == ["listening.podcasts": "write", "library": "write", "notes": "propose"])
        let data = try DeviceLibraryFlow.everydayUseArguments(member: "m1", app: "Taupe", scope: ["listening.podcasts": "write"])
        let text = String(decoding: data, as: UTF8.self)
        #expect(text == #"{"keys":["m1"],"nonce":"taupe","scope":{"listening.podcasts":"write"}}"#)
    }

    /// The catch-up's decision: the journey switches only when everything is in. A record written after the review
    /// that the kept library refuses, or one still waiting, keeps the app on its earlier library.
    /// A launch restores Bringing only for a copy that really started: the app's screen resumes it. After Bring Them In,
    /// until both libraries are read, the journey stands at Found, which puts nothing over the app.
    /// Taupe 70 on a phone upgraded through 69: the app's earlier library is held with the app's own earlier key, the
    /// device belongs to another library, and no journey was saved. Adoption shows Found, Not Now opens the earlier
    /// library with its items, writes survive the next adoption, and Bring Them In reaches its review.
    @Test func notNowOpensAnUpgradedEarlierLibraryWithItsOwnKey() async throws {
        let fixture = try Fixture()
        let home = fixture.home
        var keptApp = fixture.app("Kept", items: MemoryKeychainItems(), transport: home)
        keptApp.deviceLabel = "Kept library"
        let endpoint = try #require(URL(string: home.base + "/"))
        let configuration = HomeConfiguration(endpoint: endpoint, request: { id in
            home.setAccount(id)
            return try home.memberRequest(account: id, createdMs: Int64(Date().timeIntervalSince1970 * 1_000))
        }, transport: home)
        // This device is not a key of the kept library.
        let kept = try await ColophonDevice.create(keptApp, home: configuration, owner: fixture.keychain(MemoryKeychainItems()).ownerKeys)
        defer { kept.stopSync() }
        try #require(await kept.syncNow())

        var earlierApp = fixture.app("Earlier")
        earlierApp.namespaces = keptApp.namespaces
        earlierApp.deviceNamespaces = keptApp.deviceNamespaces
        earlierApp.libraryNamespaces = keptApp.libraryNamespaces
        let making = fixture.flow(earlierApp, named: "Reader")
        await making.start()
        let source = try #require(making.session)
        defer { source.stopSync() }
        let id = try #require(source.libraryID)
        _ = try await source.perform(.saveLink(url: try #require(URL(string: "https://example.org/reading")), title: "Reading"),
                                     observed: source.observedRevision)
        let prior = ExistingLibrary(account: id, home: nil, homeLabel: "Earlier",
            oldMemberID: try #require(source.memberID), sourceSession: source) { _, _ in
                Issue.record("Not Now must not adopt the earlier library into the device.")
            }
        // The app hands over a session whose exchange it paused: the flow must start it once it works on that library.
        source.stopSync()
        var reader = earlierApp
        reader.keychain = keptApp.keychain
        reader.homeTransport = home

        let library = Library(app: reader, settings: fixture.flow(reader, named: "Reader").settings)
        var flow = library.flow
        await flow.adopt(prior)
        let pair = try #require(flow.asideLibraries)
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }
        #expect(flow.journey?.step == .found, "The gate needs a Found journey for Bring Them In")

        // Returning to the foreground must leave the choice with the person.
        try #require(await flow.scheduler.isActive(flow.launchJob))
        await flow.scheduler.setMode(.backgroundIdle)
        await flow.scheduler.setMode(.foreground)
        await flow.scheduler.settled(flow.launchJob)
        guard case .otherLibrary = flow.state else { Issue.record("Returning hid the library choice"); return }
        #expect(flow.asideLibraries == pair)
        #expect(flow.journey?.step == .found)

        // Keep Them Separate chooses this app's library only: the device stays on the kept one.
        await flow.keepSeparate(using: .earlier)
        #expect(try reader.keychain.account()?.account == pair.kept)
        #expect(flow.session?.libraryID == id, "Keep Separate: \(flow.state), \(flow.lastFailure ?? "-")")
        #expect(flow.journey?.step == .separate)

        // Going to the other library gives up a comparison under way: back here, it keeps no other request waiting.
        let asks = fixture.app("Asks", items: MemoryKeychainItems())
        let request = SessionWorker.base64url(try await OwnRequest.make(asks.configuration(home: nil), keys: asks.keychain.keys, account: id,
                                                                        nowMs: Int64(Date().timeIntervalSince1970 * 1000)))
        _ = try #require(await flow.read(code: request, from: .relayed), "\(String(describing: flow.letInProblem))")
        await flow.keepSeparate(using: .kept)
        #expect(flow.session?.libraryID == pair.kept && flow.pendingApproval == nil)
        await flow.keepSeparate(using: .earlier)
        let scanned = try #require(await flow.read(code: request, from: .camera), "\(String(describing: flow.letInProblem))")
        await flow.refuse(scanned)

        await flow.continueWithoutCombining()
        #expect(try reader.keychain.account()?.account == pair.kept)
        #expect(flow.notice == nil, "Not Now failed: \(flow.lastFailure ?? "no failure recorded")")
        #expect(flow.state == .open(.returning))
        let opened = try #require(flow.session)
        #expect(opened.libraryID == id)
        #expect(!opened.isSyncPaused, "The earlier library works fully after Not Now: it must sync, not show Not Syncing")
        #expect(try await opened.view(namespace: "reading.saved").range(of: Data("Reading".utf8)) != nil)
        // The keychain still names the kept library. The app is working in the earlier one.
        let after = try DomainCommand.saveLink(url: #require(URL(string: "https://example.org/after")), title: "After")
        let saved = await library.write(after, waitingAtMost: .seconds(5))
        switch saved {
        case .applied, .sent: break
        default: Issue.record("Earlier library could not save through the outbox: \(saved)")
        }
        #expect(try await kept.view(namespace: "reading.saved").range(of: Data("After".utf8)) == nil)
        // A delayed save for the other library cannot follow the newly visible one.
        let delayed = try DomainCommand.saveLink(url: #require(URL(string: "https://example.org/delayed")), title: "Delayed")
        let refused = await library.write(delayed, to: pair.kept, waitingAtMost: .seconds(5))
        #expect(refused == .refused(.forAnotherLibrary))
        #expect(try await opened.view(namespace: "reading.saved").range(of: Data("Delayed".utf8)) == nil)
        await opened.lock()

        flow = fixture.flow(reader, named: "Reader")
        await flow.adopt(prior)
        #expect(flow.session?.libraryID == id, "relaunch: \(flow.state), \(flow.lastFailure ?? "-")")
        if case .otherLibrary = flow.state { Issue.record("The relaunch after Not Now showed the gate") }
        let again = try #require(flow.session)
        #expect(try await again.view(namespace: "reading.saved").range(of: Data("After".utf8)) != nil)
        let plan = try await flow.previewCombineAside(pair)
        #expect(!plan.canBringIn, "This device has no access to bring items in yet")
    }

    @Test func aLaunchRestoresBringingOnlyForAStartedCopy() {
        var asked = PairDecisions(choice: .bringIn, working: .earlier)
        #expect(DeviceLibraryFlow.restoredStep(asked) == .found)
        asked.bringing = true
        #expect(DeviceLibraryFlow.restoredStep(asked) == .bringing)
        #expect(DeviceLibraryFlow.restoredStep(PairDecisions(choice: .notNow, working: .earlier)) == .notNow)
        #expect(DeviceLibraryFlow.restoredStep(PairDecisions(choice: .separate, working: .kept)) == .separate)
        let separate = PairDecisions(choice: .separate)
        #expect(separate.side == .kept)
        #expect(PairDecisions(choice: .separate, working: .earlier).side == .earlier)
    }

    @Test func theSwitchWaitsForABlockedCatchUp() throws {
        func plan(imported: Int, blocked: String = "") throws -> CombinePlan {
            let json = #"{"operations":{"reading.saved":{"capture":3}},"review":"r","alreadyImported":\#(imported)"#
                + (blocked.isEmpty ? "" : #","operationBlockers":[\#(blocked)]"#) + "}"
            return try JSONDecoder().decode(CombinePlan.self, from: Data(json.utf8))
        }
        #expect(try plan(imported: 3).everythingIn)
        #expect(!(try plan(imported: 2).everythingIn))
        let refused = try plan(imported: 3, blocked: #"{"namespace":"reading.saved","kind":"capture","count":1}"#)
        #expect(!refused.canBringIn)
        #expect(!refused.everythingIn)
    }

    #if DEBUG
    @Test(arguments: [false, true])
    #else
    @Test(arguments: [false])
    #endif
    func newLibraryHonorsExplicitExpiry(expiring: Bool) async throws {
        let fixture = try Fixture(expiring: expiring)
        let expires: Duration? = expiring ? .seconds(60) : nil
        let home = FlowHome()
        let app = fixture.app("Reader", folder: true, transport: home)
        let flow = fixture.flow(app, named: "Reader", testLibraryExpiry: expires, homeRequest: { id, address in
            try await home.request(account: id, address: address)
        })
        await flow.start()
        let source = try #require(flow.session)
        defer { source.stopSync() }
        let deadline = try await source.worker.withCombineReader { reader in
            try await reader.engine.run { try $0.testCopyExpiryMs() }
        }
        #expect((deadline != nil) == expiring)
    }

    @Test(arguments: [false, true])
    func bringsInAsideUsingExistingAccessThenClosesAndRequestsKeptLibrary(interrupt: Bool) async throws {
        // Once at an address that nobody could add today: the kept library is still found by its record.
        let fixture = try Fixture(at: interrupt ? nil : "https://10.1/libraries/")
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let leftPlace = fixture.homeBase.appendingPathComponent("earlier")
        let leftHome = HomeConfiguration(endpoint: leftPlace, request: { id in
            try await home.request(account: id, address: leftPlace)
        }, transport: home)
        var writer = phone
        writer.namespaces.append("notes")
        writer.deviceNamespaces.append("notes")
        writer.libraryNamespaces.append("notes")
        let original = try await ColophonDevice.create(writer, home: leftHome, owner: phone.keychain.ownerKeys)
        let left = try #require(original.libraryID)
        try await original.ensureCatalog()
        let url = try #require(URL(string: "https://example.org/aside"))
        _ = try await original.perform(.saveLink(url: url, title: "From the earlier library"), observed: original.observedRevision)
        let notebook = try DomainCommand(namespace: "notes", kind: "createNotebook",
                                         payloadJSON: Data(#"{"id":"n1","title":"Keep here"}"#.utf8))
        _ = try await original.perform(notebook, observed: original.observedRevision)
        try #require(await original.syncNow())

        var tablet = fixture.app("Tablet", folder: true, items: MemoryKeychainItems(), transport: home)
        tablet.now = { clock.date }
        guard case .waiting(let request) = try await ColophonDevice.join(tablet, account: left, home: leftPlace, homeLabel: "Home")
        else { Issue.record("The tablet needs access to the earlier library"); return }
        let scanned = try await original.scanRequest(request.request)
        try await original.approve(scanned.request, pairing: scanned.pairing)
        try #require(await original.syncNow())
        let other = fixture.flow(tablet, named: "Reader")
        await other.start()
        let otherSession = try #require(other.session)
        defer { otherSession.stopSync() }

        // Give the earlier phone an explicit grant on a normal library. The
        // subsequent bring-in must never give either device more access.
        var keptApp = fixture.app("Kept", items: MemoryKeychainItems(), transport: home)
        keptApp.deviceLabel = "Reading together"
        keptApp.namespaces = writer.namespaces
        keptApp.deviceNamespaces = writer.deviceNamespaces
        keptApp.libraryNamespaces = writer.libraryNamespaces
        keptApp.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(keptApp, home: keptHome, owner: keptApp.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let importer = phone.keychain.keys
        // The kept library's rules make no change wait: its key gives the access at once.
        try await kept.worker.requestImportAccess(key: importer, spaces: writer.namespaces, label: "Reader on iPhone")
        try #require(await kept.syncNow())
        #expect(!kept.notices.unseenActivations.contains { $0.components.contains("grant") },
                "the permission taking effect raises no notice either")
        let destination = try #require(kept.libraryID)
        // The kept library's ordinary writer can preview, but cannot publish import evidence.
        let originalHead = try await original.acceptedAuthorityHead()
        let keptHead = try await kept.acceptedAuthorityHead()
        let blocked = try await LibraryCombine.bringInPlan(from: original, into: kept, spaces: phone.namespaces)
        #expect(!blocked.canBringIn)
        await #expect(throws: CombineFailure.importAccessRequired) {
            try await LibraryCombine.bringIn(from: original, into: kept, spaces: phone.namespaces, reviewed: blocked)
        }
        #expect(try await kept.acceptedAuthorityHead().digest == keptHead.digest)
        #expect(try await original.acceptedAuthorityHead().digest == originalHead.digest)
        #expect(try await kept.view(namespace: "reading.saved").range(of: Data("From the earlier library".utf8)) == nil)
        await original.lock()

        var note = DeviceAccount(account: destination, home: keptPlace, homeLabel: "Home")
        note.memberID = try await KeyCustody.keyID(of: phone.keychain.keys)
        try phone.keychain.setAccount(note)
        let flow = fixture.flow(phone, named: "Reader")
        await flow.start()
        guard case .otherLibrary = flow.state else { Issue.record("Expected a choice about the earlier library"); return }
        let pair = try #require(flow.asideLibraries)
        #expect(pair == LibraryPair(source: left, kept: destination))
        let reversed = LibraryPair(source: destination, kept: left)
        await #expect(throws: SessionError.destinationChanged) { _ = try await flow.previewCombineAside(reversed) }
        let preview = try await flow.previewCombineAside(pair)
        #expect(preview.canBringIn)
        #expect(!preview.canCloseSource)
        #expect(preview.countsByKind == [.init(label: "saved items", count: 1)])
        #expect(preview.itemsThatCannotBeCarried == [.init(label: "notes", count: 1)])
        #expect(preview.blockers.isEmpty)
        await flow.combineAside(pair)
        guard case .done(nil) = flow.combineState else { Issue.record("Expected bring-in to finish: \(flow.combineState)"); return }
        #expect(flow.session?.libraryID == destination)
        let imported = try #require(flow.session)
        defer { imported.stopSync() }
        #expect(try await imported.view(namespace: "reading.saved").range(of: Data("From the earlier library".utf8)) != nil)
        #expect(try await LibraryRecords.inspect(phone.records, now: phone.now()).account == left)
        try #require(await otherSession.syncNow())
        #expect(other.combinedInto == nil)

        await imported.lock()
        let relaunched = fixture.flow(phone, named: "Reader")
        await relaunched.start()
        defer { relaunched.session?.stopSync() }
        #expect(relaunched.session?.libraryID == destination)
        #expect(relaunched.combineState == .done(successor: nil))
        #expect(relaunched.importedLibraries == pair)
        let partial = try await relaunched.previewCombineAside(pair)
        #expect(!partial.canBringIn)
        #expect(!partial.canCloseSource)
        #expect(partial.alreadyImported == 1)
        await #expect(throws: CloseAsideFailure.notAllowed) { try await relaunched.closeAside(pair) }
        await #expect(throws: SessionError.destinationChanged) { try await relaunched.removeImported(reversed) }
        let removal = try await relaunched.previewRemoveImported(pair)
        #expect(removal == ["reading.saved": 1])
        try await relaunched.removeImported(pair)
        #expect(relaunched.importedLibraries == nil)
        // Taking them out again puts the app back on its earlier library.
        let afterUndo = try #require(relaunched.session)
        #expect(afterUndo.libraryID == left)
        #expect(relaunched.journey?.step == .notNow)
        try #require(await kept.syncNow())
        #expect(try await kept.view(namespace: "reading.saved").range(of: Data("From the earlier library".utf8)) == nil)
        await afterUndo.lock()

        // The same device can now review the complete set, including the excluded notebook.
        let complete = fixture.flow(writer, named: "Reader")
        await complete.start()
        defer { complete.session?.stopSync() }
        #expect(complete.importedLibraries == nil)
        #expect(complete.session?.libraryID == left, "\(complete.state) \(String(describing: complete.notice)) \(complete.lastFailure ?? "no failure")")
        #expect(complete.combineState == .idle)
        let full = try await complete.previewCombineAside(pair)
        #expect(full.canBringIn)
        #expect(full.itemsThatCannotBeCarried.isEmpty)
        // The app shows its earlier library while the rest comes in: the kept one takes its place in one step, and what
        // the person has open never gives way to a launch or lock screen.
        let earlierSession = try #require(complete.session)
        #expect(complete.continuedLibrary == nil)
        let watch = FlowWatch(complete)
        await complete.combineAside(pair)
        #expect(watch.notOpen.isEmpty, "the content went away: \(watch.notOpen)")
        #expect(watch.sessions == [ObjectIdentifier(earlierSession), ObjectIdentifier(try #require(complete.session))],
                "one library, then the other, once")
        #expect(complete.session?.libraryID == destination)
        #expect(complete.continuedLibrary == left)
        #expect(earlierSession.phase == .locked && !earlierSession.holdsWrites)
        let ready = try await complete.previewCombineAside(pair)
        try #require(ready.canCloseSource)
        if interrupt {
            // A home out of reach stops the close before anything is frozen: what other devices sent
            // meanwhile could not be read. The app offers the same close again.
            await home.blockAuthority(at: leftPlace)
            await #expect(throws: (any Error).self) { try await complete.closeAside(pair) }
            #expect(complete.asideLibraries == pair)
            #expect(complete.pendingClosePublication == nil)
            await #expect(throws: SessionError.destinationChanged) { try await complete.removeImported(pair) }
            // Nor can the kept library close before this one has: it would never finish. The app closes only
            // the library in its own records, which is still this one.
            await #expect(throws: SessionError.destinationChanged) { _ = try await complete.previewCombineAside(reversed) }
            await #expect(throws: (any Error).self) { try await complete.closeAside(reversed) }

            await home.blockAuthority(at: nil)
            let again = try await complete.previewCombineAside(pair)
            try #require(again.canCloseSource)

            // The home takes the freeze but its answer is lost: this device keeps no freeze of its own.
            await home.loseCloseAnswer(at: leftPlace)
            await #expect(throws: (any Error).self) { try await complete.closeAside(pair) }
            #expect(complete.asideLibraries == pair)
            #expect(complete.pendingClosePublication == nil)
            await #expect(throws: SessionError.destinationChanged) { try await complete.removeImported(pair) }
            // The next sync of the earlier library brings the freeze in: it reads as closed.
            _ = try? await complete.previewCombineAside(pair)
            await complete.session?.lock()
            // Only verified history supplies this endpoint on the next launch.
            try writer.keychain.updateAccount(left, requiringSelection: false) { $0.home = nil }
            let interrupted = fixture.flow(writer, named: "Reader")
            await interrupted.start()
            #expect(interrupted.session?.libraryID == destination)
            #expect(interrupted.asideLibraries == nil)
            #expect(interrupted.importedLibraries == nil)
            try #require(interrupted.pendingClosePublication == pair)
            await #expect(throws: SessionError.destinationChanged) { try await interrupted.retryClosePublication(reversed) }
            try await interrupted.retryClosePublication(pair)
            #expect(interrupted.pendingClosePublication == nil)
            await interrupted.session?.lock()
        } else {
            try await complete.closeAside(pair)
            #expect(complete.asideLibraries == nil)
            #expect(complete.importedLibraries == nil)
            #expect(complete.pendingClosePublication == nil)
            await #expect(throws: SessionError.destinationChanged) { try await complete.removeImported(pair) }
            await complete.session?.lock()
        }

        let afterClose = fixture.flow(writer, named: "Reader")
        await afterClose.start()
        let current = try #require(afterClose.session)
        defer { current.stopSync() }
        #expect(current.libraryID == destination)
        #expect(afterClose.asideLibraries == nil)
        #expect(afterClose.importedLibraries == nil)
        #expect(try await current.view(namespace: "reading.saved").range(of: Data("From the earlier library".utf8)) != nil)
        await #expect(throws: SessionError.destinationChanged) { _ = try await afterClose.previewRemoveImported(pair) }
        #expect(afterClose.pendingClosePublication == nil)
        #expect(afterClose.notice == nil)
        try #require(await otherSession.syncNow())
        #expect(other.combinedInto?.into == destination)
        #expect(other.combinedInto?.label == "Reading together")
        guard case .waiting(let waiting) = await other.openKeptLibrary() else {
            Issue.record("Expected the tablet to request access to the kept library"); return
        }
        #expect(waiting.keptLibraryLabel == "Reading together")
        #expect(DeviceLibraryFlow.requestEnvelope(waiting.code) != nil)
    }

    @Test(arguments: [(false, false), (true, false), (false, true)])
    func combinesIntoAnExistingLibraryAfterAccessTakesEffect(remoteOwner: Bool, projectOnly: Bool) async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = fixture.home
        home.now = { clock.now }
        var keptApp = fixture.app("Kept", items: MemoryKeychainItems(), transport: home)
        if projectOnly { keptApp.namespaces.append("reading.projects") }
        if remoteOwner {
            keptApp.namespaces.append(ColophonSession.deviceNamespace)
            keptApp.deviceNamespaces.append(ColophonSession.deviceNamespace)
        }
        keptApp.deviceLabel = "Kept library"
        keptApp.namespaces.append("notes")
        keptApp.deviceNamespaces.append("notes")
        keptApp.libraryNamespaces.append("notes")
        keptApp.now = { clock.date }
        let endpoint = try #require(URL(string: home.base + "/"))
        let configuration = HomeConfiguration(endpoint: endpoint, request: { id in
            home.setAccount(id)
            return try home.memberRequest(account: id, createdMs: clock.now)
        }, transport: home)
        let owner = remoteOwner ? fixture.keychain(MemoryKeychainItems()).ownerKeys : keptApp.keychain.ownerKeys
        let kept = try await ColophonDevice.create(keptApp, home: configuration, owner: owner)
        defer { kept.stopSync() }
        try #require(await kept.syncNow())

        var closingApp = fixture.app("Closing")
        closingApp.now = { clock.date }
        closingApp.namespaces = keptApp.namespaces
        closingApp.deviceNamespaces = keptApp.deviceNamespaces
        closingApp.libraryNamespaces = keptApp.libraryNamespaces
        let flow = fixture.flow(closingApp, named: "Reader")
        await flow.start()
        let source = try #require(flow.session)
        defer { source.stopSync() }
        try await source.ensureCatalog()
        // A remote owner sets up the catalog. On this device, leave setup for the explicit review below.
        if remoteOwner { try await kept.ensureCatalog() }
        // The kept library's rules make a change wait three days (here once this device has set up the catalog, below).
        if remoteOwner { try await makeChangesWait(kept, owner: owner, seconds: 259_200) }
        if projectOnly {
            let project = try DomainCommand(namespace: "reading.projects", kind: "project",
                payloadJSON: Data(#"{"id":"shelf","name":"Reading group"}"#.utf8))
            _ = try await source.perform(project, observed: source.observedRevision)
        } else {
            let link = try #require(URL(string: "https://example.org/reading"))
            _ = try await source.perform(.saveLink(url: link, title: "Reading"), observed: source.observedRevision)

            if !remoteOwner {
                let notebook = try DomainCommand(namespace: "notes", kind: "createNotebook",
                                                 payloadJSON: Data(#"{"id":"old","title":"Earlier notebook"}"#.utf8))
                _ = try await source.perform(notebook, observed: source.observedRevision)
            }
        }

        // The device belongs to the kept library. Only the app's earlier
        // session can read the source. Neither key starts with import access.
        try #require(await kept.syncNow())
        let id = try #require(source.libraryID)
        let prior = ExistingLibrary(account: id, home: nil, homeLabel: "Earlier",
            oldMemberID: try #require(source.memberID), sourceSession: source) { _, _ in
                Issue.record("A separate import must not adopt the source.")
            }
        var reader = closingApp
        reader.keychain = keptApp.keychain
        reader.homeTransport = home
        let destination = try #require(kept.libraryID)
        let intended = LibraryPair(source: id, kept: destination)
        let stopped = PairDecisions(choice: .notNow, working: .earlier)
        let deferredFile = reader.privateContainer.appendingPathComponent("pair-decisions-unkept.json")
        if remoteOwner {
            // A signed decision on the earlier side is for one destination only.
            let different = LibraryPair(source: id, kept: String(repeating: "a", count: 64))
            try #require(await source.keepPairDecisions(stopped, pair: different, declaring: true))
            #expect(try await source.pairDecisions(different) == stopped)
            #expect(try await source.pairDecisions(intended) == nil)
            // Both local reads will miss. The kept library already has a signed stop for this pair.
            try #require(await kept.keepPairDecisions(stopped, pair: intended, declaring: true))
            try #require(await kept.syncNow())
            let waiting = PairDecisions(choice: .bringIn, working: .earlier)
            let fields = try JSONSerialization.jsonObject(with: JSONEncoder().encode(waiting))
            let rows: [[String: Any]] = [["pair": id + "\u{1F}" + destination, "decisions": fields]]
            try JSONSerialization.data(withJSONObject: rows).write(to: deferredFile, options: .atomic)
        }
        var repair = fixture.flow(reader, named: "Reader")
        await repair.adopt(prior)
        let pair = try #require(repair.asideLibraries)
        #expect(pair.kept == kept.libraryID)
        if remoteOwner {
            try #require(repair.decisions(pair) == stopped)
            #expect(!FileManager.default.fileExists(atPath: deferredFile.path))
            try #require(await kept.syncNow())
            #expect(try await kept.pairDecisions(pair) == stopped)
        }
        if remoteOwner {
            // A stop reached the earlier library while the destination still records a copy.
            var copying = PairDecisions(choice: .bringIn, working: .earlier)
            copying.bringing = true
            await repair.keepDecisionsForTesting(copying, for: pair)
            try #require(await source.keepPairDecisions(stopped, pair: pair, declaring: true))
            try #require(try await source.pairDecisions(pair) == stopped)
            repair = fixture.flow(reader, named: "Reader")
            await repair.adopt(prior)
            try #require(repair.decisions(pair)?.choice == nil)
            #expect(repair.journey?.step == .found)
            await repair.refreshJourney()
            #expect(repair.journey?.step == .found)
            #expect(try await source.pairDecisions(pair) == stopped)
        }
        let firstReview = try await repair.previewCombineAside(pair)
        if projectOnly {
            try #require(firstReview.items["reading.projects"]?["project"] == 1)
            try #require(firstReview.catalogToSetUp.contains("reading.projects"))
            #expect(firstReview.countsByCollection.isEmpty)
            #expect(!firstReview.everythingIn)
            #expect(DeviceLibraryFlow.hasSomethingToBring(firstReview))
        }
        let blocked: CombinePlan
        if remoteOwner {
            #expect(firstReview.catalogToSetUp.isEmpty)
            // A new collection arrives after the review. No rejected choice may survive a restart.
            try #require(firstReview.importAccessNamespaces == ["reading.saved"])
            let notebook = try DomainCommand(namespace: "notes", kind: "createNotebook",
                                             payloadJSON: Data(#"{"id":"old","title":"Earlier notebook"}"#.utf8))
            _ = try await source.perform(notebook, observed: source.observedRevision)
            await #expect(throws: SessionError.destinationChanged) {
                try await repair.requestImportAccess(pair)
            }
            #expect(repair.decisions(pair)?.choice != .bringIn)
            repair = fixture.flow(reader, named: "Reader")
            await repair.adopt(prior)
            await repair.refreshJourney()
            #expect(repair.decisions(pair)?.choice != .bringIn)
            blocked = try await repair.previewCombineAside(pair)
        } else {
            try #require(!firstReview.catalogToSetUp.isEmpty)
            await repair.bringIn(pair)
            #expect(repair.journey?.failure == .changed)
            blocked = try await repair.prepareCatalog(pair, reviewed: firstReview)
            #expect(blocked.catalogToSetUp.isEmpty)
            #expect(blocked.alreadyImported == 0)
            #expect(blocked.importRequest == nil)
            await #expect(throws: SessionError.destinationChanged) {
                _ = try await repair.prepareCatalog(pair, reviewed: firstReview)
            }
        }
        if projectOnly {
            #expect(blocked.countsByCollection["reading.projects"] == 1)
            #expect(blocked.alreadyImported == 0)
            return
        }
        #expect(!blocked.canBringIn)
        // Core names a library only by its own name now; an unnamed one is "Library" to the plan, and the screens use
        // the journey's names instead.
        #expect(blocked.keptLibraryName == "Library")
        #expect(blocked.countsByKind == [.init(label: "saved items", count: 1), .init(label: "notes", count: 1)])
        try #require(blocked.importAccessNamespaces == ["notes", "reading.saved"])
        #expect(blocked.importRequest == nil)
        if !remoteOwner {
            try #require(await kept.syncNow())
            try await makeChangesWait(kept, owner: owner, seconds: 259_200)
            try #require(await kept.syncNow())
            // A recorded choice without a grant is not a signature. Reopening must wait for the button.
            await repair.keepDecisionsForTesting(PairDecisions(choice: .bringIn, working: .earlier), for: pair)
            repair = fixture.flow(reader, named: "Reader")
            await repair.adopt(prior)
            await repair.journeyRefreshFinished()
            await repair.refreshJourney()
            try #require(repair.decisions(pair)?.choice == .bringIn)
            let unapproved = try await repair.previewCombineAside(pair)
            #expect(unapproved.importRequest == nil)
            try #require(await kept.syncNow())
            #expect(kept.notices.waiting.isEmpty)
        }
        try await repair.requestImportAccess(pair)
        var request: Data?
        if remoteOwner {
            #expect(try !keptApp.keychain.hasOwnerKey())
            let asking = try await repair.previewCombineAside(pair)
            let handoff = try #require(asking.importRequest)
            #expect(handoff.state == .needsOwner)
            await repair.stopBringingInHere()
            #expect(repair.decisions(pair)?.choice == .notNow)
            let paused = try await repair.previewCombineAside(pair)
            #expect(paused.importRequest == handoff)
            try await repair.requestImportAccess(pair)
            #expect(repair.decisions(pair)?.choice == .bringIn)
            let code = try #require(handoff.code)
            let raw = try #require(DeviceLibraryFlow.requestEnvelope(code))
            request = raw
            try #require(await kept.syncNow())
            #expect(!kept.members.contains { $0.id == handoff.member })
            #expect(kept.notices.waiting.isEmpty)
            repair = fixture.flow(reader, named: "Reader")
            await repair.adopt(prior)
            let recovered = try await repair.previewCombineAside(pair)
            #expect(recovered.importRequest == handoff)
            await #expect(throws: SessionError.destinationChanged) {
                try await kept.worker.approveImportRequest(raw, spaces: ["notes"])
            }
            await #expect(throws: CombineFailure.pendingAccess) {
                try await kept.worker.approveImportRequest(raw, spaces: blocked.importAccessNamespaces)
            }
        }
        let retry = try await repair.previewCombineAside(pair)
        #expect(retry.importAccessNamespaces == blocked.importAccessNamespaces)
        try await repair.requestImportAccess(pair)
        try #require(await kept.syncNow())
        let grants = kept.notices.waiting.filter { !$0.admits.isEmpty }
        try #require(grants.count == 1)
        let pending = try #require(grants.first)
        let due = pending.dueMs
        repair = fixture.flow(reader, named: "Reader")
        await repair.adopt(prior)
        let waiting = try await repair.previewCombineAside(pair)
        let saved = try #require(waiting.importRequest)
        #expect(saved.state == .pending)
        #expect(saved.due == Date(timeIntervalSince1970: Double(due) / 1_000))
        #expect(saved.code.flatMap(DeviceLibraryFlow.requestEnvelope) == request)
        await repair.stopBringingInHere()
        try #require(repair.decisions(pair)?.choice == .notNow)
        _ = try await repair.previewCombineAside(pair)
        await repair.bringInAfterTheWait()
        try #require(repair.decisions(pair)?.choice == .bringIn)
        let resumedWait = try await repair.previewCombineAside(pair)
        #expect(resumedWait.importRequest == saved)
        try #require(await kept.syncNow())
        let remaining = kept.notices.waiting.filter { !$0.admits.isEmpty }
        #expect(remaining.map(\.id) == [pending.id])
        #expect(remaining.first?.dueMs == due)
        clock.set(due + 1_000)
        // The session that signed it puts it in force together with the keys it gives: nobody asks or approves again.
        _ = try await kept.worker.recordDue()
        try #require(await kept.syncNow())
        let ready = try await repair.previewCombineAside(pair)
        try #require(ready.canBringIn)
        #expect(ready.importRequest == nil)
        #expect(source.combinedInto == nil)
        await repair.combineAside(pair)
        guard case .done(nil) = repair.combineState else {
            Issue.record("Expected a separate import, got \(repair.combineState)")
            return
        }
        let imported = try #require(repair.session)
        #expect(try await imported.view(namespace: "reading.saved").range(of: Data("Reading".utf8)) != nil)
        #expect(try await imported.view(namespace: "notes").range(of: Data("Earlier notebook".utf8)) != nil)
        await imported.lock()
        // Only saved items have new work. Reopen with the original approval for both collections.
        let later = try #require(URL(string: "https://example.org/later"))
        // The flow opened the earlier library with this session and locked it when it switched: write through it again.
        if source.phase == .locked { await source.unlock() }
        _ = try await source.perform(.saveLink(url: later, title: "Later"), observed: source.observedRevision)
        let reopened = fixture.flow(reader, named: "Reader")
        await reopened.adopt(prior)
        defer { reopened.session?.stopSync() }
        #expect(reopened.session?.libraryID == pair.kept, "\(reopened.state) \(String(describing: reopened.notice)) \(reopened.lastFailure ?? "no failure")")
        #expect(reopened.importedLibraries == pair)
        let resumed = try await reopened.previewCombineAside(pair)
        try #require(resumed.canBringIn)
        #expect(resumed.importAccessNamespaces.isEmpty)
        await reopened.combineAside(pair)
        let updated = try #require(reopened.session)
        #expect(try await updated.view(namespace: "reading.saved").range(of: Data("Later".utf8)) != nil)
        // New work in the same collections must stay reviewable when this grant ends.
        let expiry = try #require(updated.members.first { $0.id == saved.member }?.expiresMs)
        let last = try #require(URL(string: "https://example.org/after"))
        // The flow opened the earlier library with this session and locked it when it switched: write through it again.
        if source.phase == .locked { await source.unlock() }
        _ = try await source.perform(.saveLink(url: last, title: "Another item"), observed: source.observedRevision)
        let another = try DomainCommand(namespace: "notes", kind: "createNotebook",
            payloadJSON: Data(#"{"id":"another","title":"Another notebook"}"#.utf8))
        _ = try await source.perform(another, observed: source.observedRevision)
        clock.set(expiry + 1_000)
        let ended = try await reopened.previewCombineAside(pair)
        #expect(!ended.canBringIn)
        #expect(ended.importRequest?.member == saved.member)
        #expect(ended.importRequest?.state == .ended)
        #expect(ended.importRequest?.code == nil)
        // A copy cut off until then asks again too, instead of saying it is still copying.
        let cutOff = DeviceLibraryFlow.step(plan: ended, choice: .bringIn, bringing: true, facts: .init(), now: clock.date, current: nil)
        if case .approval(let approval) = cutOff { #expect(approval.expired) } else { Issue.record("Expected to ask again, got \(cutOff)") }
        // Allowing it again after the permission ended asks as a new member, never "the libraries changed".
        let terms = try #require(reopened.bringInTerms(for: ended))
        if let ends = terms.accessEnds { #expect(ends > clock.date, "a date in the past is never shown") }
        try await reopened.requestImportAccess(pair)
        let again = try await reopened.previewCombineAside(pair)
        let asked = try #require(again.importRequest)
        #expect(asked.member != saved.member)
        #expect(asked.state == (remoteOwner ? .needsOwner : .pending))
        #expect(source.combinedInto == nil)
    }

    // MARK: A choice that waits on this device

    /// A device whose earlier library is its app's own and whose kept library is at a home, with `waiting` left on the
    /// device by an earlier run: neither library's local copy has a record of it.
    @MainActor private struct WaitingChoice {
        let fixture: Fixture, kept: ColophonSession, source: ColophonSession
        let reader: DeviceApp, prior: ExistingLibrary, pair: LibraryPair, home: SilentHome
        var file: URL { reader.privateContainer.appendingPathComponent("pair-decisions-unkept.json") }
        var waits: Bool { FileManager.default.fileExists(atPath: file.path) }

        /// The one-record file that builds before the libraries kept the choice wrote.
        var earlierFile: URL { reader.privateContainer.appendingPathComponent("library-journey.json") }
        var earlierWaits: Bool { FileManager.default.fileExists(atPath: earlierFile.path) }

        init(_ waiting: PairDecisions, asEarlierBuild: Bool = false) async throws {
            fixture = try Fixture()
            let sim = fixture.home
            var keptApp = fixture.app("Kept", items: MemoryKeychainItems(), transport: sim)
            keptApp.namespaces.append(ColophonSession.deviceNamespace)
            keptApp.deviceNamespaces.append(ColophonSession.deviceNamespace)
            let endpoint = try #require(URL(string: sim.base + "/"))
            kept = try await ColophonDevice.create(keptApp, home: HomeConfiguration(endpoint: endpoint, request: { id in
                sim.setAccount(id)
                return try sim.memberRequest(account: id, createdMs: sim.now())
            }, transport: sim), owner: keptApp.keychain.ownerKeys)
            try await kept.ensureCatalog()
            try #require(await kept.syncNow())
            var closing = fixture.app("Closing")
            closing.namespaces = keptApp.namespaces
            closing.deviceNamespaces = keptApp.deviceNamespaces
            let first = fixture.flow(closing, named: "Reader")
            await first.start()
            source = try #require(first.session)
            let link = try #require(URL(string: "https://example.org/reading"))
            _ = try await source.perform(.saveLink(url: link, title: "Reading"), observed: source.observedRevision)
            prior = ExistingLibrary(account: try #require(source.libraryID), home: nil, homeLabel: "Earlier",
                                    oldMemberID: try #require(source.memberID), sourceSession: source) { _, _ in
                Issue.record("A waiting choice must not adopt the earlier library.")
            }
            pair = LibraryPair(source: try #require(source.libraryID), kept: try #require(kept.libraryID))
            home = SilentHome(answering: sim)
            var app = closing
            app.keychain = keptApp.keychain
            app.homeTransport = home
            reader = app
            if asEarlierBuild {
                try writeEarlierFile(waiting)
                return
            }
            let fields = try JSONSerialization.jsonObject(with: JSONEncoder().encode(waiting))
            let rows: [[String: Any]] = [["pair": pair.source + "\u{1F}" + pair.kept, "decisions": fields]]
            try JSONSerialization.data(withJSONObject: rows).write(to: file, options: .atomic)
        }

        func launch() async -> DeviceLibraryFlow {
            let flow = fixture.flow(reader, named: "Reader")
            await flow.adopt(prior)
            return flow
        }

        func writeEarlierFile(_ decided: PairDecisions) throws {
            let record: [String: Any] = ["source": pair.source, "kept": pair.kept, "working": decided.side.rawValue,
                "choice": try #require(decided.choice).rawValue, "bringing": decided.bringing]
            try JSONSerialization.data(withJSONObject: record).write(to: earlierFile, options: .atomic)
        }

        func sign(_ record: PairDecisions) async throws {
            try #require(await kept.keepPairDecisions(record, pair: pair, declaring: true))
            try #require(await kept.syncNow())
        }

        func stop() { kept.stopSync(); source.stopSync() }
    }

    /// A choice that copies nothing opens its library without asking the kept library's home; the home hears it later.
    @Test(arguments: [PairDecisions.Choice.separate, .notNow])
    func aWaitingChoiceOpensWithoutItsHomeAndIsSignedLater(choice: PairDecisions.Choice) async throws {
        let waiting = PairDecisions(choice: choice, working: .earlier)
        let device = try await WaitingChoice(waiting)
        defer { device.stop() }
        let started = ContinuousClock.now
        var flow = await device.launch()
        #expect(ContinuousClock.now - started < DeviceLibraryFlow.foundCheckWait)
        #expect(flow.state == .open(.returning))
        #expect(flow.session?.libraryID == device.pair.source)
        #expect(flow.decisions(device.pair) == waiting)
        // The check is behind the open library, and leaving the app ends it though the home never answers.
        await device.home.untilWaiting()
        let leaving = ContinuousClock.now
        await flow.enteredBackground()
        #expect(ContinuousClock.now - leaving < .seconds(2))
        #expect(await device.home.waiting == 0)
        #expect(device.waits, "a check that ended early keeps the choice")

        await device.home.answer()
        flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(!device.waits)
        try #require(await device.kept.syncNow())
        #expect(try await device.kept.pairDecisions(device.pair) == waiting)
        #expect(flow.session?.libraryID == device.pair.source)
    }

    /// An update from a build that wrote the choice beside the library must not ask Found again, whatever was chosen.
    @Test(arguments: [PairDecisions.Choice.separate, .notNow, .bringIn])
    func aChoiceFromAnEarlierBuildIsNotAskedAgain(choice: PairDecisions.Choice) async throws {
        let earlier = PairDecisions(choice: choice, working: .earlier)
        let device = try await WaitingChoice(earlier, asEarlierBuild: true)
        defer { device.stop() }
        var flow = await device.launch()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.session?.libraryID == device.pair.source)
        #expect(device.earlierWaits, "it stays until a library keeps the choice")
        await flow.enteredBackground()

        await device.home.answer()
        flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.decisions(device.pair) == earlier)
        #expect(!device.earlierWaits)
        await flow.enteredBackground()

        flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.decisions(device.pair) == earlier)
        await flow.enteredBackground()
    }

    /// Asked again by a build that didn't read the earlier build's file, the person chose Bring Them In. The file is
    /// older than that signed choice, so it never counts as a stop made after it.
    @Test(arguments: [PairDecisions.Choice.separate, .notNow])
    func aSignedChoiceWinsOverAnEarlierBuildsFile(choice: PairDecisions.Choice) async throws {
        let signed = PairDecisions(choice: .bringIn, working: .earlier)
        let device = try await WaitingChoice(signed)
        defer { device.stop() }
        await device.home.answer()
        // This launch signs Bring Them In into the device's copy of the kept library.
        var flow = await device.launch()
        try #require(flow.decisions(device.pair) == signed && !device.waits)
        await flow.enteredBackground()
        try device.writeEarlierFile(PairDecisions(choice: choice, working: .earlier))

        flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.decisions(device.pair) == signed)
        #expect(!device.earlierWaits)
        await flow.enteredBackground()
    }

    /// Bring Them In waits for the kept library's answer before anything is signed. Until it comes the app stays on the
    /// library the person works in: the question isn't asked again, and the choice waits.
    @Test func aWaitingBringInIsNotAskedAgainWhileItsHomeIsSilent() async throws {
        let waiting = PairDecisions(choice: .bringIn, working: .earlier)
        let device = try await WaitingChoice(waiting)
        defer { device.stop() }
        var flow = await device.launch()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.session?.libraryID == device.pair.source)
        #expect(device.waits)
        #expect(try await device.kept.pairDecisions(device.pair) == nil)
        await flow.enteredBackground()

        await device.home.answer()
        flow = await device.launch()
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.session?.libraryID == device.pair.source)
        #expect(flow.decisions(device.pair) == waiting && !device.waits)
        await flow.enteredBackground()
        // Signed into this device's copy of the kept library: the next launch reads it there.
        flow = await device.launch()
        #expect(flow.session?.libraryID == device.pair.source && flow.decisions(device.pair) == waiting, "\(flow.state)")
    }

    /// With no copy of the kept library here, the check fetches it first. Its home takes the connection and never
    /// answers: neither a new choice nor leaving the app may wait for it (94 s, gate, Dec 16).
    @Test(arguments: [false, true])
    func aHungHomeNeverHoldsANewChoiceOrLeavingTheApp(choosing: Bool) async throws {
        let device = try await WaitingChoice(PairDecisions(choice: .separate, working: .earlier))
        defer { device.stop() }
        let hung = try await HungHome()
        defer { hung.stop() }
        var app = device.reader
        app.homeTransport = hung
        let flow = device.fixture.flow(app, named: "Reader")
        await flow.adopt(device.prior)
        #expect(flow.state == .open(.returning))
        try await hung.untilHeld()
        let copy = try flow.keptApp(device.pair.kept).records.resolve()
        #expect(try copy.listing(prefix: "authority/").isEmpty, "the check is still fetching the library")
        let started = ContinuousClock.now
        if choosing { await flow.continueWithoutCombining() } else { await flow.enteredBackground() }
        #expect(ContinuousClock.now - started < .seconds(1))
        #expect(flow.decisions(device.pair)?.choice == (choosing ? .notNow : .separate))
    }

    /// A saved answer names the library that opens, so its kept rows are asked for before it does. A Bring Them In that
    /// still waits to be confirmed names none.
    @Test(arguments: [PairDecisions(choice: .notNow, working: .earlier), .init(choice: .separate, working: .earlier),
                      .init(choice: .separate, working: .kept), .init(choice: .bringIn, working: .earlier)])
    func onlyASavedAnswerShowsAnEarlierLibrarysRows(waiting: PairDecisions) async throws {
        let device = try await WaitingChoice(waiting)
        defer { device.stop() }
        await device.home.answer()
        var settings = device.fixture.flow(device.reader, named: "Reader").settings
        settings.openingScreen = { _ in nil }
        let flow = DeviceLibraryFlow(app: device.reader, settings: settings)
        await flow.adopt(device.prior)
        let opened = waiting.side == .kept ? device.pair.kept : device.pair.source
        #expect(flow.state == .open(.returning), "\(flow.state)")
        #expect(flow.session?.libraryID == opened)
        let confirmed = flow.decisions(device.pair)?.choice != nil
        #expect(flow.openingScreenOf == (waiting.choice == .bringIn && !confirmed ? nil : opened))
    }

    @Test func aLaterChoiceIsNeverReplacedByAWaitingOne() async throws {
        let device = try await WaitingChoice(PairDecisions(choice: .separate, working: .earlier))
        defer { device.stop() }
        let flow = await device.launch()
        await device.home.untilWaiting()
        await flow.continueWithoutCombining()
        let chosen = PairDecisions(choice: .notNow, working: .earlier)
        #expect(flow.decisions(device.pair) == chosen)
        await device.home.answer()
        await flow.choiceCheckFinished()
        try #require(await device.kept.syncNow())
        let signed = try await device.kept.pairDecisions(device.pair)
        #expect(signed == nil || signed == chosen)
        let next = await device.launch()
        await next.choiceCheckFinished()
        #expect(next.decisions(device.pair) == chosen)
    }

    @Test func aSignedChoiceFoundLateTakesEffectAtTheNextLaunch() async throws {
        let waiting = PairDecisions(choice: .separate, working: .earlier)
        let signed = PairDecisions(choice: .notNow, working: .earlier)
        let device = try await WaitingChoice(waiting)
        defer { device.stop() }
        try await device.sign(signed)
        await device.home.answer()
        var flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(flow.decisions(device.pair) == waiting)
        #expect(flow.journey?.step == .separate)
        #expect(device.waits)
        flow = await device.launch()
        await flow.choiceCheckFinished()
        #expect(flow.state == .open(.returning))
        #expect(flow.decisions(device.pair) == signed)
        #expect(flow.journey?.step == .notNow)
        #expect(!device.waits)
        #expect(try await device.kept.pairDecisions(device.pair) == signed)
    }

    /// The person's stop never reached the signed Bring Them In: no launch may start that copy or ask Found again.
    @Test(arguments: [false, true])
    func aSignedBringInFoundLateNeverStartsByItself(bringing: Bool) async throws {
        let waiting = PairDecisions(choice: .separate, working: .earlier)
        var signed = PairDecisions(choice: .bringIn, working: .earlier)
        signed.bringing = bringing
        let device = try await WaitingChoice(waiting)
        defer { device.stop() }
        try await device.sign(signed)
        await device.home.answer()
        for launch in 0..<3 {
            let flow = await device.launch()
            await flow.choiceCheckFinished()
            await flow.journeyRefreshFinished()
            await flow.refreshJourney()
            #expect(flow.state == .open(.returning))
            #expect(flow.session?.libraryID == device.pair.source)
            #expect(flow.combineState == .idle)
            #expect(flow.decisions(device.pair)?.choice == (launch == 0 ? .separate : nil))
            #expect(device.waits)
        }
    }

    /// A Bring Them In that only the earlier library records, and a later stop that waits on this device: the older record
    /// neither starts the copy nor takes the stop away. It can, once the two agree.
    @Test(arguments: [PairDecisions.Choice.separate, .notNow], [false, true])
    func anEarlierLibrarysBringInNeverStartsOverAWaitingStop(stop: PairDecisions.Choice, bringing: Bool) async throws {
        let device = try await WaitingChoice(PairDecisions(choice: stop, working: .earlier))
        defer { device.stop() }
        var older = PairDecisions(choice: .bringIn, working: .earlier)
        older.bringing = bringing
        try #require(await device.source.keepPairDecisions(older, pair: device.pair, declaring: true))
        await device.home.answer()
        for _ in 0..<3 {
            let flow = await device.launch()
            await flow.choiceCheckFinished()
            await flow.journeyRefreshFinished()
            await flow.refreshJourney()
            #expect(flow.state == .open(.returning))
            #expect(flow.session?.libraryID == device.pair.source)
            #expect(flow.combineState == .idle)
            #expect(flow.decisions(device.pair)?.choice == nil)
            #expect(device.waits, "the stop is still known")
        }
    }

    /// With access given, a confirmed Bring Them In goes on by itself at the next launch. A stop recorded in either library,
    /// or a waiting file that can't be read, keeps it from starting.
    @Test(arguments: ["agreed", "stop in the earlier library", "unreadable file"])
    func aCopyStartsByItselfOnlyWhereEveryPlaceAgrees(found: String) async throws {
        let device = try await WaitingChoice(PairDecisions(choice: .separate, working: .earlier))
        defer { device.stop() }
        try FileManager.default.removeItem(at: device.file)
        await device.home.answer()
        var flow = await device.launch()
        // Right after the join the first checks can still find a collection of the kept library locked: ask again.
        var seen: CombinePlan?
        for _ in 0..<5 where seen == nil { seen = try? await flow.previewCombineAside(device.pair) }
        let review = try #require(seen)
        try #require(!review.importAccessNamespaces.isEmpty && review.catalogToSetUp.isEmpty)
        try await flow.requestImportAccess(device.pair)
        try #require(flow.decisions(device.pair)?.choice == .bringIn)
        try #require(try await flow.previewCombineAside(device.pair).canBringIn)
        try #require(flow.combineState == .idle)
        switch found {
        case "stop in the earlier library":
            try #require(await device.source.keepPairDecisions(PairDecisions(choice: .notNow, working: .earlier), pair: device.pair, declaring: true))
        case "unreadable file": try Data("no".utf8).write(to: device.file)
        default: break
        }
        flow = await device.launch()
        await flow.journeyRefreshFinished()
        await flow.refreshJourney()
        await flow.refreshJourney()
        defer { flow.session?.stopSync() }
        #expect(flow.combineState == (found == "agreed" ? .done(successor: nil) : .idle), "\(flow.combineState)")
        #expect(flow.session?.libraryID == (found == "agreed" ? device.pair.kept : device.pair.source))
        #expect(flow.decisions(device.pair)?.choice == (found == "agreed" ? .bringIn : nil))
    }

    @Test(arguments: [false, true])
    func keepSeparateLeavesTheDeviceOnItsLibrary(hosted: Bool) async throws {
        let fixture = try Fixture()
        let earlierApp = fixture.app("Earlier")
        let earlier = try await ColophonDevice.create(earlierApp, home: nil, owner: earlierApp.keychain.ownerKeys)
        defer { earlier.stopSync() }
        let earlierNote = try #require(try earlierApp.keychain.account())
        let sharedOwnerID = try await KeyCustody.keyID(of: earlierApp.keychain.ownerKeys)

        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1000))
        fixture.home.now = { clock.now }
        var app = fixture.app("Taupe", folder: true, transport: fixture.home)
        app.now = { clock.date }
        let (old, existing) = try await fixture.existingLibrary(in: app, hosted: hosted)
        defer { old.stopSync() }
        let records = try app.records.resolve()
        let originalOps = try records.listing(prefix: "ops/").map { ($0.path, try records.read($0.path)) }
        try #require(!originalOps.isEmpty)
        let ceremonies = FlowPasskey(passkey: TestPasskey(), handle: nil)
        var flow = fixture.flow(app, named: "Taupe", ceremonies: ceremonies)
        await flow.adopt(existing)
        guard case .otherLibrary = flow.state else {
            Issue.record("Expected the existing library choice")
            return
        }
        #expect(try app.keychain.account() == earlierNote)
        #expect(flow.session == nil)
        // Keep Separate chooses this app's library only. The device keeps the library its other apps use, and the
        // app's earlier library opens with the app's own session, as Taupe hands it over.
        old.stopSync()
        await old.lock()
        let handed = ExistingLibrary(account: existing.account, home: existing.home, homeLabel: existing.homeLabel,
                                     oldMemberID: existing.oldMemberID, sourceSession: old, admit: existing.admit)
        flow = fixture.flow(app, named: "Taupe", ceremonies: ceremonies)
        await flow.adopt(handed)
        await flow.keepSeparate(using: .earlier)
        #expect(try app.keychain.account() == earlierNote, "Keep Separate must not take the device off its library")
        #expect(flow.state == .open(.returning), "\(flow.state) \(flow.lastFailure ?? "-")")
        #expect(flow.session?.libraryID == existing.account)
        #expect(flow.journey?.step == .separate)
        #expect(try records.listing(prefix: "ops/").map { ($0.path, try records.read($0.path)) }.count >= originalOps.count)
        _ = sharedOwnerID
        _ = clock
    }

    @Test(arguments: [false, true])
    func adoptionKeepsTheOldMemberWithoutUsableRecordsOrControl(cannotReadRecords: Bool) async throws {
        let fixture = try Fixture()
        let medium = MemoryMedium()
        let app = fixture.app("Taupe", records: .memory(medium))
        let roles: [ControllerRole] = cannotReadRecords ? [.control, .approve, .recover] : [.approve]
        let (old, existing) = try await fixture.existingLibrary(in: app, hosted: false, roles: roles)
        defer { old.stopSync(); medium.setFault(.none) }
        let flow = fixture.flow(app, named: "Taupe")
        await flow.adopt(ExistingLibrary(account: existing.account, home: nil, homeLabel: "", oldMemberID: existing.oldMemberID) { raw, owner in
            try await existing.admit(raw, owner)
            if cannotReadRecords { medium.setFault(.throwOnListing("Admitted device cannot read the store")) }
        })
        #expect(flow.state == .unreachable)
        #expect(flow.session == nil)
        #expect(try app.keychain.account() == nil)
        medium.setFault(.none)
        await old.unlock()
        let deviceID = try await KeyCustody.keyID(of: app.keychain.keys)
        let ownerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        #expect(old.members.contains { $0.id == deviceID && $0.kind == .device })
        let sharedController = try #require(old.libraryKeys.first { $0.id == ownerID })
        #expect(sharedController.roles.contains(.control) == cannotReadRecords)
        let retained = try #require(old.members.first { $0.id == existing.oldMemberID })
        #expect(retained.revokedAt == nil)
        #expect(old.hasUsableContent)

        if cannotReadRecords {
            await flow.adopt(existing)
            let resumed = try #require(flow.session)
            defer { resumed.stopSync() }
            #expect(resumed.memberID == deviceID)
            #expect(resumed.members.contains { $0.id == existing.oldMemberID && $0.revokedAt != nil })
        }
    }

    @Test func emptyLaunchCreatesSilentlyWithSeparateOwnerAndMemberKeys() async throws {
        let fixture = try Fixture()
        let transport = OfflineHome()
        let app = fixture.app("First", transport: transport)
        let ceremonies = FlowPasskey(passkey: TestPasskey(), handle: nil)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies)
        await flow.start()
        #expect(flow.state == .open(.created))
        #expect(await ceremonies.quietRequests == [true])
        #expect(flow.home == nil)
        #expect(flow.protection == .thisDeviceOnly)
        #expect(flow.notice == nil)
        #expect(await transport.requests == 0)
        let session = try #require(flow.session)
        let controllers = try await session.worker.libraryControllers()
        let ownerID = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        #expect(controllers.map(\.id) == [ownerID])
        #expect(session.memberID != ownerID)
        #expect(session.homes.isEmpty)
        await session.lock()
    }

    @Test func matchingRecordsOpenAsReturning() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        let first = fixture.flow(app, named: "First")
        await first.start()
        let session = try #require(first.session)
        await session.lock()

        let returning = fixture.flow(app, named: "First")
        await returning.start()
        #expect(returning.state == .open(.returning))
        #expect(returning.session?.libraryID == session.libraryID)
        #expect(returning.session?.memberID == session.memberID)
        await returning.session?.lock()
    }

    @Test func siblingOpensWithoutAHomeAndReportsSharingOnce() async throws {
        let fixture = try Fixture()
        let first = fixture.flow(fixture.app("First"), named: "First")
        await first.start()
        let session = try #require(first.session)
        let next = SoftwareKeys()
        try await session.addController(next, label: "Second owner", roles: [.approve])
        let controllerID = try await KeyCustody.keyID(of: next)
        _ = try await session.perform(try .saveLink(url: URL(string: "https://example.org")!, title: "First app record"),
                                      observed: session.observedRevision)

        let store = MemoryMedium()
        let app = fixture.app("Sibling", records: .memory(store))
        let sibling = fixture.flow(app, named: "Sibling")
        await sibling.start()
        #expect(sibling.state == .open(.sharedWithOtherApps(otherApps: ["First"], protection: .thisDeviceOnly)))
        let shared = try #require(sibling.session)
        #expect(shared.libraryID == session.libraryID)
        #expect(shared.memberID == session.memberID)
        #expect(try await shared.worker.libraryControllers().contains { $0.id == controllerID })
        #expect(try store.listing(prefix: "ops/").isEmpty)
        sibling.acknowledgeArrival()
        #expect(sibling.state == .open(.returning))

        let reinstalled = fixture.flow(fixture.app("Reinstalled"), named: "Sibling")
        await reinstalled.start()
        #expect(reinstalled.state == .open(.returning))
        await reinstalled.session?.lock()
        await shared.lock()
        await session.lock()
    }

    @Test func recordsWithoutADeviceKeyAreCountedAndMovedBeforeCreation() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        let original = fixture.flow(app, named: "First")
        await original.start()
        let session = try #require(original.session)
        let account = try #require(session.libraryID)
        _ = try await session.perform(try .saveLink(url: URL(string: "https://example.org")!, title: "Keep this"),
                                      observed: session.observedRevision)
        await session.lock()
        let medium = try app.records.resolve()
        let oldRecords = try medium.listing().map { MediumWrite(path: $0.path, bytes: try medium.read($0.path)) }
        let storedNote = try app.keychain.account()
        let note = try #require(storedNote)
        try app.keychain.forget()
        try app.keychain.setAccount(note)

        let restarted = fixture.flow(app, named: "First")
        await restarted.start()
        #expect(restarted.state == .foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 1)))
        #expect(restarted.session == nil)
        await restarted.setAsideAndContinue()
        #expect(restarted.state == .open(.created))
        #expect(restarted.session?.libraryID != account)
        let archive = try fixture.archive(for: "First")
        for record in oldRecords { #expect(try archive.read(record.path) == record.bytes) }
        await restarted.session?.lock()
    }

    @Test func hostedRecordsWithoutUploadEvidenceReportAnUnknownCount() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        try await fixture.createHostedLibrary(in: app, withItem: true)
        try app.keychain.forget()

        let flow = fixture.flow(app, named: "First")
        await flow.start()
        guard case .foundRecords(let found) = flow.state else {
            Issue.record("expected records without a device key")
            return
        }
        #expect(!found.unsentItemsKnown)
        #expect(flow.session == nil)
    }

    /// Keep Them Separate, working in the device's library: the app opens it beside its other apps, and its own earlier
    /// records stay where they are (nothing is set aside or moved).
    @Test func keepingSeparateInTheCurrentLibraryLeavesTheEarlierRecords() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        let original = fixture.flow(app, named: "First")
        await original.start()
        let first = try #require(original.session)
        await first.lock()

        let currentItems = MemoryKeychainItems()
        let current = fixture.flow(fixture.app("Current", items: currentItems), named: "Current")
        await current.start()
        let second = try #require(current.session)
        var otherApp = app
        otherApp.keychain = fixture.keychain(currentItems)
        let flow = fixture.flow(otherApp, named: "First")
        await flow.start()
        #expect(flow.state == .otherLibrary(OtherLibrary(unsentItems: 0)))
        #expect(flow.journey?.step == .found)
        #expect(flow.session == nil)
        await flow.keepSeparate(using: .kept)
        #expect(flow.session?.libraryID == second.libraryID, "\(flow.state) \(flow.lastFailure ?? "-")")
        #expect(flow.journey?.step == .separate)
        #expect(try await LibraryRecords.inspect(app.records, now: Date()).account == first.libraryID)
        await flow.session?.lock()
        await second.lock()
    }

    /// Another device's item can arrive while the kept library is checked at its opening. It opens all the same.
    @Test func theKeptLibraryOpensWhileSomethingArrives() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        let original = fixture.flow(app, named: "First")
        await original.start()
        await original.session?.lock()

        let currentItems = MemoryKeychainItems()
        let current = fixture.flow(fixture.app("Current", items: currentItems), named: "Current")
        await current.start()
        let second = try #require(current.session)
        var otherApp = app
        otherApp.keychain = fixture.keychain(currentItems)
        let flow = fixture.flow(otherApp, named: "First")
        await flow.start()
        var arrived = 0, reads = 0
        flow.candidateForTests = { candidate in
            candidate.afterViewForTests = { [weak candidate] in
                reads += 1
                guard arrived < 4, let candidate, let link = URL(string: "https://example.org/\(arrived)") else { return }
                if (try? await candidate.perform(.saveLink(url: link, title: "Arrived"), observed: candidate.observedRevision)) != nil { arrived += 1 }
            }
        }
        await flow.keepSeparate(using: .kept)
        flow.session?.afterViewForTests = nil
        #expect(arrived == 4 && reads > 4, "read until nothing arrived")
        #expect(flow.session?.libraryID == second.libraryID, "\(flow.state) \(flow.lastFailure ?? "-")")
        await flow.session?.lock()
        await second.lock()
    }

    /// The race behind the flaky test above, made deterministic: a sibling imports the shared device history, then another
    /// app publishes a newer one before the sibling's own publish. A newer history is not a conflict: the sibling opens and
    /// takes it at its next reconcile. A competing history (one that lacks something the sibling holds) still fails.
    @Test(arguments: [false, true])
    func aSiblingOpensWhileTheSharedHistoryMovesAhead(competing: Bool) async throws {
        let fixture = try Fixture()
        let items = MemoryKeychainItems()
        let first = fixture.app("First", items: items)
        let creator = try await ColophonDevice.create(first, home: nil, owner: first.keychain.ownerKeys)
        let account = try #require(creator.libraryID)
        let noteItem = KeychainItem(service: "works.luff.colophon.device", account: "account", accessGroup: "test.library-flow")
        let olderNote = try #require(try items.read(noteItem)).withUnsafeBytes { Data($0) }
        let older = try #require(try first.keychain.account()?.history)

        // The other app moves the shared history ahead (declaring the catalog adds authority entries).
        try await creator.ensureCatalog()
        let newer = try #require(try first.keychain.account()?.history)
        #expect(newer != older)
        if competing {
            // A history that lacks one of the entries the sibling will hold: not merely ahead of it.
            var files = try newer.load(from: first.keychain)
            let held = try older.load(from: first.keychain)
            files[try #require(held.keys.sorted().first)] = nil
            let copy = try DeviceAuthorityCopy.save(files, to: first.keychain)
            try first.keychain.updateAccount(account) { $0.history = copy }
        }
        creator.stopSync()

        // The sibling sees the older note until it has read that history, then the current one.
        let moving = NoteMovesAfterHistoryRead(items, note: noteItem, olderNote: olderNote, olderDigest: older.digest)
        var sibling = fixture.app("Sibling")
        sibling.keychain = DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: moving)
        let opening: DeviceOpening
        do { opening = try await ColophonDevice.open(sibling, owner: sibling.keychain.ownerKeys) } catch {
            #expect(competing, "a newer shared history must not stop the sibling: \(error)")
            #expect(moving.moved)
            return
        }
        #expect(!competing, "a competing shared history must not be taken")
        #expect(moving.moved)
        guard case .opened(let session) = opening else {
            Issue.record("expected the library open, got \(opening)")
            return
        }
        #expect(session.phase == .ready)
        // The sibling kept the newer copy, and its next reconcile takes it.
        #expect(try sibling.keychain.account()?.history == newer)
        await session.refresh()
        #expect(session.phase == .ready)
        let shared = try newer.load(from: sibling.keychain)
        let held = try sibling.records.resolve().listing().filter { DeviceAuthorityCopy.contains($0.path) }
        #expect(held.count == shared.count)
        session.stopSync()
    }

    @Test(arguments: [false, true], [false, true])
    func verifiedRevocationSettlesAsRemoved(reopen: Bool, changeSelection: Bool) async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        let original = fixture.flow(app, named: "First")
        await original.start()
        let session = try #require(original.session)
        let member = try #require(session.memberID)
        try await session.revoke(memberID: member)
        #expect(!session.hasUsableContent)
        #expect(original.state == .removed(RemovedDevice(since: nil, canStillRead: false)))
        #expect(original.session == nil)

        let flow: DeviceLibraryFlow
        if reopen {
            await session.lock()
            flow = fixture.flow(app, named: "First")
            await flow.start()
        } else {
            flow = original
        }
        // A reopened flow reads when the device was removed from the history, so only the rest is fixed here.
        func removedWithoutReads() -> Bool {
            guard case .removed(let removed) = flow.state else { return false }
            return !removed.canStillRead && !removed.canUsePasskey
        }
        #expect(removedWithoutReads())
        #expect(flow.session == nil)
        let selected = try #require(try app.keychain.account())
        let words = LibraryFlowWords(appName: "First", collection: "shelf", items: "links", device: "iPhone")
        func leaveButton() throws -> LibraryFlowAction {
            let screen = LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice)
            guard case .message(let message) = screen else { throw SessionError.notReady }
            #expect(message.controls.map(\.action) == [.leave])
            return try #require(message.primary?.action)
        }
        if changeSelection {
            let leave = try leaveButton()

            // A sibling picked another library after the screen appeared. Leave must keep that selection.
            let other = DeviceAccount(account: "other", home: nil, homeLabel: "Other")
            try app.keychain.setAccount(other)
            await leave.perform(on: flow)
            #expect(flow.notice != nil)
            #expect(try app.keychain.account() == other)
            #expect(try app.records.resolve().listing(prefix: "authority/").isEmpty == false)

            var incomplete = selected
            incomplete.memberID = nil
            try app.keychain.setAccount(incomplete)
            #expect(throws: SessionError.destinationChanged) {
                _ = try app.keychain.selectionRevision(for: selected.account, member: member)
            }

            // Returning to the original selection still requires a fresh screen.
            try app.keychain.setAccount(selected)
            await leave.perform(on: flow)
            #expect(flow.notice != nil)
            #expect(try app.keychain.account() == selected)
            #expect(try app.records.resolve().listing(prefix: "authority/").isEmpty == false)
            await flow.start()
            #expect(removedWithoutReads())
        }
        let confirmed = try leaveButton()
        await confirmed.perform(on: flow)
        #expect(flow.state == .open(.created))
        let fresh = try #require(flow.session?.libraryID)
        #expect(fresh != selected.account)
        #expect(try app.keychain.account()?.account == fresh)
        #expect(try fixture.archive(for: "First").listing(prefix: "authority/").isEmpty == false)
        #expect(flow.session?.memberID != member, "a removed key is never let in again")
        await flow.session?.lock()
    }

    @Test func anOfflineHomeStillOpensUsableLocalRecords() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        try await fixture.createHostedLibrary(in: app)
        var offlineApp = app
        let transport = OfflineHome()
        offlineApp.homeTransport = transport
        let flow = fixture.flow(offlineApp, named: "First")
        await flow.start()
        #expect(flow.state == .open(.returning))
        // The launch's pass may run behind the open library (its load is deferred): it has ended once this returns.
        await flow.launchSyncSettled()
        #expect(flow.isOffline)
        #expect(flow.notice?.kind == .notSyncing)
        #expect(await transport.requests > 0)
        await flow.session?.lock()
    }

    /// A home that takes the request and never answers: launch waits for it only briefly, then opens the records on
    /// this device and says Not syncing. Locking meanwhile ends the waiting request instead of waiting for it.
    @Test func aHomeThatNeverAnswersStillOpensWithinSeconds() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        try await fixture.createHostedLibrary(in: app)
        var silentApp = app
        let transport = SilentHome(answering: fixture.home)
        silentApp.homeTransport = transport
        let flow = fixture.flow(silentApp, named: "First")
        let started = ContinuousClock.now
        await flow.start()
        #expect(ContinuousClock.now - started < .seconds(5))
        #expect(flow.state == .open(.returning))
        #expect(flow.notice?.kind == .notSyncing)
        // The app goes to the background while the pass still waits on the home: locking ends the pass, not waits.
        await transport.untilWaiting()
        #expect(await transport.requests > 0)
        let session = try #require(flow.session)
        let locking = ContinuousClock.now
        await session.lock()
        #expect(ContinuousClock.now - locking < .seconds(2))
        #expect(session.phase == .locked)
        #expect(await transport.waiting == 0, "the request in flight ended")

        // Back in the foreground with the home answering: the library opens and syncs.
        await transport.answer()
        await session.unlock()
        #expect(session.phase == .ready)
        #expect(await session.syncNow())
        await session.lock()
    }

    /// A launch minutes after this device last finished a sync opens from its copy at once, with no Not syncing notice,
    /// even when the home now holds the request and never answers; the pass runs behind the open library.
    @Test func aLaunchMinutesAfterASyncOpensWithoutWaitingForTheHome() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", transport: fixture.home)
        try await fixture.createHostedLibrary(in: app)
        let first = fixture.flow(app, named: "First")
        await first.start()
        #expect(first.state == .open(.returning))
        let account = try #require(first.session?.libraryID)
        // The launch's own pass may still be running behind the open library: a finished pass is what counts.
        #expect(await first.session?.syncNow() == true)
        #expect(first.recentlySynced(account), "a finished pass is kept")
        await first.session?.lock()

        var silentApp = app
        let transport = SilentHome(answering: fixture.home)
        silentApp.homeTransport = transport
        let flow = fixture.flow(silentApp, named: "First")
        let started = ContinuousClock.now
        await flow.start()
        #expect(ContinuousClock.now - started < .seconds(1), "no wait for the home")
        #expect(flow.state == .open(.returning))
        #expect(flow.notice == nil)
        await flow.session?.lock()
    }

    /// Another device removes this one minutes after its last sync. The next launch opens from the copy and says so when its
    /// sync ends; a later one says it with a home that never answers too.
    @Test func aRemovalMinutesAfterASyncStillShows() async throws {
        let (fixture, phone, ceremonies, home, owner, member) = try await phoneWithUnsentChanges()
        let account = try #require(owner.libraryID)
        try await owner.revoke(memberID: member, publish: true)

        let flow = fixture.flow(phone, named: "Phone", ceremonies: ceremonies)
        #expect(flow.recentlySynced(account))
        await flow.start()
        await flow.launchSyncSettled()
        guard case .removed = flow.state else { Issue.record("expected the removal: \(flow.state)"); return }

        var silent = phone
        silent.homeTransport = SilentHome(answering: home)
        let again = fixture.flow(silent, named: "Phone", ceremonies: ceremonies)
        #expect(again.recentlySynced(account))
        let started = ContinuousClock.now
        await again.start()
        guard case .removed = again.state else { Issue.record("expected the removal: \(again.state)"); return }
        #expect(ContinuousClock.now - started < .seconds(5))
        await owner.lock()
    }

    /// The window is minutes: past it, or after a bring-in (which forgets the sync), the launch waits for the home again.
    @Test func aSyncOlderThanTheWindowOrForgottenMakesTheLaunchWait() async throws {
        let fixture = try Fixture()
        var app = fixture.app("First", transport: fixture.home)
        try await fixture.createHostedLibrary(in: app)
        let first = fixture.flow(app, named: "First")
        await first.start()
        let account = try #require(first.session?.libraryID)
        #expect(await first.session?.syncNow() == true)
        #expect(first.recentlySynced(account))
        await first.session?.lock()

        let later = Date().addingTimeInterval(DeviceLibraryFlow.recentSyncWindow + 60)
        app.now = { later }
        #expect(!fixture.flow(app, named: "First").recentlySynced(account))
        #expect(!first.recentlySynced("another library"))
        first.forgetSynced()
        #expect(!first.recentlySynced(account))

        // With no recent sync, a home that never answers says Not syncing over the open library (waited for briefly,
        // or, when the library opens from its saved copy without loading, at once with the pass behind it).
        var silentApp = app
        silentApp.now = { Date() }
        silentApp.homeTransport = SilentHome(answering: fixture.home)
        let flow = fixture.flow(silentApp, named: "First")
        await flow.start()
        #expect(flow.state == .open(.returning))
        #expect(flow.notice?.kind == .notSyncing)
        await flow.session?.lock()
    }

    /// The same home, with the app sent to the background and not locked (the gate's default now): nothing is asked of
    /// the session, the pass keeps waiting, and it holds no record file: a write here finishes at once. (Every `flock`
    /// in FolderMedium is taken and released inside one synchronous read or write, so none can span a network wait.)
    @Test func aHomeThatNeverAnswersInTheBackgroundHoldsNoRecordLock() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        try await fixture.createHostedLibrary(in: app)
        var silentApp = app
        let transport = SilentHome(answering: fixture.home)
        silentApp.homeTransport = transport
        let flow = fixture.flow(silentApp, named: "First")
        await flow.start()
        let session = try #require(flow.session)
        defer { session.stopSync() }
        await transport.untilWaiting()
        let started = ContinuousClock.now
        _ = try await session.perform(.saveLink(url: try #require(URL(string: "https://example.org/background")), title: "Background"),
                                      observed: session.observedRevision)
        #expect(ContinuousClock.now - started < .seconds(2))
        #expect(await transport.waiting > 0, "the pass still waits on the home")
        #expect(try await session.view(namespace: "reading.saved").range(of: Data("Background".utf8)) != nil)
    }

    @Test func anOfflineHomeWithoutLocalRecordsIsUnreachable() async throws {
        let fixture = try Fixture()
        try await fixture.createHostedLibrary(in: fixture.app("First"))
        let flow = fixture.flow(fixture.app("Second", transport: OfflineHome()), named: "Second")
        await flow.start()
        #expect(flow.state == .unreachable)
        #expect(flow.session == nil)
        // The screen says the home didn't answer; no sync notice over a screen with no library.
        #expect(flow.notice == nil)
    }

    @Test func anUnavailableRecordStoreIsNeverTreatedAsEmpty() async throws {
        let fixture = try Fixture()
        let medium = MemoryMedium()
        medium.setFault(.throwOnListing("private storage diagnostic"))
        let app = fixture.app("First", records: .memory(medium))
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        // Waiting for the network won't fix this: the screen says the library can't open, and nothing was changed.
        #expect(flow.state == .cannotOpen(.other))
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(try app.keychain.account() == nil)
        #expect(try !app.keychain.hasMemberKey())
    }

    @Test func quietPasskeyFailureStillCreatesTheLibrary() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", transport: OfflineHome())
        let ceremonies = FlowPasskey(passkey: TestPasskey(), handle: nil, quietFailure: .presenceFailed)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies)
        await flow.start()
        #expect(flow.state == .open(.created))
        #expect(flow.notice == nil)
        #expect(await ceremonies.quietRequests == [true])
        await flow.session?.lock()
    }

    @Test func quietPasskeyThatIsNotALibrarysStillCreatesTheLibraryAndSaysSo() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", transport: OfflineHome())
        let ceremonies = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: Data(repeating: 7, count: 32))
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies)
        await flow.start()
        #expect(flow.state == .open(.created))
        #expect(flow.notice?.kind == .passkeyNotForLibrary)
        await flow.session?.lock()
    }

    @Test func quietSignInApprovesTheNewDeviceWithTheVerifiedPasskey() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let app = fixture.app("New", items: MemoryKeychainItems(), transport: home)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8))
        let flow = fixture.flow(app, named: "New", ceremonies: ceremonies)

        await flow.start()

        #expect(flow.state == .open(.welcomedBack(itemsOnTheirWay: nil)))
        #expect(flow.protection == .passkey)
        #expect(flow.session?.libraryID == account)
        #expect(flow.home?.isDefault == true)
        #expect(await ceremonies.quietRequests == [true])
        #expect(try app.keychain.account()?.memberID == flow.session?.memberID)
        #expect(try !app.keychain.hasOwnerKey())
        #expect(flow.devices.contains { $0.isThisDevice })
        await flow.session?.lock()
    }

    /// An address an app has stored is never judged by the rule for a typed one: it is kept as it stands.
    @Test func aStoredAddressIsTakenAsItStands() throws {
        let account = String(repeating: "ab", count: 32)
        for stored in ["https://Home.Example:443/v1/a%20b/", "https://10.1/v1/x", "https://my_home.example/V1//x", "https://[fd00::1]:8443/v1/x"] {
            let place = try #require(URL(string: stored))
            let home = HomeConfiguration(endpoint: place, transport: SimHome())
            #expect(home.isAllowed && home.endpoint == place, "\(stored)")
            let joiner = Device(homes: [home], createWithoutHome: false)
            #expect(ColophonJoin(configuration: joiner.configuration, account: account, home: place, seq: 1, head: account).home == place)
            #expect(ExistingLibrary(account: account, home: place, homeLabel: "Home", oldMemberID: "", admit: { _, _ in }).home == place)
        }
    }

    /// The library that keeps another one's records is opened at the place its record names, letter for letter.
    @Test func aRecordedPlaceIsUsedAsItIsRecorded() {
        let account = String(repeating: "ab", count: 32)
        for recorded in ["https://home.example/named/place/", "https://home.example/named/place", "https://10.1/libraries/kept/",
                         "https://home.example/v1/libraries/\(account.uppercased())"] {
            let place = DeviceLibraryFlow.recordedPlace(of: account, at: recorded)
            #expect(place?.account == account && place?.home.absoluteString == recorded, "\(recorded)")
        }
        for origin in ["https://home.example:8443", "https://home.example:8443/"] {
            #expect(DeviceLibraryFlow.recordedPlace(of: account, at: origin)?.home.absoluteString == "https://home.example:8443/v1/libraries/\(account)")
        }
        #expect(DeviceLibraryFlow.recordedPlace(of: account, at: "https://HOME.example:443/named/place/")?.home.absoluteString == "https://home.example/named/place")
        for older in ["https://home.example:443/", "https://HOME.example/"] {
            #expect(DeviceLibraryFlow.recordedPlace(of: account, at: older)?.home.absoluteString == "https://home.example/v1/libraries/\(account)")
        }
        // No call can go to these, however the record came to name them.
        for none in ["https://home.example/%2e/", "https://home.example:08443", "https://home.example//x", "http://home.example/x", "https://my_home.example/x", "https://home.example/a b"] {
            #expect(DeviceLibraryFlow.recordedPlace(of: account, at: none) == nil, "\(none)")
        }
    }

    /// The text goes to the core as it was typed: `URL` would make the first two into names that pass.
    @Test func anAddressNoHomeCanHaveIsRefusedAsTyped() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let app = fixture.app("First", transport: hosted)
        let ceremonies = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil, admission: hosted)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        for typed in ["https://h\u{f6}me.example", "https://h\u{43e}me.example", "http://home.example"] {
            await flow.addHome(address: typed, setupCode: nil)
            #expect(flow.notice?.kind == .homeAddressInvalid, "\(typed)")
        }
        // A good one goes on to what a second home needs.
        await flow.addHome(address: " HTTPS://Home.Example:443/ ", setupCode: nil)
        #expect(flow.notice?.kind == .homeNeedsSecondKey)
        await flow.useLibrary(address: String(repeating: "ab", count: 32) + " https://h\u{f6}me.example")
        #expect(flow.notice?.kind == .notALibraryAddress)
        await flow.session?.lock()
    }

    /// Add a Key on a device where the system can't make a passkey (Taupe on the simulator, Dec 13: nothing happened,
    /// nothing was logged). The failure is said plainly and nothing changes; a person's own cancel still reads as one.
    @Test func aPasskeyTheSystemCannotMakeSaysSoAndChangesNothing() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let app = fixture.app("First", transport: hosted)
        let failure = NSError(domain: "com.apple.AuthenticationServices.AuthorizationError", code: 1004,
                              userInfo: [NSDebugDescriptionErrorKey: "Request failed"])
        let ceremonies = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil, admission: hosted,
                                     registrationFailure: failure)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        let before = flow.keys
        await flow.addPasskey()
        #expect(await ceremonies.registrationCount == 1)
        #expect(flow.notice?.kind == .passkeyNotMade, "\(String(describing: flow.notice))")
        #expect(LibraryFlowWords(appName: "First", collection: "podcasts", items: "podcasts", device: "iPhone").notice(.passkeyNotMade)
            == "Couldn’t make a passkey on this iPhone. Nothing changed. Try again on your iPhone.")
        // Which keys, not when each was made: the key watch can fill a date in between.
        let keysAfter = flow.keys.undated
        let keysBefore = before.undated
        #expect(keysAfter == keysBefore)
        #expect(flow.protection != .passkey)
        #expect(flow.lastFailure?.hasPrefix("PasskeyNotMade") == true, "\(String(describing: flow.lastFailure))")

        let cancelled = NSError(domain: "com.apple.AuthenticationServices.AuthorizationError", code: 1001)
        let declining = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil, registrationFailure: cancelled)
        let other = fixture.flow(fixture.app("Second", transport: hosted), named: "Second", ceremonies: declining,
                                 homeRequest: { account, address in try await hosted.request(account: account, address: address) })
        await other.start()
        await other.addPasskey()
        #expect(other.notice?.kind == .passkeyCancelled, "\(String(describing: other.notice))")
        await flow.session?.lock()
        await other.session?.lock()
    }

    /// The home takes another device's change just before this one's own: the sign-in reads the library again.
    @Test func signingInWithAPasskeyGoesOnWhenTheLibraryChangesMeanwhile() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let passkey = TestPasskey(rp: "example.org")
        let ceremonies = FlowPasskey(passkey: passkey, handle: nil, admission: hosted)
        let flow = fixture.flow(fixture.app("First", transport: hosted), named: "First", ceremonies: ceremonies,
                                homeRequest: { account, address in try await hosted.request(account: account, address: address) })
        await flow.start()
        let session = try #require(flow.session)
        let account = try #require(session.libraryID)
        await flow.addPasskey()
        try #require(await session.syncNow())
        session.stopSync()
        let keys = session.libraryKeys.count

        await hosted.beforeNextChange { @MainActor in
            do {
                try await session.addController(SoftwareKeys(), label: "Added meanwhile")
                _ = await session.syncNow()
            } catch { Issue.record(error) }
        }
        let next = fixture.flow(fixture.app("Next", items: MemoryKeychainItems(), transport: hosted), named: "Next",
                                ceremonies: FlowPasskey(passkey: passkey, handle: await ceremonies.handle))
        await next.signInWithPasskey()
        #expect(next.state == .open(.welcomedBack(itemsOnTheirWay: nil)), "\(String(describing: next.lastFailure))")
        #expect(next.session?.libraryID == account)
        #expect(next.session?.libraryKeys.count == keys + 1)
        await next.session?.lock()
        await session.lock()
    }

    @Test func addsAPasskeyToASilentLibraryAndSignsInOnAFreshDevice() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let app = fixture.app("First", transport: hosted)
        let passkey = TestPasskey(rp: "example.org")
        let ceremonies = FlowPasskey(passkey: passkey, handle: nil, admission: hosted)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        let session = try #require(flow.session)
        let account = try #require(session.libraryID)
        let owner = try #require(flow.keys.first)
        #expect(flow.state == .open(.created))

        await flow.addPasskey()

        let address = fixture.homeBase.appendingPathComponent(account)
        #expect(flow.protection == .passkey)
        #expect(flow.home?.address == address)
        #expect(try app.keychain.account()?.home == address)
        #expect(flow.keys.contains { $0.id == owner.id && $0.changesKeys })
        #expect(await ceremonies.handle == Data(account.utf8))
        #expect(await ceremonies.registrationName?.hasPrefix("LUFF library, made in First, ") == true)
        #expect(await ceremonies.registrationCount == 1)
        #expect(passkey.assertCount == 1)
        let credentialID = try await KeyCustody.keyID(of: passkey)
        let controller = try #require(session.libraryKeys.first { $0.id == credentialID })
        #expect(Set(controller.roles) == Set([.approve, .control, .recover]))
        #expect(controller.hasSlot)
        try #require(await session.syncNow())

        let sibling = fixture.flow(fixture.app("Sibling", transport: hosted), named: "Sibling")
        await sibling.start()
        #expect(sibling.session?.libraryID == account)
        #expect(sibling.home?.address == address)
        #expect(sibling.session?.memberID == session.memberID)

        let nextCeremonies = FlowPasskey(passkey: passkey, handle: await ceremonies.handle)
        let nextApp = fixture.app("New", items: MemoryKeychainItems(), transport: hosted)
        let settings = LibraryFlowSettings(appName: "New", defaultHomeBase: try #require(URL(string: "https://elsewhere.example/")),
                                           defaultHomeLabel: "Other", relyingParty: "example.org", now: nextApp.now,
                                           locate: { _ in
                                               Issue.record("A typed home must not consult the directory")
                                               return nil
                                           })
        let next = DeviceLibraryFlow(app: nextApp, settings: settings, ceremonies: nextCeremonies)
        let entry: any LibraryFlow = next
        #expect(entry.canSignInWithPasskey)
        await entry.signInWithPasskey(home: address.absoluteString)
        #expect(next.home?.address == address)
        #expect(!entry.canSignInWithPasskey)
        #expect(next.state == .open(.welcomedBack(itemsOnTheirWay: nil)))
        #expect(next.session?.libraryID == account)
        #expect(next.session?.memberID != session.memberID)
        #expect(next.protection == .passkey)

        // A device that made its own library at first launch exchanges it for the passkey's. Its own is set aside, kept.
        let laterCeremonies = FlowPasskey(passkey: passkey, handle: nil)
        let laterApp = fixture.app("Later", folder: true, items: MemoryKeychainItems(), transport: hosted)
        let later = fixture.flow(laterApp, named: "Later", ceremonies: laterCeremonies)
        await later.start()
        #expect(later.state == .open(.created))
        let own = try #require(later.session?.libraryID)
        await laterCeremonies.arrive(await ceremonies.handle)
        await later.signInWithPasskey()
        #expect(later.home?.address == address)
        #expect(later.state == .open(.welcomedBack(itemsOnTheirWay: nil)))
        #expect(later.session?.libraryID == account && own != account)
        #expect(try laterApp.keychain.account()?.account == account)
        #expect(try fixture.archive(for: "Later").listing().contains { $0.path.hasPrefix("authority/") })
        // Once the library has a home and a passkey, there is nothing to exchange it for.
        let before = later.session?.context
        await later.signInWithPasskey()
        #expect(later.session?.context == before && later.session?.libraryID == account)
        await later.session?.lock()
        await next.session?.lock()
        await sibling.session?.lock()
        await session.lock()
    }

    @Test func cancellingThePossessionSheetLeavesTheLibraryAndDeviceNoteUnchanged() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let app = fixture.app("First", transport: hosted)
        let ceremonies = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil,
                                    admission: hosted, cancelNewAssertion: true)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        let session = try #require(flow.session)
        try await session.ensureCatalog() // the open declares the catalog in the background: let it land first
        await flow.keepEverydayUse(session) // and the app's everyday use, written at open
        let before = try app.keychain.account()
        let head = try await session.acceptedAuthorityHead()
        let keys = flow.keys

        await flow.addPasskey()

        #expect(await ceremonies.registrationCount == 1)
        #expect(await ceremonies.newAssertionCount == 1)
        #expect(flow.notice?.kind == .passkeyCancelled)
        #expect(flow.home == nil && flow.protection == .thisDeviceOnly)
        #expect(flow.keys.undated == keys.undated)
        #expect(try app.keychain.account() == before)
        #expect(try await session.acceptedAuthorityHead().digest == head.digest)
        await session.lock()
    }

    @Test func missingHomeRequestLeavesTheLibraryUnchangedWithoutASheet() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        let ceremonies = FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies)
        await flow.start()
        let session = try #require(flow.session)
        try await session.ensureCatalog() // the open declares the catalog in the background: let it land first
        // So does the app's everyday use (an authority act): wait for it too, or it moves the head under the check.
        await flow.keepEverydayUse(session)
        let before = try app.keychain.account()
        let head = try await session.acceptedAuthorityHead()

        await flow.addPasskey()

        #expect(await ceremonies.registrationCount == 0)
        #expect(await ceremonies.newAssertionCount == 0)
        #expect(flow.notice?.kind == .notAvailableYet)
        #expect(flow.home == nil && flow.protection == .thisDeviceOnly)
        #expect(try app.keychain.account() == before)
        #expect(try await session.acceptedAuthorityHead().digest == head.digest)
        await session.lock()
    }

    @Test func failedReplacementLeavesTheLastOwnerKeyProtectedFromRemoval() async throws {
        let fixture = try Fixture()
        let home = fixture.home
        let app = fixture.app("First", transport: home)
        let original = TestPasskey(rp: "example.org")
        let replacement = TestPasskey(rp: original.rp, credential: Data([4, 5, 6]))
        let configuration = HomeConfiguration(endpoint: try #require(URL(string: home.base)), request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: home.now())
        }, transport: home)
        let initial = try await ColophonDevice.create(app, home: configuration, owner: original)
        let account = try #require(initial.libraryID)
        let originalDescriptor = try KeyDescriptor(registration: FlowPasskey.registration(for: original),
                                                   relyingParty: original.rp)
        try app.keychain.updateAccount(account) { $0.ownerPasskey = try originalDescriptor.stored }
        await initial.lock()
        let ceremonies = FlowPasskey(passkey: original, handle: Data(account.utf8),
                                    replacement: replacement, cancelNewAssertion: true)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies)
        await flow.start()
        let owner = try #require(flow.keys.first)
        try #require(owner.kind == .passkey && owner.isLastOwner)
        let before = try app.keychain.account()

        await flow.replaceKey(owner.id)

        #expect(await ceremonies.registrationCount == 1)
        #expect(await ceremonies.newAssertionCount == 1)
        #expect(flow.notice?.kind == .passkeyCancelled)
        #expect(try app.keychain.account() == before)
        await flow.removeKey(owner.id)
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(flow.keys.undated == [owner].undated)
        await flow.session?.lock()
    }

    @Test(arguments: [false, true]) func signInRefusesAHistoryOutsideThePasskeyOrHandle(differentHandle: Bool) async throws {
        let fixture = try Fixture()
        let owner = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(owner)
        let handle = differentHandle ? String(repeating: account.first == "a" ? "b" : "a", count: 64) : account
        let passkey = differentHandle ? owner : TestPasskey(rp: owner.rp)
        let transport = HistoryAlias(home: home, requestedBase: fixture.homeBase.appendingPathComponent(handle).absoluteString)
        let medium = MemoryMedium()
        let app = fixture.app("New", items: MemoryKeychainItems(), records: .memory(medium), transport: transport)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(handle.utf8))
        let flow = fixture.flow(app, named: "New", ceremonies: ceremonies)

        await flow.signInWithPasskey()

        #expect(flow.state == .starting)
        #expect(flow.session == nil)
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(try app.keychain.account() == nil)
        #expect(medium.snapshot().isEmpty)
        #expect(await ceremonies.quietRequests == [false])
        #expect(await transport.returnedHead)
    }

    /// A device that kept a library's records but lost its keys offers only that library's passkeys, and says plainly
    /// when the chosen passkey is another library's or no library's.
    @Test func foundRecordsOfferOnlyThatLibrarysPasskeysAndNameAWrongChoice() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let medium = MemoryMedium()
        let passkey = TestPasskey(rp: "example.org")
        let app = fixture.app("First", items: MemoryKeychainItems(), records: .memory(medium), transport: hosted)
        let ceremonies = FlowPasskey(passkey: passkey, handle: nil, admission: hosted)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        await flow.addPasskey()
        let account = try #require(flow.session?.libraryID)
        #expect(flow.protection == .passkey)
        await flow.session?.lock()

        // The same records on a device whose keys are gone.
        let other = String(repeating: account.first == "a" ? "b" : "a", count: 64)
        let picker = FlowPasskey(passkey: passkey, handle: Data(other.utf8))
        let again = fixture.app("Again", items: MemoryKeychainItems(), records: .memory(medium), transport: hosted)
        let later = fixture.flow(again, named: "Again", ceremonies: picker)
        await later.start()
        guard case .foundRecords(let found) = later.state else {
            Issue.record("expected records without a device key")
            return
        }
        #expect(found.canUsePasskey)

        await later.signInWithPasskey()
        let offered = await picker.allowedRequests
        #expect(offered == [[passkey.credential]])
        #expect(later.notice?.kind == .passkeyForAnotherLibrary)
        #expect(later.state == .foundRecords(found))
        #expect(later.session == nil)
        #expect(try again.keychain.account() == nil)

        await picker.arrive(Data(repeating: 7, count: 32))
        await later.signInWithPasskey()
        #expect(later.notice?.kind == .passkeyNotForLibrary)
        #expect(later.state == .foundRecords(found))
        #expect(later.session == nil)
    }

    /// On a real iPhone a get that names its credentials returns no user handle. The passkey picked from the found
    /// library's own list still opens that library.
    @Test func foundRecordsOpenWithTheLibrarysPasskeyWhenTheSystemOmitsTheHandle() async throws {
        let fixture = try Fixture()
        let hosted = FlowHome()
        let medium = MemoryMedium()
        let passkey = TestPasskey(rp: "example.org")
        let app = fixture.app("First", items: MemoryKeychainItems(), records: .memory(medium), transport: hosted)
        let ceremonies = FlowPasskey(passkey: passkey, handle: nil, admission: hosted)
        let flow = fixture.flow(app, named: "First", ceremonies: ceremonies, homeRequest: { account, address in
            try await hosted.request(account: account, address: address)
        })
        await flow.start()
        await flow.addPasskey()
        let account = try #require(flow.session?.libraryID)
        try #require(await flow.session?.syncNow() == true)
        await flow.session?.lock()

        let picker = FlowPasskey(passkey: passkey, handle: Data(account.utf8), omitsHandleWhenListed: true)
        let again = fixture.app("Again", items: MemoryKeychainItems(), records: .memory(medium.copy()), transport: hosted)
        let later = fixture.flow(again, named: "Again", ceremonies: picker)
        await later.start()
        guard case .foundRecords = later.state else {
            Issue.record("expected records without a device key")
            return
        }

        await later.signInWithPasskey()
        let offered = await picker.allowedRequests
        #expect(offered.first == [passkey.credential])
        #expect(later.notice == nil)
        #expect(later.state == .open(.welcomedBack(itemsOnTheirWay: nil)))
        #expect(later.session?.libraryID == account)
        #expect(try again.keychain.account()?.account == account)
        await later.session?.lock()
    }

    /// The library's passkey lets a removed device in again; another library's doesn't, and closing the prompt leaves it asking.
    @Test func thePasskeyLetsARemovedDeviceInAgain() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let other = fixture.flow(fixture.app("Other", items: MemoryKeychainItems(), transport: home), named: "Other",
                                 ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await other.signInWithPasskey()
        let owner = try #require(other.session, "\(String(describing: other.lastFailure))")
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8))
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let door = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = door
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        var member = try #require(flow.session?.memberID, "\(String(describing: flow.lastFailure))")

        // The passkey, another library's passkey, and a closed prompt.
        let foreign = String(repeating: account.first == "a" ? "b" : "a", count: 64)
        for (handle, notice) in [(account, nil), (foreign, .passkeyForAnotherLibrary), (nil, .passkeyCancelled)]
            as [(String?, LibraryNotice.Kind?)] {
            // A device just let in still records work of its own for the library: a removal signed meanwhile is refused as stale.
            #expect(await flow.session?.syncNow() == true)
            #expect(await owner.syncNow())
            try await owner.revoke(memberID: member, publish: true)
            door.remove(member)
            _ = await flow.session?.syncNow()
            try #require(flow.session?.removedAtHome == true)
            await ceremonies.arrive(handle.map { Data($0.utf8) })
            await flow.askToBeLetInAgain(withPasskey: true)
            #expect(flow.notice?.kind == notice)
            #expect(await ceremonies.allowedRequests.last == [passkey.credential])
            let new = try await KeyCustody.keyID(of: app.keychain.keys)
            #expect(new != member)
            if handle != account {
                guard case .waiting = flow.state else { Issue.record("expected to go on asking: \(flow.state)"); return }
                #expect(try app.keychain.account()?.account == account)
                await ceremonies.arrive(Data(account.utf8))
                await flow.signInWithPasskey()
            }
            #expect(flow.session?.libraryID == account && flow.session?.memberID == new, "\(flow.state)")
            member = new
        }
        await flow.session?.lock()
        await owner.lock()
    }

    /// Removed, and asking with the passkey, the device takes no less of the history than its home had.
    @Test func thePasskeyTakesNoShorterHistoryThanTheDeviceHad() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let door = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = door
        let flow = fixture.flow(app, named: "Phone", ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await flow.signInWithPasskey()
        let member = try #require(flow.session?.memberID, "\(String(describing: flow.lastFailure))")
        #expect(await flow.session?.syncNow() == true)
        door.remove(member)
        _ = await flow.session?.syncNow()
        try #require(flow.session?.removedAtHome == true)
        let entries = UInt64(home.entryCount)
        // The home has all of it when it confirms the removal, and shows less once the device asks.
        await flow.askToBeLetInAgain(withPasskey: false)
        #expect(try app.keychain.account()?.knownHead?.seq == entries, "it knows what its home had")
        home.showsUpTo = entries - 1
        await flow.signInWithPasskey()
        #expect(flow.lastFailure?.hasPrefix("JoinError.rejected") == true, "\(String(describing: flow.lastFailure))")
        _ = try JoinCheckTests.waiting(flow)
        #expect(UInt64(home.entryCount) == entries, "nothing was signed over the shorter history")
        home.showsUpTo = nil
        await flow.signInWithPasskey()
        #expect(flow.session?.libraryID == account, "\(flow.state) \(String(describing: flow.lastFailure))")
        await flow.session?.lock()
    }

    /// The home shows less already when the device asks: its word that the device was removed isn't taken either. In one
    /// call, with the passkey, nothing is moved, made or signed.
    @Test func aHomeThatWentBackRemovesNobody() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let door = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = door
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8))
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))"), member = try #require(session.memberID)
        #expect(await session.syncNow())
        door.remove(member)
        _ = await session.syncNow()
        try #require(session.removedAtHome)
        let entries = home.entryCount, asked = await ceremonies.allowedRequests.count
        home.showsUpTo = UInt64(entries) - 1
        await flow.askToBeLetInAgain(withPasskey: true)
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(flow.session === session && session.hasUsableContent, "\(flow.state)")
        let key = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(key == member && home.entryCount == entries)
        #expect(await ceremonies.allowedRequests.count == asked, "the passkey isn't asked for")
        await session.lock()
    }

    /// The home takes a change, and before this device syncs again says that it was removed and shows the history without
    /// that change: the passkey lets nobody in there.
    @Test func aChangeThatTheHomeTookIsKnownBeforeTheNextSync() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let door = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = door
        let flow = fixture.flow(app, named: "Phone", ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))"), member = try #require(session.memberID)
        #expect(await session.syncNow())
        let before = UInt64(home.entryCount)
        #expect(try app.keychain.historyMark(of: account)?.seq == before)
        door.takesChanges = true
        door.remove(member)
        try await session.addController(SoftwareKeys(), label: "Laptop", roles: [.approve])
        let taken = UInt64(home.entryCount)
        #expect(taken > before, "the home took it")
        #expect(try app.keychain.historyMark(of: account)?.seq == taken)

        _ = await session.syncNow()
        try #require(session.removedAtHome)
        await flow.askToBeLetInAgain(withPasskey: false)
        _ = try JoinCheckTests.waiting(flow)
        home.showsUpTo = before
        await flow.signInWithPasskey()
        #expect(flow.lastFailure?.hasPrefix("JoinError.rejected") == true, "\(String(describing: flow.lastFailure))")
        _ = try JoinCheckTests.waiting(flow)
        #expect(UInt64(home.entryCount) == taken, "nothing was signed over the shorter history")
        await flow.stopWaiting()
        await flow.session?.lock()
    }

    /// The home takes a change and then signs for another history. What it took stands, and nothing it says after that, nor a
    /// sync that is locked away, moves the mark.
    @Test(arguments: [SimHome.WrongHead.earlier, .other]) func aWrongHeadDoesNotMoveWhatTheHomeTook(head: SimHome.WrongHead) async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        session.stopSync()
        try #require(await session.sync() == .synced)
        try await session.addController(SoftwareKeys(), label: "Laptop", roles: [.approve])
        let taken = try #require(try app.keychain.historyMark(of: account))
        #expect(taken.seq == UInt64(home.entryCount))
        // The home's own head has shown it. Without that a head one entry short only means the entry is sent once more.
        try #require(await session.sync() == .synced, "\(session.homeFaults)")
        home.wrongHead = head
        #expect(await session.sync() == .failed, "\(session.homeFaults)")
        #expect(try app.keychain.historyMark(of: account) == taken)
        // Signed while the home shows the wrong head and doesn't answer: it is kept here, and no home has it.
        home.answer = { $0.method == .post ? HttpAnswer(status: 503, headers: [], body: Data()) : nil }
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve])
        #expect(await session.sync() == .failed, "\(session.homeFaults)")
        #expect(try app.keychain.historyMark(of: account) == taken)
        await session.lock()
        await session.worker.keepKnownHistory()
        #expect(try app.keychain.historyMark(of: account) == taken)
    }

    /// The device left the library, and was removed after that: only the sign-in learns it. The device goes on with a new
    /// key, which the passkey lets in, and the library it had meanwhile opens with the key that made it.
    @Test(arguments: [true, false]) func thePasskeyLetsInADeviceRemovedAfterItLeft(membersOnly: Bool) async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let other = fixture.flow(fixture.app("Other", items: MemoryKeychainItems(), transport: home), named: "Other",
                                 ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await other.signInWithPasskey()
        let owner = try #require(other.session, "\(String(describing: other.lastFailure))")
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let door = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = door
        let flow = fixture.flow(app, named: "Phone", ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        await flow.signInWithPasskey()
        let removed = try #require(flow.session?.memberID, "\(String(describing: flow.lastFailure))")
        await flow.leave()
        #expect(flow.session?.memberID == removed && flow.session?.libraryID != account, "\(flow.state)")
        #expect(await owner.syncNow())
        try await owner.revoke(memberID: removed, publish: true)
        if membersOnly { door.remove(removed) }

        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(session.libraryID == account, "\(flow.state) \(String(describing: flow.notice))")
        let new = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(new != removed && session.memberID == new)
        #expect(try app.keychain.earlierMembers() == [removed])
        #expect(await owner.syncNow())
        #expect(owner.members.contains { $0.id == new && $0.revokedAt == nil })
        #expect(owner.members.contains { $0.id == removed && $0.revokedAt != nil })
        await session.lock()
        await owner.lock()
    }

    /// A phone that signed in with the passkey removes a lost one: a home takes the passkey's signature for the history
    /// alone, so the phone's own key signs, and becomes a key of the library for it.
    @Test func aPhoneLetInByThePasskeyRemovesAnother() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        // As the relay does.
        let refused = OSAllocatedUnfairLock(initialState: 0)
        home.answer = { request in
            guard let header = request.headers.first(where: { $0.name.lowercased() == "authorization" })?.value else {
                // It gives its records to nobody who doesn't sign for them.
                let reads = request.method == .get && !request.url.contains("/records/heads/")
                    && (request.url.contains("/changes") || request.url.contains("/records/"))
                return reads ? HttpAnswer(status: 401, headers: [Header(name: "WWW-Authenticate", value: "Colophon")], body: Data()) : nil
            }
            guard header.hasPrefix("Colophon "), let raw = SimHome.base64url(String(header.dropFirst("Colophon ".count))),
                  let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
                  let body = (envelope["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
                  let call = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                  String(decoding: raw, as: UTF8.self).contains("\"clientData\""), call["purpose"] as? String != "colophon.history.read"
            else { return nil }
            refused.withLock { $0 += 1 }
            return HttpAnswer(status: 403, headers: [], body: Data(#"{"result":"refused:origin"}"#.utf8))
        }
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        func signedIn(_ name: String) async throws -> (DeviceApp, DeviceLibraryFlow, ColophonSession) {
            let app = fixture.app(name, folder: true, items: MemoryKeychainItems(), transport: home)
            let flow = fixture.flow(app, named: name, ceremonies: ceremonies)
            await flow.signInWithPasskey()
            let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
            #expect(await session.syncNow())
            return (app, flow, session)
        }
        let (_, _, lost) = try await signedIn("Lost"), (_, _, pad) = try await signedIn("Pad")
        let first = try #require(lost.memberID), second = try #require(pad.memberID)
        await lost.lock()
        // The passkey alone can't.
        await #expect(throws: (any Error).self) { try await pad.revoke(memberID: first, publish: true) }
        #expect(pad.members.contains { $0.id == first && $0.revokedAt == nil })
        await pad.lock()
        let (app, flow, session) = try await signedIn("Phone")
        let own = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        #expect(!ColophonDevice.hasControl(own, in: session))
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone")
        let shown = try #require(flow.devices.first { $0.id == first })
        #expect(shown.makesThisDeviceAKey && !flow.devices.contains { $0.isThisDevice && $0.makesThisDeviceAKey })
        #expect(words.removeDeviceConfirmation(shown, unsent: flow.unsent).message.hasPrefix("To do this, this iPhone becomes a key of your library, and stays one."))
        // One who wasn't told isn't made one.
        var older = shown
        older.makesThisDeviceAKey = false
        await flow.removeDevice(older)
        #expect(flow.notice?.cause == .changedMeanwhile, "\(String(describing: flow.notice))")
        #expect(!ColophonDevice.hasControl(own, in: session) && flow.devices.contains { $0.id == first })
        await flow.removeDevice(shown)
        #expect(session.members.contains { $0.id == first && $0.revokedAt != nil }, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(flow.notice?.kind == .becameKey, "\(String(describing: flow.notice))")
        #expect(session.libraryKeys.contains { $0.id == own && $0.holder == session.memberID })
        await session.lock()

        // After a relaunch the passkey signs again, until the phone's own key has to.
        let again = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await again.start()
        let reopened = try #require(again.session, "\(again.state)")
        let last = try #require(again.devices.first { $0.id == second })
        #expect(!last.makesThisDeviceAKey)
        await again.removeDevice(last)
        #expect(reopened.members.contains { $0.id == second && $0.revokedAt != nil }, "\(String(describing: again.notice)) \(String(describing: again.lastFailure))")
        // The launch's own sync, which the removal kept out, ends behind it and has nothing to say.
        await again.launchSyncSettled()
        #expect(again.notice == nil, "\(String(describing: again.notice))")
        // What a home wouldn't take from the passkey is never sent to it.
        #expect(refused.withLock { $0 } == 0)
        await reopened.lock()
    }

    /// A device let in with the library's passkey alone, synced with its home.
    private func letInByPasskey(_ fixture: Fixture, _ name: String, _ ceremonies: FlowPasskey,
                                _ transport: any HomeTransport) async throws -> (flow: DeviceLibraryFlow, session: ColophonSession, own: String) {
        let app = fixture.app(name, folder: true, items: MemoryKeychainItems(), transport: transport)
        let flow = fixture.flow(app, named: name, ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        try await syncs(session)
        return (flow, session, try await KeyCustody.keyID(of: app.keychain.ownerKeys))
    }
    /// A real home signs what it took a moment later.
    private func syncs(_ session: ColophonSession) async throws {
        var whole = await session.syncNow()
        for _ in 0..<50 where !whole {
            try await Task.sleep(for: .milliseconds(100))
            whole = await session.syncNow()
        }
        try #require(whole, "\(session.homeIssues) \(session.lastError ?? "-")")
    }

    /// Without its home the phone asks for nothing. When the home is lost after the person's yes, they hear both: it is a
    /// key, and the lost phone is still in.
    @Test func aPhoneThatBecameAKeyAndLostItsHomeSaysBoth() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, home)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let (flow, session, own) = try await letInByPasskey(fixture, "Phone", ceremonies, home)
        let row = try #require(flow.devices.first { $0.id == gone })

        let prompts = passkey.assertCount + passkey.prfRequests
        home.online = false
        await flow.removeDevice(row)
        #expect(flow.notice?.kind == .couldNotFinish && flow.notice?.cause == .homeUnreachable, "\(String(describing: flow.notice))")
        #expect(passkey.assertCount + passkey.prfRequests == prompts, "nobody was asked")
        #expect(!session.libraryKeys.contains { $0.id == own } && flow.devices.contains { $0.id == gone })
        home.online = true
        try await syncs(session)

        // The home takes the key, and then nothing answers.
        let cut = OSAllocatedUnfairLock(initialState: false)
        home.answer = { request in
            cut.withLock { isCut in
                if isCut { return HttpAnswer(status: 503, headers: [], body: Data()) }
                if request.method == .post, request.url.hasSuffix("/authority") { isCut = true }
                return nil
            }
        }
        await flow.removeDevice(row)
        let said = try #require(flow.notice)
        if case .becameKeyAnd(_, let stillIn) = said.kind { #expect(stillIn == row.name) } else { Issue.record("\(said) \(String(describing: flow.lastFailure))") }
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone").notice(said.kind)
        #expect(words.contains("is a key of your library now") && words.contains("“\(row.name)” still has access to your library."), "\(words)")
        #expect(ColophonDevice.hasControl(own, in: session) && flow.devices.contains { $0.id == gone })

        // Once the home is back it goes on, and asks for nothing more.
        home.answer = nil
        try await syncs(session)
        let left = try #require(flow.devices.first { $0.id == gone })
        #expect(!left.makesThisDeviceAKey)
        let asked = passkey.assertCount + passkey.prfRequests
        await flow.removeDevice(left)
        #expect(flow.notice == nil, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(!flow.devices.contains { $0.id == gone })
        #expect(passkey.assertCount + passkey.prfRequests == asked)
        await session.lock()
    }

    /// A closed prompt changes nothing. When the app is stopped once the home has the phone's key, its next start says that it
    /// is one and that the lost phone is still in, once.
    @Test func aPhoneStoppedWhileItBecameAKeySaysSoAtItsNextStart() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, home)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        try await syncs(session)
        let own = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        let row = try #require(flow.devices.first { $0.id == gone })
        let note = flow.endingAccessFile

        passkey.closesPrompt = true
        let prompts = passkey.assertCount
        await flow.removeDevice(row)
        #expect(passkey.assertCount > prompts)
        #expect(!ColophonDevice.hasControl(own, in: session) && flow.devices.contains { $0.id == gone }, "\(String(describing: flow.notice))")
        #expect(!FileManager.default.fileExists(atPath: note.path))
        if case .becameKeyAnd? = flow.notice?.kind { Issue.record("it became no key") }
        passkey.closesPrompt = false

        // What the device keeps the moment the home has the key is what a stopped app finds again.
        let kept = OSAllocatedUnfairLock<Data?>(initialState: nil), cut = OSAllocatedUnfairLock(initialState: false)
        home.answer = { request in
            cut.withLock { isCut in
                if isCut { return HttpAnswer(status: 503, headers: [], body: Data()) }
                if request.method == .post, request.url.hasSuffix("/authority") {
                    isCut = true
                    let bytes = try? Data(contentsOf: note)
                    kept.withLock { $0 = bytes }
                }
                return nil
            }
        }
        await flow.removeDevice(row)
        #expect(!FileManager.default.fileExists(atPath: note.path), "said, so nothing is kept")
        await session.lock()
        home.answer = nil
        try #require(kept.withLock { $0 }, "noted before the home was asked").write(to: note)

        let again = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await again.start()
        let reopened = try #require(again.session, "\(again.state)")
        try await syncs(reopened)
        for _ in 0..<100 where FileManager.default.fileExists(atPath: note.path) { try await Task.sleep(for: .milliseconds(50)) }
        // The launch's own sync ends behind the open library, and takes nothing of it back.
        await again.launchSyncSettled()
        #expect(again.notice?.kind == .becameKeyAnd(.couldNotFinish, stillIn: row.name), "\(String(describing: again.notice))")
        #expect(ColophonDevice.hasControl(own, in: reopened) && again.devices.contains { $0.id == gone })
        #expect(!FileManager.default.fileExists(atPath: note.path))
        await reopened.lock()
    }

    /// Where nothing can start, nobody is asked, and the question doesn't say that the phone becomes a key: the home refuses
    /// what this device holds, or the library's changes wait. A library without a passkey has nothing to say of one.
    @Test func aPhoneThatCannotBecomeAKeySaysWhy() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, home)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let (flow, session, own) = try await letInByPasskey(fixture, "Phone", ceremonies, home)
        let row = try #require(flow.devices.first { $0.id == gone })
        #expect(row.makesThisDeviceAKey)

        let prompts = passkey.assertCount
        home.answer = { $0.method == .get ? nil : HttpAnswer(status: 507, headers: [], body: Data(#"{"result":"refused:overQuota"}"#.utf8)) }
        _ = try await session.perform(.saveLink(url: try #require(URL(string: "https://example.org/unsent")), title: "Unsent"),
                                      observed: session.observedRevision)
        await flow.removeDevice(row)
        #expect(flow.notice?.kind == .homeRefusedChanges(.homeFull), "\(String(describing: flow.notice)) \(session.homeIssues)")
        home.answer = nil
        try await syncs(session)

        #expect(passkey.assertCount == prompts, "nobody was asked")

        // This home takes the passkey's signature, so the phone can set the delay itself.
        try await makeChangesWait(session, owner: passkey)
        try await syncs(session)
        let after = passkey.assertCount
        for _ in 0..<100 where flow.devices.contains(where: { $0.makesThisDeviceAKey }) { try await Task.sleep(for: .milliseconds(50)) }
        #expect(!flow.devices.contains { $0.makesThisDeviceAKey })
        await flow.removeDevice(row)
        if case .changeNeedsProposal? = flow.notice?.kind {} else { Issue.record("\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))") }
        #expect(passkey.assertCount == after, "nobody was asked")
        #expect(!session.libraryKeys.contains { $0.id == own } && !FileManager.default.fileExists(atPath: flow.endingAccessFile.path))
        await session.lock()
    }

    /// Its own key as someone gave it less: nothing here makes it a key that changes the library again, and nothing says so.
    @Test func aPhoneWhoseKeyWasGivenLessStaysSo() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, home)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        try await syncs(session)
        let own = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        let row = try #require(flow.devices.first { $0.id == gone })
        #expect(row.makesThisDeviceAKey)

        try await session.addController(app.keychain.ownerKeys, label: "Phone", roles: [.approve])
        try await syncs(session)
        #expect(session.libraryKeys.contains { $0.id == own })
        for _ in 0..<100 where flow.devices.contains(where: { $0.makesThisDeviceAKey }) { try await Task.sleep(for: .milliseconds(50)) }
        #expect(!flow.devices.contains { $0.makesThisDeviceAKey })
        let prompts = passkey.assertCount
        await flow.removeDevice(row)
        #expect(flow.notice != nil)
        #expect(passkey.assertCount == prompts, "nobody was asked")
        #expect(!ColophonDevice.hasControl(own, in: session) && flow.devices.contains { $0.id == gone })
        #expect(!FileManager.default.fileExists(atPath: flow.endingAccessFile.path))
        await session.lock()
    }

    /// A phone let in without the passkey can't remove anyone, and becomes nothing.
    @Test func aPhoneWithoutThePasskeyBecomesNoKey() async throws {
        let world = try await JoinCheckTests.World()
        let app = world.fixture.app("Fresh", folder: true, items: MemoryKeychainItems(), transport: world.place)
        guard case .waiting(let request) = try await ColophonDevice.join(app, account: world.library, home: try #require(URL(string: world.home.base)), homeLabel: "Home")
        else { Issue.record("expected it to ask"); return }
        let owner = try #require(world.owner.session)
        let scanned = try await owner.scanRequest(request.request)
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        #expect(await owner.syncNow())
        let flow = world.fixture.flow(app, named: "Fresh")
        await flow.start()
        let session = try #require(flow.session, "\(flow.state)")
        _ = await session.syncNow()
        let own = try await KeyCustody.keyID(of: app.keychain.ownerKeys)
        let row = try #require(flow.devices.first { !$0.isThisDevice })
        #expect(!row.makesThisDeviceAKey)
        await flow.removeDevice(row)
        #expect(flow.notice != nil)
        #expect(!session.libraryKeys.contains { $0.id == own } && flow.devices.contains { $0.id == row.id })
        await session.lock()
        await world.lock()
    }

    /// An agent's access ends the same way, and what else there is to say of a removed device doesn't take the place of what
    /// became of this one.
    @Test func aPhoneThatBecameAKeySaysTheRestToo() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, home)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone")

        let (flow, session, own) = try await letInByPasskey(fixture, "Phone", ceremonies, home)
        let line = try await requestLine(fixture, account: account, label: "Helper", kind: .agent,
                                         terms: ["records": [["namespace": "reading.saved", "access": "read"]]])
        await flow.allow(try #require(await flow.read(code: line, from: .camera)))
        try await syncs(session)
        let helper = try #require(flow.access.first { $0.isAgent }, "\(String(describing: flow.notice))")
        #expect(helper.makesThisDeviceAKey && words.removeAccessConfirmation(helper).message.contains("becomes a key of your library, and stays one"))
        await flow.removeAccess(helper)
        #expect(flow.notice?.kind == .becameKey, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(ColophonDevice.hasControl(own, in: session) && !flow.access.contains { $0.id == helper.id })
        await session.lock()

        let pad = try await letInByPasskey(fixture, "Pad", ceremonies, home)
        let name = try #require(pad.flow.devices.first { $0.id == gone }).name
        // An older key with the lost phone's name.
        try await pad.session.addController(SoftwareKeys(), label: name, roles: [.approve, .control])
        try await syncs(pad.session)
        let row = try #require(pad.flow.devices.first { $0.id == gone })
        #expect(row.mayHoldKey && row.makesThisDeviceAKey, "\(row)")
        await pad.flow.removeDevice(row)
        #expect(pad.flow.notice?.kind == .becameKeyAnd(.deviceMayHoldKey(name: row.name, key: row.mayHoldKeyName), stillIn: nil),
                "\(String(describing: pad.flow.notice)) \(String(describing: pad.flow.lastFailure))")
        #expect(!pad.flow.devices.contains { $0.id == gone })
        await pad.session.lock()
    }

    /// The same at the home people run, which takes the passkey's signature for the history alone.
    @Test(.timeLimit(.minutes(10))) func aPhoneLetInByThePasskeyRemovesAnotherAtARealHome() async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let app = fixture.app("Owner")
        let owner = try await ColophonDevice.create(app, home: nil, owner: app.keychain.ownerKeys)
        let account = try #require(owner.libraryID)
        let relay = RelayHome(base: fixture.homeBase.appendingPathComponent(account).absoluteString)
        defer { relay.stop() }
        let transport = relay.transport()
        let configuration = HomeConfiguration(endpoint: try #require(URL(string: relay.base + "/")), request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: transport)
        let appointed = try await owner.appointHomes([configuration],
            adding: (key: passkey, label: "LUFF library December 2026", roles: [.approve, .control, .recover]))
        #expect(appointed == .done)
        try await syncs(owner)
        await owner.lock()

        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        let lost = try await letInByPasskey(fixture, "Lost", ceremonies, transport)
        let gone = try #require(lost.session.memberID)
        await lost.session.lock()
        let (flow, session, own) = try await letInByPasskey(fixture, "Phone", ceremonies, transport)
        let row = try #require(flow.devices.first { $0.id == gone })
        #expect(row.makesThisDeviceAKey)
        await flow.removeDevice(row)
        #expect(flow.notice?.kind == .becameKey, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure)) \(session.homeIssues)")
        #expect(ColophonDevice.hasControl(own, in: session) && !flow.devices.contains { $0.id == gone })
        try await syncs(session)
        await session.lock()

        // The home holds both: whoever signs in next sees them.
        let another = try await letInByPasskey(fixture, "Pad", ceremonies, transport)
        #expect(!another.flow.devices.contains { $0.id == gone } && another.session.libraryKeys.contains { $0.id == own })
        await another.session.lock()
    }

    /// A phone, let in by the passkey, that writes two things its home never gets, and another device that owns the library.
    private func phoneWithUnsentChanges() async throws -> (fixture: Fixture, app: DeviceApp, ceremonies: FlowPasskey, home: SimHome, owner: ColophonSession, member: String) {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8))
        let other = fixture.flow(fixture.app("Other", items: MemoryKeychainItems(), transport: home), named: "Other", ceremonies: ceremonies)
        await other.signInWithPasskey()
        let owner = try #require(other.session, "\(String(describing: other.lastFailure))")
        var app = fixture.app("Phone", folder: true, items: MemoryKeychainItems())
        let line = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = line
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        let member = try #require(session.memberID)
        #expect(await session.syncNow())
        #expect(await owner.syncNow())
        line.breaksOff = true
        for title in ["One", "Two"] {
            _ = try await session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/\(title)")), title: title),
                                          observed: session.observedRevision)
        }
        await session.lock()
        app.homeTransport = home
        return (fixture, app, ceremonies, home, owner, member)
    }

    /// The records and the app's own files came back from a backup, and the keys didn't: the device gets a new key from
    /// the passkey, and still knows the old one was its own. What that one never sent is listed once it is removed.
    @Test func aRestoredDeviceKnowsItsOldKey() async throws {
        let (fixture, phone, ceremonies, home, owner, old) = try await phoneWithUnsentChanges()
        var app = phone
        #expect(try app.earlierMembers().isEmpty)
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        guard case .foundRecords = flow.state else { Issue.record("expected records without a key: \(flow.state)"); return }
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        let new = try #require(session.memberID)
        #expect(new != old)
        #expect(try app.earlierMembers() == [old])
        #expect(await session.syncNow())
        // The phone the backup is of may still be in use, and sends its own changes.
        #expect(try await session.unsentChanges() == UnsentChanges(waiting: [old: 2]))
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone")
        await flow.checkUnsent()
        let waits = try #require(flow.unsent)
        #expect(waits.waiting.map(\.id) == [old] && waits.waiting.map(\.count) == [2] && waits.count == 0 && waits.hidden == 0, "\(waits)")
        #expect(flow.devices.contains { $0.id == old && $0.name == waits.waiting.first?.name })
        #expect(waits.waiting.first?.canRemoveHere == true)
        let line = try #require(words.unsent(waits).lines.first)
        #expect(line.hasPrefix("2 changes on this iPhone were written with the key of “Test device” (added today") && line.contains("haven’t reached your library. That may be this iPhone before it got a new key, or a device still in use"), "\(line)")
        let row = try #require(flow.devices.first { $0.id == old })
        #expect(words.removeDeviceConfirmation(row, unsent: waits).message.hasPrefix("2 changes written with its key are on this iPhone, which sends what it can first. If “Test device” is still in use, it sends its own: don’t remove it."))
        // Watching what is left asks the home for nothing by itself.
        let asked = home.requestLog.count
        try await Task.sleep(for: .seconds(1))
        #expect(home.requestLog.count - asked < 10, "\(home.requestLog.count - asked) requests in a second")
        #expect(await owner.syncNow())
        try await owner.revoke(memberID: old, publish: true)
        #expect(await session.syncNow())
        let left = try await session.unsentChanges()
        #expect(left.changes.count == 2 && left.changes.allSatisfy { $0.refusal == nil }, "\(left)")
        // Another device removed the old key: they aren't gone from view.
        await flow.checkUnsent()
        #expect(flow.unsent == LibraryUnsent(count: 2))
        #expect(words.unsent(LibraryUnsent(count: 2)).lines.first?.contains("They are only on this iPhone. Choose what to add.") == true)
        await session.lock()

        // The next start finds the new key noted, and the old one still.
        let again = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await again.start()
        let reopened = try #require(again.session, "\(again.state)")
        #expect(reopened.memberID == new)
        #expect(await reopened.syncNow())
        #expect(try await reopened.unsentChanges() == left)
        let rest = try await reopened.writeUnsent(left.changes)
        #expect(rest.changes.isEmpty, "\(rest)")
        #expect(await reopened.syncNow())
        await again.checkUnsent()
        #expect(again.unsent == nil, "\(String(describing: again.unsent))")
        #expect(home.holds(prefix: "ops/\(new)/reading.saved/").count == 2)
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").isEmpty, "no old signature leaves the device")
        await reopened.lock()
        await owner.lock()
    }

    /// The way the words offer: the restored phone becomes a key and removes its old one, and sends all that waited on it.
    @Test func removingTheOldKeyOnTheRestoredDeviceSendsWhatWaited() async throws {
        let (fixture, phone, ceremonies, home, owner, old) = try await phoneWithUnsentChanges()
        await owner.lock()
        var app = phone
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        // It is said without being asked for.
        for _ in 0..<100 where flow.unsent == nil { try await Task.sleep(for: .milliseconds(50)) }
        #expect(flow.unsent?.waiting.map(\.count) == [2], "\(String(describing: flow.unsent))")
        #expect(flow.unsent?.waiting.first?.canRemoveHere == true)
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").isEmpty)
        let row = try #require(flow.devices.first { $0.id == old })
        #expect(row.makesThisDeviceAKey)
        await flow.removeDevice(row)
        #expect(flow.notice?.kind == .becameKey, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(session.members.contains { $0.id == old && $0.revokedAt != nil })
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").count == 2)
        for _ in 0..<100 where flow.unsent != nil { try await Task.sleep(for: .milliseconds(50)) }
        #expect(flow.unsent == nil, "\(String(describing: flow.unsent))")
        #expect(try await session.unsentChanges() == UnsentChanges())
        await session.lock()
    }

    /// Restored twice, one old key removed elsewhere and one still let in: both are said. What the phone then removes sends
    /// what waited on that key alone, and never what the removed one left, which the person still picks from.
    @Test func removingADeviceSendsNothingOfAKeyThatIsOut() async throws {
        let (fixture, phone, ceremonies, home, owner, old) = try await phoneWithUnsentChanges()
        var app = phone
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let line = MembersOnly(home, keys: app.keychain.keys)
        app.homeTransport = line
        let between = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await between.start()
        await between.signInWithPasskey()
        let first = try #require(between.session, "\(between.state) \(String(describing: between.lastFailure))")
        let second = try #require(first.memberID)
        #expect(await first.syncNow())
        line.breaksOff = true
        _ = try await first.perform(try .saveLink(url: try #require(URL(string: "https://example.org/Three")), title: "Three"),
                                    observed: first.observedRevision)
        await first.lock()
        #expect(await owner.syncNow())
        try await owner.revoke(memberID: old, publish: true)

        app.homeTransport = home
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await flow.checkUnsent()
        let both = try #require(flow.unsent)
        #expect(both.waiting.map(\.id) == [second] && both.waiting.map(\.count) == [1] && both.count == 2, "\(both)")
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone")
        #expect(words.unsent(both).lines.count == 2)
        let left = try await session.unsentChanges().changes

        await flow.removeDevice(try #require(flow.devices.first { $0.id == second }))
        #expect(flow.notice?.kind == .becameKey, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(home.holds(prefix: "ops/\(second)/reading.saved/").count == 1)
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").isEmpty)
        await flow.checkUnsent()
        #expect(flow.unsent == LibraryUnsent(count: 2), "\(String(describing: flow.unsent))")

        let other = try #require(owner.memberID)
        await owner.lock()
        await flow.removeDevice(try #require(flow.devices.first { $0.id == other }))
        #expect(session.members.contains { $0.id == other && $0.revokedAt != nil }, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").isEmpty, "no old signature leaves the device")
        #expect(try await session.unsentChanges().changes.map(\.id) == left.map(\.id))
        let rest = try await session.writeUnsent(left)
        #expect(rest.changes.isEmpty, "\(rest)")
        #expect(await session.syncNow())
        let own = try #require(session.memberID)
        #expect(home.holds(prefix: "ops/\(own)/reading.saved/").count == 2)
        await session.lock()
    }

    /// The backup is from before devices noted their keys. The phone can't tell whose the records are, so what their key never
    /// sent stays on it, also when the phone signs a change with a key of the library.
    @Test func aPhoneThatCantNameItsOldKeySendsNothingOfIt() async throws {
        let (fixture, phone, ceremonies, home, owner, old) = try await phoneWithUnsentChanges()
        try FileManager.default.removeItem(at: phone.privateContainer.appendingPathComponent("own-keys"))
        try await owner.revoke(memberID: old, publish: true)
        var app = phone
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await !session.worker.configuration.knowsEarlierMembers)
        #expect(await session.syncNow())

        let other = try #require(owner.memberID)
        await owner.lock()
        await flow.removeDevice(try #require(flow.devices.first { $0.id == other }))
        #expect(session.members.contains { $0.id == other && $0.revokedAt != nil }, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        #expect(home.holds(prefix: "ops/\(old)/reading.saved/").isEmpty, "no old signature leaves the device")
        await session.lock()
    }

    /// Two apps of a restored phone, each with its records and no note of the key they are of. The first one takes the phone's new
    /// key; the second finds that key there, and still doesn't take the records for its own.
    @Test func theSecondAppOfARestoredPhoneCantNameTheOldKeyEither() async throws {
        let (fixture, phone, ceremonies, home, owner, old) = try await phoneWithUnsentChanges()
        try FileManager.default.removeItem(at: phone.privateContainer.appendingPathComponent("own-keys"))
        await owner.lock()
        let items = MemoryKeychainItems()
        let second = fixture.app("Second", folder: true, items: items, transport: home)
        let from = try phone.records.resolve(), to = try second.records.resolve()
        try to.write(try from.listing().map { MediumWrite(path: $0.path, bytes: try from.read($0.path)) })
        #expect(try to.listing(prefix: "ops/\(old)/").count == from.listing(prefix: "ops/\(old)/").count)

        var first = phone
        first.keychain = second.keychain
        #expect(try !first.knowsEarlierMembers(), "records, and no key noted")
        #expect(try !second.knowsEarlierMembers(), "records, and no key noted")
        let flow = fixture.flow(first, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await !session.worker.configuration.knowsEarlierMembers)
        #expect(await session.syncNow())
        await session.lock()

        #expect(try !second.knowsEarlierMembers())
        let other = fixture.flow(second, named: "Second", ceremonies: ceremonies)
        await other.start()
        let opened = try #require(other.session, "\(other.state) \(String(describing: other.lastFailure))")
        #expect(await !opened.worker.configuration.knowsEarlierMembers)
        // It has noted the new key by now, and the mark stays.
        #expect(try !second.knowsEarlierMembers())
        #expect(try second.earlierMembers().isEmpty)
        await opened.lock()

        // An app that holds no records has none of the old key.
        let third = fixture.app("Third", folder: true, items: items, transport: home)
        #expect(try third.knowsEarlierMembers())
    }

    /// The app that takes the phone's new key holds no records, so nothing tells it that an older key is gone. The one that
    /// does finds that the history there never let this key in.
    @Test func anAppWithRecordsCantNameTheOldKeyAfterOneWithoutAnyMadeTheNew() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        try FileManager.default.removeItem(at: phone.privateContainer.appendingPathComponent("own-keys"))
        await owner.lock()
        let first = fixture.app("First", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.worker.configuration.knowsEarlierMembers)
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        // It can't write that down: it doesn't open, as after a sync the history would name the new key.
        let note = second.privateContainer.appendingPathComponent("own-keys")
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: second.privateContainer.path)
        let closed = second
        await #expect(throws: (any Error).self) { try await closed.noteOwnKey() }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: second.privateContainer.path)
        #expect(!FileManager.default.fileExists(atPath: note.path))
        let other = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await other.start()
        let opened = try #require(other.session, "\(other.state) \(String(describing: other.lastFailure))")
        #expect(await !opened.worker.configuration.knowsEarlierMembers)
        #expect(await opened.syncNow())
        await opened.lock()

        // An app from before the note, whose records are of the key the device still has: that one is all there was.
        try FileManager.default.removeItem(at: first.privateContainer.appendingPathComponent("own-keys"))
        let again = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await again.start()
        let updated = try #require(again.session, "\(again.state) \(String(describing: again.lastFailure))")
        #expect(await updated.worker.configuration.knowsEarlierMembers)
        await updated.lock()
    }

    /// An app whose records are from before the device got its key opens when its home was heard: at the return to the app
    /// where the home was away, and at once where it takes longer than a launch waits for one otherwise.
    @Test func recordsFromBeforeTheKeyOpenOnceTheHomeAnswers() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        await owner.lock()
        let first = fixture.app("First", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        home.online = false
        let away = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await away.start()
        guard case .foundRecords = away.state else { Issue.record("expected records nothing opens: \(away.state)"); return }
        // A return that finds the home still away leaves the screen, and what it said, as they were.
        let said = LibraryNotice(kind: .waitsToBeLetIn(until: Date(timeIntervalSinceNow: 3_600), again: false))
        away.notice = said
        try #require(await away.scheduler.isActive(away.launchJob))
        await away.scheduler.setMode(.backgroundIdle)
        await away.scheduler.setMode(.foreground)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords = away.state else { Issue.record("expected records nothing opens: \(away.state)"); return }
        #expect(away.notice == said)
        home.online = true
        try #require(await away.scheduler.isActive(away.launchJob))
        await away.scheduler.setMode(.backgroundIdle)
        await away.scheduler.setMode(.foreground)
        await away.scheduler.settled(away.launchJob)
        let opened = try #require(away.session, "\(away.state) \(String(describing: away.lastFailure))")
        #expect(await opened.syncNow())
        await opened.lock()
    }

    /// Nobody touches the app: the time the launch named opens the library once the home is back, also when it first came
    /// while something else ran.
    @Test func recordsFromBeforeTheKeyOpenAtTheTimeTheLaunchNamed() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        await owner.lock()
        let first = fixture.app("First", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        // What the launch does at its time, not what it may use: the tests beside it are charged to the same minute.
        second.scheduler = LibraryScheduler(allowance: .seconds(3_600))
        home.online = false
        let away = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await away.start()
        guard case .foundRecords = away.state else { Issue.record("expected records nothing opens: \(away.state)"); return }
        home.online = true
        away.isWorking = true
        let next = await away.launchPass(.time)
        #expect(next == .after(.seconds(30), inBackground: true))
        // Any other reason to try takes the time's place, and stands for it.
        let instead = await away.launchPass(.networkChange)
        #expect(instead == .after(.seconds(30), inBackground: true))
        away.isWorking = false
        guard case .foundRecords = away.state else { Issue.record("expected records nothing opens: \(away.state)"); return }
        try #require(await away.scheduler.isActive(away.launchJob))
        await away.scheduler.fire(away.launchJob, .time)
        await away.scheduler.settled(away.launchJob)
        let opened = try #require(away.session, "\(away.state) \(String(describing: away.lastFailure))")
        await opened.lock()
    }

    /// A return to the app while the home hangs: Found stays on the screen the whole time, and not for long without its buttons.
    @Test func foundRecordsStayWhileAReturnAsksAHomeThatHangs() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        await owner.lock()
        let first = fixture.app("First", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        let silent = SilentHome(answering: home)
        second.homeTransport = silent
        let hung = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await hung.start()
        guard case .foundRecords = hung.state else { Issue.record("expected records nothing opens: \(hung.state)"); return }
        let asked = await silent.requests
        let started = ContinuousClock.now
        try #require(await hung.scheduler.isActive(hung.launchJob))
        await hung.scheduler.setMode(.backgroundIdle)
        await hung.scheduler.setMode(.foreground)
        for _ in 0..<250 {
            if await silent.requests > asked { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(await silent.requests > asked, "the return asks the home")
        guard case .foundRecords = hung.state else { Issue.record("Found went away meanwhile: \(hung.state)"); return }
        await hung.scheduler.settled(hung.launchJob)
        guard case .foundRecords = hung.state else { Issue.record("expected records nothing opens: \(hung.state)"); return }
        #expect(ContinuousClock.now - started < .seconds(8))
        #expect(!hung.isWorking)
    }

    /// The key stops being readable somewhere in an open, as on a phone that is locked meanwhile: that is what the open says,
    /// never that something unexpected happened.
    @Test func anOpenThatCannotReadItsKeySaysSoWhereverItStops() async throws {
        let fixture = try Fixture()
        let items = FaultyKeychainItems()
        var app = fixture.app("Player")
        app.keychain = DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: items)
        let player = fixture.flow(app, named: "Player")
        await player.start()
        let made = try #require(player.session)
        await made.lock()
        var refusedInside = 0
        for reads in 0..<200 {
            items.fail("member", .unreadable, after: reads)
            do {
                if case .opened(let session) = try await ColophonDevice.open(app, owner: app.keychain.ownerKeys) { await session.lock() }
            } catch {
                // Only the restore's own key use gives this one.
                if error is SessionKeyFailure { refusedInside += 1 }
                let fault = DeviceMachine.fault(for: error)
                #expect(fault == .keysUnavailable, "after \(reads) reads: \(error)")
            }
            if !items.wasMet { break }
        }
        #expect(refusedInside > 0)
        #expect(!items.wasMet)
        items.mend()
    }

    /// The keys can't be read, as on a locked phone, when the launch tries again by itself: Found stays on the screen as it
    /// was, and the library opens at a later try.
    @Test func foundRecordsStayWhenATryBehindThemCannotReadTheKeys() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        await owner.lock()
        let items = FaultyKeychainItems()
        var first = fixture.app("First", folder: true, transport: home)
        first.keychain = DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: items)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        second.scheduler = LibraryScheduler(allowance: .seconds(3_600))
        home.online = false
        let away = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await away.start()
        guard case .foundRecords(let before) = away.state else { Issue.record("expected records nothing opens: \(away.state)"); return }
        let said = LibraryNotice(kind: .waitsToBeLetIn(until: Date(timeIntervalSinceNow: 3_600), again: false))
        away.notice = said
        home.online = true
        items.fail("owner", .unreadable)
        try #require(await away.scheduler.isActive(away.launchJob))
        await away.scheduler.fire(away.launchJob, .time)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords(let after) = away.state else { Issue.record("Found went away: \(away.state)"); return }
        #expect(after.canUsePasskey == before.canUsePasskey)
        #expect(away.notice == said)
        // Whoever comes back to the app hears that it can't read its keys, over the same screen.
        await away.scheduler.fire(away.launchJob, .foreground)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords = away.state else { Issue.record("Found went away: \(away.state)"); return }
        #expect(away.notice != nil && away.notice != said)
        // Closed, it stays closed at the tries that nobody asked for, and is said to whoever comes back again.
        away.dismissNotice()
        #expect(away.notice == said)
        await away.scheduler.fire(away.launchJob, .time)
        await away.scheduler.settled(away.launchJob)
        #expect(away.notice == said)
        await away.scheduler.fire(away.launchJob, .foreground)
        await away.scheduler.settled(away.launchJob)
        #expect(away.notice != nil && away.notice != said)
        // The device can be read again and the home doesn't answer: what was said before is said again.
        items.mend()
        home.online = false
        await away.scheduler.fire(away.launchJob, .time)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords = away.state else { Issue.record("Found went away: \(away.state)"); return }
        #expect(away.notice == said)
        home.online = true
        // Read this far, the library's own copy can't be opened on the device: the same.
        items.fail(try #require(session.libraryID), .unreadable)
        await away.scheduler.fire(away.launchJob, .time)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords = away.state else { Issue.record("Found went away: \(away.state)"); return }
        #expect(away.notice == said)
        await away.scheduler.fire(away.launchJob, .foreground)
        await away.scheduler.settled(away.launchJob)
        guard case .foundRecords = away.state else { Issue.record("Found went away: \(away.state)"); return }
        #expect(away.notice != nil && away.notice != said)
        items.mend()
        // A try behind Found waits two seconds for its sync. Where that takes longer, Found stays and the next try opens it.
        for _ in 1...5 where away.session == nil {
            await away.scheduler.fire(away.launchJob, .time)
            await away.scheduler.settled(away.launchJob)
        }
        let opened = try #require(away.session, "\(away.state) \(String(describing: away.lastFailure))")
        await opened.lock()
    }

    @Test func aSlowHomeIsWaitedForWhereTheRecordsOpenNothingYet() async throws {
        let (fixture, phone, ceremonies, home, owner, _) = try await phoneWithUnsentChanges()
        await owner.lock()
        let first = fixture.app("First", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(first, named: "First", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(await session.syncNow())
        await session.lock()

        var second = phone
        second.keychain = first.keychain
        second.homeTransport = SlowAtFirst(home, by: .seconds(3))
        let slow = fixture.flow(second, named: "Phone", ceremonies: ceremonies)
        await slow.start()
        let opened = try #require(slow.session, "\(slow.state) \(String(describing: slow.lastFailure))")
        await opened.lock()
    }

    /// Where the library's changes wait, the restored phone can't remove its old key by itself, and doesn't offer it.
    @Test func whereChangesWaitTheRestoredPhoneOffersNoRemoval() async throws {
        let (fixture, phone, ceremonies, _, owner, old) = try await phoneWithUnsentChanges()
        var app = phone
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        // The passkey let it in before: where changes wait, that waits too. The app's everyday use, which it writes at
        // open, is a change of the library too: it reaches the home before the owner makes the next one.
        await flow.keepEverydayUse(session)
        #expect(await session.syncNow())
        #expect(await owner.syncNow())
        try await makeChangesWait(owner, owner: ceremonies.passkey)
        #expect(await owner.syncNow())
        await owner.lock()
        #expect(await session.syncNow())
        await flow.checkUnsent()
        for _ in 0..<100 where flow.unsent?.waiting.first?.canRemoveHere != false { try await Task.sleep(for: .milliseconds(50)) }
        let waits = try #require(flow.unsent)
        #expect(waits.waiting.map(\.id) == [old] && waits.waiting.first?.canRemoveHere == false, "\(waits)")
        let words = LibraryFlowWords(appName: "Phone", collection: "list", items: "items", device: "iPhone")
        #expect(words.unsent(waits).lines.first?.contains("remove it on a device that can change your library’s devices") == true)
        await session.lock()
    }

    /// A library at a home, open where it was made, whose changes wait `seconds`; its passkey can let devices in.
    private func libraryWhereChangesWait(seconds: Int) async throws -> (fixture: Fixture, owner: ColophonSession, ceremonies: FlowPasskey, home: SimHome) {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let app = fixture.app("Owner")
        let owner = try await ColophonDevice.create(app, home: nil, owner: app.keychain.ownerKeys)
        let account = try #require(owner.libraryID)
        let endpoint = fixture.homeBase.appendingPathComponent(account)
        let home = SimHome(base: endpoint.absoluteString)
        let configuration = HomeConfiguration(endpoint: endpoint, request: { account in
            home.setAccount(account)
            return try home.memberRequest(account: account, createdMs: home.now())
        }, transport: home)
        let appointed = try await owner.appointHomes([configuration],
            adding: (key: passkey, label: "LUFF library December 2026", roles: [.approve, .control, .recover]))
        #expect(appointed == .done)
        try await makeChangesWait(owner, owner: app.keychain.ownerKeys, seconds: seconds)
        try await syncs(owner)
        return (fixture, owner, FlowPasskey(passkey: passkey, handle: Data(account.utf8)), home)
    }

    /// Until when the sign-in that just ended waits.
    private func waitsUntil(_ flow: DeviceLibraryFlow, again expected: Bool = false) throws -> Date {
        guard case .waitsToBeLetIn(let until, let again)? = flow.notice?.kind, again == expected else {
            Issue.record("\(String(describing: flow.notice)) \(String(describing: flow.lastFailure)) \(flow.state)")
            throw SessionError.notReady
        }
        return try #require(until)
    }

    /// The library's changes wait: so does letting a device in, also by the passkey. The app hears until when, also from
    /// the launch's quiet request, signs it only once, and is let in by the first sign-in after the wait. Until its
    /// library can open, the one the app made meanwhile stays.
    @Test(.timeLimit(.minutes(5))) func whereChangesWaitASignInAfterTheWaitLetsTheDeviceIn() async throws {
        let (fixture, owner, ceremonies, home) = try await libraryWhereChangesWait(seconds: 30)
        let library = try #require(owner.libraryID)
        let app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        #expect(flow.state == .open(.created))
        let until = try waitsUntil(flow)
        #expect(until > .now)
        let own = try #require(flow.session?.libraryID)
        #expect(own != library)
        try await syncs(owner)
        let id = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(owner.notices.waiting.map { $0.admits.map(\.id) } == [[id]])

        // Again too early: nothing more is signed.
        await flow.signInWithPasskey()
        // The home's own time by now: it recorded the change a moment later.
        let again = try waitsUntil(flow)
        #expect(again >= until && again < until.addingTimeInterval(10))
        #expect(flow.session?.libraryID == own)
        try await syncs(owner)
        #expect(owner.notices.waiting.count == 1)

        try await Task.sleep(for: .seconds(max(0, again.timeIntervalSinceNow) + 1.5))
        await flow.signInWithPasskey()
        // It is in, and a passkey hands out none of the library's keys: a device with its own key does.
        #expect(flow.notice?.kind == .opensWithAnotherDevice(exists: true), "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(flow.session?.libraryID == own)
        try await syncs(owner)
        for _ in 0..<50 where !owner.notices.owed.isEmpty { try await Task.sleep(for: .milliseconds(100)); await owner.syncNow() }
        #expect(owner.notices.waiting.isEmpty)
        await flow.signInWithPasskey()
        let session = try #require(flow.session, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(session.libraryID == library && session.memberID == id, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(flow.notice == nil)
        _ = try await session.perform(try .saveLink(url: try #require(URL(string: "https://example.org/after")), title: "After the wait"),
                                      observed: session.observedRevision)
        try await syncs(session)
        #expect(!home.holds(prefix: "ops/\(id)/reading.saved/").isEmpty)
        await session.lock()
        await owner.lock()
    }

    /// The passkey let the device in after the wait and handed out none of the library's keys. An app that opens that
    /// library says so and looks again by itself: while its home is away, and after it answered without the keys. It opens
    /// once another device handed them on, also where the app keeps a library of its own beside it.
    @Test(.timeLimit(.minutes(5)), arguments: [false, true]) func anAppThatIsOwedItsKeysOpensByItself(hasLibrary: Bool) async throws {
        let (fixture, owner, ceremonies, home) = try await libraryWhereChangesWait(seconds: 20)
        let library = try #require(owner.libraryID)
        let app = fixture.app("Phone", folder: hasLibrary, items: MemoryKeychainItems(), transport: home)
        var flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        if hasLibrary { await flow.start() } else { await flow.signInWithPasskey() }
        let until = try waitsUntil(flow)
        try await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow) + 1.5))
        await flow.signInWithPasskey()
        #expect(flow.notice?.kind == .opensWithAnotherDevice(exists: true), "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        let place = fixture.homeBase.appendingPathComponent(library)
        if hasLibrary {
            #expect(flow.session != nil)
            await flow.switchLibrary(to: (account: library, home: place), comparesCheck: false)
        } else {
            #expect(flow.session == nil)
            guard case .opened(let unread) = try await ColophonDevice.join(app, account: library, home: place, homeLabel: "Home")
            else { Issue.record("expected a device that is in"); return }
            unread.stopSync()
            flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
            await flow.start()
        }
        // Its home answered, and has no keys for it yet.
        #expect(flow.state == .cannotOpen(.other), "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        // Its home is away: a time that comes then leaves it waiting for the next.
        home.online = false
        _ = await flow.launchPass(.time)
        #expect(flow.state == .unreachable, "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        home.online = true
        _ = await flow.launchPass(.time)
        #expect(flow.state == .cannotOpen(.other), "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        // Another device hands them on.
        try await syncs(owner)
        for _ in 0..<50 where !owner.notices.owed.isEmpty { try await Task.sleep(for: .milliseconds(100)); await owner.syncNow() }
        _ = await flow.launchPass(.time)
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        #expect(session.libraryID == library)
        await session.lock()
        await owner.lock()
    }

    /// A sign-in makes its request anew each time: it is the earlier one's when only the time differs. With any other term,
    /// service, name or key, a change that waits for the earlier one is not the one to go on with.
    @Test func aWaitingChangeIsTheSignInsOwnOnlyWithTheSameRequest() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Phone", items: MemoryKeychainItems())
        let library = String(repeating: "a1", count: 32), now = Int64(Date().timeIntervalSince1970 * 1000)
        func asks(_ app: DeviceApp, account: String? = nil, at time: Int64? = nil) async throws -> Data {
            try await OwnRequest.make(app.configuration(home: nil), keys: app.keychain.keys, account: account ?? library, nowMs: time ?? now)
        }
        let member = try await KeyCustody.keyID(of: app.keychain.keys)
        let first = try await asks(app)
        func waiting(admits: [String]) throws -> WaitingChange {
            let row: [String: Any] = ["id": "c1", "by": "k1", "issued_ms": 1, "recorded": true, "due_ms": 2, "recovery": false,
                                      "admits": admits.map { [$0, "Phone"] }, "removes": [String](), "ends_writing": false, "widens": [String](),
                                      "adds_keys": [[String]](), "adds_owners": [String](), "adds_limited": [String](), "drops_keys": [String](),
                                      "removes_key_only": false, "homes": false, "home_endpoints": [String](), "rules": [String](),
                                      "lets_in_only": first.base64EncodedString()]
            return try #require(try WaitingChange.list(String(decoding: JSONSerialization.data(withJSONObject: [row]), as: UTF8.self)).first)
        }
        let change = try waiting(admits: [member])
        #expect(change.ownRequest(of: member, like: first) == first)
        let later = try await asks(app, at: now + 30_000)
        #expect(later != first)
        #expect(change.ownRequest(of: member, like: later) == first, "the earlier one goes on, with its own bytes")

        var others: [Data] = []
        others.append(try await asks(app, account: String(repeating: "b2", count: 32)))
        others.append(try await asks(fixture.app("Phone", items: MemoryKeychainItems())))
        var changed = app
        changed.deviceLabel = "Another name"
        others.append(try await asks(changed))
        changed = app
        changed.deviceNamespaces = ["reading.saved", "reading.notes"]
        others.append(try await asks(changed))
        let calls = SessionConfiguration(memberLabel: "Test device", namespaces: ["reading.saved"],
                                         services: [ServiceTerms(audience: "https://service.example", purposes: ["read"])],
                                         location: .memory(MemoryMedium()), privateContainer: app.privateContainer,
                                         keys: app.keychain.keys, ownerController: app.keychain.ownerKeys)
        others.append(try await OwnRequest.make(calls, keys: app.keychain.keys, account: library, nowMs: now))
        for other in others { #expect(change.ownRequest(of: member, like: other) == nil) }
        #expect(change.ownRequest(of: member, like: Data("{}".utf8)) == nil)
        func envelope(_ body: String) -> Data { Data(#"{"body":"\#(Data(body.utf8).base64EncodedString())","signature":"x"}"#.utf8) }
        let plain = envelope(#"{"created":"a","kind":"device","n":1}"#)
        #expect(OwnRequest.saysTheSame(plain, envelope(#"{"kind":"device","n":1,"created":"b"}"#)))
        for body in [#"{"created":"b","kind":"device","n":true}"#, #"{"created":"b","kind":"device"}"#, #"{"created":"b","kind":"device","n":1,"new":0}"#,
                     #"{"created":1,"kind":"device","n":1}"#, #"{"kind":"device","n":1}"#] {
            #expect(!OwnRequest.saysTheSame(plain, envelope(body)) && !OwnRequest.saysTheSame(envelope(body), plain), "\(body)")
        }
        // The same name to a reader, in other bytes.
        #expect(!OwnRequest.saysTheSame(envelope("{\"created\":\"a\",\"label\":\"Caf\u{E9}\"}"), envelope("{\"created\":\"a\",\"label\":\"Cafe\u{301}\"}")))
        #expect(change.ownRequest(of: "another", like: first) == nil)
        #expect(try waiting(admits: [member, "another"]).ownRequest(of: member, like: first) == nil)
    }

    /// Another device stops it while it waits: the device isn't in after the wait, and asks anew.
    @Test(.timeLimit(.minutes(5))) func aSignInStoppedWhileItWaitsLetsNobodyIn() async throws {
        let (fixture, owner, ceremonies, home) = try await libraryWhereChangesWait(seconds: 20)
        let app = fixture.app("Phone", items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let until = try waitsUntil(flow)
        #expect(flow.session == nil)
        try await syncs(owner)
        let stopped = try await owner.cancelChanges(only: owner.notices.waiting.map(\.id))
        #expect(stopped.isPlain)
        try await syncs(owner)
        try await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow) + 1.5))
        await flow.signInWithPasskey()
        let anew = try waitsUntil(flow, again: true)
        #expect(anew > until)
        try await syncs(owner)
        let id = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(!owner.members.contains { $0.id == id && !$0.provisional })
        await owner.lock()
    }

    /// Where the library's changes wait already, a restored phone signs in with the passkey: it keeps its records and is
    /// let in after the wait. The library's other device came by the passkey too, so nobody here can hand it the keys.
    @Test(.timeLimit(.minutes(5))) func aRestoredPhoneSignsInWhereChangesWait() async throws {
        let (fixture, phone, ceremonies, _, owner, _) = try await phoneWithUnsentChanges()
        try await makeChangesWait(owner, owner: ceremonies.passkey, seconds: 20)
        try await syncs(owner)
        var app = phone
        app.keychain = fixture.keychain(MemoryKeychainItems())
        let flow = fixture.flow(app, named: "Phone", ceremonies: ceremonies)
        await flow.start()
        let before = flow.state
        await flow.signInWithPasskey()
        let until = try waitsUntil(flow)
        #expect(flow.state == before)
        try await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow) + 1.5))
        await flow.signInWithPasskey()
        #expect(flow.notice?.kind == .opensWithAnotherDevice(exists: true), "\(String(describing: flow.notice)) \(String(describing: flow.lastFailure))")
        #expect(flow.state == before && flow.session == nil)
        try await syncs(owner)
        let id = try await KeyCustody.keyID(of: app.keychain.keys)
        #expect(owner.members.contains { $0.id == id && !$0.provisional })
        await owner.lock()
    }

    /// The note names a key that was never this device's. What the device holds of that key is at most shown, and only
    /// once the library removed the key: nothing leaves without a pick.
    @Test func aNoteThatNamesAnotherDevicesKeySendsNothing() async throws {
        let (fixture, phone, ceremonies, home, owner, theirs) = try await phoneWithUnsentChanges()
        let app = fixture.app("Tablet", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Tablet", ceremonies: ceremonies)
        await flow.signInWithPasskey()
        let first = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        let member = try #require(first.memberID)
        #expect(await first.syncNow())
        await first.lock()
        let from = try phone.records.resolve(), to = try app.records.resolve()
        let held = Set(try to.listing().map(\.path))
        let unsent = try from.listing(prefix: "ops/\(theirs)/").map(\.path).filter { !held.contains($0) }
        #expect(!unsent.isEmpty)
        try to.write(try unsent.map { MediumWrite(path: $0, bytes: try from.read($0)) })
        let note = OwnKeys(in: app.privateContainer)
        try note.note(theirs)
        try note.note(member)

        let again = fixture.flow(app, named: "Tablet", ceremonies: ceremonies)
        await again.start()
        let session = try #require(again.session, "\(again.state)")
        #expect(try app.earlierMembers() == [theirs])
        #expect(await session.syncNow())
        #expect(try await session.unsentChanges() == UnsentChanges(waiting: [theirs: 2]))
        #expect(await owner.syncNow())
        try await owner.revoke(memberID: theirs, publish: true)
        #expect(await session.syncNow())
        #expect(try await session.unsentChanges().changes.count == 2)
        #expect(await session.syncNow())
        #expect(home.holds(prefix: "ops/\(theirs)/reading.saved/").isEmpty)
        #expect(home.holds(prefix: "ops/\(member)/reading.saved/").isEmpty)
        await session.lock()
        await owner.lock()
    }

    /// The device knows how far this library's history went, and a home that serves another one gets no signature.
    @Test(arguments: [true, false]) func thePasskeyHoldsToTheHistoryTheDeviceKnew(asking: Bool) async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let app = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: home)
        let flow = fixture.flow(app, named: "Phone", ceremonies: FlowPasskey(passkey: passkey, handle: Data(account.utf8)))
        var note = DeviceAccount(account: account, home: URL(string: home.base), homeLabel: "Home")
        if asking {
            // A device that asks has its key and shows its request.
            note.comparesCheck = true
            _ = try await KeyCustody.keyID(of: app.keychain.keys)
            try app.keychain.setAccountForOpening(note)
            await flow.start()
            guard case .waiting = flow.state else { Issue.record("expected to wait: \(flow.state)"); return }
            note = try #require(try app.keychain.selected())
        }
        note.knownHead = KnownHead(seq: 1, digest: String(repeating: "ab", count: 32))
        try app.keychain.setAccountForOpening(note)
        // Not asked for any more, the library is still known.
        if !asking { try app.keychain.deselect(account) }
        await flow.signInWithPasskey()
        #expect(flow.session?.libraryID != account, "\(flow.state)")
        #expect(!home.holds(prefix: "authority/").isEmpty)

        note.knownHead = KnownHead(seq: 1, digest: account)
        if !asking { try app.keychain.clearAccount() }
        try app.keychain.setAccountForOpening(note)
        if !asking { try app.keychain.deselect(account) }
        await flow.signInWithPasskey()
        #expect(flow.session?.libraryID == account, "\(flow.state) \(String(describing: flow.lastFailure))")
        await flow.session?.lock()
    }

    @Test func cancellingThePasskeySheetKeepsThePreviousState() async throws {
        let fixture = try Fixture()
        let app = fixture.app("New")
        let flow = fixture.flow(app, named: "New", ceremonies: FlowPasskey(passkey: TestPasskey(), handle: nil))
        await flow.signInWithPasskey()
        #expect(flow.state == .starting)
        #expect(flow.notice?.kind == .passkeyCancelled)
        #expect(flow.session == nil)
        #expect(try app.keychain.account() == nil)
    }

    @Test func readsAndApprovesAnExistingAccountBoundDeviceRequest() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        let session = try #require(flow.session)
        let account = try #require(session.libraryID)
        let newcomer = fixture.app("New", items: MemoryKeychainItems())
        let raw = try await OwnRequest.make(newcomer.configuration(home: nil), keys: newcomer.keychain.keys,
                                            account: account, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        let code = try #require(String(data: raw, encoding: .utf8))
        let refused = try #require(await flow.read(code: code, from: .camera))
        await flow.refuse(refused)
        #expect(!flow.devices.contains { $0.id == refused.id })
        let asking = try #require(await flow.read(code: code, from: .camera))
        // While something else runs, nothing is saved, and it says so.
        flow.isWorking = true
        let allowedWhileBusy = await flow.allow(asking)
        flow.isWorking = false
        #expect(!allowedWhileBusy)
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(!flow.devices.contains { $0.id == asking.id })
        let allowed = await flow.allow(asking)
        #expect(allowed)
        #expect(flow.devices.contains { $0.id == asking.id && !$0.isThisDevice })
        await session.lock()
    }

    /// The device that made the library holds a key from the start: it goes with the device, as any other device's does. In a
    /// library made before that key named its device nothing proves it, so it stays, and the person hears it before and after,
    /// unless they choose to remove it too. When the home then refuses that second change, they hear which key stays.
    @Test(arguments: [(false, false, false), (true, false, false), (true, true, false), (true, true, true)])
    func theDeviceThatMadeTheLibraryAndItsKey(older: Bool, alsoKey: Bool, refused: Bool) async throws {
        let fixture = try Fixture()
        let passkey = TestPasskey(rp: "example.org")
        let (account, home) = try await fixture.libraryWithPasskey(passkey)
        let ceremonies = FlowPasskey(passkey: passkey, handle: Data(account.utf8), signsWithoutPRF: true)
        var app = fixture.app("Tablet", folder: true, items: MemoryKeychainItems(), transport: home)
        app.deviceLabel = "Tablet"
        let first = fixture.flow(app, named: "Tablet", ceremonies: ceremonies)
        await first.signInWithPasskey()
        let joined = try #require(first.session, "\(String(describing: first.lastFailure))")
        #expect(await joined.syncNow())
        let added = try await joined.appointHomes([], adding: (key: app.keychain.ownerKeys, label: "Tablet", roles: [.approve, .control, .recover]))
        #expect(added == .done)
        #expect(await joined.syncNow())
        await joined.lock()

        let flow = fixture.flow(app, named: "Tablet", ceremonies: ceremonies)
        await flow.start()
        let session = try #require(flow.session, "\(flow.state) \(String(describing: flow.lastFailure))")
        session.stopSync()
        #expect(await session.syncNow())
        let words = LibraryFlowWords(appName: "Taupe", collection: "list", items: "items", device: "iPad")
        let maker = try #require(session.members.filter { $0.kind == .device }.min { $0.since < $1.since })
        let made = try #require(session.libraryKeys.first { $0.addedSeq == 1 && $0.form != .webauthn })
        #expect(made.label == "Owner" && made.holder == maker.id && maker.id != session.memberID)
        func asOlder() {
            session.libraryKeys = session.libraryKeys.map { k in
                k.id != made.id ? k : Controller(id: k.id, label: k.label, roles: k.roles, rolesRaw: k.rolesRaw, key: k.key, form: k.form,
                    verification: k.verification, holder: nil, hasSlot: k.hasSlot, provisional: k.provisional, suspended: k.suspended,
                    addedSeq: k.addedSeq, addedBy: k.addedBy)
            }
        }
        if older { asOlder() }
        let lost = try #require(flow.devices.first { $0.id == maker.id })
        #expect(lost.keyID == (older ? nil : made.id))
        #expect(lost.mayHoldKey == older)
        #expect(flow.devices.filter { $0.mayHoldKey }.count == (older ? 1 : 0))
        let shown = try #require(flow.keys.first { $0.id == made.id })
        #expect(shown.name == maker.label, "\(shown.name)")
        let question = words.removeDeviceConfirmation(lost, unsent: flow.unsent).message
        #expect(question.contains(older ? "the key “\(lost.name)” of your library, which stays unless you choose" : "its key is removed too"), "\(question)")
        if older {
            let people = session.members
            // Out, and one let in since, under any name: the key may be either's. One that was in before is another.
            func like(_ m: AccountMember, id: String? = nil, label: String? = nil, kind: AccountMemberKind? = nil, since: UInt64? = nil,
                      revokedAt: UInt64? = nil) -> AccountMember {
                AccountMember(id: id ?? m.id, label: label ?? m.label, kind: kind ?? m.kind, kindRaw: m.kindRaw, grant: m.grant, since: since ?? m.since,
                    revokedAt: revokedAt ?? m.revokedAt, writes: m.writes, expiresMs: m.expiresMs, provisional: m.provisional, home: m.home,
                    session: m.session, grantedBy: m.grantedBy, lastMs: m.lastMs)
            }
            let gone = like(maker, revokedAt: 900)
            let others = people.filter { $0.id != maker.id }
            func mark(since: UInt64) -> Bool? {
                session.members = others + [gone, like(maker, id: "back", label: "New phone", since: since)]
                return flow.keys.first { $0.id == made.id }?.removedDeviceMayBeBack
            }
            #expect(mark(since: 901) == true)
            #expect(mark(since: 899) == false)
            // A computer called after the key works with it, whichever device was first: it isn't offered, and nobody is told
            // to remove it once that first device is out.
            let first = like(maker, label: "Owner"), firstOut = like(maker, label: "Owner", revokedAt: 900)
            let computer = like(maker, id: "computer", label: "Owner's device", since: 899)
            session.members = others + [first, computer]
            let old = try #require(flow.devices.first { $0.id == maker.id }), works = try #require(flow.devices.first { $0.id == "computer" })
            #expect(!old.mayHoldKey && old.offeredKey == nil && old.keyID == nil, "\(old)")
            #expect(works.mayHoldKey && works.offeredKey == nil, "\(works)")
            session.members = others + [firstOut, computer]
            let its = try #require(flow.keys.first { $0.id == made.id })
            #expect(!its.mayBeOfRemovedDevice && !its.isOfRemovedDevice && its.kind == .computer, "\(its)")
            // A computer that got a key of its own later, under the same name: the first key is still the first device's.
            let one = session.libraryKeys
            session.libraryKeys = one + [Controller(id: "later", label: made.label, roles: made.roles, rolesRaw: made.rolesRaw, key: made.key, form: made.form,
                verification: made.verification, holder: nil, hasSlot: made.hasSlot, provisional: made.provisional, suspended: made.suspended,
                addedSeq: 899, addedBy: made.addedBy)]
            let still = try #require(flow.keys.first { $0.id == made.id })
            #expect(still.mayBeOfRemovedDevice && still.kind == .otherDevice, "\(still)")
            session.members = others + [first, computer]
            let phoneRow = try #require(flow.devices.first { $0.id == maker.id }), computerRow = try #require(flow.devices.first { $0.id == "computer" })
            #expect(phoneRow.mayHoldKey && phoneRow.offeredKey?.id == made.id, "\(phoneRow)")
            #expect(!computerRow.mayHoldKey && computerRow.offeredKey == nil, "\(computerRow)")
            session.libraryKeys = one
            // An app that made the library: its key is said by the name Keys has for it.
            session.members = others + [like(maker, kind: .app)]
            let row = try #require(flow.access.first { $0.id == maker.id })
            let inKeys = try #require(flow.keys.first { $0.id == made.id }).name
            #expect(row.mayHoldKey && row.mayHoldKeyName == inKeys, "\(row)")
            #expect(words.removeAccessConfirmation(row).message.contains("the key named “\(inKeys)” in Keys"))
            session.members = people
        }
        #expect(lost.offeredKey?.id == (older ? made.id : nil) && (words.alsoRemoveKey(lost)?.hasPrefix("Also remove the key “\(lost.name)”") ?? false) == older)
        if !older {
            // Nobody was shown a choice there.
            await flow.removeDevice(lost, alsoKey: true)
            #expect(flow.notice?.cause == .changedMeanwhile && flow.devices.contains { $0.id == maker.id }, "\(String(describing: flow.notice))")
        }

        // The home takes the device's removal, whose rules still name the key, and refuses the rules without it.
        if refused {
            home.answer = { request in
                guard request.method == .post, request.url.hasSuffix("/authority"),
                      let sent = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any], let entries = sent["entries"] as? [[String: Any]],
                      entries.contains(where: { entry in
                          guard let body = (entry["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
                                let change = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return false }
                          return change["law"] is [String: Any] && body.range(of: Data(made.id.utf8)) == nil
                      }) else { return nil }
                return HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notGranted"))
            }
        }
        await flow.removeDevice(lost, alsoKey: alsoKey)
        #expect(!flow.devices.contains { $0.id == maker.id }, "\(String(describing: flow.notice))")
        if refused {
            home.answer = nil
            #expect(session.libraryKeys.contains { $0.id == made.id })
            #expect(flow.notice?.kind == .removedDeviceKeyStays(device: lost.name, key: lost.name, isLastOwner: false, wasChosen: true),
                    "\(String(describing: flow.notice))")
            await session.lock()
            return
        }
        guard older, !alsoKey else {
            #expect(flow.notice == nil, "\(String(describing: flow.notice))")
            #expect(!session.libraryKeys.contains { $0.id == made.id })
            await session.lock()
            return
        }
        #expect(flow.notice?.kind == .deviceMayHoldKey(name: maker.label, key: shown.name), "\(String(describing: flow.notice))")
        asOlder()
        // Keys shows it by the name the notice gives, not as the key of the one device that is left or of a computer.
        let left = try #require(flow.keys.first { $0.id == made.id })
        #expect(left.name == maker.label && left.kind == .otherDevice, "\(left)")
        #expect(left.mayBeOfRemovedDevice && !left.isOfRemovedDevice)
        #expect(words.keyLine(left).localizedCaseInsensitiveContains("may be a removed device’s"), "\(words.keyLine(left))")
        #expect(flow.keys.filter { $0.mayBeOfRemovedDevice }.count == 1 && !left.removedDeviceMayBeBack)

        // One of its name is let in under a new ID: the key may be either's.
        let returned = fixture.flow(fixture.app("Back", folder: true, items: MemoryKeychainItems(), transport: home), named: "Back", ceremonies: ceremonies)
        await returned.signInWithPasskey()
        let there = try #require(returned.session, "\(String(describing: returned.lastFailure))")
        #expect(await there.syncNow())
        await there.lock()
        #expect(await session.syncNow())
        asOlder()
        #expect(session.members.contains { $0.id != maker.id && $0.label == maker.label && $0.revokedAt == nil })
        let either = try #require(flow.keys.first { $0.id == made.id })
        #expect(either.removedDeviceMayBeBack && words.keyLine(either).contains("another’s that is in your library"), "\(either)")
        await session.lock()
    }

    /// A key made before keys named their device goes with the device of its name when it was added while the device was in
    /// and nobody else let in ever had that name. Else it stays, and the row, the question and a notice say so.
    @Test func anOlderKeyIsNotTakenForTheNextDeviceOfItsName() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Owner")
        let flow = fixture.flow(app, named: "Owner")
        await flow.start()
        let session = try #require(flow.session), account = try #require(session.libraryID)
        func line(_ label: String, _ kind: AccountMemberKind = .device) async throws -> String {
            try await requestLine(fixture, account: account, label: label, kind: kind,
                                  terms: ["records": [["namespace": "reading.saved", "access": "write"]]])
        }
        func letIn(_ label: String, _ kind: AccountMemberKind = .device) async throws -> String {
            let asking = try #require(await flow.read(code: try await line(label, kind), from: .camera))
            await flow.allow(asking)
            try #require(session.members.contains { $0.id == asking.id && !$0.provisional }, "\(String(describing: flow.notice))")
            return asking.id
        }
        func row(_ id: String) throws -> LibraryDevice { try #require(flow.devices.first { $0.id == id }) }
        func addKey(_ label: String) async throws -> String {
            let before = Set(session.libraryKeys.map(\.id))
            try await session.addController(SoftwareKeys(), label: label, roles: [.approve, .control])
            return try #require(session.libraryKeys.first { !before.contains($0.id) && $0.holder == nil }).id
        }
        let words = LibraryFlowWords(appName: "Owner", collection: "list", items: "items", device: "iPhone")

        // Its own: one that only asks under that name changes nothing, and it is removed with the device.
        let phone = try await letIn("Sam’s iPhone")
        let phoneKey = try await addKey("Sam’s iPhone")
        _ = try #require(await flow.read(code: try await line("sam’s\u{200B} iphone"), from: .camera))
        let first = try row(phone)
        #expect(first.keyID == phoneKey && !first.mayHoldKey)
        // An agent whose name reads the same is let in after the person was asked: nothing is removed.
        let agent = try await letIn("sam’s iphone", .agent)
        let doubted = try row(phone)
        // Only the key the library was made with is offered: here nothing but a name speaks for it.
        #expect(doubted.keyID == nil && doubted.mayHoldKey && doubted.offeredKey == nil)
        await flow.removeDevice(first)
        #expect(flow.notice != nil && flow.devices.contains { $0.id == phone })
        flow.dismissNotice()
        #expect(words.deviceLine(doubted).localizedCaseInsensitiveContains("may hold a key of your library"))
        #expect(words.removeDeviceConfirmation(doubted, unsent: flow.unsent).message.contains("It may also hold the key named “Sam’s iPhone”"))
        await flow.removeDevice(doubted)
        #expect(!flow.devices.contains { $0.id == phone } && session.libraryKeys.contains { $0.id == phoneKey })
        #expect(flow.notice?.kind == .deviceMayHoldKey(name: "Sam’s iPhone", key: doubted.mayHoldKeyName), "\(String(describing: flow.notice))")
        flow.dismissNotice()
        try await session.revoke(memberID: agent, publish: true)

        // The next device of that name doesn't take it along.
        let next = try row(try await letIn("Sam’s iPhone"))
        #expect(next.keyID == nil && next.mayHoldKey)

        // A key that was there before the first device of its name, made on the computer for one.
        let deskKey = try await addKey("Desk")
        let desk = try row(try await letIn("Desk"))
        #expect(desk.keyID == nil && desk.mayHoldKey)
        // And one that is a device's own goes with it.
        let tablet = try await letIn("Tablet")
        let tabletKey = try await addKey("Tablet")
        await flow.removeDevice(try row(tablet))
        #expect(flow.notice == nil && !session.libraryKeys.contains { $0.id == tabletKey } && session.libraryKeys.contains { $0.id == deskKey },
                "\(String(describing: flow.notice))")
        await session.lock()
    }

    /// A device is removed right after the app opened, while the launch's own sync is still to come: what the person hears of
    /// it stays when that sync ends.
    @Test func whatARemovalSaysOutlastsTheLaunchsSync() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Owner", folder: true, transport: fixture.home)
        try await fixture.createHostedLibrary(in: app)
        let home = fixture.home
        let maker = fixture.flow(app, named: "Owner")
        await maker.start()
        let session = try #require(maker.session, "\(String(describing: maker.lastFailure))")
        let account = try #require(session.libraryID)
        let line = try await requestLine(fixture, account: account, label: "Tablet", kind: .device,
                                         terms: ["records": [["namespace": "reading.saved", "access": "write"]]])
        let asking = try #require(await maker.read(code: line, from: .camera))
        await maker.allow(asking)
        let before = Set(session.libraryKeys.map(\.id))
        let added = try await session.appointHomes([], adding: (key: SoftwareKeys(), label: "Tablet", roles: [.approve, .control]), heldBy: asking.id)
        #expect(added == .done)
        let key = try #require(session.libraryKeys.first { !before.contains($0.id) }).id
        await maker.keepEverydayUse(session)
        try await syncs(session)
        await session.lock()

        /// Opens the app again, removes the tablet at once with a home that answers so, and waits for the launch's sync.
        func removes(_ answer: @escaping @Sendable (HttpRequest) -> HttpAnswer?) async throws -> (isOut: Bool, said: LibraryNotice?, left: LibraryNotice?) {
            let flow = fixture.flow(app, named: "Owner")
            await flow.start()
            let open = try #require(flow.session, "\(flow.state)")
            let row = try #require(flow.devices.first { $0.id == asking.id })
            #expect(row.keyID == key)
            home.answer = answer
            await flow.removeDevice(row)
            home.answer = nil
            let said = flow.notice
            await flow.launchSyncSettled()
            let left = flow.notice, isOut = !flow.devices.contains { $0.id == asking.id }
            await open.lock()
            return (isOut, said, left)
        }
        let refusal = HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notGranted"))
        let none = try await removes { $0.method == .post && $0.url.hasSuffix("/authority") ? refusal : nil }
        #expect(!none.isOut && none.said?.cause == .changedMeanwhile && none.left == none.said, "\(none)")

        // The home takes the device's removal, whose rules still name the key, and refuses the rules without it.
        let half = try await removes { request in
            guard request.method == .post, request.url.hasSuffix("/authority"),
                  let sent = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any], let entries = sent["entries"] as? [[String: Any]],
                  entries.contains(where: { entry in
                      guard let body = (entry["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
                            let change = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return false }
                      return change["law"] is [String: Any] && body.range(of: Data(key.utf8)) == nil
                  }) else { return nil }
            return refusal
        }
        #expect(half.isOut && half.said?.kind == .removedDeviceKeyStays(device: "Tablet", key: "Tablet", isLastOwner: false), "\(half)")
        #expect(half.left == half.said, "\(half)")
    }

    /// Removing a device takes two changes. When its home refuses the second, the device is out and its key isn't: the person
    /// hears it, Keys shows whose key it is, also after a relaunch, and removing it there finishes the work.
    @Test func aRemovedDevicesKeyThatStaysIsNamed() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Owner", folder: true, transport: fixture.home)
        try await fixture.createHostedLibrary(in: app)
        let home = fixture.home
        var flow = fixture.flow(app, named: "Owner")
        await flow.start()
        var session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        session.stopSync()
        try #require(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")
        let account = try #require(session.libraryID)
        func letIn(_ label: String) async throws -> String {
            let line = try await requestLine(fixture, account: account, label: label, kind: .device,
                                             terms: ["records": [["namespace": "reading.saved", "access": "write"]]])
            let asking = try #require(await flow.read(code: line, from: .camera))
            await flow.allow(asking)
            try #require(session.members.contains { $0.id == asking.id && !$0.provisional }, "\(String(describing: flow.notice))")
            return asking.id
        }
        _ = try await letIn("Desk")
        let tablet = try await letIn("Tablet")
        let before = Set(session.libraryKeys.map(\.id))
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        let key = try #require(session.libraryKeys.first { !before.contains($0.id) }).id
        try #require(await session.sync() == .synced, "\(session.homeIssues) \(session.homeFaults)")
        let row = try #require(flow.devices.first { $0.id == tablet })
        try #require(row.keyID == key)

        // The home takes the device's removal, whose rules still name the key, and refuses the rules without it.
        home.answer = { request in
            guard request.method == .post, request.url.hasSuffix("/authority"),
                  let sent = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any], let entries = sent["entries"] as? [[String: Any]],
                  entries.contains(where: { entry in
                      guard let body = (entry["body"] as? String).flatMap({ Data(base64Encoded: $0) }),
                            let change = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return false }
                      return change["law"] is [String: Any] && body.range(of: Data(key.utf8)) == nil
                  }) else { return nil }
            return HttpAnswer(status: 403, headers: [], body: refusalBody("refused:notGranted"))
        }
        await flow.removeDevice(row)
        try #require(home.requestLog.contains("ANSWERED " + home.base + "/authority"), "the home refused nothing")
        #expect(!flow.devices.contains { $0.id == tablet } && session.libraryKeys.contains { $0.id == key })
        #expect(flow.notice?.kind == .removedDeviceKeyStays(device: "Tablet", key: "Tablet", isLastOwner: false), "\(String(describing: flow.notice))")
        // Not by the name of the one other device that is left.
        func stays() -> LibraryKey? { flow.keys.first { $0.id == key } }
        #expect(stays()?.name == "Tablet" && stays()?.isOfRemovedDevice == true)
        #expect(flow.keys.filter { $0.isOfRemovedDevice }.count == 1)

        home.answer = nil
        await session.lock()
        flow = fixture.flow(app, named: "Owner")
        await flow.start()
        session = try #require(flow.session, "\(String(describing: flow.lastFailure))")
        session.stopSync()
        #expect(stays()?.isOfRemovedDevice == true)
        await flow.removeKey(key)
        #expect(flow.notice == nil && stays() == nil, "\(String(describing: flow.notice))")
        // A later key of that name was never the removed device's.
        try await session.addController(SoftwareKeys(), label: "Tablet", roles: [.approve, .control])
        #expect(session.libraryKeys.contains { $0.label == "Tablet" } && !flow.keys.contains { $0.isOfRemovedDevice })
        await session.lock()
    }

    /// Step 2 of the full-system path: the phone lets an agent in from the line the `colophon` CLI prints (base64url of the
    /// signed request), with an end it chooses, and the agent then shows under Access with that end.
    /// A request signed by a new key, asking for `terms`, as the line `read(code:from:)` takes.
    private func requestLine(_ fixture: Fixture, account: String, label: String, kind: AccountMemberKind, terms: [String: Any]) async throws -> String {
        let requester = fixture.app(label, items: MemoryKeychainItems()).keychain.keys
        let keys = try await requester.publicKeys()
        let spec = RequestSpec(account: account, signing: keys.signing, agreement: keys.agreement, label: label,
                               kind: kind, termsJson: try #require(SessionWorker.canonicalJSON(terms)),
                               created: try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000) - 1000),
                               custody: nil, operator: nil, endpoints: [])
        let request = try AccountRequest.prepare(spec: spec)
        let sig = try await requester.sign(body: try request.step().body)
        return SessionWorker.base64url(try request.finish(signature: Signature(signature: sig, authenticatorData: nil, clientData: nil)).raw)
    }

    /// Setting up the catalog gives other devices the part their own choices are kept in, but not one that has no records.
    @Test func aDeviceLetInForAServiceAloneIsGivenNoRecordsLater() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("First"), named: "First")
        await flow.start()
        let session = try #require(flow.session)
        let line = try await requestLine(fixture, account: try #require(session.libraryID), label: "Frame", kind: .device,
                                         terms: ["services": [["audience": "https://service.test", "purposes": ["photos.read"]]]])
        let scanned = try await session.scanRequest(try #require(DeviceLibraryFlow.requestEnvelope(line)))
        try await session.approve(scanned.request, pairing: scanned.pairing, services: ServiceGrant(services: scanned.request.services))
        try await session.ensureCatalog()
        await session.refresh()
        let member = try #require(session.members.first { $0.id == scanned.request.id })
        #expect(member.grant?.namespaces == [])
        await session.lock()
    }

    /// Sessions of its own are asked for with the services, and Allow never gives them: the review of what it holds would
    /// be nil if it did.
    @Test func allowNeverLetsAnAgentStartSessions() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("First"), named: "First")
        await flow.start()
        let session = try #require(flow.session)
        let line = try await requestLine(fixture, account: try #require(session.libraryID), label: "Helper", kind: .agent, terms: [
            "records": [["namespace": "reading.saved", "access": "read"]],
            "services": [["audience": "https://service.test", "purposes": ["photos.read"]]], "depth": 2,
        ])
        let asking = try #require(await flow.read(code: line, from: .camera))
        await flow.allow(asking)
        await session.refresh()
        let entry = try #require(flow.access.first { $0.id == asking.id })
        let held = try #require(await flow.renewalReview(for: entry))
        #expect(held.services.isEmpty)
        #expect(held.records.map(\.namespace) == ["reading.saved"])
        // Nothing was named, as by an app that shows no services: none is given, and that is said.
        #expect(asking.asksForMore && asking.allowedServices.isEmpty)
        #expect(entry.services == [])
        #expect(flow.notice?.kind == .letInWithLess(name: "Helper", sent: true))
        await session.lock()
    }

    /// Allow gives the services the screen named with the purposes it named, and none it didn't name.
    @Test func allowGivesOnlyTheServicesTheScreenShowed() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        let session = try #require(flow.session)
        let photos = ServiceTerms(audience: "https://photos.test", purposes: ["photos.read", "photos.write"])
        let mail = ServiceTerms(audience: "https://mail.test", purposes: ["*"])
        let terms: [String: Any] = ["records": [["namespace": "reading.saved", "access": "read"]],
                                    "services": SessionWorker.servicesValue([photos, mail])]
        let line = try await requestLine(fixture, account: try #require(session.libraryID), label: "Helper", kind: .agent, terms: terms)
        let words = LibraryFlowWords(appName: "First", collection: "shelf", items: "links", device: "iPhone")
        var asking = try #require(await flow.read(code: line, from: .camera))
        #expect(Set(asking.services) == [photos, mail] && asking.allowedServices.isEmpty && !asking.asksForMore)
        #expect(words.letIn(asking).lines.contains("It asks to sign for https://mail.test — all purposes. It won’t get that."))
        #expect(!words.letIn(asking).lines.contains { $0.hasPrefix("It can sign") })

        // Naming what the request doesn't hold is refused, and the request can still be answered.
        for wrong in [[ServiceTerms(audience: "https://other.test", purposes: ["photos.read"])],
                      [ServiceTerms(audience: photos.audience, purposes: ["photos.delete"])],
                      [ServiceTerms(audience: photos.audience, purposes: ["*"])],
                      [ServiceTerms(audience: photos.audience, purposes: [])],
                      [ServiceTerms(audience: photos.audience, purposes: ["photos.read"]), photos]] {
            asking.allowedServices = wrong
            await flow.allow(asking)
            #expect(flow.notice?.kind == .couldNotFinish)
            #expect(!flow.access.contains { $0.id == asking.id })
        }

        let shown = ServiceTerms(audience: photos.audience, purposes: ["photos.read"])
        asking.allowedServices = [shown]
        let lines = words.letIn(asking).lines
        #expect(lines.contains("It can sign for https://photos.test — photos.read."))
        #expect(lines.contains("It asks to sign for https://photos.test — photos.write. It won’t get that."))
        #expect(lines.contains("It asks to sign for https://mail.test — all purposes. It won’t get that."))
        await flow.allow(asking)
        #expect(flow.notice?.kind == .letInWithLess(name: "Helper", sent: true))
        await session.refresh()
        let entry = try #require(flow.access.first { $0.id == asking.id })
        #expect(entry.services == [shown] && entry.reads == ["reading.saved"])
        #expect(words.accessLines(entry).contains("Signs for https://photos.test — photos.read"))
        let held = try #require(await flow.renewalReview(for: entry))
        #expect(held.services == [.init(audience: shown.audience, purposes: shown.purposes)])
        await session.lock()
    }

    /// A device that asks for a service only: the row and the review name it, Allow without it lets nothing in and leaves
    /// the request to be answered, and with it the device gets that service and no records.
    @Test func aDeviceThatAsksForAServiceOnlyGetsItOnlyWhenItWasShown() async throws {
        let fixture = try Fixture()
        let flow = fixture.flow(fixture.app("First"), named: "First")
        await flow.start()
        let session = try #require(flow.session)
        let account = try #require(session.libraryID)
        let line = try await requestLine(fixture, account: account, label: "Frame", kind: .device,
                                         terms: ["services": [["audience": "https://service.test", "purposes": ["*"]]], "depth": 1])
        let bytes = try #require(DeviceLibraryFlow.requestEnvelope(line))
        let id = try accountRequestInfo(raw: bytes).member
        let now = Date()
        let waiting = try #require(DeviceLibraryFlow.joinRequest(.init(id: id, request: bytes, asked: now, ends: now + 600), library: account, now: now))
        let words = LibraryFlowWords(appName: "First", collection: "shelf", items: "links", device: "iPhone")
        #expect(words.joinRequest(waiting, now: now).lines.prefix(2) == [
            "Asks to sign for https://service.test — all purposes.", "Asks for more than can be given here.",
        ])
        var asking = try #require(await flow.read(code: waiting.code, from: .relayed))
        asking.allowedServices = asking.services
        asking = try #require(await flow.confirmCheck(of: asking))
        #expect(asking.allowedServices == asking.services && !asking.services.isEmpty, "what the screen allows stays through the comparison")
        asking.allowedServices = []
        await flow.allow(asking)
        #expect(flow.notice?.kind == .noServiceAllowed(name: "Frame"))
        await session.refresh()
        #expect(!session.members.contains { $0.id == id })

        asking.allowedServices = asking.services
        let lines = words.letIn(asking, now: now).lines
        #expect(lines.contains("It can sign for https://service.test — all purposes."))
        #expect(lines.contains("It asks for more than can be given here, such as letting sessions it starts sign for it. It won’t get that."))
        await flow.allow(asking)
        #expect(flow.notice?.kind == .letInWithLess(name: "Frame", sent: true))
        try await session.ensureCatalog()
        await session.refresh()
        #expect(session.members.first { $0.id == id }?.grant?.namespaces == [])
        let device = try #require(flow.devices.first { $0.id == id })
        #expect(device.services == asking.services)
        #expect(words.deviceLine(device).localizedCaseInsensitiveContains("signs for https://service.test — all purposes"))
        await session.lock()
    }

    @Test func letInTermsKeepWhatWasShownAndNothingElse() throws {
        let asked = #"{"conditions":[{"prefix":["args.slot","ci-"]}],"depth":1,"expires":"2027-06-01T00:00:00Z","import":true,"records":[{"access":"read","kinds":["note.put"],"namespace":"notes"}],"serves":["home"],"services":[{"audience":"urn:a","purposes":["x"]}],"writes":5}"#
        let shown = [ServiceTerms(audience: "urn:a", purposes: ["x"])]
        let earlier = RecordGrantOptions(namespaces: nil, access: nil, expires: "2027-01-01T00:00:00Z", writeBudget: nil)
        let given = try SessionWorker.letInTerms(requestTerms: asked, services: shown, grant: earlier)
        #expect(given == #"{"conditions":[{"prefix":["args.slot","ci-"]}],"expires":"2027-01-01T00:00:00Z","records":[{"access":"read","kinds":["note.put"],"namespace":"notes"}],"services":[{"audience":"urn:a","purposes":["x"]}],"writes":5}"#)
        let later = RecordGrantOptions(namespaces: nil, access: nil, expires: "2027-12-01T00:00:00Z", writeBudget: nil)
        #expect(throws: SessionError.invalidCommand) { try SessionWorker.letInTerms(requestTerms: asked, services: shown, grant: later) }
        #expect(throws: SessionError.invalidCommand) { try SessionWorker.letInTerms(requestTerms: #"{"serves":["home"]}"#, services: [], grant: nil) }
        func more(_ terms: String) -> Bool { AccessRequest(id: "a", label: "a", kind: .agent, termsJSON: terms, record: Data()).asksForMore }
        #expect(more(asked))
        #expect(more(#"{"records":[{"access":"read","namespace":"notes"}],"import":true}"#))
        // Sessions sign only for services: without one, depth asks for nothing.
        #expect(!more(#"{"records":[{"access":"read","namespace":"notes"}],"depth":1}"#))
        #expect(!more(#"{"services":[{"audience":"urn:a","purposes":["x"]}],"depth":0,"writes":5}"#))
    }

    @Test func aLibraryAddressParsesOnlyAsAnIDAndAnHTTPSHome() {
        let id = String(repeating: "ab", count: 32)
        let parsed = DeviceLibraryFlow.parseAddress("  \(id.uppercased())  https://home.example/v1/libraries/slot0001\n")
        #expect(parsed?.account == id)
        #expect(parsed?.home.absoluteString == "https://home.example/v1/libraries/slot0001")
        #expect(DeviceLibraryFlow.parseAddress("\(id) http://home.example/v1/libraries/x") == nil)
        #expect(DeviceLibraryFlow.parseAddress("\(id.dropLast()) https://home.example/x") == nil)
        #expect(DeviceLibraryFlow.parseAddress(id) == nil)
        #expect(DeviceLibraryFlow.parseAddress("\(id) https://home.example/x extra") == nil)
    }

    /// Mike, 7 December 2026: an address shouldn't carry a name. It is the library's ID and its home's origin.
    @Test func aLibraryAddressIsItsIDAndItsHomesOrigin() throws {
        let id = String(repeating: "cd", count: 32)
        let place = "https://home.example/v1/libraries/\(id)"
        let parsed = DeviceLibraryFlow.parseAddress("\(id) https://home.example/")
        #expect(parsed?.home.absoluteString == place)
        let address = DeviceLibraryFlow.address(account: id, home: URL(string: place)!)
        #expect(address == "\(id) https://home.example")
        let named = URL(string: "https://home.example/v1/libraries/someones-library")!
        let kept = DeviceLibraryFlow.address(account: id, home: named)
        #expect(kept == "\(id) \(named.absoluteString)")
        #expect(DeviceLibraryFlow.parseAddress("\(id) https://home.example/?x=1") == nil)
        // One spelling, and none for an address that no home can have.
        let shouted = DeviceLibraryFlow.parseAddress("\(id) https://Home.Example:443")
        #expect(shouted?.home.absoluteString == place)
        struct Cases: Decodable {
            struct Address: Decodable { let typed: String, address: String? }
            struct Library: Decodable { let typed: String, library: String? }
            let addresses: [Address], libraries: [Library]
        }
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let cases = try JSONDecoder().decode(Cases.self, from: Data(contentsOf: root.appendingPathComponent("conformance/device/addresses.json")))
        #expect(cases.addresses.count > 80 && cases.libraries.count > 10)
        for row in cases.addresses {
            #expect(DeviceLibraryFlow.typedHome(row.typed, allowingLoopbackHTTP: true)?.absoluteString == row.address, "\(row.typed)")
        }
        for row in cases.libraries {
            let library = DeviceLibraryFlow.parseAddress(row.typed, allowingLoopbackHTTP: true)
            #expect(library.map { "\($0.account) \($0.home.absoluteString)" } == row.library, "\(row.typed)")
        }
        #expect(DeviceLibraryFlow.typedHome("http://localhost:8080", allowingLoopbackHTTP: false) == nil)
        // Where a person types a home to sign in with a passkey, the text is read the same way.
        #expect(DeviceLibraryFlow.parseHome("https://h\u{f6}me.example", account: id) == nil)
        #expect(!DeviceLibraryFlow.isLibraryAddress("\(id) https://h\u{43e}me.example"))
        // The library is there already, so its home may be at a number that no home could be added at.
        #expect(DeviceLibraryFlow.parseHome("https://10.1", account: id)?.home.absoluteString == "https://10.1/v1/libraries/\(id)")
        // A home recorded in another spelling is still the same place.
        #expect(DeviceLibraryFlow.place("https://Home.Example:443/") == "https://home.example")
        // One that no call can name stays as it is, capital letters too.
        #expect(DeviceLibraryFlow.place("https://Home.Example/a%20b/") == "https://Home.Example/a%20b")
        #expect(DeviceLibraryFlow.place("https://10.1/") == "https://10.1")
    }

    /// Passkey sign-in for a library whose only home is one the person runs: they type the home's address (or the whole
    /// library address), and the library's place there is named by the passkey's library ID.
    @Test func aTypedHomeForPasskeySignInIsAnOriginOrAWholeAddress() {
        let id = String(repeating: "ef", count: 32)
        let fromOrigin = DeviceLibraryFlow.parseHome(" https://mini.example ", account: id)
        #expect(fromOrigin?.account == id)
        #expect(fromOrigin?.home.absoluteString == "https://mini.example/v1/libraries/\(id)")
        let other = String(repeating: "12", count: 32)
        let whole = DeviceLibraryFlow.parseHome("\(other) https://mini.example", account: id)
        #expect(whole?.account == other, "a whole address names its own library; sign-in then refuses it as another library")
        #expect(DeviceLibraryFlow.parseHome("http://mini.example", account: id) == nil)
        #expect(DeviceLibraryFlow.parseHome("mini.example", account: id) == nil)
    }

    @Test func aLocateAnswerGivesOnlyThisLibrarysHTTPSHome() throws {
        let id = String(repeating: "ef", count: 32)
        let answer = try JSONSerialization.data(withJSONObject: [
            "found": true, "library": id, "homes": ["http://plain.example/v1/libraries/\(id)", "https://home.example/v1/libraries/\(id)"],
        ])
        let home = HomeProvisioning.located(answer, account: id)?.home
        #expect(home?.absoluteString == "https://home.example/v1/libraries/\(id)")
        let byPurchase = HomeProvisioning.located(answer, account: nil)?.account
        #expect(byPurchase == id)
        let other = HomeProvisioning.located(answer, account: String(repeating: "00", count: 32))
        #expect(other == nil)
        let none = try JSONSerialization.data(withJSONObject: ["found": false])
        #expect(HomeProvisioning.located(none, account: id) == nil)
    }

    /// Sepia's gate 9: a new, empty library with a home still offers "Use a Library You Already Have". The home is a member
    /// of the library, but not another device or app using it.
    @Test func aNewLibraryWithAHomeStillOffersAnotherLibrary() async throws {
        let fixture = try Fixture()
        let app = fixture.app("Owner", transport: fixture.home)
        try await fixture.createHostedLibrary(in: app)
        let flow = fixture.flow(app, named: "Owner")
        await flow.start()
        let session = try #require(flow.session)
        #expect(session.members.contains { $0.home && $0.revokedAt == nil })
        #expect(flow.canUseAnotherLibrary)
        // Screens hold `any LibraryFlow`: the answer must come from the flow, not the protocol's default.
        let screenFlow: any LibraryFlow = flow
        let offered = screenFlow.canUseAnotherLibrary
        #expect(offered)
        #expect(!screenFlow.canSignInWithPasskey)
        await session.lock()
    }

    /// Wave 4b (Dec 13): the library's key is on another device with the app (a phone), not a computer. Its row is that
    /// device, not a computer; Make This Device a Key offers no Terminal command and says why, and nothing changes.
    @Test func aKeyOnAnotherPhoneIsNeverAComputer() async throws {
        let fixture = try Fixture()
        let home = SimHome(base: "https://home.example/v1/accounts/phones")
        var ownerApp = fixture.app("Owner", transport: home)
        ownerApp.deviceLabel = "Mike’s iPhone"
        try await fixture.createHostedLibrary(in: ownerApp, withItem: true, home: home)
        let owner = fixture.flow(ownerApp, named: "Owner")
        await owner.start()
        let address = try await fixture.publishedAddress(of: owner)

        var joinerApp = fixture.app("Joiner", folder: true, items: MemoryKeychainItems(), transport: home)
        joinerApp.deviceLabel = "devdisk-iPhone-17-Pro-2"
        let joiner = fixture.flow(joinerApp, named: "Joiner")
        await joiner.start()
        await joiner.useLibrary(address: address)
        guard case .waiting(let waiting) = joiner.state else { Issue.record("expected to wait, got \(joiner.state)"); return }
        let asking = try #require(await owner.read(code: waiting.code, from: .camera))
        await owner.allow(asking)
        await joiner.checkAgain()
        defer { joiner.session?.stopSync(); owner.session?.stopSync() }

        let other = try #require(joiner.keys.first { $0.kind != .thisDevice && $0.changesKeys }, "\(joiner.keys)")
        #expect(other.kind == .otherDevice, "\(other)")
        #expect(other.name == "Mike’s iPhone", "\(other.name)")
        let setup = try #require(joiner.keySetup)
        #expect(!setup.computerCanApprove)
        #expect(setup.keys.contains { $0.kind == .device && $0.name == "Mike’s iPhone" }, "\(setup.keys)")
        await joiner.makeThisDeviceAKey()
        #expect(joiner.keyApproval == nil)
        #expect(joiner.notice?.kind == .keyFromDeviceNotYet(device: "Mike’s iPhone"), "\(String(describing: joiner.notice))")
        // The owner's own row is "This iPhone" by what it is, never by its name.
        #expect(owner.keys.contains { $0.kind == .thisDevice && $0.name == "This iPhone" }, "\(owner.keys.map(\.name))")
    }

    @Test func aNewDeviceJoinsALibraryItHasElsewhereByItsAddressAndAnApproval() async throws {
        let fixture = try Fixture()
        // A home keeps a library at a place under its origin, never at its root: an origin alone names /v1/libraries/<ID>.
        let home = SimHome(base: "https://home.example/v1/accounts/joined")
        let ownerApp = fixture.app("Owner", transport: home)
        try await fixture.createHostedLibrary(in: ownerApp, withItem: true, home: home)
        let owner = fixture.flow(ownerApp, named: "Owner")
        await owner.start()
        let ownerSession = try #require(owner.session)
        let account = try #require(ownerSession.libraryID)
        let address = try await fixture.publishedAddress(of: owner)
        let place = DeviceLibraryFlow.parseAddress(address)?.home.absoluteString
        #expect(place == home.base, "the spelling signed calls use, without the last slash")

        let joinerApp = fixture.app("Joiner", folder: true, items: MemoryKeychainItems(), transport: home)
        let joiner = fixture.flow(joinerApp, named: "Joiner")
        await joiner.start()
        #expect(joiner.state == .open(.created))
        let ownOwnLibrary = try #require(joiner.session?.libraryID)
        #expect(ownOwnLibrary != account)
        #expect(joiner.canUseAnotherLibrary)

        await joiner.useLibrary(address: address)
        guard case .waiting(let waiting) = joiner.state else {
            Issue.record("expected to wait for approval, got \(joiner.state)")
            return
        }
        #expect(joiner.notice == nil)
        #expect(DeviceLibraryFlow.requestEnvelope(waiting.code) != nil)

        await joiner.checkAgain()
        guard case .waiting = joiner.state else {
            Issue.record("not approved yet, so still waiting; got \(joiner.state)")
            return
        }

        let asking = try #require(await owner.read(code: waiting.code, from: .camera))
        #expect(asking.kind == .device)
        await owner.allow(asking)
        #expect(owner.notice == nil)

        await joiner.checkAgain()
        #expect(joiner.session?.libraryID == account)
        if case .open = joiner.state {} else { Issue.record("expected the joined library open, got \(joiner.state)") }
        // Its line names where it is kept: this home's host, never the app's default home by name (Taupe's walk, Dec 13).
        #expect(joiner.home?.name == "home.example", "\(String(describing: joiner.home?.name))")
        let elsewhere = try #require(URL(string: "http://127.0.0.1:8787/v1/libraries/\(account)"))
        #expect(joiner.homeName(elsewhere, isDefault: false, label: joiner.settings.defaultHomeLabel) == "127.0.0.1")
        #expect(joiner.homeName(elsewhere, isDefault: false, label: "Mac mini") == "Mac mini")
        // Let in to use the library, not to change its keys (Sepia, Mike's phone, 7 December): no passkey nudge, and Add
        // Passkey says who can.
        #expect(owner.canChangeKeys)
        #expect(!joiner.canChangeKeys)
        #expect(!joiner.passkeyNudgeDue)
        await joiner.addPasskey()
        #expect(joiner.notice?.kind == .ownerChangesKeys)
        await joiner.session?.lock()
        await ownerSession.lock()
    }

    /// Sepia on device B (Dec 13): Use a Library You Already Have set the book aside and never offered it back. Joined
    /// by address, the library opens beside this app's records; once let in, the journey starts at Found for them.
    @Test func joiningByAddressOffersToBringInWhatThisDeviceHad() async throws {
        let fixture = try Fixture()
        let home = SimHome(base: "https://home.example/v1/accounts/joined")
        let ownerApp = fixture.app("Owner", transport: home)
        try await fixture.createHostedLibrary(in: ownerApp, withItem: true, home: home)
        let owner = fixture.flow(ownerApp, named: "Owner")
        await owner.start()
        let ownerSession = try #require(owner.session)
        let account = try #require(ownerSession.libraryID)
        let address = try await fixture.publishedAddress(of: owner)

        let joinerApp = fixture.app("Joiner", folder: true, items: MemoryKeychainItems(), transport: home)
        let joiner = fixture.flow(joinerApp, named: "Joiner")
        await joiner.start()
        let own = try #require(joiner.session)
        let earlier = try #require(own.libraryID)
        let link = try #require(URL(string: "https://example.org/book"))
        _ = try await own.perform(try .saveLink(url: link, title: "A book on this device"), observed: own.observedRevision)

        await joiner.useLibrary(address: address)
        guard case .waiting(let waiting) = joiner.state else { Issue.record("expected to wait, got \(joiner.state)"); return }
        let asking = try #require(await owner.read(code: waiting.code, from: .camera))
        await owner.allow(asking)
        await joiner.checkAgain()
        guard case .otherLibrary = joiner.state else { Issue.record("expected Found, got \(joiner.state)"); return }
        #expect(joiner.journey?.pair == LibraryPair(source: earlier, kept: account), "\(String(describing: joiner.journey?.pair))")
        #expect(joiner.journey?.step == .found, "\(String(describing: joiner.journey?.step))")

        // A relaunch finds the same choice, not the joined library with the book out of sight.
        await joiner.session?.lock()
        let again = fixture.flow(joinerApp, named: "Joiner")
        await again.start()
        guard case .otherLibrary = again.state else { Issue.record("expected Found after a relaunch, got \(again.state)"); return }
        await again.session?.lock()
        await ownerSession.lock()
    }

    /// A failed join and a stopped one put back the library this device had: never a new, empty one in its place.
    @Test func aFailedOrStoppedJoinPutsBackTheLibraryThisDeviceHad() async throws {
        let fixture = try Fixture()
        let home = SimHome(base: "https://home.example/v1/accounts/joined")
        let ownerApp = fixture.app("Owner", transport: home)
        try await fixture.createHostedLibrary(in: ownerApp, withItem: true, home: home)
        let owner = fixture.flow(ownerApp, named: "Owner")
        await owner.start()
        let ownerSession = try #require(owner.session)
        let address = try await fixture.publishedAddress(of: owner)

        let joinerApp = fixture.app("Joiner", folder: true, items: MemoryKeychainItems(), transport: home)
        let joiner = fixture.flow(joinerApp, named: "Joiner")
        await joiner.start()
        let own = try #require(joiner.session?.libraryID)

        // A library this home doesn't hold: the join fails and says so, and the library on this device is back.
        await joiner.useLibrary(address: String(repeating: "ab", count: 32) + " https://home.example/v1/accounts/missing")
        guard case .joinFailed(_, restored: true) = joiner.notice?.kind else {
            Issue.record("expected a failed join that put the library back, got \(String(describing: joiner.notice))")
            return
        }
        #expect(joiner.session?.libraryID == own)

        await joiner.useLibrary(address: "not an address")
        #expect(joiner.notice?.kind == .notALibraryAddress)

        await joiner.useLibrary(address: address)
        guard case .waiting(let waiting) = joiner.state else {
            Issue.record("expected to wait for approval, got \(joiner.state)")
            return
        }
        #expect(waiting.putsBackLibrary)
        #expect(waiting.ends.map { $0 > Date() } == true)
        await joiner.stopWaiting()
        #expect(joiner.session?.libraryID == own)
        #expect(joiner.notice?.kind == .joinStopped(restored: true))
        await joiner.session?.lock()
        await ownerSession.lock()
    }

    @Test(arguments: [false, true]) func letsAnAgentInFromItsRequestLineWithAnEnd(renewAfterExpiry: Bool) async throws {
        let fixture = try Fixture()
        var app = fixture.app("First")
        let podcasts = "listening.podcasts"
        let books = "reading.books"
        app.namespaces += [podcasts, "library", books]
        app.libraryNamespaces = app.namespaces + ["notes"]
        app.deviceNamespaces = app.libraryNamespaces
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        let session = try #require(flow.session)
        try await session.ensureCatalog()
        let account = try #require(session.libraryID)
        // One key asks twice for the same level. Only the second line includes deletion.
        let words = LibraryFlowWords(appName: "First", collection: "articles", items: "articles", device: "iPhone")
        let requester = fixture.app("Book helper", items: MemoryKeychainItems()).keychain.keys
        let keys = try await requester.publicKeys()
        func ask(_ kinds: [String]) async throws -> DeviceAsking {
            let terms = try #require(SessionWorker.canonicalJSON([
                "records": [["namespace": books, "access": "propose", "kinds": kinds]]
            ]))
            let spec = RequestSpec(account: account, signing: keys.signing, agreement: keys.agreement, label: "Book helper",
                                   kind: .agent, termsJson: terms,
                                   created: try accountFormatDate(ms: Int64(Date().timeIntervalSince1970 * 1000) - 1000),
                                   custody: nil, operator: nil, endpoints: [])
            let signed = try AccountRequest.prepare(spec: spec)
            let sig = try await requester.sign(body: try signed.step().body)
            let bytes = try signed.finish(signature: Signature(signature: sig, authenticatorData: nil, clientData: nil)).raw
            let result = await flow.read(code: SessionWorker.base64url(bytes), from: .camera)
            return try #require(result)
        }
        let narrow = try await ask(["addBook"])
        let broader = try await ask(["addBook", "deleteBook"])
        #expect(narrow.id == broader.id)
        let firstLines = words.letIn(narrow).lines
        let nextLines = words.letIn(broader).lines
        #expect(firstLines.contains("Suggested operations for reading.books — addBook."))
        #expect(!firstLines.contains { $0.contains("deleteBook") })
        #expect(nextLines.contains("Outside the usual suggestion permissions for reading.books — deleteBook."))
        await flow.allow(narrow)
        #expect(flow.notice?.cause == .changedMeanwhile)
        #expect(flow.pendingApproval?.asking == broader)
        #expect(!flow.access.contains { $0.id == broader.id })
        await flow.refuse(broader)
        #expect(flow.pendingApproval == nil)
        #expect(!flow.access.contains { $0.id == broader.id })

        // A fresh narrower request can go from suggestions to writing exactly one operation.
        var booksOnly = try await ask(["addBook"])
        booksOnly.ends = Date().addingTimeInterval(86_400)
        await flow.allow(booksOnly)
        await session.refresh()
        let bookAgent = try #require(flow.access.first { $0.id == booksOnly.id })
        let shown = try #require(await flow.renewalReview(for: bookAgent))
        #expect(shown.operations(for: books, level: .write) == ["addBook"])
        await flow.changeAccess(bookAgent.id, reads: [], suggests: [], changes: [books], ends: bookAgent.ends, reviewed: shown)
        await session.refresh()
        let edited = try #require(flow.access.first { $0.id == bookAgent.id })
        let signed = try #require(await flow.renewalReview(for: edited))
        #expect(signed.records.first { $0.namespace == books }?.access == .write)
        #expect(signed.records.first { $0.namespace == books }?.kinds == ["addBook"])
        await flow.changeAccess(bookAgent.id, reads: [], suggests: [], changes: [podcasts], ends: bookAgent.ends, reviewed: shown)
        #expect(flow.notice?.cause == .changedMeanwhile)
        #expect(flow.access.contains(edited))
        let laterEnd = try #require(edited.ends).addingTimeInterval(86_400)
        do {
            try await session.renewAccess(memberID: edited.id, until: laterEnd, reviewed: shown, extendingActive: true)
            Issue.record("A stale agent review extended a different grant")
        } catch SessionError.staleRevision {}
        await flow.changeAccess(edited.id, reads: [], suggests: [], changes: [books], ends: laterEnd, reviewed: signed)
        await session.refresh()
        #expect(flow.access.first { $0.id == edited.id }?.ends == laterEnd)

        let agent = fixture.app("Agent", items: MemoryKeychainItems())
        let base = agent.configuration(home: nil)
        let service = ServiceTerms(audience: "https://service.test", purposes: ["photos.read"])
        let configuration = SessionConfiguration(memberLabel: "Claude Code", memberKind: .agent, namespaces: base.namespaces,
                                                 requestNamespaces: base.requestNamespaces, access: [.read, .write],
                                                 proposeNamespaces: ["notes"], services: [service], libraryNamespaces: app.libraryNamespaces,
                                                 location: base.location,
                                                 privateContainer: base.privateContainer, keys: base.keys,
                                                 ownerController: base.ownerController, createWithoutHome: true)
        let raw = try await OwnRequest.make(configuration, keys: agent.keychain.keys, account: account,
                                            nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        let line = SessionWorker.base64url(raw)
        #expect(DeviceLibraryFlow.requestEnvelope("  \(line)\n") == raw)
        #expect(DeviceLibraryFlow.requestEnvelope("not a request") == nil)
        let pasted = try #require(await flow.read(code: line, from: .relayed))
        #expect(pasted.check == (try accountRequestCheck(request: raw)) && pasted.comparesCheck)
        #expect(words.letIn(pasted).lines.contains { $0.contains("update the colophon command") })
        await flow.allow(pasted)
        #expect(flow.notice?.kind == .checkNotCompared(name: "Claude Code"))
        var asking = try #require(await flow.confirmCheck(of: pasted))
        #expect(asking.kind == .agent)
        #expect(asking.changes == ["reading.saved"])
        #expect(asking.suggests == ["notes"])
        let unlimited = words.letIn(asking).lines
        #expect(unlimited.contains("No operation limit for changes to reading.saved. This includes operations outside the usual permissions."))
        #expect(unlimited.contains("No operation limit for suggestions in notes. Each suggestion still needs approval."))
        let end = Date().addingTimeInterval(86_400)
        asking.ends = end
        asking.allowedServices = asking.services
        await flow.allow(asking)
        #expect(flow.notice == nil)
        await session.refresh()
        let entry = try #require(flow.access.first { $0.id == asking.id })
        #expect(Set(entry.reads) == ["notes", "reading.saved"])
        #expect(entry.changes == ["reading.saved"])
        #expect(entry.suggests == ["notes"])
        #expect(entry.services == [service])
        let ends = try #require(entry.ends)
        #expect(abs(ends.timeIntervalSince(end)) < 2)
        #expect(!flow.devices.contains { $0.id == asking.id })

        // An unrestricted suggestion cannot silently become unrestricted direct writing.
        let activeGrant = try #require(await flow.renewalReview(for: entry))
        #expect(entry.isAgent)
        #expect(activeGrant.operations(for: "notes", level: .write) == nil)
        await flow.changeAccess(entry.id, reads: [], suggests: [], changes: ["notes"], ends: ends, reviewed: activeGrant)
        #expect(flow.notice?.cause == .changedMeanwhile)
        #expect(flow.access.contains(entry))
        await flow.changeAccess(entry.id, reads: [], suggests: [], changes: ["notes"],
                                ends: ends.addingTimeInterval(86_400), reviewed: activeGrant)
        #expect(flow.notice?.cause == .changedMeanwhile)
        #expect(flow.access.contains(entry))

        // Reopen this library after the signed end. The other case continues to the real-time relay.
        if renewAfterExpiry {
            await session.lock()
            let tomorrow = ends.addingTimeInterval(60)
            let offset = tomorrow.timeIntervalSinceNow
            let current: @Sendable () -> Date = { Date().addingTimeInterval(offset) }
            app.now = current
            let renewal = fixture.flow(app, named: "First")
            await renewal.start()
            let expired = try #require(renewal.access.first { $0.id == asking.id })
            try #require(expired.hasEnded && expired.reads.isEmpty && expired.suggests.isEmpty && expired.changes.isEmpty)
            #expect(expired.services == [])
            let preview = try #require(await renewal.renewalReview(for: expired))
            #expect(preview.records.first { $0.namespace == "notes" }?.access == .propose)
            #expect(preview.records.first { $0.namespace == "reading.saved" }?.access == .write)
            let later = tomorrow.addingTimeInterval(30 * 86_400)
            await renewal.changeAccess(asking.id, reads: ["reading.saved"], suggests: [], changes: [], ends: later)
            #expect(renewal.access.first { $0.id == asking.id } == expired)
            // The owner changed the library rules while this sheet was open. Even bypassing
            // the screen's refresh, the signing engine must reject the earlier review.
            let owner = try #require(renewal.session)
            let hosted = RelayHome(base: "https://books.test/v1/accounts/renew", clock: {
                Int64((current().timeIntervalSince1970 * 1000).rounded())
            }, scheduling: true)
            defer { hosted.stop() }
            let address = try #require(URL(string: hosted.base + "/"))
            let destination = HomeConfiguration(endpoint: address, request: { account in
                try hosted.start(account: account)
                return try hosted.memberRequest(account: account)
            }, transport: hosted.transport())
            try await owner.appointHomes([destination])
            owner.stopSync()
            try #require(await owner.syncNow())
            let limit = try JSONSerialization.data(withJSONObject: [
                "member": asking.id, "scope": ["notes": "read", "reading.saved": "write"],
                "expires": Int(tomorrow.timeIntervalSince1970) + 45 * 86_400
            ], options: [.sortedKeys])
            try await owner.performAct("member.limit", arguments: limit, confirmFinalSync: { _ in true })
            do {
                try await owner.renewAccess(memberID: asking.id, until: later, reviewed: preview)
                Issue.record("Renewed a different scope without a fresh review")
            } catch SessionError.staleRevision {}
            #expect(await renewal.giveAccessAgain(preview, until: later) == .reviewAgain)
            let revised = try #require(await renewal.renewalReview(for: expired))
            #expect(revised.records.first { $0.namespace == "notes" }?.access == .read)
            #expect(revised.latestEnd != nil)
            #expect(renewal.access.first { $0.id == asking.id }?.hasEnded == true)
            try #require(await renewal.giveAccessAgain(revised, until: later) == .confirmed)
            let restored = try #require(renewal.access.first { $0.id == asking.id })
            #expect(!restored.hasEnded && restored.suggests.isEmpty && restored.changes == entry.changes)
            #expect(Set(restored.reads) == ["notes", "reading.saved"])
            #expect(restored.ends == later)
            #expect(await renewal.giveAccessAgain(revised, until: nil) == .reviewAgain)
            #expect(renewal.access.first { $0.id == asking.id } == restored)
            await renewal.session?.lock()
            return
        }

        // A separate player writes podcasts but can only suggest a change of player.
        let player = ColophonSession(configuration: SessionConfiguration(
            memberLabel: "Bluebird", memberKind: .app, namespaces: [podcasts], proposeNamespaces: ["library"],
            location: app.records, privateContainer: fixture.root.appendingPathComponent("Player"),
            keys: SoftwareKeys(), ownerController: NoOwnerHere(), deviceSecrets: MemoryDeviceSecrets()))
        await player.restore()
        let code = SessionWorker.base64url(try await player.exportRequest())
        let request = try #require(await flow.read(code: code, from: .camera))
        #expect(request.kind == .app)
        #expect(Set(request.reads) == [podcasts, "library"])
        #expect(request.changes == [podcasts])
        #expect(request.suggests == ["library"])
        let approvalLine = "It can suggest changes to app settings. Those changes need your approval."
        #expect(words.letIn(request).lines.contains(approvalLine))
        await flow.allow(request)
        try #require(flow.notice == nil)
        await player.refresh()

        let choice = LibraryApp(id: request.id, name: "Bluebird", publisher: "Example",
                                link: "bluebird://record/{namespace}/{kind}/{id}?anchor={anchor}")
        try await player.propose(.libraryApp(choice), observed: player.observedRevision)
        try await player.propose(.libraryDefault(for: podcasts, app: choice.id), observed: player.observedRevision)
        await session.refresh()
        let playerAccess = try #require(flow.access.first { $0.id == request.id })
        #expect(playerAccess.changes == [podcasts])
        #expect(words.accessLines(playerAccess).contains(approvalLine))
        #expect(try await session.suggestions(in: "library").count == 2)
        let decisions = await flow.suggestions().rows
        try #require(decisions.count == 1)
        let title = try #require(decisions[0].line)
        #expect(title.hasPrefix("Add an app that calls itself “Bluebird” by “Example”, and open ") && title.localizedCaseInsensitiveContains("podcasts"), "\(title)")
        #expect(decisions[0].destination == choice && decisions[0].destinationIsClaimed)
        #expect(try await session.defaultApp(for: podcasts) == nil)
        // The registration disappears while the question is visible. Never
        // substitute a new proposal for the one the person saw.
        let original = try await session.suggestions(in: "library")
        let registration = try #require(original.first { $0.kind == "app" })
        // The answer first marks this device as the owner's, and with no home that takes an entry older versions can't read.
        // The apps here never said which version they are, so they are named, and nothing changes until the person agrees.
        var left: [LibraryLeftBehind] = []
        do {
            try await session.resolve([registration], accept: false, observed: session.observedRevision)
            Issue.record("Left apps behind without a word")
        } catch SessionError.leavesBehind(let who) { left = who }
        #expect(Set(left.map(\.name)) == ["Book helper", "Claude Code", "Bluebird"])
        #expect(try await session.suggestions(in: "library").count == 2)
        try await session.resolve([registration], accept: false, observed: session.observedRevision, leaveBehind: left)
        // Preserve the original pair even when the player sends a replacement registration.
        let selection = try #require(original.first { $0.kind == "default" })
        #expect(try await session.worker.suggestionOutcome(
            namespace: "library", id: selection.id, registrationID: registration.id, accept: true) == .unknown)
        await player.refresh()
        try await player.propose(.libraryApp(choice), observed: player.observedRevision)
        await session.refresh()
        await flow.accept(decisions[0])
        #expect(flow.notice != nil)
        #expect(try await session.defaultApp(for: podcasts) == nil)
        let refreshed = await flow.suggestions().rows
        try #require(refreshed.count == 1)
        await flow.accept(refreshed[0])
        #expect(flow.notice == nil)
        #expect(try await session.defaultApp(for: podcasts) == choice)
        #expect(try await session.suggestions(in: "library").isEmpty)
        await player.refresh()
        #expect(try await player.defaultApp(for: podcasts) == choice)
        // The original details were declined. The original selection was accepted with the new details.
        #expect(try await session.worker.suggestionOutcome(
            namespace: "library", id: selection.id, registrationID: registration.id, accept: true) == .split(detailsAccepted: false))
        // A new link for an app that is already selected is a routing change.
        let replacement = LibraryApp(id: choice.id, name: choice.name, publisher: choice.publisher,
                                     link: "bluebird2://record/{namespace}/{kind}/{id}?anchor={anchor}")
        try await player.propose(.libraryApp(replacement), observed: player.observedRevision)
        await session.refresh()
        let change = try #require(await flow.suggestions().rows.first)
        #expect(change.line == "\(choice.name) by \(choice.publisher) changed how it opens items")
        #expect(change.line?.contains(replacement.link) == false)
        #expect(change.destination == replacement && change.destinationIsClaimed)
        await flow.decline(change)
        #expect(flow.notice == nil)
        #expect(try await session.defaultApp(for: podcasts) == choice)
        // Details that aren't the suggester's own, or whose link can't be followed: neither can be accepted, however the
        // answer is given and whatever the caller's copy of the row says. Each can be declined.
        await player.refresh()
        let another = LibraryApp(id: "another", name: "Another", publisher: "Example", link: choice.link)
        let script = LibraryApp(id: choice.id, name: choice.name, publisher: choice.publisher, link: "javascript://{id}")
        for details in [another, script] { try await player.propose(.libraryApp(details), observed: player.observedRevision) }
        await session.refresh()
        let unshown = await flow.suggestions().rows
        try #require(unshown.count == 2)
        func written() throws -> Int { try app.records.resolve().listing().filter { $0.path.hasPrefix("ops/") }.count }
        let held = try written()
        for row in unshown {
            #expect(!row.canAccept && row.destination == nil && row.line == "The suggested app is unavailable.", "\(row)")
            await flow.accept(row)
            #expect(flow.notice != nil)
            #expect(await flow.answer([row], accept: true) == [row.id: .notAnswered(nil)])
            var dressed = row
            dressed.destination = choice
            #expect(dressed.canAccept)
            await flow.accept(dressed)
            #expect(flow.notice != nil)
            #expect(await flow.answer([dressed], accept: true) == [row.id: .notAnswered(nil)])
        }
        // A record of a kind Settings doesn't know, which nobody suggested.
        let later = LibrarySuggestion(id: "made up", namespace: "library", from: "Bluebird", kind: "connection", line: "A title")
        await flow.accept(later)
        #expect(await flow.answer([later], accept: true) == [later.id: .notAnswered(nil)])
        #expect(try written() == held, "nothing was written")
        #expect(try await session.libraryApp(id: "another") == nil)
        #expect(try await session.suggestions(in: "library").count == 2)
        for row in unshown {
            await flow.decline(row)
            #expect(flow.notice == nil)
        }
        #expect(try await session.suggestions(in: "library").isEmpty)
        #expect(try await session.defaultApp(for: podcasts) == choice)
        await player.lock()
        // The owner should be able to tell a new book from an edit with the same title.
        let helper = ColophonSession(configuration: SessionConfiguration(
            memberLabel: "Reading helper", memberKind: .agent, namespaces: [], proposeNamespaces: [books],
            location: app.records, privateContainer: fixture.root.appendingPathComponent("Helper"),
            keys: SoftwareKeys(), ownerController: NoOwnerHere(), deviceSecrets: MemoryDeviceSecrets()))
        await helper.restore()
        let helperCode = SessionWorker.base64url(try await helper.exportRequest())
        let helperRequest = try #require(await flow.read(code: helperCode, from: .camera))
        #expect(helperRequest.suggests == [books])
        #expect(helperRequest.changes.isEmpty)
        await flow.allow(helperRequest)
        try #require(flow.notice == nil)
        func write(_ kind: String, _ fields: [String: String]) async throws {
            try await session.perform(DomainCommand(namespace: books, kind: kind, payload: fields), observed: session.observedRevision)
        }
        try await write("addBook", ["id":"b", "title":"Old title", "creator":"A. Reader"])
        try await write("addNote", ["id":"n", "book":"b", "text":"First note"])
        try await write("addNote", ["id":"s", "book":"b", "text":"Ten minutes", "example.duration":"600"])
        await helper.refresh()
        func suggest(_ kind: String, _ fields: [String: String]) async throws {
            try await helper.propose(DomainCommand(namespace: books, kind: kind, payload: fields), observed: helper.observedRevision)
        }
        let beforeOffer = session.suggestionUpdates
        let beforeBooks = session.namespaceRevisions[books]
        try await suggest("addBook", ["id":"new", "title":"Dune", "creator":"Frank Herbert"])
        try await suggest("editBook", ["id":"b", "title":"Dune", "isbn":"Remove"])
        let clearISBN: [String: DomainJSON] = ["id": .string("b"), "title": .string("Dune"), "isbn": .null]
        try await helper.propose(DomainCommand(namespace: books, kind: "editBook", payload: clearISBN),
                                 observed: helper.observedRevision)
        try await suggest("editNote", ["id":"n", "text":"A better line\nISBN — Remove"])
        try await suggest("editNote", ["id":"s", "text":"A broken summary"])
        try await suggest("setPlan", ["id":"b", "status":"finished"])
        await session.refresh()
        #expect(session.namespaceRevisions[books] == beforeBooks)
        #expect(session.suggestionUpdates != beforeOffer)
        let pendingReview = await flow.suggestions()
        try #require(pendingReview.complete)
        let rows = pendingReview.rows
        let addition = try #require(rows.first { $0.kind == "addBook" })
        let edits = rows.filter { $0.kind == "editBook" && $0.canAccept }
        try #require(edits.count == 2)
        let edit = try #require(edits.first)
        let isbnLines = edits.compactMap { $0.line?.split(separator: "\n").last.map(String.init) }
        #expect(Set(isbnLines) == ["ISBN — Remove", "ISBN — \"Remove\""])
        #expect(addition.canAccept && addition.line?.contains("Add book") == true)
        #expect(addition.line?.contains("Frank Herbert") == true)
        #expect(edit.canAccept && edit.line?.contains("Old title") == true)
        #expect(edit.line?.contains("Dune") == true && addition.line != edit.line)
        #expect(rows.first { $0.kind == "setPlan" }?.line?.contains("Finished") == true)
        let changes = rows.filter { $0.kind == "editNote" }
        try #require(changes.count == 2)
        let protected = try #require(changes.first { !$0.canAccept })
        let plain = try #require(changes.first { $0.canAccept })
        #expect(plain.line?.contains("First note") == true && plain.line?.contains("A better line") == true)
        #expect(plain.line?.contains("A better line\\nISBN — Remove") == true)
        let beforeDecline = session.suggestionUpdates
        await flow.decline(protected)
        #expect(flow.notice == nil)
        #expect(session.suggestionUpdates != beforeDecline)
        let afterDecline = await flow.suggestions()
        try #require(afterDecline.complete)
        #expect(afterDecline.rows.allSatisfy { $0.id != protected.id })
        try await write("editNote", ["id":"n", "text":"Changed during review"])
        await flow.accept(plain)
        let refreshedNotes = await flow.suggestions().rows.filter { $0.kind == "editNote" }
        let updated = try #require(refreshedNotes.first)
        #expect(updated.id == plain.id && updated.line?.contains("Changed during review") == true)
        await flow.accept(updated)
        #expect(flow.notice == nil)
        let afterEditNote = await flow.suggestions()
        try #require(afterEditNote.complete)
        #expect(afterEditNote.rows.allSatisfy { $0.kind != "editNote" })
        await flow.accept(addition)
        #expect(flow.notice == nil)
        let afterAddBook = await flow.suggestions()
        try #require(afterAddBook.complete)
        #expect(afterAddBook.rows.allSatisfy { $0.kind != "addBook" })

        // A book and its note in one suggestion: the app that shows both answers it, not one line in Settings.
        let both: [String: DomainJSON] = ["children": .array([
            .object(["kind": .string("addBook"), "payload": .object(["id": .string("two"), "title": .string("Emma"), "creator": .string("Jane Austen")])]),
            .object(["kind": .string("addNote"), "payload": .object(["id": .string("why"), "book": .string("two"), "text": .string("For June")])]),
        ])]
        await helper.refresh()
        try await helper.propose(DomainCommand(namespace: books, kind: "colophon.suggest", payload: both), observed: helper.observedRevision)
        await session.refresh()
        let offered = try #require(try await session.suggestions(in: books).first { $0.kind == "colophon.suggest" })
        #expect(await flow.suggestions().rows.first { $0.id == offered.id }?.canAccept == false)
        let effect = try JSONDecoder().decode([[String: DomainJSON]].self, from: try await session.review(offered))
        #expect(effect.map { $0["kind"] } == [.string("addBook"), .string("addNote")] && effect.allSatisfy { $0["refused"] == nil })
        // An older version wouldn't show what the first such yes in a section writes. Whoever suggested one has a newer one.
        var older: [LibraryLeftBehind] = []
        do {
            try await session.resolve([offered], accept: true, observed: session.observedRevision)
            Issue.record("Accepted what an app here may not show, without a word")
        } catch SessionError.leavesBehind(let who) { older = who }
        #expect(older.map(\.name) == ["Book helper"] && older.allSatisfy { $0.stillFollows })
        try await session.resolve([offered], accept: true, observed: session.observedRevision, leaveBehind: older)
        let brought = try await session.query(namespace: books, name: "book", arguments: JSONEncoder().encode(["id":"two"]))
        #expect(throws: Never.self) { try JSONDecoder().decode(DomainQueryResult<[String: DomainJSON]>.self, from: brought).get() }

        // One change a chat app asked for says who asked, and is still shown and answered here as that change.
        let one: [String: DomainJSON] = [
            "from": .object(["pairing": .string(String(repeating: "ab", count: 16)), "name": .string("Chat")]),
            "children": .array([.object(["kind": .string("addNote"),
                "payload": .object(["id": .string("asked"), "book": .string("two"), "text": .string("Ask June")])])]),
        ]
        await helper.refresh()
        try await helper.propose(DomainCommand(namespace: books, kind: "colophon.suggest", payload: one), observed: helper.observedRevision)
        await session.refresh()
        let asked = try #require(await flow.suggestions().rows.first { $0.from.contains("calls itself “Chat”") })
        #expect(asked.kind == "addNote" && asked.canAccept && asked.line?.contains("Ask June") == true)
        await flow.accept(asked)
        #expect(flow.notice == nil)
        #expect(await flow.suggestions().rows.allSatisfy { $0.id != asked.id })
        await helper.refresh()
        for id in ["one", "other"] { try await suggest("addNote", ["id": id, "book": "b", "text": "Note \(id)"]) }
        await session.refresh()
        await helper.lock()

        // Another writer declines a pending edit before this device's choice reaches the home.
        // Keep the two histories separate until the flow's own post-decision exchange.
        let relay = RelayHome(base: "https://books.test/v1/accounts/choices")
        defer { relay.stop() }
        let endpoint = try #require(URL(string: relay.base + "/"))
        let home = HomeConfiguration(endpoint: endpoint, request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())
        session.stopSync()
        try await session.appointHomes([home])
        session.stopSync()
        try #require(await session.syncNow())
        guard case .memory(let medium) = app.records else { Issue.record("expected shared records"); return }
        let other = Device(medium: MemoryMedium(files: medium.snapshot()),
                           homes: [HomeConfiguration(endpoint: endpoint, transport: relay.transport())],
                           createWithoutHome: false, namespaces: [books])
        await other.session.restore()
        other.session.stopSync()
        try await approveByCode(joining: other.session, approving: session)
        try #require(await session.syncNow())
        _ = await other.session.syncNow()
        await other.session.refresh()
        try #require(await other.session.syncNow())
        try #require(other.session.phase == .ready)
        let pending = try #require(try await other.session.suggestions(in: books).first { $0.id == edit.id })
        try await other.session.resolve([pending], accept: false, observed: other.session.observedRevision)
        try #require(await other.session.syncNow())
        // Advance the local record clock so the other writer's earlier decision wins unambiguously.
        try await write("addBook", ["id":"extra", "title":"Another title", "creator":"B. Reader"])
        let staleEdit = try #require(await flow.suggestions().rows.first { $0.id == edit.id })
        await flow.accept(staleEdit)
        #expect(flow.notice?.kind == .suggestionChanged(accepted: false))
        #expect(try await session.suggestions(in: books).allSatisfy { $0.id != edit.id })
        let detail = try await session.query(namespace: books, name: "book", arguments: JSONEncoder().encode(["id":"b"]))
        let value = try JSONDecoder().decode(DomainQueryResult<[String: DomainJSON]>.self, from: detail).get()
        guard case .object(let book) = value["book"] else { Issue.record("missing book"); return }
        #expect(book["title"] == .string("Old title"))
        // Several answers at once say for each row what became of it.
        let notes = await flow.suggestions().rows.filter { $0.kind == "addNote" }
        try #require(notes.count == 2)
        let taken = try #require(try await other.session.suggestions(in: books).first { $0.id == notes[0].id })
        try await other.session.resolve([taken], accept: false, observed: other.session.observedRevision)
        try #require(await other.session.syncNow())
        let answers = await flow.answer(notes + [staleEdit], accept: true)
        #expect(answers == [notes[0].id: .differs(accepted: false), notes[1].id: .settled, staleEdit.id: .notAnswered(nil)])
        #expect(flow.notice == nil)
        await other.session.lock()

        let remaining = try #require(await flow.suggestions().rows.first { $0.kind == "editBook" })
        await flow.decline(remaining)
        #expect(flow.notice == nil)
        #expect(try await session.suggestions(in: books).allSatisfy { $0.id != remaining.id })

        // A locally signed decision with the home offline is different from a competing decision.
        let plan = try #require(await flow.suggestions().rows.first { $0.kind == "setPlan" })
        relay.stop()
        await flow.decline(plan)
        #expect(flow.notice?.kind == .suggestionUnconfirmed)
        #expect(try await session.suggestions(in: books).allSatisfy { $0.id != plan.id })
        #expect(session.suggestionsMayBeOutOfDate)
        let offlineList = await flow.suggestions()
        #expect(offlineList.complete)
        #expect(offlineList.rows.allSatisfy { $0.id != plan.id })

        await session.lock()
        let lockedList = await flow.suggestions()
        #expect(!lockedList.complete)
        #expect(lockedList.rows.isEmpty)
    }

    /// Taupe 1.3 (73) showed Couldn't Open Your Library for good once iCloud offloaded a file of its library. A launch
    /// waits for the files, says how many are left, and opens the same library by itself. With nothing arriving it
    /// stops and says why. It never makes a new library or offers to set records aside because files are missing.
    @Test func aLaunchWaitsForFilesICloudHolds() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        var settings = LibraryFlowSettings(appName: "First", defaultHomeBase: fixture.homeBase,
                                           defaultHomeLabel: "Home", relyingParty: "example.org")
        let first = DeviceLibraryFlow(app: app, settings: settings)
        await first.start()
        let session = try #require(first.session)
        let id = try #require(session.libraryID)
        _ = try await session.perform(try .saveLink(url: #require(URL(string: "https://example.org")), title: "Kept"),
                                      observed: session.observedRevision)
        await session.lock()

        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        let files = try app.records.resolve().listing().map { folder.appendingPathComponent($0.path) }
        try #require(files.count > 1)
        let away = files.map { file in
            (file, file.deletingLastPathComponent().appendingPathComponent("." + file.lastPathComponent + ".icloud"))
        }
        for (file, placeholder) in away { try FileManager.default.moveItem(at: file, to: placeholder) }

        settings.downloadPatience = .milliseconds(500)
        let stalled = DeviceLibraryFlow(app: app, settings: settings)
        stalled.recordsArrived = { Issue.record("Nothing arrived") }
        await stalled.start()
        #expect(stalled.state == .cannotOpen(.other))
        #expect(stalled.notice?.cause == .iCloudStopped)
        #expect(stalled.downloading == nil)
        #expect(stalled.session == nil)
        // Coming back to the app asks iCloud again, without Try Again.
        await app.scheduler.setMode(.backgroundIdle)
        await app.scheduler.setMode(.foreground)
        for _ in 0..<100 where stalled.downloading == nil { try await Task.sleep(for: .milliseconds(20)) }
        #expect(stalled.downloading == away.count)
        for _ in 0..<200 where stalled.downloading != nil || stalled.isWorking { try await Task.sleep(for: .milliseconds(20)) }
        #expect(stalled.notice?.cause == .iCloudStopped)
        #expect(stalled.session == nil)

        settings.downloadPatience = .seconds(60)
        // A widget or Siri is told at once that the library isn't open, and nothing in the folder changes.
        func contents() throws -> [String: Data] {
            var found: [String: Data] = [:]
            for path in try FileManager.default.subpathsOfDirectory(atPath: folder.path) where !path.contains("colophon.nosync") {
                found[path] = FileManager.default.contents(atPath: folder.appendingPathComponent(path).path) ?? Data()
            }
            return found
        }
        let before = try contents()
        let library = Library(app: app, settings: settings)
        let flow = library.flow
        var arrivals = 0
        flow.recordsArrived = { arrivals += 1 }
        await #expect(throws: LibraryUnavailable.self) { try await library.ready(.background) }
        #expect(flow.session == nil)
        #expect(try contents() == before)
        let opening = Task { _ = try? await library.ready(.screen) }
        func waits(for count: Int) async throws {
            for _ in 0..<200 where flow.downloading != count { try await Task.sleep(for: .milliseconds(50)) }
            #expect(flow.downloading == count)
            #expect(flow.state == .starting)
        }
        try await waits(for: away.count)
        try FileManager.default.moveItem(at: away[0].1, to: away[0].0)
        try await waits(for: away.count - 1)
        for (file, placeholder) in away.dropFirst() { try FileManager.default.moveItem(at: placeholder, to: file) }
        await opening.value
        #expect(flow.downloading == nil)
        #expect(flow.state == .open(.returning))
        let opened = try #require(flow.session)
        #expect(opened.libraryID == id)
        #expect(try await opened.view(namespace: "reading.saved").range(of: Data("Kept".utf8)) != nil)
        await opened.lock()
        #expect(arrivals == 1 && flow.opensStartingRecords)

        let whole = DeviceLibraryFlow(app: app, settings: settings)
        whole.recordsArrived = { Issue.record("No file was missing") }
        await whole.start()
        #expect(whole.state == .open(.returning))
        await whole.session?.lock()
    }

    /// A library whose records are in a pack: the launch waits for a pack iCloud holds, and one that is damaged keeps the
    /// library from opening as if its records were gone. It opens again once the pack is whole. Leaving keeps all of it aside.
    @Test func aLaunchNeverOpensALibraryWithoutAPackOfIt() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        var settings = LibraryFlowSettings(appName: "First", defaultHomeBase: fixture.homeBase,
                                           defaultHomeLabel: "Home", relyingParty: "example.org")
        settings.downloadPatience = .seconds(60)
        let first = DeviceLibraryFlow(app: app, settings: settings)
        await first.start()
        let session = try #require(first.session)
        let id = try #require(session.libraryID)
        _ = try await session.perform(try .saveLink(url: #require(URL(string: "https://example.org")), title: "Kept"),
                                      observed: session.observedRevision)
        await session.lock()
        guard case .folder(let folder) = app.records else { Issue.record("Expected a folder"); return }
        #expect(try FolderMedium(folder: folder).pack(minimumLoose: 1) > 0)
        let packs = folder.appendingPathComponent("packs")
        let name = try #require(FileManager.default.contentsOfDirectory(atPath: packs.path).first)
        let pack = packs.appendingPathComponent(name), held = packs.appendingPathComponent("." + name + ".icloud")
        let whole = try Data(contentsOf: pack)
        func opens(_ flow: DeviceLibraryFlow) async throws {
            #expect(flow.state == .open(.returning))
            let opened = try #require(flow.session)
            #expect(opened.libraryID == id)
            #expect(try await opened.view(namespace: "reading.saved").range(of: Data("Kept".utf8)) != nil)
            await opened.lock()
        }

        try FileManager.default.moveItem(at: pack, to: held)
        let waiting = DeviceLibraryFlow(app: app, settings: settings)
        let opening = Task { await waiting.start() }
        for _ in 0..<200 where waiting.downloading == nil { try await Task.sleep(for: .milliseconds(50)) }
        #expect(waiting.downloading == 1 && waiting.state == .starting)
        try FileManager.default.moveItem(at: held, to: pack)
        await opening.value
        try await opens(waiting)

        try whole.dropLast().write(to: pack)
        let damaged = DeviceLibraryFlow(app: app, settings: settings)
        await damaged.start()
        #expect(damaged.state == .cannotOpen(.other) && damaged.session == nil)
        try whole.write(to: pack)
        await app.scheduler.setMode(.backgroundIdle)
        await app.scheduler.setMode(.foreground)
        for _ in 0..<200 where damaged.session == nil { try await Task.sleep(for: .milliseconds(50)) }
        for _ in 0..<200 where damaged.isWorking { try await Task.sleep(for: .milliseconds(20)) }
        try await opens(damaged)

        try whole.dropLast().write(to: pack)
        let left = DeviceLibraryFlow(app: app, settings: settings)
        await left.start()
        #expect(left.state == .cannotOpen(.other))
        await left.leave()
        #expect(left.state == .open(.created))
        #expect(left.session?.libraryID != id)
        let aside = try FileManager.default.contentsOfDirectory(at: folder.deletingLastPathComponent(), includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.contains(" set aside ") }
        #expect(try aside.map { try Data(contentsOf: $0.appendingPathComponent("packs/" + name)) } == [whole.dropLast()])
        await left.session?.lock()
    }

    /// iOS suspends the app when the person leaves it: that time is not iCloud's.
    @Test func timeAwayFromTheAppIsNotCountedAgainstICloud() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let held = root.appendingPathComponent(".head.json.icloud")
        try Data().write(to: held)
        let rechecks = OSAllocatedUnfairLock(initialState: 0)
        try await RecordsDownload.wait(for: .folder(root), patience: .milliseconds(100), recheck: .milliseconds(50), sleep: { _ in
            let count = rechecks.withLock { $0 += 1; return $0 }
            if count == 1 { try await Task.sleep(for: .milliseconds(400)) } else { try FileManager.default.removeItem(at: held) }
        }, left: { #expect($0 == 1) })
        #expect(rechecks.withLock { $0 } == 2)

        try Data().write(to: held)
        await #expect(throws: StorageError.downloading(1)) {
            try await RecordsDownload.wait(for: .folder(root), patience: .milliseconds(100), recheck: .milliseconds(50),
                                           sleep: { _ in }, left: { _ in })
        }
    }

    @Test func nudgesPersistAndLeavingKeepsLocalRecordsAndTheLastOwner() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First", folder: true)
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1000))
        let settings = LibraryFlowSettings(appName: "First", defaultHomeBase: fixture.homeBase,
                                           defaultHomeLabel: "Home", relyingParty: "example.org",
                                           now: { clock.date })
        let first = DeviceLibraryFlow(app: app, settings: settings)
        await first.start()
        let session = try #require(first.session)
        let owner = try #require(first.keys.first)
        #expect(owner.isLastOwner)
        await first.removeKey(owner.id)
        #expect(first.notice?.kind == .couldNotFinish)
        #expect(first.keys == [owner])
        #expect(!first.passkeyNudgeDue)

        let link = try #require(URL(string: "https://example.org"))
        _ = try await session.perform(try .saveLink(url: link, title: "Local record"), observed: session.observedRevision)
        #expect(first.unsentItemsIfLeft == 1)
        clock.advance(7 * 86_400_000)
        #expect(first.passkeyNudgeDue)
        await first.passkeyNudgeShown()
        await session.lock()

        let reopened = DeviceLibraryFlow(app: app, settings: settings)
        await reopened.start()
        // The nudge's record may be read behind the open library (the load is deferred).
        await reopened.nudgeSettled()
        #expect(!reopened.passkeyNudgeDue)
        for _ in 0..<2 {
            clock.advance(32 * 86_400_000)
            #expect(reopened.passkeyNudgeDue)
            await reopened.passkeyNudgeShown()
        }
        clock.advance(32 * 86_400_000)
        #expect(!reopened.passkeyNudgeDue)
        let left = try #require(reopened.session?.libraryID)
        await reopened.leave()
        // Leaving sets the library aside and opens a new one on this device, so the app is never without one.
        #expect(reopened.state == .open(.created))
        let fresh = try #require(reopened.session?.libraryID)
        #expect(fresh != left)
        #expect(try app.keychain.account()?.account == fresh)
        #expect(try app.keychain.hasOwnerKey())
        #expect(try fixture.archive(for: "First").listing().contains { $0.path.hasPrefix("ops/") })
    }

    private actor FlowPasskey: WebAuthnCeremonies {
        let passkey: TestPasskey
        let replacement: TestPasskey?
        let admission: FlowHome?
        let cancelNewAssertion: Bool
        /// iOS returns no user handle when the request names its credentials.
        let omitsHandleWhenListed: Bool
        /// A passkey that also signs changes (a co-signer) is asked without a PRF salt; otherwise every assertion of a
        /// passkey registered here must ask for its slot's secret.
        let signsWithoutPRF: Bool
        /// The system's answer to a registration that fails (a simulator without the app's domain), if it does.
        let registrationFailure: NSError?
        /// What a quiet request fails with when no passkey answers it (a simulator gives `presenceFailed`).
        let quietFailure: KeyProviderError
        private(set) var handle: Data?
        private(set) var quietRequests: [Bool] = []
        private(set) var allowedRequests: [[Data]] = []
        private(set) var registrationCount = 0
        private(set) var registrationName: String?
        private(set) var newAssertionCount = 0
        nonisolated var supportsSecurityKeys: Bool { false }

        init(passkey: TestPasskey, handle: Data?, admission: FlowHome? = nil,
             replacement: TestPasskey? = nil, cancelNewAssertion: Bool = false, omitsHandleWhenListed: Bool = false,
             quietFailure: KeyProviderError = .credentialMissing, signsWithoutPRF: Bool = false,
             registrationFailure: NSError? = nil) {
            self.signsWithoutPRF = signsWithoutPRF
            self.registrationFailure = registrationFailure
            self.omitsHandleWhenListed = omitsHandleWhenListed
            self.quietFailure = quietFailure
            self.passkey = passkey
            self.handle = handle
            self.admission = admission
            self.replacement = replacement
            self.cancelNewAssertion = cancelNewAssertion
        }
        func arrive(_ handle: Data?) { self.handle = handle }
        nonisolated func supportsPRF(kind: CredentialKind) -> Bool { true }
        func register(kind: CredentialKind, rpID: String, userID: Data, userName: String, challenge: Data) async throws -> Registration {
            registrationCount += 1
            if let registrationFailure { throw registrationFailure }
            let key = replacement ?? passkey
            try #require(kind == .passkey && rpID == key.rp && challenge.count == 32)
            if let admission { try #require(await admission.isReady) }
            handle = userID
            registrationName = userName
            return Self.registration(for: key)
        }

        static func registration(for key: TestPasskey) -> Registration {
            let point = key.key.publicKey.x963Representation
            var auth = Data(SHA256.hash(data: Data(key.rp.utf8)))
            auth += Data([0x45]) + Data(repeating: 0, count: 20)
            auth += Data([0, UInt8(key.credential.count)]) + key.credential
            auth += Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]) + point[1..<33]
            auth += Data([0x22, 0x58, 32]) + point[33..<65]
            var attestation = Data([0xa3, 0x68])
            attestation += Data("authData".utf8)
            attestation += Data([0x58, UInt8(auth.count)])
            attestation += auth
            attestation += Data([0x63])
            attestation += Data("fmt".utf8)
            attestation += Data([0x64])
            attestation += Data("none".utf8)
            attestation += Data([0x67])
            attestation += Data("attStmt".utf8)
            attestation += Data([0xa0])
            return Registration(credentialID: key.credential, attestationObject: attestation)
        }
        func assertDiscoverable(rpID: String, challenge: Data, requireVerification: Bool,
                                preferImmediatelyAvailableCredentials: Bool, allowedCredentials: [Data]) async throws -> AssertionResult {
            allowedRequests.append(allowedCredentials)
            let result = try await assertDiscoverable(rpID: rpID, challenge: challenge, requireVerification: requireVerification,
                                                      preferImmediatelyAvailableCredentials: preferImmediatelyAvailableCredentials)
            guard omitsHandleWhenListed, !allowedCredentials.isEmpty else { return result }
            return AssertionResult(credentialID: result.credentialID, signature: result.signature,
                                   authenticatorData: result.authenticatorData, clientData: result.clientData,
                                   prfOutput: result.prfOutput, userHandle: Data())
        }
        func assertDiscoverable(rpID: String, challenge: Data, requireVerification: Bool,
                                preferImmediatelyAvailableCredentials: Bool) async throws -> AssertionResult {
            quietRequests.append(preferImmediatelyAvailableCredentials)
            guard handle != nil else {
                throw preferImmediatelyAvailableCredentials ? quietFailure : KeyProviderError.cancelled
            }
            return try await assert(kind: .passkey, rpID: rpID, credential: passkey.credential,
                                    challenge: challenge, prfSalt: nil, requireVerification: requireVerification)
        }
        func assert(kind: CredentialKind, rpID: String, credential: Data, challenge: Data, prfSalt: Data?,
                    requireVerification: Bool) async throws -> AssertionResult {
            let new = replacement ?? passkey
            let selected = credential == new.credential ? new : passkey
            guard rpID == selected.rp, credential == selected.credential, requireVerification else {
                throw KeyProviderError.credentialMissing
            }
            if registrationCount > 0, selected === new {
                newAssertionCount += 1
                if !signsWithoutPRF || prfSalt != nil { try #require(prfSalt?.count == 32) }
                if cancelNewAssertion { throw KeyProviderError.cancelled }
            }
            let text = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            let assertion = try selected.assert(from: "https://\(rpID)", challenge: text, prfSalt: prfSalt)
            return AssertionResult(credentialID: credential, signature: assertion.signature,
                                   authenticatorData: assertion.authenticatorData,
                                   clientData: assertion.clientData, prfOutput: assertion.prf, userHandle: handle)
        }
    }

    /// While two libraries share the device (the earlier one in the app's own records, the kept one under Libraries/),
    /// using another library by its address against a home that doesn't answer puts the earlier library back where the
    /// journey reads it, and the journey carries on.
    @Test func aFailedAddressJoinDuringTheJourneyPutsTheEarlierLibraryBackWhereTheJourneyReadsIt() async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
        let earlierHome = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
            try await home.request(account: id, address: earlierPlace)
        }, transport: home)
        let made = try await ColophonDevice.create(phone, home: earlierHome, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        let first = try #require(URL(string: "https://example.org/first"))
        _ = try await made.perform(.saveLink(url: first, title: "Saved before"), observed: made.observedRevision)
        try #require(await made.syncNow())
        await made.lock()

        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook"
        mac.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, label: "Home", request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)

        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        // Its other apps open the kept library through the flow, which asks for this device's decisions too.
        joining.namespaces.append(ColophonSession.deviceNamespace)
        joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        let pair = LibraryPair(source: earlier, kept: keptID)
        let flow = fixture.flow(phone, named: "Reader")
        await flow.start()
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }
        await flow.continueWithoutCombining()
        #expect(flow.session?.libraryID == earlier)

        // An address on a home that doesn't answer: the join fails and the earlier library comes back.
        let missing = fixture.homeBase.appendingPathComponent("missing")
        await flow.useLibrary(address: String(repeating: "ab", count: 32) + " " + missing.absoluteString)
        guard case .joinFailed(_, restored: true) = flow.notice?.kind else {
            Issue.record("Expected a failed join that put the library back, got \(String(describing: flow.notice))")
            return
        }
        #expect(flow.session?.libraryID == earlier)
        // Where the bring-in reads the earlier library: the app's own records folder, unchanged.
        #expect(try await LibraryRecords.inspect(phone.records, now: phone.now()).account == pair.source)
        await flow.refreshJourney()
        #expect(flow.journey?.pair == pair)
        await flow.session?.lock()
    }

    enum BadCopy: String, CaseIterable, Sendable { case gone, empty, damaged, damagedItems, newerFormat, noKey, unreadable, diskFull, inICloud }

    /// A device with two libraries whose person chose Not Now, and then one library's copy here never reads again. The
    /// launch never asks again and never chooses; when trying again can't help there is another way on, and it records nothing.
    // One case at a time: together they are a heavier load than the time limits in this suite are set for.
    @Test(.serialized, arguments: [LibrarySide.earlier, .kept], BadCopy.allCases)
    func aCopyThatNeverReadsHasAWayOn(side: LibrarySide, copy: BadCopy) async throws {
        if side == .kept, copy == .inICloud { return } // this device's own copy of the kept library is never in iCloud
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        func place(_ name: String) -> (URL, HomeConfiguration) {
            let address = fixture.homeBase.appendingPathComponent(name)
            return (address, HomeConfiguration(endpoint: address, label: "Home", request: { id in
                try await home.request(account: id, address: address)
            }, transport: home))
        }
        let made = try await ColophonDevice.create(phone, home: place("earlier").1, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        _ = try await made.perform(.saveLink(id: "first-link", url: #require(URL(string: "https://example.org/first")), title: "Saved before"),
                                   observed: made.observedRevision)
        try #require(await made.syncNow())
        await made.lock()
        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.now = { clock.date }
        let (keptPlace, keptHome) = place("kept")
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)
        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        joining.namespaces.append(ColophonSession.deviceNamespace)
        joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        func launch(patience: Duration = .seconds(60)) async -> DeviceLibraryFlow {
            var settings = LibraryFlowSettings(appName: "Reader", defaultHomeBase: fixture.homeBase, defaultHomeLabel: "Home",
                                               relyingParty: "example.org", now: phone.now)
            settings.downloadPatience = patience
            let flow = DeviceLibraryFlow(app: phone, settings: settings)
            await flow.start()
            await flow.journeyRefreshFinished()
            return flow
        }
        var flow = await launch()
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }
        await flow.continueWithoutCombining()
        #expect(flow.session?.libraryID == earlier)
        await flow.session?.lock()

        // The chosen side's copy goes bad.
        let files = FileManager.default
        guard case .folder(let records) = phone.records else { Issue.record("Expected a folder"); return }
        let folder = side == .earlier ? records : joining.privateContainer
        let bad = side == .earlier ? earlier : keptID
        // Work a locked session had started may still write a file or two.
        func remove() async throws {
            for _ in 0..<50 where files.fileExists(atPath: folder.path) {
                do { try files.removeItem(at: folder) } catch { try await Task.sleep(for: .milliseconds(20)) }
            }
            try #require(!files.fileExists(atPath: folder.path))
        }
        func each(_ body: (URL) throws -> Void) throws {
            for path in try files.subpathsOfDirectory(atPath: folder.path) {
                let file = folder.appendingPathComponent(path)
                if path.contains("colophon.nosync") || path.contains(".stage-") || path.contains("Libraries/") { continue }
                if try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true { try body(file) }
            }
        }
        defer { DeviceLibraryFlow.copyFailuresForTests[bad] = nil }
        switch copy {
        case .gone: try await remove()
        case .empty:
            try await remove()
            try files.createDirectory(at: folder, withIntermediateDirectories: true)
        case .damaged:
            // Every record, and what this device saved from reading them before.
            try each { try Data("damaged".utf8).write(to: $0) }
            try? files.removeItem(at: phone.privateContainer.appendingPathComponent("Sources"))
            try? files.removeItem(at: joining.privateContainer.deletingLastPathComponent().appendingPathComponent(keptID + ".decisions"))
        case .damagedItems: // the history reads; nothing kept in it does, this device's decision included
            try each { if $0.path.contains("/ops/") { try Data("damaged".utf8).write(to: $0) } else if $0.path.contains("/Checkpoints/") { try files.removeItem(at: $0) } }
            try? files.removeItem(at: phone.privateContainer.appendingPathComponent("Sources"))
            try? files.removeItem(at: joining.privateContainer.deletingLastPathComponent().appendingPathComponent(keptID + ".decisions"))
        case .newerFormat: DeviceLibraryFlow.copyFailuresForTests[bad] = ColophonError.newerFormat(code: "newerFormat", detail: "")
        case .noKey: DeviceLibraryFlow.copyFailuresForTests[bad] = SessionKeyFailure(detail: "no key")
        case .unreadable: DeviceLibraryFlow.copyFailuresForTests[bad] = StorageError.unavailable("Input/output error")
        case .diskFull: DeviceLibraryFlow.copyFailuresForTests[bad] = StorageError.unavailable(String(cString: strerror(ENOSPC)))
        case .inICloud:
            try each { try files.moveItem(at: $0, to: $0.deletingLastPathComponent().appendingPathComponent("." + $0.lastPathComponent + ".icloud")) }
        }

        for round in 1...2 {
            flow = await launch(patience: copy == .inICloud ? .milliseconds(500) : .seconds(60))
            #expect(flow.journey?.step != .found, "asked again")
            if case .otherLibrary = flow.state { Issue.record("asked again"); return }
            switch copy {
            case .gone, .empty:
                // Nothing to read is not a failed read: the other side answers.
                #expect(flow.session?.libraryID == (side == .earlier ? keptID : earlier), "round \(round): \(flow.state)")
            case .damagedItems:
                // The other library's record still answers.
                #expect(flow.session?.libraryID == earlier && flow.journey?.step == .notNow, "round \(round): \(flow.state)")
            case .damaged where side == .earlier:
                // Nothing left even names the library: found records, which the person can set aside.
                guard case .foundRecords = flow.state else { Issue.record("round \(round): \(flow.state)"); return }
                guard round == 2 else { continue }
                await flow.setAsideAndContinue()
                #expect(flow.session?.libraryID == keptID, "\(flow.state) \(String(describing: flow.notice))")
            case .diskFull:
                #expect(flow.state == .cannotOpen(.deviceFull) && flow.session == nil)
            case .inICloud:
                #expect(flow.notice?.cause == .iCloudStopped && flow.session == nil, "round \(round): \(flow.state)")
            case .damaged, .newerFormat, .noKey, .unreadable:
                guard case .cannotOpen(.choiceUnread(let choice)) = flow.state else {
                    Issue.record("round \(round): expected the stop with a way on, got \(flow.state) \(String(describing: flow.lastFailure))"); return
                }
                #expect(choice.unread == side && choice.needsUpdate == (copy == .newerFormat))
                #expect(choice.choiceKnown == (side == .earlier)) // the kept copy, read first, names the earlier library
                #expect(flow.session == nil)
                await flow.openWithoutUnread()
                #expect(flow.session?.libraryID == (side == .earlier ? keptID : earlier), "\(flow.state) \(String(describing: flow.notice))")
                #expect(flow.state == .open(.returning) && flow.journey == nil)
                // Nothing is settled: an app that finishes taking its library over when none is left beside it doesn't.
                #expect(flow.asideLibraries == LibraryPair(source: earlier, kept: keptID))
                #expect(flow.notice?.kind == .openedWithout(name: choice.unreadName))
            }
            await flow.session?.lock()
        }
        // The copy reads again: the choice is as it was.
        if [.newerFormat, .noKey, .unreadable, .diskFull, .inICloud].contains(copy) {
            DeviceLibraryFlow.copyFailuresForTests[bad] = nil
            if copy == .inICloud {
                try each { file in
                    let name = file.lastPathComponent
                    guard name.hasSuffix(".icloud") else { return }
                    try files.moveItem(at: file, to: file.deletingLastPathComponent().appendingPathComponent(String(name.dropFirst().dropLast(7))))
                }
            }
            flow = await launch()
            #expect(flow.session?.libraryID == earlier, "\(flow.state)")
            #expect(flow.journey?.step == .notNow)
            await flow.session?.lock()
        }
    }

    /// The library journey end to end on simulated homes: two libraries on one device, Not Now keeps the app on its own
    /// library (writable, not asked again), Bring In asks the kept library's key elsewhere, the safety period runs with
    /// the app still on its own library, and the records come in by themselves after it, with a relaunch at each step.
    /// A read as an app makes it: refused by a refresh that lands in it, it reads again.
    private func settledView(_ session: ColophonSession, _ namespace: String) async throws -> Data {
        for _ in 0..<5 {
            do { return try await session.view(namespace: namespace) } catch SessionError.staleRevision { continue }
        }
        return try await session.view(namespace: namespace)
    }

    @Test(arguments: [false, true])
    func theJourneyKeepsTheEarlierLibraryWorkingUntilTheRecordsArrive(newOverlap: Bool) async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
        let earlierHome = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
            try await home.request(account: id, address: earlierPlace)
        }, transport: home)
        let made = try await ColophonDevice.create(phone, home: earlierHome, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        let first = try #require(URL(string: "https://example.org/first"))
        _ = try await made.perform(.saveLink(id: "first-link", url: first, title: "Saved before"), observed: made.observedRevision)
        try #require(await made.syncNow())
        await made.lock()

        // The kept library's only key is on another device (the computer that made it).
        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook"
        mac.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, label: "Home", request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)

        // The device joins the kept library for its other apps: this app's records stay those of its earlier library.
        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        // Its other apps open the kept library through the flow, which asks for this device's decisions too.
        joining.namespaces.append(ColophonSession.deviceNamespace)
        joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        // From now on the kept library's rules make a change wait three days: the safety period.
        try await makeChangesWait(kept, owner: mac.keychain.ownerKeys, seconds: 259_200)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        func launch() async -> DeviceLibraryFlow {
            let flow = fixture.flow(phone, named: "Reader")
            await flow.start()
            // The journey's read runs after launch, in the background: wait for it to see its step.
            await flow.journeyRefreshFinished()
            return flow
        }
        let pair = LibraryPair(source: earlier, kept: keptID)

        // 1. Found: the gate, both libraries named, nothing written.
        var flow = await launch()
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }
        #expect(flow.journey?.pair == pair)
        #expect(flow.journey?.step == .found)
        // Never a home's name: the kept library is "your library" until the person names it, once.
        #expect(flow.journey?.keptName == LibraryJourneyWords.unnamedKept, "\(String(describing: flow.journey?.keptName))")
        #expect(flow.journey?.keptNeedsName == true)
        #expect(flow.journey?.earlierName.hasPrefix("Reader’s library from ") == true)
        await flow.nameLibrary(keptID, "  Reading together ")
        #expect(flow.journey?.keptName == "Reading together" && flow.journey?.keptNeedsName == false)
        // The name stays on this device across launches.
        #expect(LibraryJourneyWords.names(earlier: nil, kept: nil, pair: pair, given: [keptID: "Reading together"],
                                          app: "Reader", made: nil).kept == "Reading together")

        // 3. Not Now: the app works on its earlier library, read-write.
        await flow.continueWithoutCombining()
        #expect(flow.notice == nil)
        #expect(flow.session?.libraryID == earlier)
        #expect(flow.state == .open(.returning))
        #expect(flow.journey?.step == .notNow)
        #expect(flow.journey?.working == .earlier)
        await flow.session?.lock()

        // A relaunch stays on the earlier library and does not ask again.
        flow = await launch()
        #expect(flow.session?.libraryID == earlier)
        #expect(flow.journey?.step == .notNow)

        // What was decided can't be read, in either library or in one: Try Again, never the question again and never a
        // library picked without it. Once it reads, the choice is as it was.
        for unread in [[earlier, keptID], [earlier], [keptID]] {
            await flow.session?.lock()
            for library in unread { ColophonSession.deviceReadRefusalsForTests[library] = .max }
            flow = await launch()
            for library in unread { ColophonSession.deviceReadRefusalsForTests[library] = nil }
            if unread != [earlier] { // the kept library's copy answers alone when it holds the choice
                #expect(flow.session == nil, "\(unread.count) unread: \(flow.state)")
                guard case .cannotOpen = flow.state else { Issue.record("Expected Try Again, got \(flow.state)"); return }
            }
            #expect(flow.journey?.step != .found)
            flow = await launch()
            #expect(flow.session?.libraryID == earlier)
            #expect(flow.journey?.step == .notNow)
        }
        // Refused for a moment only, as by a refresh that lands in the read: the launch waits and opens.
        await flow.session?.lock()
        ColophonSession.deviceReadRefusalsForTests[keptID] = 4
        flow = await launch()
        #expect(ColophonSession.deviceReadRefusalsForTests.removeValue(forKey: keptID) == 0)
        #expect(flow.session?.libraryID == earlier)
        #expect(flow.journey?.step == .notNow)

        // 5 and 6. Review, then Bring Them In: the kept library's key is elsewhere, so the device asks it.
        let review = try await flow.previewCombineAside(pair)
        #expect(!review.canBringIn)
        #expect(review.countsByCollection["reading.saved"] == 1)
        #expect(flow.journey?.earlierCounts["reading.saved"] == 1)
        #expect(flow.journey?.keptCounts["reading.saved"] == nil)
        await flow.bringIn(pair)
        #expect(flow.journey?.failure == nil)
        guard case .approval(let approval) = flow.journey?.step else {
            Issue.record("Expected the approval step, got \(String(describing: flow.journey?.step))"); return
        }
        #expect(approval.route == .anotherDevice(names: ["MacBook"]), "\(approval.route)")
        let code = try #require(approval.request)
        #expect(approval.command == "colophon approve \(code)")
        #expect(flow.session?.libraryID == earlier)

        // The one command on the Mac reads the request and this device out of the code.
        let wrapped = try #require(DeviceLibraryFlow.requestEnvelope(code))
        let fields = try #require(try JSONSerialization.jsonObject(with: wrapped) as? [String: Any])
        #expect(fields["bringIn"] as? Int == 1)
        #expect(fields["for"] as? String == joined.memberID)
        let raw = try #require((fields["request"] as? String).flatMap(DeviceLibraryFlow.requestEnvelope))

        await flow.session?.lock()

        // A relaunch restores the approval step from the kept library's history.
        flow = await launch()
        #expect(flow.session?.libraryID == earlier)
        await flow.refreshJourney()
        guard case .approval(let again) = flow.journey?.step else { Issue.record("Lost the approval step"); return }
        #expect(again.request == code)

        // 7. The Mac approves: the safety period runs, with its date, and the app stays on its own library.
        await #expect(throws: CombineFailure.pendingAccess) {
            try await kept.worker.approveImportRequest(raw, spaces: review.importAccessNamespaces)
        }
        try #require(await kept.syncNow())
        await flow.refreshJourney()
        guard case .waiting = flow.journey?.step else {
            Issue.record("Expected the safety period, got \(String(describing: flow.journey?.step))"); return
        }
        // Stopping what waits on the Mac stops this too: the phone asks again, and doesn't wait for what won't come.
        #expect(try await kept.cancelAllChanges().isPlain)
        await flow.refreshJourney()
        guard case .approval(let asked) = flow.journey?.step else {
            Issue.record("Expected the approval step again, got \(String(describing: flow.journey?.step))"); return
        }
        #expect(asked.request == code)
        await #expect(throws: CombineFailure.pendingAccess) {
            try await kept.worker.approveImportRequest(raw, spaces: review.importAccessNamespaces)
        }
        try #require(await kept.syncNow())
        await flow.refreshJourney()
        guard case .waiting(let wait) = flow.journey?.step else {
            Issue.record("Expected the safety period, got \(String(describing: flow.journey?.step))"); return
        }
        #expect(wait.due > clock.date)
        // The Mac finishes after the wait (the phone isn't a key): the wait screen says where.
        #expect(wait.finishOn == ["MacBook"], "\(wait.finishOn)")
        #expect(flow.session?.libraryID == earlier)
        // The app keeps working on its earlier library through the wait, before and after a restart.
        func save(_ title: String, at path: String) async throws {
            let working = try #require(flow.session)
            #expect(working.libraryID == earlier)
            let url = try #require(URL(string: "https://example.org/\(path)"))
            // The device's own journey record can land in the earlier library just before: a person's save looks again
            // and goes on, as the app's outbox does.
            do { _ = try await working.perform(.saveLink(url: url, title: title), observed: working.observedRevision) }
            catch SessionError.staleRevision {
                _ = try await working.perform(.saveLink(url: url, title: title), observed: working.observedRevision)
            }
        }
        try await save("Saved while waiting", at: "during")
        await flow.session?.lock()
        flow = await launch()
        #expect(flow.journey?.step == .waiting(wait))
        try await save("Saved after the restart", at: "after")

        // 8. After the safety period the Mac finishes with the same command, and the records come in by themselves.
        clock.set(Int64(wait.due.timeIntervalSince1970 * 1_000) + 1_000)
        _ = try await kept.worker.recordDue()
        try #require(await kept.syncNow())
        // An approval made while the Mac's own sync moves the history is refused with nothing signed: approved again.
        do { try await kept.worker.approveImportRequest(raw, spaces: review.importAccessNamespaces) }
        catch SessionError.staleRevision { try await kept.worker.approveImportRequest(raw, spaces: review.importAccessNamespaces) }
        try #require(await kept.syncNow())
        if newOverlap {
            // Copy was confirmed but the app stopped before its first write. While it was closed,
            // the kept library gained a record with the same identity as one in the earlier library.
            let confirmed = try await flow.previewCombineAside(pair)
            try #require(confirmed.canBringIn)
            try #require(confirmed.itemsPresentInBoth == 0)
            var copying = PairDecisions(choice: .bringIn, working: .earlier)
            copying.bringing = true
            await flow.keepDecisionsForTesting(copying, for: pair)
            await flow.session?.lock()
            _ = try await kept.perform(.saveLink(id: "first-link", url: first, title: "Kept here"),
                                       observed: kept.observedRevision)
            try #require(await kept.syncNow())
            flow = await launch()
            defer { flow.session?.stopSync() }
            await flow.refreshJourney()
            #expect(flow.session?.libraryID == earlier)
            #expect(flow.journey?.step == .notNow)
            let changed = try await flow.previewCombineAside(pair)
            #expect(changed.itemsPresentInBoth == 1)
            #expect(changed.alreadyImported == 0)
            #expect(changed.canBringIn)
            // Only a new decision on the updated review may start copying again.
            await flow.bringIn(pair)
            #expect(flow.journey?.step == .broughtIn)
            #expect(flow.session?.libraryID == pair.kept)
            return
        }
        await flow.refreshJourney()
        #expect(flow.journey?.step == .broughtIn)
        #expect(flow.journey?.working == .kept)
        let arrived = try #require(flow.session)
        #expect(arrived.libraryID == keptID)
        #expect(try await settledView(arrived, "reading.saved").range(of: Data("Saved while waiting".utf8)) != nil)
        #expect(try await settledView(arrived, "reading.saved").range(of: Data("Saved before".utf8)) != nil)
        #expect(try await settledView(arrived, "reading.saved").range(of: Data("Saved after the restart".utf8)) != nil)
        await arrived.lock()

        // From now on the app opens the kept library.
        flow = await launch()
        #expect(flow.session?.libraryID == keptID)
        #expect(flow.journey?.step == .broughtIn)
        #expect(flow.importedLibraries == pair)

        // Reopen on the earlier library with the records already copied, as after a stop between the last
        // operation and saving completion. No new edit should be needed to finish the switch.
        var interrupted = PairDecisions(choice: .bringIn, working: .earlier)
        interrupted.bringing = true
        await flow.keepDecisionsForTesting(interrupted, for: pair)
        await flow.session?.lock()
        flow = await launch()
        try #require(flow.journey?.step == .broughtIn)
        #expect(flow.session?.libraryID == keptID)
        #expect(flow.importedLibraries == pair)

        // 9. Take Them Out Again: the records leave the kept library and the app goes back to its own.
        let removal = try await flow.previewRemoveImported(pair)
        #expect(removal["reading.saved"] ?? 0 > 0)
        // Let the local removal land, but interrupt its upload. Opening the app again must
        // remember the confirmed return. It must not sign another removal from an empty plan.
        await #expect(throws: SessionError.destinationChanged) { try await flow.finishReturn(pair) }
        await home.blockUploads(at: keptPlace)
        await #expect(throws: (any Error).self) { try await flow.removeImported(pair) }
        let interruptedKept = try #require(flow.session)
        #expect(interruptedKept.libraryID == keptID)
        #expect(try await interruptedKept.worker.importedReview(from: earlier) == nil)
        await interruptedKept.lock()
        flow = await launch()
        #expect(flow.session?.libraryID == keptID)
        try #require(flow.journey?.step == .broughtIn)
        #expect(flow.journey?.returnPending == true)
        await #expect(throws: SessionError.destinationChanged) { try await flow.removeImported(pair) }
        await home.blockUploads(at: nil)
        #expect(try await flow.previewRemoveImported(pair).isEmpty)
        await #expect(throws: SessionError.destinationChanged) { try await flow.removeImported(pair) }
        try await flow.finishReturn(pair)
        #expect(flow.journey?.returnPending == false)
        #expect(flow.session?.libraryID == earlier)
        #expect(flow.journey?.step == .notNow)
        await flow.session?.lock()
        flow = await launch()
        #expect(flow.session?.libraryID == earlier)
        #expect(flow.journey?.step == .notNow)
        await flow.session?.lock()
    }

    /// Taupe's loopback walk (Dec 13): the device asks as a device, becomes a key of the kept library mid-approval
    /// (Make This iPhone a Key, added on the Mac), and the journey then allows the request itself, waits out the safety
    /// period and brings the records in. Before, it showed "it allows itself" with nothing running, for ever.
    @Test func aDeviceThatBecomesAKeyMidApprovalAllowsItsOwnRequest() async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
        let earlierHome = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
            try await home.request(account: id, address: earlierPlace)
        }, transport: home)
        let made = try await ColophonDevice.create(phone, home: earlierHome, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        let first = try #require(URL(string: "https://example.org/first"))
        _ = try await made.perform(.saveLink(url: first, title: "Saved before"), observed: made.observedRevision)
        try #require(await made.syncNow())
        await made.lock()

        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook"
        mac.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, label: "Home", request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)

        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        // Its other apps open the kept library through the flow, which asks for this device's decisions too.
        joining.namespaces.append(ColophonSession.deviceNamespace)
        joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        // From now on the kept library's rules make a change wait three days: the safety period.
        try await makeChangesWait(kept, owner: mac.keychain.ownerKeys, seconds: 259_200)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        func launch() async -> DeviceLibraryFlow {
            let flow = fixture.flow(phone, named: "Reader")
            await flow.start()
            // The journey's read runs after launch, in the background: wait for it to see its step.
            await flow.journeyRefreshFinished()
            return flow
        }
        // A relaunch after Bring Them In from the gate opens the earlier library, never the gate again: the gate draws
        // the journey's screen over the app (Taupe 70 showed the wait screen on every launch).
        func relaunch(_ old: DeviceLibraryFlow, _ moment: String) async -> DeviceLibraryFlow {
            await old.session?.lock()
            let flow = await launch()
            #expect(flow.session?.libraryID == earlier, "\(moment): \(String(describing: flow.session?.libraryID))")
            if case .otherLibrary = flow.state { Issue.record("\(moment): the relaunch showed the gate, step \(String(describing: flow.journey?.step))") }
            await flow.refreshJourney()
            if case .otherLibrary = flow.state { Issue.record("\(moment): the gate after a refresh, step \(String(describing: flow.journey?.step))") }
            return flow
        }
        // Taupe adopts its pre-device library on every launch until the journey settles, before the gate starts.
        func relaunchByAdoption(_ old: DeviceLibraryFlow, _ moment: String) async throws -> DeviceLibraryFlow {
            await old.session?.lock()
            let flow = fixture.flow(phone, named: "Reader")
            let member = try await KeyCustody.keyID(of: phone.keychain.keys)
            await flow.adopt(ExistingLibrary(account: earlier, home: nil, homeLabel: "Home", oldMemberID: member) { _, _ in })
            // Adoption returns once the library is open: the journey's read of both libraries comes after, in the
            // background (build 71 made launch wait for it).
            switch flow.journey?.step {
            case .approval, .waiting: Issue.record("\(moment): adopt waited for the journey's read")
            default: break
            }
            await flow.journeyRefreshFinished()
            #expect(flow.session?.libraryID == earlier, "\(moment): \(String(describing: flow.session?.libraryID))")
            if case .otherLibrary = flow.state { Issue.record("\(moment): adoption showed the gate, step \(String(describing: flow.journey?.step))") }
            return flow
        }
        var flow = await launch()
        let pair = LibraryPair(source: earlier, kept: keptID)
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }

        // Review, then Bring Them In as a device: the key is elsewhere, so the screen shows the Mac's command.
        _ = try await flow.previewCombineAside(pair)
        await flow.bringIn(pair)
        guard case .approval(let asked) = flow.journey?.step else {
            Issue.record("Expected the approval step, got \(String(describing: flow.journey?.step))"); return
        }
        #expect(asked.route == .anotherDevice(names: ["MacBook"]), "\(asked.route)")
        #expect(asked.request != nil)
        flow = await relaunch(flow, "approval")
        guard case .approval = flow.journey?.step else {
            Issue.record("Lost the approval step after a relaunch: \(String(describing: flow.journey?.step))"); return
        }
        flow = try await relaunchByAdoption(flow, "approval, adopted")
        guard case .approval = flow.journey?.step else {
            Issue.record("Lost the approval step after adoption: \(String(describing: flow.journey?.step))"); return
        }

        // Make This iPhone a Key: the Mac adds the phone's key. That waits the safety period too; once it is due the
        // Mac puts it in force and gives the key its own slot.
        let phoneKey = try await KeyCustody.keyID(of: phone.keychain.ownerKeys)
        _ = try await kept.appointHomes([], adding: (key: phone.keychain.ownerKeys, label: "iPhone",
                                                     roles: [.approve, .control, .recover]))
        try #require(await kept.syncNow())
        clock.set(clock.now + 259_200_000 + 60_000)
        _ = try await kept.worker.recordDue()
        try #require(await kept.syncNow())
        _ = try await kept.appointHomes([], adding: (key: phone.keychain.ownerKeys, label: "iPhone",
                                                     roles: [.approve, .control, .recover]))
        try #require(await kept.syncNow())
        #expect(kept.libraryKeys.contains { $0.id == phoneKey && $0.hasSlot && !$0.provisional }, "the phone is a key with its slot")

        // One check later the phone is a key, and the Mac still is: the journey says a change waits and signs nothing by
        // itself. Choosing to wait, the phone signs the import permission itself and the safety period runs with its
        // date. Nothing waits on another device.
        await flow.refreshJourney()
        #expect(flow.journey?.failure == nil, "\(String(describing: flow.journey?.failure))")
        let ways = try #require(flow.journey?.bringInKeys, "\(String(describing: flow.journey?.step))")
        #expect(ways.computer == "MacBook", "\(ways.computer)")
        await flow.bringInAfterTheWait()
        guard case .waiting(let wait) = flow.journey?.step else {
            Issue.record("Expected the safety period after the phone allowed itself, got \(String(describing: flow.journey?.step))")
            return
        }
        // The phone is a key: it finishes by itself after the wait.
        #expect(wait.finishOn.isEmpty, "\(wait.finishOn)")
        #expect(wait.due > clock.date)
        #expect(flow.session?.libraryID == earlier)
        flow = await relaunch(flow, "waiting")
        #expect(flow.journey?.step == .waiting(wait), "\(String(describing: flow.journey?.step))")
        flow = try await relaunchByAdoption(flow, "waiting, adopted")
        #expect(flow.journey?.step == .waiting(wait), "\(String(describing: flow.journey?.step))")

        // After the safety period the records come in by themselves and the app opens the kept library.
        clock.set(Int64(wait.due.timeIntervalSince1970 * 1_000) + 1_000)
        _ = try await kept.worker.recordDue()
        try #require(await kept.syncNow())
        await flow.refreshJourney()
        if flow.journey?.step != .broughtIn { await flow.refreshJourney() }
        #expect(flow.journey?.step == .broughtIn, "\(String(describing: flow.journey?.step))")
        let arrived = try #require(flow.session)
        #expect(arrived.libraryID == keptID)
        #expect(try await arrived.view(namespace: "reading.saved").range(of: Data("Saved before".utf8)) != nil)
        await arrived.lock()
    }

    /// "Keys for <library>" on a library a computer made, whose only key is the computer's: this device becomes a key
    /// (the one approval there), then a passkey is made for the library, and only once both are checked keys is retiring
    /// the computer's key offered. Retiring it leaves the computer writing and reading as a device of the library.
    @Test func keysForALibraryAddBeforeTheyRetireAndEveryDeviceStillReads() async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook's device"  // as `colophon create` names its own device: a computer
        mac.now = { clock.date }
        let place = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: place, label: "Home", request: { id in
            try await home.request(account: id, address: place)
        }, transport: home)
        let library = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { library.stopSync() }
        try await library.ensureCatalog()
        try #require(await library.syncNow())
        let account = try #require(library.libraryID)
        let macKey = try await KeyCustody.keyID(of: mac.keychain.ownerKeys)
        func passDelay() async throws {
            clock.set(clock.now + 259_200_000 + 60_000)
            _ = try await library.worker.recordDue()
            try #require(await library.syncNow())
        }

        // The phone joins as a device: it reads and writes, and holds no key of the library.
        var phone = fixture.app("Phone", transport: home)
        phone.now = { clock.date }
        guard case .waiting(let ask) = try await ColophonDevice.join(phone, account: account, home: place, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join"); return }
        let scanned = try await library.scanRequest(ask.request)
        try await library.approve(scanned.request, pairing: scanned.pairing)
        try #require(await library.syncNow())
        let passkey = TestPasskey(rp: "example.org")
        let ceremonies = FlowPasskey(passkey: passkey, handle: nil)
        let flow = fixture.flow(phone, named: "Reader", ceremonies: ceremonies)
        await flow.start()
        defer { flow.session?.stopSync() }
        let session = try #require(flow.session)
        #expect(session.libraryID == account)

        // 1. Only the computer holds a key: the step asks it to make this device one, and offers no retiring.
        var setup = try #require(flow.keySetup)
        #expect(setup.next == .makeThisDeviceAKey)
        #expect(setup.retirable.isEmpty)
        #expect(setup.keys.count == 1 && setup.keys[0].kind == .computer, "\(setup.keys)")
        await flow.makeThisDeviceAKey()
        let card = try #require(flow.keyApproval)
        #expect(card.computer == setup.keys[0].name)
        #expect(card.command.hasPrefix("colophon keys add "))

        // The computer adds the phone's key (here by its session; the CLI runs the card's command), at once: this
        // library's rules make no change wait. Asking again changes nothing.
        let adding = (key: phone.keychain.ownerKeys as any AsyncKeyProvider, label: "iPhone",
                      roles: [ControllerRole.approve, .control, .recover])
        _ = try await library.appointHomes([], adding: adding)
        try #require(await library.syncNow())
        try await passDelay()
        _ = try await library.appointHomes([], adding: adding)
        try #require(await library.syncNow())
        await flow.checkKeys()
        #expect(flow.keyApproval == nil)
        setup = try #require(flow.keySetup)
        #expect(setup.next == .makePasskey, "\(setup)")
        #expect(setup.retirable.isEmpty, "the computer's key is not offered for retiring before a passkey is a key")

        // 2. "Make a passkey for the library": a fresh passkey, signed by the phone alone.
        await flow.addPasskey()
        let passkeyID = try await KeyCustody.keyID(of: passkey)
        if !session.libraryKeys.contains(where: { $0.id == passkeyID && $0.hasSlot }) {
            try await passDelay()
            _ = await session.syncNow()
            await flow.addPasskey()
        }
        #expect(session.libraryKeys.contains { $0.id == passkeyID && $0.hasSlot && !$0.provisional })
        setup = try #require(flow.keySetup)
        #expect(setup.next == .done, "\(setup)")
        #expect(setup.retirable.map(\.id) == [macKey])
        #expect(setup.keys.filter(\.checked).count == 2)

        // 3. Retire the computer's key: only now, and the library keeps this device and the passkey.
        await flow.retireComputerKeys()
        if session.libraryKeys.contains(where: { $0.id == macKey }) {
            try await passDelay()
            _ = await session.syncNow()
        }
        #expect(!session.libraryKeys.contains { $0.id == macKey }, "the computer's key was retired")
        #expect(flow.keys.filter(\.changesKeys).count == 2)
        #expect(flow.keySetup?.retirable.isEmpty == true)

        // 4. Every device still reads: the phone writes after the change and the computer, now only a device, reads it.
        let link = try #require(URL(string: "https://example.org/after-renewal"))
        _ = try await session.perform(.saveLink(url: link, title: "After the keys changed"), observed: session.observedRevision)
        try #require(await session.syncNow())
        try #require(await library.syncNow())
        #expect(try await library.view(namespace: "reading.saved").range(of: Data("After the keys changed".utf8)) != nil)
    }

    /// A kept library whose keys are this device's key and a passkey, and whose rules make no change wait: allowing the
    /// bring-in here takes effect at once, and the approval said so with the access's real scope and end before the
    /// person allowed it.
    @Test func twoKeysOnThisDeviceAllowTheBringInWithoutTheWait() async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
        let earlierHome = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
            try await home.request(account: id, address: earlierPlace)
        }, transport: home)
        let made = try await ColophonDevice.create(phone, home: earlierHome, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        let first = try #require(URL(string: "https://example.org/first"))
        _ = try await made.perform(.saveLink(url: first, title: "Saved before"), observed: made.observedRevision)
        try #require(await made.syncNow())
        await made.lock()

        var mac = fixture.app("Mac", items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook"
        mac.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, label: "Home", request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)
        let macKey = try await KeyCustody.keyID(of: mac.keychain.ownerKeys)

        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        // Its other apps open the kept library through the flow, which asks for this device's decisions too.
        joining.namespaces.append(ColophonSession.deviceNamespace)
        joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        // The computer makes the phone's key and a passkey the kept library's keys, then the phone retires the computer's.
        func passDelay() async throws {
            clock.set(clock.now + 259_200_000 + 60_000)
            _ = try await kept.worker.recordDue()
            try #require(await kept.syncNow())
        }
        let passkey = TestPasskey(rp: "example.org")
        for adding in [(key: phone.keychain.ownerKeys as any AsyncKeyProvider, label: "iPhone"),
                       (key: passkey as any AsyncKeyProvider, label: "Passkey")] {
            let roles: [ControllerRole] = [.approve, .control, .recover]
            _ = try await kept.appointHomes([], adding: (adding.key, adding.label, roles))
            try #require(await kept.syncNow())
            try await passDelay()
            _ = try await kept.appointHomes([], adding: (adding.key, adding.label, roles))
            try #require(await kept.syncNow())
        }
        // The phone retires the computer's key (the computer can't sign its own key's removal alone).
        guard case .opened(let keyed) = try await ColophonDevice.open(joining) else { Issue.record("Not opened"); return }
        try #require(await keyed.syncNow())
        await keyed.worker.useLibraryOwner(phone.keychain.ownerKeys)
        try await keyed.removeLibraryKey(macKey, keeping: [passkey])
        try #require(await keyed.syncNow())
        if keyed.libraryKeys.contains(where: { $0.id == macKey }) {
            clock.set(clock.now + 259_200_000 + 60_000)
            _ = try await keyed.worker.recordDue()
            try #require(await keyed.syncNow())
        }
        let current = keyed.libraryKeys.filter { $0.roles.contains(.control) && !$0.provisional && !$0.suspended }
        keyed.stopSync()
        await keyed.lock()
        try #require(current.count == 2 && !current.contains { $0.id == macKey }, "\(current.map(\.label))")

        let ceremonies = FlowPasskey(passkey: passkey, handle: nil)
        let flow = fixture.flow(phone, named: "Reader", ceremonies: ceremonies)
        await flow.start()
        let pair = LibraryPair(source: earlier, kept: keptID)
        guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); return }
        await flow.continueWithoutCombining()
        let review = try await flow.previewCombineAside(pair)
        #expect(!review.canBringIn)
        // Before the person confirms, the review says what allowing it gives, until when, and that it doesn't wait.
        await flow.refreshJourney()
        let terms = try #require(flow.bringInTerms(for: review))
        #expect(terms.atOnce)
        #expect(terms.collections.contains("reading.saved"))
        #expect(terms.accessEnds.map { $0 >= clock.date.addingTimeInterval(7 * 86_400) } == true)

        // Bring Them In: signed here, the permission takes effect now.
        await flow.bringIn(pair)
        // No safety period: the records come in now.
        for _ in 0..<3 where flow.journey?.step != .broughtIn { await flow.refreshJourney() }
        if case .waiting(let wait) = flow.journey?.step { Issue.record("The bring-in waited until \(wait.due)") }
        #expect(flow.journey?.step == .broughtIn, "\(String(describing: flow.journey?.step))")
        let arrived = try #require(flow.session)
        #expect(arrived.libraryID == keptID)
        #expect(try await arrived.view(namespace: "reading.saved").range(of: Data("Saved before".utf8)) != nil)
        await arrived.lock()
    }

    /// What an app built on the flow sees change: each session it is handed, and every moment its content would go.
    @MainActor final class FlowWatch {
        private(set) var sessions: [ObjectIdentifier] = []
        private(set) var notOpen: [String] = []
        private let flow: DeviceLibraryFlow

        init(_ flow: DeviceLibraryFlow) { self.flow = flow; look() }

        private func look() {
            withObservationTracking {
                if case .open = flow.state {} else { notOpen.append("\(flow.state)") }
                if flow.session?.phase == .locked { notOpen.append("locked") }
                if let id = flow.session.map(ObjectIdentifier.init), sessions.last != id { sessions.append(id) }
            } onChange: { [weak self] in
                Task { @MainActor in self?.look() }
            }
        }
    }

    actor FlowHome: HomeTransport {
        private var homes: [String: SimHome] = [:]
        var isReady: Bool { !homes.isEmpty }

        private let clock: TestClock?
        init(clock: TestClock? = nil) { self.clock = clock }

        func request(account: String, address: URL) throws -> Data {
            let home = SimHome(base: address.absoluteString)
            if let clock { home.now = { clock.now } }
            home.setAccount(account)
            let request = try home.memberRequest(account: account, createdMs: home.now())
            homes[home.base] = home
            return request
        }

        private var blockedUploads: String?
        func blockUploads(at address: URL?) { blockedUploads = address?.absoluteString }

        private var blockedAuthority: String?
        func blockAuthority(at address: URL?) { blockedAuthority = address?.appendingPathComponent("authority").absoluteString }

        /// The home takes a library's freeze and the answer to it is lost, once.
        private var lostClose: String?
        func loseCloseAnswer(at address: URL) { lostClose = address.appendingPathComponent("authority").absoluteString }

        /// Runs once, before the home answers the next change of the library.
        private var beforeChange: (@Sendable () async -> Void)?
        func beforeNextChange(_ run: @escaping @Sendable () async -> Void) { beforeChange = run }

        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            if request.method == .post, request.url.hasSuffix("/authority"), let run = beforeChange {
                beforeChange = nil
                await run()
            }
            if request.method == .put, let blockedUploads, request.url.hasPrefix(blockedUploads + "/records/ops/") {
                throw HomeTransportError.offline("")
            }
            if request.method == .post, request.url == blockedAuthority { throw HomeTransportError.offline("") }
            guard let home = homes.first(where: { request.url == $0.key || request.url.hasPrefix($0.key + "/") })?.value
            else { throw HomeTransportError.offline("") }
            let answer = try await home.send(request)
            // Only the freeze is sent outside a pass, with no ticket.
            if request.method == .post, request.ticket == 0, request.url == lostClose {
                lostClose = nil
                throw HomeTransportError.offline("")
            }
            return answer
        }
    }

    /// Serves the real signed history even when a lookup names a different account.
    private actor HistoryAlias: HomeTransport {
        let home: SimHome
        let requestedBase: String
        private(set) var returnedHead = false

        init(home: SimHome, requestedBase: String) { self.home = home; self.requestedBase = requestedBase }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            guard request.url.hasPrefix(requestedBase), request.method == .get else {
                throw HomeTransportError.invalidRequest("unexpected history lookup")
            }
            let path = request.url.dropFirst(requestedBase.count)
            let forwarded = HttpRequest(ticket: request.ticket, home: request.home, method: request.method,
                                       url: home.base + path, headers: request.headers, body: request.body)
            let answer = try await home.send(forwarded)
            if path == "/head", answer.status == 200 { returnedHead = true }
            return answer
        }
    }

    /// End to end against the colophon CLI on a loopback reference home, on a library shaped like one a person already
    /// has: made by the CLI with an expiry and a one-hour recovery delay, its law adopted with no amend delay, and three
    /// members besides its computer (this app's device, a read-only server member on an older CLI, an agent that
    /// writes). A stand-in phone walks "Keys for <library>": it becomes a key by the card's command, makes a passkey
    /// and retires the computer's key. Then every member syncs, reads a record written after the change, and the agent
    /// writes one the phone reads.
    ///
    /// Opt-in: `KEYS_E2E_CLI` is a `colophon` built with `--features test-hooks`; `KEYS_E2E_OLD_CLI` an older CLI for
    /// the server member (the current one when unset). The older CLI must have the same test hooks to reach the test
    /// home: 0.7.0 at 4f7e01d1 has none, so it can't run here.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYS_E2E_CLI"] != nil))
    func keysForALibraryMadeByTheCLIEndToEnd() async throws {
        let env = ProcessInfo.processInfo.environment
        let current = try #require(env["KEYS_E2E_CLI"])
        let older = env["KEYS_E2E_OLD_CLI"] ?? current
        let fixture = try Fixture()
        let relay = RelayHome(base: "https://home.test/v1/libraries/home", wallClock: true)
        try relay.start(account: String(repeating: "1", count: 64),
                        provision: #"{"enabled":true,"gate":"open","prefix":"https://home.test/v1/libraries/"}"#)
        defer { relay.stop() }
        @discardableResult
        func cli(_ dir: String, _ args: [String], binary: String? = nil, expect: Int32 = 0) throws -> [String: Any] {
            relay.touch()
            let root = fixture.root.appendingPathComponent("cli").appendingPathComponent(dir)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let p = Process()
            let out = Pipe(), err = Pipe()
            p.executableURL = URL(fileURLWithPath: binary ?? current)
            p.arguments = ["--dir", root.path, "--json"] + args
            // The test home stands in for staging: a library with an expiry is made only there.
            p.environment = ["COLOPHON_TEST_HOME_PORT": String(relay.port), "HOME": root.path,
                             "COLOPHON_STAGING_PREFIX": "https://home.test/v1/libraries"]
            p.standardOutput = out
            p.standardError = err
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            let problem = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            p.waitUntilExit()
            let value = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            if p.terminationStatus != expect {
                Issue.record("colophon \(args.prefix(2).joined(separator: " ")) in \(dir) exited \(p.terminationStatus): \(String(decoding: data, as: UTF8.self).prefix(600)) \(problem.prefix(400))")
                throw SessionError.notReady
            }
            return value
        }
        func text(_ value: [String: Any]) -> String {
            String(decoding: (try? JSONSerialization.data(withJSONObject: value)) ?? Data(), as: UTF8.self)
        }

        // The computer makes the library, with an expiry and a one-hour recovery delay, and adopts its law with no
        // amend delay.
        // An expiring library is made at the home's origin: its slot is its library ID.
        let created = try cli("computer", ["create", "--home", "https://home.test", "--expires", "1d", "--recovery-delay", "1h",
                                           "--namespaces", "reading.saved,notes", "--label", "Reading library"])
        let account = try #require(created["account"] as? String)
        let base = "https://home.test/v1/libraries/\(account)"
        var law = try #require(try cli("computer", ["law", "show"])["law"] as? [String: Any])
        law["amendDelay"] = 0
        let lawFile = fixture.root.appendingPathComponent("law.json")
        try JSONSerialization.data(withJSONObject: law).write(to: lawFile)
        let adopted = try cli("computer", ["law", "adopt", lawFile.path])
        #expect(adopted["revision"] != nil, "\(text(adopted))")

        // A read-only server member on the older CLI, and an agent that writes saved links.
        let serverAsk = try cli("server", ["request", "--account", account, "--home", base, "--role", "agent",
                                           "--label", "Server", "--read", "reading.saved"], binary: older)
        let serverLine = try #require(serverAsk["request"] as? String ?? serverAsk["line"] as? String, "\(text(serverAsk))")
        try cli("computer", ["approve", serverLine, "--read", "reading.saved", "--expires", "7d", "--yes"])
        let agentAsk = try cli("agent", ["request", "--account", account, "--home", base, "--role", "agent",
                                         "--label", "Agent", "--read", "reading.saved", "--write", "reading.saved"])
        let agentLine = try #require(agentAsk["request"] as? String ?? agentAsk["line"] as? String, "\(text(agentAsk))")
        try cli("computer", ["approve", agentLine, "--read", "reading.saved", "--write", "reading.saved", "--expires", "7d", "--yes"])
        // A helper that shares the computer's folder (as other tools on the same computer do).
        let helperAsk = try cli("computer", ["request", "--account", account, "--home", base, "--role", "agent",
                                             "--label", "Helper", "--read", "reading.saved"])
        let helperLine = try #require(helperAsk["request"] as? String ?? helperAsk["line"] as? String, "\(text(helperAsk))")
        try cli("computer", ["approve", helperLine, "--read", "reading.saved", "--expires", "7d", "--yes"])
        let accountFolder = fixture.root.appendingPathComponent("cli/computer").appendingPathComponent(account)
        let helper = try #require(try FileManager.default.contentsOfDirectory(atPath: accountFolder.path)
            .first { !["owner", "device"].contains($0) && !$0.hasPrefix(".") }, "no helper folder")

        // The phone asks to join as a device; the computer lets it in.
        let transport = relay.slotTransport(base: base, slot: account)
        var phone = fixture.app("Phone", items: MemoryKeychainItems(), transport: transport)
        phone.deviceLabel = "iPhone"
        let place = try #require(URL(string: base))
        guard case .waiting(let ask) = try await ColophonDevice.join(phone, account: account, home: place, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join"); return }
        try cli("computer", ["approve", ask.request.base64EncodedString(), "--yes"])

        let passkey = TestPasskey(rp: "example.org")
        let flow = fixture.flow(phone, named: "Reader", ceremonies: FlowPasskey(passkey: passkey, handle: nil))
        await flow.start()
        defer { flow.session?.stopSync() }
        let session = try #require(flow.session, "\(flow.state)")
        #expect(session.libraryID == account)

        // Everyday use (a law, one computer key, no delay). The phone isn't a key yet: nothing
        // is written and the session stays open as a device.
        let headBefore = try await session.acceptedAuthorityHead().sequence
        await flow.keepEverydayUse(session)
        #expect(!session.staysOpen)
        #expect(try await session.acceptedAuthorityHead().sequence == headBefore)
        #expect(session.phase == .ready)

        // 1. Only the computer holds a key: the card's command, run on the computer, makes the phone one.
        var setup = try #require(flow.keySetup)
        #expect(setup.next == .makeThisDeviceAKey, "\(setup)")
        await flow.makeThisDeviceAKey()
        let card = try #require(flow.keyApproval)
        let words = card.command.split(separator: " ").map(String.init)
        try #require(words.count == 4 && words[0] == "colophon" && words[1] == "keys" && words[2] == "add", "\(card.command)")
        let added = try cli("computer", ["keys", "add", words[3], "--yes"])
        print("KEYS_E2E keys add", text(added).prefix(400))
        await flow.checkKeys()
        setup = try #require(flow.keySetup)
        #expect(setup.next == .makePasskey, "\(setup) notice \(String(describing: flow.notice))")
        // Now a key, with no delay: the app's everyday use is written by itself, with no prompt.
        for _ in 0..<20 where !session.staysOpen { try await Task.sleep(for: .milliseconds(100)) }
        let byItself = session.staysOpen
        await flow.keepEverydayUse(session)
        #expect(session.staysOpen, "why not: \(flow.everydayUseWhyNot ?? "-")")
        #expect(byItself, "written only when asked again; why not first: \(flow.everydayUseWhyNot ?? "-")")
        // The only notice is the key step's own ("became a key"): everyday use asks nothing.
        #expect(flow.notice == nil || flow.notice?.kind == .becameKey, "\(String(describing: flow.notice))")

        // 2. A fresh passkey for the library.
        await flow.addPasskey()
        let passkeyID = try await KeyCustody.keyID(of: passkey)
        _ = await session.syncNow()
        #expect(session.libraryKeys.contains { $0.id == passkeyID && $0.hasSlot && !$0.provisional },
                "\(session.libraryKeys.map { ($0.label, $0.hasSlot, $0.provisional) }) notice \(String(describing: flow.notice))")
        setup = try #require(flow.keySetup)
        #expect(setup.next == .done, "\(setup)")
        let computerKeys = setup.retirable.map(\.id)
        #expect(computerKeys.count == 1, "\(setup)")

        // 3. Retire the computer's key.
        await flow.retireComputerKeys()
        _ = await session.syncNow()
        #expect(!session.libraryKeys.contains { computerKeys.contains($0.id) },
                "\(session.libraryKeys.map(\.label)) notice \(String(describing: flow.notice))")
        // The computer's own key no longer opens the library; the computer goes on as its device. The same commands
        // Taupe's walk ran there (Dec 13) read through the device, with no --as, and the helper in that folder reads.
        let listed = try cli("computer", ["keys"])
        #expect(!text(listed).contains(computerKeys[0]), "\(text(listed).prefix(400))")
        #expect(text(listed).contains(passkeyID), "\(text(listed).prefix(400))")
        try cli("computer", ["members"])
        try cli("computer", ["changes"])

        // 4. The phone writes after the change; the computer (now only a device), the server and the agent read it.
        let link = try #require(URL(string: "https://example.org/after-the-keys-changed"))
        _ = try await session.perform(.saveLink(url: link, title: "After the keys changed"), observed: session.observedRevision)
        try #require(await session.syncNow())
        for (dir, binary, member) in [("computer", current, ["--as", "\(account)/device"]), ("computer", current, ["--as", "\(account)/\(helper)"]),
                                      ("server", older, []), ("agent", current, [])] {
            let read = try cli(dir, member + ["read", "reading.saved"], binary: binary)
            #expect(text(read).contains("after-the-keys-changed"), "\(dir) didn't read the new record: \(text(read).prefix(300))")
        }
        try cli("computer", ["--as", "\(account)/device", "write", "reading.saved", "capture",
                             #"{"id":"computer-after","url":"https://example.org/computer-after","title":"From the computer"}"#])
        try cli("agent", ["write", "reading.saved", "capture", #"{"id":"agent-after","url":"https://example.org/agent-after","title":"From the agent"}"#])
        try #require(await session.syncNow())
        let saved = try await session.view(namespace: "reading.saved")
        #expect(saved.range(of: Data("From the agent".utf8)) != nil)
        #expect(saved.range(of: Data("From the computer".utf8)) != nil)
    }

    /// Wave 4d: after Make This iPhone a Key, the library's own rules make the new key wait. Letting a device in then
    /// says the key still waits and until when, before anything is signed or sent (it said "That didn't finish").
    /// The computer's key is a computer's by what the tool wrote; nothing else is.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYS_E2E_CLI"] != nil))
    func letInWhileThisDevicesKeyWaits() async throws {
        let env = ProcessInfo.processInfo.environment
        let current = try #require(env["KEYS_E2E_CLI"])
        let fixture = try Fixture()
        let relay = RelayHome(base: "https://home.test/v1/libraries/home", wallClock: true)
        try relay.start(account: String(repeating: "1", count: 64),
                        provision: #"{"enabled":true,"gate":"open","prefix":"https://home.test/v1/libraries/"}"#)
        defer { relay.stop() }
        @discardableResult
        func cli(_ dir: String, _ args: [String], binary: String? = nil, expect: Int32 = 0) throws -> [String: Any] {
            relay.touch()
            let root = fixture.root.appendingPathComponent("cli").appendingPathComponent(dir)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let p = Process()
            let out = Pipe(), err = Pipe()
            p.executableURL = URL(fileURLWithPath: binary ?? current)
            p.arguments = ["--dir", root.path, "--json"] + args
            // The test home stands in for staging: a library with an expiry is made only there.
            p.environment = ["COLOPHON_TEST_HOME_PORT": String(relay.port), "HOME": root.path,
                             "COLOPHON_STAGING_PREFIX": "https://home.test/v1/libraries"]
            p.standardOutput = out
            p.standardError = err
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            let problem = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            p.waitUntilExit()
            let value = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            if p.terminationStatus != expect {
                Issue.record("colophon \(args.prefix(2).joined(separator: " ")) in \(dir) exited \(p.terminationStatus): \(String(decoding: data, as: UTF8.self).prefix(600)) \(problem.prefix(400))")
                throw SessionError.notReady
            }
            return value
        }
        func text(_ value: [String: Any]) -> String {
            String(decoding: (try? JSONSerialization.data(withJSONObject: value)) ?? Data(), as: UTF8.self)
        }

        let created = try cli("computer", ["create", "--home", "https://home.test", "--expires", "1d", "--recovery-delay", "1h",
                                           "--namespaces", "reading.saved,notes"])
        let account = try #require(created["account"] as? String)
        let base = "https://home.test/v1/libraries/\(account)"
        let transport = relay.slotTransport(base: base, slot: account)
        let place = try #require(URL(string: base))
        var phone = fixture.app("Phone", items: MemoryKeychainItems(), transport: transport)
        phone.deviceLabel = "iPhone"
        guard case .waiting(let ask) = try await ColophonDevice.join(phone, account: account, home: place, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join"); return }
        try cli("computer", ["approve", ask.request.base64EncodedString(), "--yes"])
        let flow = fixture.flow(phone, named: "Reader", ceremonies: FlowPasskey(passkey: TestPasskey(rp: "example.org"), handle: nil))
        await flow.start()
        defer { flow.session?.stopSync() }
        let session = try #require(flow.session, "\(flow.state)")
        #expect(flow.keySetup?.keys.contains { $0.kind == .computer } == true, "\(String(describing: flow.keySetup))")

        // Then the library takes a law that makes key changes wait an hour.
        var law = try #require(try cli("computer", ["law", "show"])["law"] as? [String: Any])
        law["amendDelay"] = 3600
        let lawFile = fixture.root.appendingPathComponent("law.json")
        try JSONSerialization.data(withJSONObject: law).write(to: lawFile)
        try cli("computer", ["law", "adopt", lawFile.path])
        await flow.makeThisDeviceAKey()
        let words = try #require(flow.keyApproval).command.split(separator: " ").map(String.init)
        let added = try cli("computer", ["keys", "add", words[3], "--yes"])
        _ = await session.syncNow()
        #expect(added["waiting"] as? Bool == true, "the key took effect at once: \(text(added).prefix(400))")
        let dueAt = try #require((added["dueAt"] as? String).flatMap(DeviceLibraryFlow.coreDate), "\(text(added))")

        // Another device asks; this one reads its request and allows it.
        var tablet = fixture.app("Tablet", items: MemoryKeychainItems(), transport: transport)
        tablet.deviceLabel = "iPad"
        guard case .waiting(let other) = try await ColophonDevice.join(tablet, account: account, home: place, homeLabel: "Home")
        else { Issue.record("Expected the tablet to ask to join"); return }
        let asking = await flow.read(code: SessionWorker.base64url(other.request), from: .camera)
        let read = try #require(asking, "problem \(String(describing: flow.letInProblem))")
        await flow.allow(read)
        guard case .waitsForKeyChange(let due)? = flow.notice?.kind else {
            Issue.record("Expected the waiting key's notice, got \(String(describing: flow.notice))"); return
        }
        #expect(abs(due.timeIntervalSince(dueAt)) < 1, "\(due) \(dueAt)")
    }

    // MARK: Bringing records into a library whose key is on a computer

    /// A library the `colophon` CLI made on a computer (its key the library's only key, its law
    /// adopted with the delay a test asks for), and a phone with an earlier library of its own that joined it as a device: the
    /// bring-in in its real order of use. Opt-in, with `KEYS_E2E_CLI` as for the keys journey.
    private final class CLIBringIn {
        let fixture: Fixture
        let relay: RelayHome
        let binary: String
        private(set) var keptID = ""
        let passkey = TestPasskey(rp: "example.org")
        let earlierHome = FlowHome()
        var phone: DeviceApp
        var earlier = ""

        /// `delay`: how long the adopted law makes a change wait, in seconds.
        /// `earlierOwnedHere`: the phone's earlier library was made with this device's owner key. False: with a key that
        /// isn't on this device (a passkey's, say), so the phone holds no owner key until it asks to be one.
        @MainActor init(binary: String, delay: Int = 0, earlierOwnedHere: Bool = true) async throws {
            fixture = try Fixture()
            self.binary = binary
            relay = RelayHome(base: "https://home.test/v1/libraries/home", wallClock: true)
            try relay.start(account: String(repeating: "1", count: 64),
                            provision: #"{"enabled":true,"gate":"open","prefix":"https://home.test/v1/libraries/"}"#)
            phone = fixture.app("Phone", folder: true, items: MemoryKeychainItems())
            let created = try run("computer", ["create", "--home", "https://home.test", "--expires", "1d",
                                               "--namespaces", "reading.saved", "--label", "Reading library"])
            let id = try #require(created["account"] as? String)
            keptID = id

            // The phone's own earlier library, with a saved link, at another home.
            let keptBase = self.keptBase
            let routing = Routing(kept: relay.slotTransport(base: keptBase, slot: id), keptBase: keptBase, other: earlierHome)
            phone = fixture.app("Phone", folder: true, items: MemoryKeychainItems(), transport: routing)
            phone.deviceLabel = "iPhone"
            let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
            let home = earlierHome
            let earlierConfig = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
                try await home.request(account: id, address: earlierPlace)
            }, transport: routing)
            let made = try await ColophonDevice.create(phone, home: earlierConfig,
                                                       owner: earlierOwnedHere ? phone.keychain.ownerKeys : SoftwareKeys())
            earlier = try #require(made.libraryID)
            try await made.ensureCatalog()
            let link = try #require(URL(string: "https://example.org/from-the-phone"))
            _ = try await made.perform(.saveLink(url: link, title: "Saved on the phone"), observed: made.observedRevision)
            try #require(await made.syncNow())
            await made.lock()

            // The phone asks to use the computer's library as a device; the computer lets it in.
            try phone.keychain.deselect(earlier)
            var joining = phone
            joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(id)
            joining.records = .privateContainer(joining.privateContainer)
            // Its other apps open the kept library through the flow, which asks for this device's decisions too.
            joining.namespaces.append(ColophonSession.deviceNamespace)
            joining.deviceNamespaces.append(ColophonSession.deviceNamespace)
            let place = try #require(URL(string: keptBase))
            guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: id, home: place, homeLabel: "Home")
            else { throw SessionError.notReady }
            try run("computer", ["approve", ask.request.base64EncodedString(), "--yes"])
            guard case .opened(let joined) = try await ColophonDevice.open(joining) else { throw SessionError.notReady }
            _ = await joined.syncNow()
            joined.stopSync()
            await joined.lock()
            if delay > 0 {
                // Where changes wait, the shared collections and the phone's access to them are in place before: the
                // computer sets them up as a change of its own, which would wait first.
                let catalog = LibraryCatalog.defaultNamespaces.map(\.namespace)
                for space in catalog { try run("computer", ["namespace", "add", space]) }
                try run("computer", ["access", try #require(joined.memberID), "--write", catalog.joined(separator: ","), "--yes"])
            }
            // The law's delay counts from here on: the phone is in.
            var law = try #require(try run("computer", ["law", "show"])["law"] as? [String: Any])
            law["amendDelay"] = delay
            let lawFile = fixture.root.appendingPathComponent("law.json")
            try JSONSerialization.data(withJSONObject: law).write(to: lawFile)
            try run("computer", ["law", "adopt", lawFile.path])
        }

        var pair: LibraryPair { LibraryPair(source: earlier, kept: keptID) }
        var keptBase: String { "https://home.test/v1/libraries/\(keptID)" }

        func stop() { relay.stop() }

        private func folder(_ dir: String) throws -> URL {
            let root = fixture.root.appendingPathComponent("cli").appendingPathComponent(dir)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            return root
        }
        private func environment(_ root: URL) -> [String: String] {
            ["COLOPHON_TEST_HOME_PORT": String(relay.port), "HOME": root.path,
             "COLOPHON_STAGING_PREFIX": "https://home.test/v1/libraries"]
        }

        @discardableResult
        func run(_ dir: String, _ args: [String], expect: Int32 = 0) throws -> [String: Any] {
            relay.touch()
            let root = try folder(dir)
            let p = Process()
            let out = Pipe(), err = Pipe()
            p.executableURL = URL(fileURLWithPath: binary)
            p.arguments = ["--dir", root.path, "--json"] + args
            p.environment = environment(root)
            p.standardOutput = out
            p.standardError = err
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            _ = err.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            if p.terminationStatus != expect {
                Issue.record("colophon \(args.first ?? "command") exited \(p.terminationStatus): \(String(decoding: data, as: UTF8.self).prefix(400))")
                throw SessionError.notReady
            }
            return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        }

        /// The kept library at the relay, the earlier one at the flow's own test home.
        struct Routing: HomeTransport {
            let kept: any HomeTransport
            let keptBase: String
            let other: any HomeTransport
            func send(_ request: HttpRequest) async throws -> HttpAnswer {
                request.url.hasPrefix(keptBase) ? try await kept.send(request) : try await other.send(request)
            }
        }

        /// The flow on the phone, at the review of the bring-in.
        @MainActor func flowAtReview() async throws -> (DeviceLibraryFlow, CombinePlan) {
            let flow = fixture.flow(phone, named: "Reader", ceremonies: FlowPasskey(passkey: passkey, handle: nil, signsWithoutPRF: true))
            await flow.start()
            guard case .otherLibrary = flow.state else { Issue.record("Expected the gate, got \(flow.state)"); throw SessionError.notReady }
            await flow.continueWithoutCombining()
            let review = try await flow.previewCombineAside(pair)
            return (flow, review)
        }

    }

    /// The phone asks to bring its records in, then the computer makes it a key with one command. The library's rules
    /// make no change wait, so the phone then allows the bring-in itself and the records come in at once. The computer
    /// keeps its key and still reads.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYS_E2E_CLI"] != nil))
    func bringInByTheKeyTheComputerAdded() async throws {
        let world = try await CLIBringIn(binary: try #require(ProcessInfo.processInfo.environment["KEYS_E2E_CLI"]))
        defer { world.stop() }
        let (flow, review) = try await world.flowAtReview()
        defer { flow.session?.stopSync() }
        #expect(!review.canBringIn)
        // The page shows the phone's own earlier library, whose only key is this phone's: it may let devices in.
        #expect(flow.canChangeKeys, "the earlier library's own key is on this phone")

        // 1. The phone asks: the computer holds the only key, so the journey's one path is the keys.
        await flow.bringIn(world.pair)
        let path = try #require(flow.journey?.bringInKeys, "\(String(describing: flow.journey?.step))")
        #expect(path.setup.next == .makeThisDeviceAKey)
        #expect(path.computer != "Reading library" && !path.computer.lowercased().hasPrefix("your "), "\(path.computer)")

        // 2. One command on the computer makes the phone a key.
        await flow.makeThisDeviceAKeyForBringIn()
        let card = try #require(flow.keyApproval)
        let words = card.command.split(separator: " ").map(String.init)
        try #require(words.count == 4 && words[1] == "keys" && words[2] == "add", "\(card.command)")
        try world.run("computer", ["keys", "add", words[3], "--yes"])
        await flow.checkBringInKeys()
        #expect(flow.keyApproval == nil)
        #expect(flow.journey?.bringInKeys == nil, "a key here allows it at once: no computer is needed")
        #expect(flow.journey?.keptDelay == 0)

        // 3. Bring Them In: signed here, it takes effect now.
        await flow.bringIn(world.pair)
        for _ in 0..<3 where flow.journey?.step != .broughtIn { await flow.refreshJourney() }
        if case .waiting(let wait) = flow.journey?.step { Issue.record("The bring-in waited until \(wait.due)") }
        #expect(flow.journey?.step == .broughtIn, "\(String(describing: flow.journey?.step)) notice \(String(describing: flow.notice))")
        let arrived = try #require(flow.session)
        #expect(arrived.libraryID == world.keptID)
        #expect(try await arrived.view(namespace: "reading.saved").range(of: Data("Saved on the phone".utf8)) != nil)
        #expect(arrived.notices.waiting.isEmpty)
        let read = try world.run("computer", ["--as", "\(world.keptID)/device", "read", "reading.saved"])
        #expect(String(decoding: (try? JSONSerialization.data(withJSONObject: read)) ?? Data(), as: UTF8.self).contains("from-the-phone"))
    }

    /// The library's rules make every change wait three days, and the computer already approved the import: it waits. The
    /// phone stays on its earlier library (whose owner key isn't on this phone); the computer then adds the phone's key,
    /// which waits as well. Check Again, and a relaunch, still show the wait and never call this iPhone a key yet.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYS_E2E_CLI"] != nil))
    func aKeyAddedWhileThePermissionWaitsIsNotAKeyYet() async throws {
        let world = try await CLIBringIn(binary: try #require(ProcessInfo.processInfo.environment["KEYS_E2E_CLI"]),
                                         delay: 259_200, earlierOwnedHere: false)
        defer { world.stop() }
        var (flow, _) = try await world.flowAtReview()
        await flow.bringIn(world.pair)
        guard case .approval(let approval) = flow.journey?.step, let command = approval.command else {
            Issue.record("Expected the computer's approval, got \(String(describing: flow.journey?.step))"); return
        }
        let waiting = try world.run("computer", ["approve", try #require(command.split(separator: " ").last.map(String.init)), "--yes"], expect: 2)
        #expect(waiting["reason"] as? String == "importPending", "\(waiting)")
        await flow.refreshJourney()
        guard case .waiting(let wait) = flow.journey?.step else {
            Issue.record("Expected the computer's permission to wait, got \(String(describing: flow.journey?.step))"); return
        }
        #expect(abs(wait.due.timeIntervalSinceNow - 259_200) < 15 * 60, "\(wait.due)")
        #expect(flow.session?.libraryID == world.earlier)

        await flow.makeThisDeviceAKeyForBringIn()
        let words = try #require(flow.keyApproval).command.split(separator: " ").map(String.init)
        let added = try world.run("computer", ["keys", "add", words[3], "--yes"])
        #expect(added["waiting"] as? Bool == true)
        await flow.checkBringInKeys()
        func check(_ moment: String) {
            let path = flow.journey?.bringInKeys
            let rows = path?.setup.keys ?? []
            #expect(!rows.contains { $0.kind == .thisDevice && $0.checked },
                    "\(moment): \(rows.map { "\($0.kind) \($0.name) \($0.checked)" })")
            #expect(rows.filter { $0.kind == .computer }.count == 1, "\(moment): \(rows.map(\.name))")
            #expect(path?.pendingDue == wait.due, "\(moment): \(String(describing: path?.pendingDue))")
            if case .waiting(let still) = flow.journey?.step { #expect(still.due == wait.due, "\(moment): \(still.due)") }
            else { Issue.record("\(moment): expected the wait, got \(String(describing: flow.journey?.step))") }
            #expect(!(path?.computer ?? "").contains("’s") && !(path?.computer ?? "").contains("'s"), "\(moment): \(path?.computer ?? "")")
        }
        check("after Check Again")
        #expect(flow.session?.libraryID == world.earlier)

        // A relaunch reads the same.
        flow.session?.stopSync()
        await flow.session?.lock()
        flow = world.fixture.flow(world.phone, named: "Reader",
                                  ceremonies: FlowPasskey(passkey: world.passkey, handle: nil, signsWithoutPRF: true))
        await flow.start()
        for _ in 0..<3 where flow.journey?.bringInKeys == nil { await flow.refreshJourney() }
        check("after a relaunch")
        flow.session?.stopSync()
    }

    /// Taupe's walk (Dec 13): Not Now, then a relaunch opens on Found; Bring Them In, the review, Bring Them In, and
    /// Make This iPhone a Key shows the command (it did nothing). After keys add and Check Again this
    /// iPhone is a key, and allows the bring-in itself.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYS_E2E_CLI"] != nil))
    func makeThisDeviceAKeyFromFoundAtLaunch() async throws {
        let world = try await CLIBringIn(binary: try #require(ProcessInfo.processInfo.environment["KEYS_E2E_CLI"]),
                                         earlierOwnedHere: false)
        defer { world.stop() }
        let (first, _) = try await world.flowAtReview()
        first.session?.stopSync()
        await first.session?.lock()

        let flow = world.fixture.flow(world.phone, named: "Reader",
                                      ceremonies: FlowPasskey(passkey: world.passkey, handle: nil, signsWithoutPRF: true))
        defer { flow.session?.stopSync() }
        await flow.start()
        for _ in 0..<3 where flow.journey?.plan == nil { await flow.refreshJourney() }
        #expect(flow.journey?.pair == world.pair, "\(flow.state) \(String(describing: flow.journey?.step))")
        _ = try await flow.previewCombineAside(world.pair)
        await flow.bringIn(world.pair)
        #expect(flow.journey?.bringInKeys?.setup.next == .makeThisDeviceAKey,
                "\(String(describing: flow.journey?.bringInKeys?.setup.next))")
        await flow.makeThisDeviceAKeyForBringIn()
        let approval = try #require(flow.keyApproval, "notice \(String(describing: flow.notice))")
        #expect(!approval.computer.contains("’s") && !approval.computer.contains("'s"), "\(approval.computer)")
        let words = approval.command.split(separator: " ").map(String.init)
        try world.run("computer", ["keys", "add", words[3], "--yes"])
        await flow.checkBringInKeys()
        #expect(flow.keyApproval == nil)
        #expect(flow.journey?.bringInKeys == nil, "a key here allows it at once: no computer is needed")
        let terms = try #require(flow.bringInTerms(for: try await flow.previewCombineAside(world.pair)))
        #expect(terms.route == .thisDevice && terms.atOnce, "\(terms.route)")
    }

    final class Fixture {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let items = MemoryKeychainItems()
        let home = SimHome()
        let homeBase: URL

        init(expiring: Bool = false, at place: String? = nil) throws {
            let base = place ?? (expiring ? "https://localhost/v1/libraries/" : "https://home.example/libraries/")
            homeBase = try #require(URL(string: base))
        }

        deinit { try? FileManager.default.removeItem(at: root) }

        func keychain(_ items: MemoryKeychainItems) -> DeviceKeychain {
            DeviceKeychain(accessGroup: "test.library-flow", backend: .software, items: items)
        }

        func app(_ name: String, folder: Bool = false, items: MemoryKeychainItems? = nil,
                 records: StorageLocation? = nil, transport: (any HomeTransport)? = nil) -> DeviceApp {
            let container = root.appendingPathComponent(name)
            let medium: StorageLocation = folder ? .folder(container.appendingPathComponent("records")) : .memory(MemoryMedium())
            return DeviceApp(deviceLabel: "Test device", namespaces: ["reading.saved"], deviceNamespaces: ["reading.saved"],
                             libraryNamespaces: ["reading.saved"], records: records ?? medium,
                             privateContainer: container.appendingPathComponent("private"), keychain: keychain(items ?? self.items),
                             homeTransport: transport)
        }

        @MainActor func flow(_ app: DeviceApp, named name: String,
                             ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies(),
                             testLibraryExpiry: Duration? = nil,
                             homeRequest: (@Sendable (String, URL) async throws -> Data)? = nil) -> DeviceLibraryFlow {
            #if DEBUG
            var settings = LibraryFlowSettings(appName: name, defaultHomeBase: homeBase, defaultHomeLabel: "Home",
                                               relyingParty: "example.org", now: app.now, homeRequest: homeRequest)
            settings.testLibraryExpiry = testLibraryExpiry
            settings.deviceKind = "iPhone"
            #else
            var settings = LibraryFlowSettings(appName: name, defaultHomeBase: homeBase, defaultHomeLabel: "Home",
                                               relyingParty: "example.org", now: app.now, homeRequest: homeRequest)
            settings.deviceKind = "iPhone"
            #endif
            return DeviceLibraryFlow(app: app, settings: settings, ceremonies: ceremonies)
        }

        @MainActor func libraryWithPasskey(_ passkey: TestPasskey) async throws -> (String, SimHome) {
            let app = app("Owner")
            let session = try await ColophonDevice.create(app, home: nil, owner: app.keychain.ownerKeys)
            let account = try #require(session.libraryID)
            let endpoint = homeBase.appendingPathComponent(account)
            let home = SimHome(base: endpoint.absoluteString)
            let configuration = HomeConfiguration(endpoint: endpoint, request: { account in
                home.setAccount(account)
                return try home.memberRequest(account: account, createdMs: home.now())
            }, transport: home)
            let appointment = try await session.appointHomes([configuration],
                adding: (key: passkey, label: "LUFF library December 2026", roles: [.approve, .control, .recover]))
            #expect(appointment == .done)
            #expect(await session.syncNow())
            await session.lock()
            return (account, home)
        }

        /// A local address can be available before the first head reaches the home.
        @MainActor func publishedAddress(of owner: DeviceLibraryFlow) async throws -> String {
            let session = try #require(owner.session)
            try #require(await session.syncNow())
            return try #require(owner.libraryAddress)
        }

        @MainActor func createHostedLibrary(in app: DeviceApp, withItem: Bool = false, home: SimHome? = nil) async throws {
            let home = home ?? self.home
            let endpoint = try #require(URL(string: home.base + "/"))
            let configuration = HomeConfiguration(endpoint: endpoint, request: { account in
                home.setAccount(account)
                return try home.memberRequest(account: account, createdMs: home.now())
            }, transport: home)
            let session = try await ColophonDevice.create(app, home: configuration, owner: app.keychain.ownerKeys)
            if withItem {
                let link = try #require(URL(string: "https://example.org"))
                _ = try await session.perform(try .saveLink(url: link, title: "Hosted library record"), observed: session.observedRevision)
            }
            await session.lock()
        }

        @MainActor func existingLibrary(in app: DeviceApp, hosted: Bool,
                                       roles: [ControllerRole] = [.control, .approve, .recover]) async throws -> (ColophonSession, ExistingLibrary) {
            let owner = SoftwareKeys()
            let home = self.home
            let endpoint = try #require(URL(string: home.base + "/"))
            let configuration = HomeConfiguration(endpoint: endpoint, label: "Existing home", request: { account in
                home.setAccount(account)
                return try home.memberRequest(account: account, createdMs: home.now())
            }, transport: home)
            let old = ColophonSession(configuration: SessionConfiguration(memberLabel: "Taupe", memberKind: .app,
                namespaces: app.namespaces, location: app.records, privateContainer: root.appendingPathComponent("old-session"),
                keys: SoftwareKeys(), ownerController: owner, homes: hosted ? [configuration] : [], createWithoutHome: !hosted,
                deviceSecrets: MemoryDeviceSecrets(), history: .members, now: app.now))
            await old.create()
            let account = try #require(old.libraryID)
            let oldMemberID = try #require(old.memberID)
            let link = try #require(URL(string: "https://example.org/original"))
            _ = try await old.perform(try .saveLink(url: link, title: "Original saved link"), observed: old.observedRevision)
            if hosted { try #require(await old.syncNow()) }
            let existing = ExistingLibrary(account: account,
                                           home: hosted ? endpoint : nil, homeLabel: configuration.label, oldMemberID: oldMemberID) { raw, sharedOwner in
                await old.unlock()
                let request = try accountRequestInfo(raw: raw)
                try #require(request.kind == .device)
                if !old.members.contains(where: { $0.id == request.member && $0.revokedAt == nil }) {
                    let scanned = try await old.scanRequest(raw)
                    try await old.approve(scanned.request, pairing: scanned.pairing)
                }
                let ownerID = try await KeyCustody.keyID(of: sharedOwner)
                if hosted { try #require(await old.syncNow()) }
                if !old.libraryKeys.contains(where: { $0.id == ownerID && $0.hasSlot && !$0.provisional }) {
                    try await old.addController(sharedOwner, label: "Test device (shared)", roles: roles)
                }
                if hosted { try #require(await old.syncNow()) }
                if hosted {
                    if old.libraryKeys.contains(where: { $0.id == ownerID && !$0.provisional && !$0.hasSlot }) {
                        try await old.addController(sharedOwner, label: "Test device (shared)", roles: roles)
                        try #require(await old.syncNow())
                    }
                }
                await old.lock()
            }
            return (old, existing)
        }

        func archive(for name: String) throws -> FolderMedium {
            let parent = root.appendingPathComponent(name)
            let folders = try FileManager.default.contentsOfDirectory(at: parent, includingPropertiesForKeys: nil)
            return FolderMedium(folder: try #require(folders.first { $0.lastPathComponent.hasPrefix("records set aside ") }))
        }
    }

    /// Accepts every request and never answers (the request ends only when its task is cancelled), until `answer()`:
    /// then it passes requests to the home behind it.
    /// A home behind a real socket: it takes the connection and the request, and never answers. The app's own transport
    /// sends there.
    private final class HungHome: HomeTransport, @unchecked Sendable {
        private let listener: NWListener
        private let lock = NSLock()
        private var held: [NWConnection] = []
        private let inner = URLSessionHomeTransport(allowingLoopbackHTTP: true)

        init() async throws {
            let parameters = NWParameters.tcp
            parameters.requiredInterfaceType = .loopback
            listener = try NWListener(using: parameters)
            listener.newConnectionHandler = { [weak self] connection in
                connection.start(queue: .global())
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, _ in
                    guard data != nil, let self else { return }
                    self.lock.withLock { self.held.append(connection) }
                }
            }
            listener.start(queue: .global())
            for _ in 0..<250 where (listener.port?.rawValue ?? 0) == 0 { try await Task.sleep(for: .milliseconds(20)) }
            try #require((listener.port?.rawValue ?? 0) != 0)
        }

        func untilHeld() async throws {
            for _ in 0..<250 where lock.withLock({ held.isEmpty }) { try await Task.sleep(for: .milliseconds(20)) }
            try #require(!lock.withLock { held.isEmpty }, "the request reached the home")
        }
        func stop() { listener.cancel(); lock.withLock { held.forEach { $0.cancel() } } }

        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            var parts = try #require(URLComponents(string: request.url))
            parts.scheme = "http"; parts.host = "127.0.0.1"; parts.port = Int(try #require(listener.port).rawValue)
            return try await inner.send(HttpRequest(ticket: request.ticket, home: request.home, method: request.method, url: try #require(parts.string),
                                                    headers: request.headers, body: request.body))
        }
    }

    /// A home that takes its time over the first request, longer than a launch waits for it.
    private actor SlowAtFirst: HomeTransport {
        private let home: any HomeTransport
        private var wait: Duration?
        init(_ home: any HomeTransport, by wait: Duration) { self.home = home; self.wait = wait }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            if let first = wait { wait = nil; try await Task.sleep(for: first) }
            return try await home.send(request)
        }
    }

    private actor SilentHome: HomeTransport {
        let home: any HomeTransport
        private(set) var requests = 0
        private(set) var waiting = 0
        private var answering = false
        init(answering home: any HomeTransport) { self.home = home }

        private var waiters: [CheckedContinuation<Void, Never>] = []

        func answer() { answering = true }
        /// Returns once a request is waiting on this home (the launch's pass may start after the open library shows).
        func untilWaiting() async {
            if waiting > 0 { return }
            await withCheckedContinuation { waiters.append($0) }
        }
        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            requests += 1
            if answering { return try await home.send(request) }
            waiting += 1
            defer { waiting -= 1 }
            for waiter in waiters { waiter.resume() }
            waiters = []
            try await Task.sleep(for: .seconds(3_600))
            throw CancellationError()
        }
    }

    private actor OfflineHome: HomeTransport {
        private(set) var requests = 0

        func send(_ request: HttpRequest) async throws -> HttpAnswer {
            requests += 1
            throw HomeTransportError.offline("test home is offline")
        }
    }
}

/// A shared keychain whose library note still names an older history until that history has been read: then the current
/// note shows. It puts another app's publish exactly between a sibling's import and its own publish, with no timing.
private final class NoteMovesAfterHistoryRead: KeychainItemStore, @unchecked Sendable {
    private let inner: MemoryKeychainItems
    private let note: KeychainItem
    private let olderNote: Data
    private let olderDigest: String
    private let lock = NSLock()
    private var olderRead = false
    var moved: Bool { lock.withLock { olderRead } }

    init(_ inner: MemoryKeychainItems, note: KeychainItem, olderNote: Data, olderDigest: String) {
        self.inner = inner; self.note = note; self.olderNote = olderNote; self.olderDigest = olderDigest
    }

    func read(_ item: KeychainItem) throws -> SecretBytes? {
        if item == note, !moved { return SecretBytes(copying: olderNote) }
        let value = try inner.read(item)
        if item.service.hasSuffix(".authority"), item.account?.hasPrefix(olderDigest + ".") == true { lock.withLock { olderRead = true } }
        return value
    }
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus { inner.add(item, secret: secret, tag: tag) }
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        inner.update(item, data: data, matchingTag: matchingTag, newTag: newTag)
    }
    func remove(_ item: KeychainItem) throws { try inner.remove(item) }
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus { inner.remove(item, matchingTag: matchingTag) }
    func replace(_ item: KeychainItem, with secret: SecretBytes) throws { try inner.replace(item, with: secret) }
}
#endif

private extension [LibraryKey] {
    /// The keys without the date each was added: that date arrives once the history is read, after the flow opens.
    var undated: [LibraryKey] { map { key in var key = key; key.made = nil; return key } }
}

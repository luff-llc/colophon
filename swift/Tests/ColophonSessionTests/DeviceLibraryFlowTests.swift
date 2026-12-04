import Foundation
import Testing
import ColophonKeys
@testable import ColophonSession

#if DEBUG || targetEnvironment(simulator)
@MainActor struct DeviceLibraryFlowTests {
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

    @Test func recordsOfAnotherLibraryAreMovedBeforeOpeningTheCurrentLibrary() async throws {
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
        #expect(flow.session == nil)
        await flow.setAsideAndContinue()
        #expect(flow.state == .open(.sharedWithOtherApps(otherApps: ["Current"], protection: .thisDeviceOnly)))
        #expect(flow.session?.libraryID == second.libraryID)
        #expect(try fixture.archive(for: "First").listing(prefix: "authority/").isEmpty == false)
        await flow.session?.lock()
        await second.lock()
    }

    @Test func verifiedRevocationSettlesAsRemoved() async throws {
        let fixture = try Fixture()
        let app = fixture.app("First")
        let original = fixture.flow(app, named: "First")
        await original.start()
        let session = try #require(original.session)
        let member = try #require(session.memberID)
        try await session.revoke(memberID: member)
        await session.lock()

        let flow = fixture.flow(app, named: "First")
        await flow.start()
        #expect(flow.state == .removed(RemovedDevice(since: nil, canStillRead: false)))
        #expect(flow.session == nil)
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
        #expect(flow.isOffline)
        #expect(flow.notice?.kind == .notSyncing)
        #expect(await transport.requests > 0)
        await flow.session?.lock()
    }

    @Test func anOfflineHomeWithoutLocalRecordsIsUnreachable() async throws {
        let fixture = try Fixture()
        try await fixture.createHostedLibrary(in: fixture.app("First"))
        let flow = fixture.flow(fixture.app("Second", transport: OfflineHome()), named: "Second")
        await flow.start()
        #expect(flow.state == .unreachable)
        #expect(flow.session == nil)
        #expect(flow.notice?.kind == .notSyncing)
    }

    @Test func anUnavailableRecordStoreIsNeverTreatedAsEmpty() async throws {
        let fixture = try Fixture()
        let medium = MemoryMedium()
        medium.setFault(.throwOnListing("private storage diagnostic"))
        let app = fixture.app("First", records: .memory(medium))
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        #expect(flow.state == .unreachable)
        #expect(flow.notice?.kind == .couldNotFinish)
        #expect(try app.keychain.account() == nil)
        #expect(try !app.keychain.hasMemberKey())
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
        let refused = try #require(await flow.read(code: code))
        await flow.refuse(refused)
        #expect(!flow.devices.contains { $0.id == refused.id })
        let asking = try #require(await flow.read(code: code))
        await flow.allow(asking)
        #expect(flow.devices.contains { $0.id == asking.id && !$0.isThisDevice })
        await session.lock()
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
        clock.advance(7 * 86_400_000)
        #expect(first.passkeyNudgeDue)
        first.passkeyNudgeShown()
        await session.lock()

        let reopened = DeviceLibraryFlow(app: app, settings: settings)
        await reopened.start()
        #expect(!reopened.passkeyNudgeDue)
        for _ in 0..<2 {
            clock.advance(32 * 86_400_000)
            #expect(reopened.passkeyNudgeDue)
            reopened.passkeyNudgeShown()
        }
        clock.advance(32 * 86_400_000)
        #expect(!reopened.passkeyNudgeDue)
        await reopened.leave()
        #expect(reopened.session == nil)
        #expect(try app.keychain.account() == nil)
        #expect(try app.keychain.hasOwnerKey())
        #expect(try fixture.archive(for: "First").listing().contains { $0.path.hasPrefix("ops/") })
    }

    private actor FlowPasskey: WebAuthnCeremonies {
        let passkey: TestPasskey
        let handle: Data?
        private(set) var quietRequests: [Bool] = []
        nonisolated var supportsSecurityKeys: Bool { false }

        init(passkey: TestPasskey, handle: Data?) { self.passkey = passkey; self.handle = handle }
        nonisolated func supportsPRF(kind: CredentialKind) -> Bool { true }
        func register(kind: CredentialKind, rpID: String, userID: Data, userName: String, challenge: Data) throws -> Registration {
            throw KeyProviderError.unsupportedHere
        }
        func assertDiscoverable(rpID: String, challenge: Data, requireVerification: Bool,
                                preferImmediatelyAvailableCredentials: Bool) async throws -> AssertionResult {
            quietRequests.append(preferImmediatelyAvailableCredentials)
            guard handle != nil else {
                throw preferImmediatelyAvailableCredentials ? KeyProviderError.credentialMissing : KeyProviderError.cancelled
            }
            return try await assert(kind: .passkey, rpID: rpID, credential: passkey.credential,
                                    challenge: challenge, prfSalt: nil, requireVerification: requireVerification)
        }
        func assert(kind: CredentialKind, rpID: String, credential: Data, challenge: Data, prfSalt: Data?,
                    requireVerification: Bool) async throws -> AssertionResult {
            guard rpID == passkey.rp, credential == passkey.credential, requireVerification else {
                throw KeyProviderError.credentialMissing
            }
            let text = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            let assertion = try passkey.assert(from: "https://\(rpID)", challenge: text, prfSalt: prfSalt)
            return AssertionResult(credentialID: credential, signature: assertion.signature,
                                   authenticatorData: try #require(assertion.authenticatorData),
                                   clientData: try #require(assertion.clientData), prfOutput: assertion.prf, userHandle: handle)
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

    private final class Fixture {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let items = MemoryKeychainItems()
        let home = SimHome()
        let homeBase: URL

        init() throws {
            homeBase = try #require(URL(string: "https://home.example/libraries/"))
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
                             ceremonies: any WebAuthnCeremonies = SystemWebAuthnCeremonies()) -> DeviceLibraryFlow {
            DeviceLibraryFlow(app: app, settings: LibraryFlowSettings(appName: name, defaultHomeBase: homeBase,
                                                                     defaultHomeLabel: "Home", relyingParty: "example.org"),
                              ceremonies: ceremonies)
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

        @MainActor func createHostedLibrary(in app: DeviceApp, withItem: Bool = false) async throws {
            let home = self.home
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

        func archive(for name: String) throws -> FolderMedium {
            let parent = root.appendingPathComponent(name)
            let folders = try FileManager.default.contentsOfDirectory(at: parent, includingPropertiesForKeys: nil)
            return FolderMedium(folder: try #require(folders.first { $0.lastPathComponent.hasPrefix("records set aside ") }))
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
#endif

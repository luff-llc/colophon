import Foundation
import Testing
@testable import ColophonSession

#if DEBUG || targetEnvironment(simulator)
@MainActor struct DeviceLibraryFlowTests {
    @Test func emptyLaunchCreatesSilentlyWithSeparateOwnerAndMemberKeys() async throws {
        let fixture = try Fixture()
        let transport = OfflineHome()
        let app = fixture.app("First", transport: transport)
        let flow = fixture.flow(app, named: "First")
        await flow.start()
        #expect(flow.state == .open(.created))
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

        @MainActor func flow(_ app: DeviceApp, named name: String) -> DeviceLibraryFlow {
            DeviceLibraryFlow(app: app, settings: LibraryFlowSettings(appName: name, defaultHomeBase: homeBase,
                                                                     defaultHomeLabel: "Home", relyingParty: "example.org"))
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

import CryptoKit
import Foundation
import Security
import Testing
@testable import ColophonSession

final class MemoryKeychainItems: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [KeychainItem: (secret: SecretBytes, tag: Data?)] = [:]

    var isEmpty: Bool { lock.withLock { entries.isEmpty } }

    func read(_ item: KeychainItem) throws -> SecretBytes? { lock.withLock { entries[item]?.secret } }

    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus {
        lock.withLock {
            guard entries[item] == nil else { return errSecDuplicateItem }
            entries[item] = (secret, tag)
            return errSecSuccess
        }
    }

    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        lock.withLock {
            guard entries[item]?.tag == matchingTag else { return errSecItemNotFound }
            entries[item] = (SecretBytes(copying: data), newTag)
            return errSecSuccess
        }
    }

    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus {
        lock.withLock {
            guard entries[item]?.tag == matchingTag else { return errSecItemNotFound }
            entries[item] = nil
            return errSecSuccess
        }
    }

    func remove(_ item: KeychainItem) throws {
        lock.withLock {
            entries = entries.filter { key, _ in
                key.service != item.service || key.accessGroup != item.accessGroup || (item.account != nil && key.account != item.account)
            }
        }
    }
}

/// An owner key that stops answering while its phone is locked.
private final class LockingKeys: AsyncKeyProvider, @unchecked Sendable {
    private let base = SoftwareKeys(), lock = NSLock()
    private var locked = false
    var isLocked: Bool {
        get { lock.withLock { locked } }
        set { lock.withLock { locked = newValue } }
    }
    private func check() throws { if isLocked { throw KeyError.secureEnclaveUnavailable } }
    func publicKeys() async throws -> KeyPublicPoints { try await base.publicKeys() }
    func sign(body: Data) async throws -> Data { try check(); return try await base.sign(body: body) }
    func sharedSecret(peer: Data) async throws -> SecretBytes { try check(); return try await base.sharedSecret(peer: peer) }
}

@MainActor struct DeviceMembershipTests {
    #if DEBUG || targetEnvironment(simulator)
    /// The phone locks while the home answers, so the owner key refuses the rest of the setup: nothing of the unfinished
    /// library is kept, and creating again once it is unlocked works.
    @Test(.timeLimit(.minutes(5))) func aLockedPhoneDuringCreationLeavesNothingBehind() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let base = "https://device-membership.test/v1/accounts/locked"
        let relay = RelayHome(base: base)
        defer { relay.stop() }
        let owner = LockingKeys()
        let app = DeviceApp(deviceLabel: "Phone", namespaces: ["notes"], deviceNamespaces: ["notes"], libraryNamespaces: ["notes"],
                            records: .folder(root.appendingPathComponent("records")), privateContainer: root.appendingPathComponent("session"),
                            keychain: DeviceKeychain(accessGroup: "test.device", backend: .software, items: MemoryKeychainItems()),
                            homeTransport: relay.transport())
        let endpoint = try #require(URL(string: base + "/"))
        let locking = HomeConfiguration(endpoint: endpoint, request: { account in
            owner.isLocked = true
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())
        await #expect(throws: SessionError.notReady) { _ = try await ColophonDevice.create(app, home: locking, owner: owner) }
        #expect(owner.isLocked)
        #expect(try app.records.resolve().listing().isEmpty)
        #expect(try app.keychain.account() == nil)

        owner.isLocked = false
        let home = HomeConfiguration(endpoint: endpoint, request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())
        let session = try await ColophonDevice.create(app, home: home, owner: owner)
        defer { session.stopSync() }
        #expect(session.phase == .ready)
        try await publish(session)
    }

    @Test(.timeLimit(.minutes(10))) func appsShareOneDeviceGrantAndAnotherDeviceCanJoin() async throws {
        let namespaces = ["notes", "reading.saved"]
        let base = "https://device-membership.test/v1/accounts/swift"
        let endpoint = try #require(URL(string: base + "/"))
        let relay = RelayHome(base: base)
        defer { relay.stop() }
        let transport = relay.transport()
        let home = HomeConfiguration(endpoint: endpoint, request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: transport)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let items = MemoryKeychainItems()
        func app(_ name: String, namespace: String, items: MemoryKeychainItems) -> DeviceApp {
            let folder = root.appendingPathComponent(name)
            return DeviceApp(deviceLabel: name, namespaces: [namespace], deviceNamespaces: namespaces, libraryNamespaces: namespaces,
                             records: .folder(folder.appendingPathComponent("records")), privateContainer: folder.appendingPathComponent("session"),
                             keychain: DeviceKeychain(accessGroup: "test.device", backend: .software, items: items), homeTransport: transport)
        }
        let a = app("A", namespace: "notes", items: items)
        let b = app("B", namespace: "reading.saved", items: items)
        guard case .noAccount = try await ColophonDevice.open(a) else {
            Issue.record("expected a device without an account")
            return
        }
        let owner = try await ColophonDevice.create(a, home: home, owner: SoftwareKeys())
        defer { owner.stopSync() }
        try await publish(owner)

        #expect(try b.records.resolve().listing().isEmpty)
        guard case .opened(let sibling) = try await ColophonDevice.open(b) else {
            Issue.record("expected app B to open with the existing device grant")
            return
        }
        defer { sibling.stopSync() }
        #expect(sibling.memberID == owner.memberID)
        #expect(Set(owner.namespaceRevisions.keys) == ["notes", "colophon.authority"])
        #expect(Set(sibling.namespaceRevisions.keys) == ["reading.saved", "colophon.authority"])
        let devices = sibling.members.filter { !$0.home }
        #expect(devices.count == 1)
        #expect(devices.first?.kind == .device)
        #expect(devices.first?.grant?.namespaces == namespaces)
        let link = try #require(URL(string: "https://example.org"))
        let receipt = try await sibling.perform(try .saveLink(url: link, title: "From B"), observed: sibling.observedRevision)
        guard case .saved = receipt else {
            Issue.record("expected app B to write with the device grant")
            return
        }

        let other = app("Other device", namespace: "notes", items: MemoryKeychainItems())
        let account = try #require(owner.libraryID)
        guard case .waiting(let request) = try await ColophonDevice.join(other, account: account, home: endpoint, homeLabel: home.label) else {
            Issue.record("expected a new device to wait for approval")
            return
        }
        #expect(try other.keychain.account()?.account == account)
        #expect(request.memberID != owner.memberID)
        let scanned = try await owner.scanRequest(request.request)
        try await owner.approve(scanned.request, pairing: scanned.pairing)
        try await publish(owner)
        guard case .opened(let joined) = try await ColophonDevice.open(other) else {
            Issue.record("expected the approved device to open")
            return
        }
        defer { joined.stopSync() }
        #expect(joined.phase == .ready)
        #expect(joined.memberID == request.memberID)
        #expect(joined.members.first { $0.id == request.memberID }?.grant?.namespaces == namespaces)

        owner.stopSync()
        sibling.stopSync()
        try await ColophonDevice.leave(a)
        guard case .noAccount = try await ColophonDevice.open(b) else {
            Issue.record("leaving should clear the shared account note")
            return
        }
    }
    #endif

    /// Reads the made keys back from the enclave, so a protection dropped on the way there fails here.
    @Test(.enabled(if: SecureEnclave.isAvailable))
    func theMemberKeyWorksFromTheFirstUnlockAndTheOwnerKeyOnlyWhileUnlocked() async throws {
        let items = MemoryKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "test.protection", backend: .secureEnclave, items: items)
        _ = try await keychain.keys.publicKeys()
        _ = try await keychain.ownerKeys.publicKeys()
        for (account, expected) in [("member", kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly),
                                    ("owner", kSecAttrAccessibleWhenUnlockedThisDeviceOnly)] {
            let item = KeychainItem(service: "works.luff.colophon.device", account: account, accessGroup: "test.protection")
            let stored = try #require(try items.read(item)).withUnsafeBytes { [UInt8]($0) }
            // [version][backend 0: enclave][u16 length][signing][u16 length][agreement] (`KeychainKeys`).
            #expect(stored[1] == 0)
            let signing = Int(stored[2]) << 8 | Int(stored[3])
            for reference in [Data(stored[4..<(4 + signing)]), Data(stored[(6 + signing)...])] {
                #expect(try protection(ofEnclaveKey: reference) == expected as String, "the \(account) key")
            }
        }
    }

    /// The accessibility class in an enclave key's own access control, whose description starts with it.
    private func protection(ofEnclaveKey reference: Data) throws -> String {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, "toid" as CFString: reference,
        ]
        let key = try #require(SecKeyCreateWithData(Data() as CFData, attributes as CFDictionary, nil))
        let access = try #require((SecKeyCopyAttributes(key) as? [CFString: Any])?[kSecAttrAccessControl])
        let shown = String(describing: access)
        let start = try #require(shown.range(of: "SecAccessControlRef: ")).upperBound
        return String(shown[start...].prefix { $0 != ";" && $0 != ">" })
    }

    @Test func theAccountNoteKeepsOtherLibrariesWhenTheCurrentLibraryChanges() throws {
        let items = MemoryKeychainItems()
        let first = DeviceKeychain(accessGroup: "test.device", backend: .secureEnclave, items: items)
        let second = DeviceKeychain(accessGroup: "test.device", backend: .secureEnclave, items: items)
        let home = try #require(URL(string: "https://device-membership.test"))
        let original = DeviceAccount(account: String(repeating: "a", count: 64), home: home, homeLabel: "Home")
        try first.setAccount(original)
        try second.setAccount(DeviceAccount(account: original.account, home: home, homeLabel: "Renamed"))
        #expect(try first.account()?.homeLabel == "Renamed")
        let other = DeviceAccount(account: String(repeating: "b", count: 64), home: home, homeLabel: "Other")
        #expect(throws: SessionError.destinationChanged) { try second.setAccountForOpening(other) }
        #expect(try first.account()?.account == original.account)
        try second.setAccount(other)
        #expect(try first.account() == other)

        let item = KeychainItem(service: "works.luff.colophon.device", account: "account", accessGroup: "test.device")
        let saved = try #require(try items.read(item))
        struct SavedNote: Decodable {
            let accounts: [DeviceAccount]
            let current: String
        }
        let note = try JSONDecoder().decode(SavedNote.self, from: saved.withUnsafeBytes { Data($0) })
        #expect(note.current == other.account)
        #expect(note.accounts.map(\.account) == [original.account, other.account])
        #expect(note.accounts.first?.homeLabel == "Renamed")
        try second.forget()
        #expect(try first.account() == nil)
    }

    #if DEBUG || targetEnvironment(simulator)
    private func publish(_ session: ColophonSession) async throws {
        for _ in 0..<40 {
            if await session.syncNow(), session.homeIssues.isEmpty, session.homeFaults.isEmpty { return }
            try await Task.sleep(for: .milliseconds(150))
        }
        throw StorageError.unavailable("Home did not settle: \(session.homeIssues), \(session.homeFaults)")
    }
    #endif
}

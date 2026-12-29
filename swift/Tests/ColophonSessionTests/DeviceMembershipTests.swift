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

    func replace(_ item: KeychainItem, with secret: SecretBytes) throws {
        try lock.withLock {
            guard let held = entries[item] else { throw StorageError.unavailable("Keychain: \(errSecItemNotFound)") }
            entries[item] = (secret, held.tag)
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

/// A keychain where one item can't be read, isn't there any more or can't be removed, from the moment a test says so.
final class FaultyKeychainItems: KeychainItemStore, @unchecked Sendable {
    enum Fault { case unreadable, gone, unremovable }
    private let inner = MemoryKeychainItems()
    private let lock = NSLock()
    private var fault: (account: String, kind: Fault)?
    private var readsLeft = 0
    private var reached = false
    /// Something met the fault since it was set.
    var wasMet: Bool { lock.withLock { reached } }

    /// `after`: so many reads of it still work.
    func fail(_ account: String, _ kind: Fault, after reads: Int = 0) {
        lock.withLock { fault = (account, kind); readsLeft = reads; reached = false }
    }
    func mend() { lock.withLock { fault = nil } }
    private func fault(of item: KeychainItem) -> Fault? { lock.withLock { fault?.account == item.account ? fault?.kind : nil } }

    func read(_ item: KeychainItem) throws -> SecretBytes? {
        let worksStill = lock.withLock {
            guard fault?.account == item.account else { return false }
            if readsLeft > 0 { readsLeft -= 1; return true }
            reached = true
            return false
        }
        if worksStill { return try inner.read(item) }
        switch fault(of: item) {
        case .unreadable: throw StorageError.unavailable("Keychain: \(errSecInteractionNotAllowed)")
        case .gone: return nil
        default: return try inner.read(item)
        }
    }
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus { inner.add(item, secret: secret, tag: tag) }
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        inner.update(item, data: data, matchingTag: matchingTag, newTag: newTag)
    }
    func replace(_ item: KeychainItem, with secret: SecretBytes) throws { try inner.replace(item, with: secret) }
    func remove(_ item: KeychainItem) throws {
        if case .unremovable = fault(of: item) { throw StorageError.unavailable("Keychain: \(errSecInteractionNotAllowed)") }
        try inner.remove(item)
    }
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus { inner.remove(item, matchingTag: matchingTag) }
}

@MainActor struct DeviceMembershipTests {
    #if DEBUG || targetEnvironment(simulator)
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
        let counts = { try FileManager.default.contentsOfDirectory(atPath: a.privateContainer.path).filter { $0.hasPrefix("pairing-ledger-") } }
        #expect(try !counts().isEmpty, "the owner let another device in")
        try await ColophonDevice.leave(a)
        #expect(try counts().isEmpty)
        guard case .noAccount = try await ColophonDevice.open(b) else {
            Issue.record("leaving should clear the shared account note")
            return
        }
    }
    #endif

    /// Handles the enclave refuses stand in for a locked device: the key's ID is still known, and it signs nothing. Public
    /// keys of another key that was there before count for nothing.
    @Test func theOwnerKeyIsKnownWhileItCannotSign() async throws {
        let items = MemoryKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "test.locked", backend: .secureEnclave, items: items)
        let expected = try await SoftwareKeys().publicKeys()
        let stored = Data([1, 0, 0, 1, 7, 0, 1, 7])
        #expect(items.add(Self.item("owner", "test.locked"), secret: SecretBytes(copying: stored), tag: nil) == errSecSuccess)
        let beside = Data(SHA256.hash(data: stored)) + expected.signing + expected.agreement
        #expect(items.add(Self.item("owner.public", "test.locked"), secret: SecretBytes(copying: beside), tag: nil) == errSecSuccess)
        let known = try await keychain.ownerKeys.publicKeys()
        #expect(known.signing == expected.signing && known.agreement == expected.agreement)
        await #expect(throws: (any Error).self) { _ = try await keychain.ownerKeys.sign(body: Data([1])) }

        try items.remove(Self.item("owner", "test.locked"))
        let other = SecretBytes(copying: Data([1, 0, 0, 1, 8, 0, 1, 8]))
        #expect(items.add(Self.item("owner", "test.locked"), secret: other, tag: nil) == errSecSuccess)
        await #expect(throws: (any Error).self) { _ = try await keychain.ownerKeys.publicKeys() }
    }

    /// A keychain that can't be read, as before the first unlock, never leads to a second owner key.
    @Test func aKeyThatCannotBeReadIsNotReplaced() async throws {
        #expect(try KeychainSecret.found(errSecSuccess))
        #expect(try !KeychainSecret.found(errSecItemNotFound))
        for status in [errSecInteractionNotAllowed, errSecAuthFailed, errSecNotAvailable, OSStatus(-99_999)] {
            #expect(throws: (any Error).self) { _ = try KeychainSecret.found(status) }
        }
        let items = UnreadableItems()
        let keychain = DeviceKeychain(accessGroup: "test.unreadable", backend: .secureEnclave, items: items)
        await #expect(throws: (any Error).self) { _ = try await keychain.ownerKeys.publicKeys() }
        await #expect(throws: (any Error).self) { _ = try await keychain.ownerKeys.sign(body: Data([1])) }
        #expect(items.added == 0)
    }

    private final class UnreadableItems: KeychainItemStore, @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var added: Int { lock.withLock { count } }
        func read(_ item: KeychainItem) throws -> SecretBytes? { throw StorageError.unavailable("Keychain: \(errSecInteractionNotAllowed)") }
        func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus { lock.withLock { count += 1 }; return errSecSuccess }
        func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus { errSecItemNotFound }
        func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus { errSecItemNotFound }
        func remove(_ item: KeychainItem) throws {}
        func replace(_ item: KeychainItem, with secret: SecretBytes) throws {}
    }

    /// What is kept beside a new owner key is the enclave's own, and forgetting the device leaves neither.
    @Test(.enabled(if: SecureEnclave.isAvailable))
    func theStoredPublicKeysAreTheEnclaves() async throws {
        let items = MemoryKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "test.points", backend: .secureEnclave, items: items)
        _ = try await keychain.ownerKeys.publicKeys()
        let shown = try await keychain.ownerKeys.publicKeys()
        let beside = try #require(try items.read(Self.item("owner.public", "test.points"))).withUnsafeBytes { Data($0.dropFirst(32)) }
        #expect(beside == shown.signing + shown.agreement)
        let body = Data("signed".utf8)
        let signature = try await keychain.ownerKeys.sign(body: body)
        let key = try P256.Signing.PublicKey(x963Representation: shown.signing)
        #expect(key.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: body))
        try keychain.forget()
        #expect(items.isEmpty)
    }

    /// The switch belongs to the library it was turned on for: one that could not be removed as the device left is off in
    /// the next library.
    @Test func aFollowAlongSwitchLeftBehindIsOffInAnotherLibrary() throws {
        let items = FaultyKeychainItems()
        let keychain = DeviceKeychain(accessGroup: "test.follow", backend: .software, items: items)
        #expect(throws: SessionError.notReady) { try keychain.setFollowsAlong(true) }
        try keychain.setAccount(DeviceAccount(account: "one", home: nil, homeLabel: ""))
        try keychain.setFollowsAlong(true)
        #expect(try keychain.followsAlong())
        items.fail("followAlong", .unremovable)
        #expect(throws: (any Error).self) { try keychain.forget() }
        items.fail("none", .gone)
        #expect(try keychain.account() == nil)
        #expect(try !keychain.followsAlong())
        try keychain.setAccount(DeviceAccount(account: "two", home: nil, homeLabel: ""))
        #expect(try !keychain.followsAlong())
        try keychain.setFollowsAlong(true)
        #expect(try keychain.followsAlong())
    }

    private static func item(_ account: String, _ group: String) -> KeychainItem {
        KeychainItem(service: "works.luff.colophon.device", account: account, accessGroup: group)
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

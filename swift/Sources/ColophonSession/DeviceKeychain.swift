import Foundation
import Security

public struct DeviceAccount: Codable, Sendable, Equatable {
    public let account: String
    public internal(set) var home: URL?
    public internal(set) var homeLabel: String

    var memberID: String?
    var apps: [String] = []
    var history: DeviceAuthorityCopy?
    var ownerPasskey: Data?
    var pendingLibraryKey: PendingLibraryKey?

    public init(account: String, home: URL?, homeLabel: String) {
        self.account = account; self.home = home; self.homeLabel = homeLabel
    }
}

/// The public descriptor of a registered credential whose hosted addition may still be pending.
struct PendingLibraryKey: Codable, Sendable, Equatable {
    var descriptor: Data
    var label: String
    var replacing: String?
}

public struct DeviceKeychain: Sendable {
    private static let service = "works.luff.colophon.device"
    private let accessGroup: String
    private let items: any KeychainItemStore
    public let keys: KeychainKeys
    let ownerKeys: KeychainKeys
    public let secrets: KeychainDeviceSecrets

    #if DEBUG || targetEnvironment(simulator)
    public init(accessGroup: String, softwareKeys: Bool = false) {
        self.init(accessGroup: accessGroup, backend: softwareKeys ? .software : .secureEnclave, items: KeychainSecret())
    }
    #else
    public init(accessGroup: String) {
        self.init(accessGroup: accessGroup, backend: .secureEnclave, items: KeychainSecret())
    }
    #endif

    init(accessGroup: String, backend: KeychainKeys.Backend, items: any KeychainItemStore) {
        self.accessGroup = accessGroup; self.items = items
        keys = KeychainKeys(service: Self.service, account: "member", accessGroup: accessGroup, backend: backend, items: items)
        ownerKeys = KeychainKeys(service: Self.service, account: "owner", accessGroup: accessGroup, backend: backend, items: items)
        secrets = KeychainDeviceSecrets(service: Self.service + ".state", accessGroup: accessGroup, items: items)
    }

    private var note: KeychainItem { KeychainItem(service: Self.service, account: "account", accessGroup: accessGroup) }
    private var ownerItem: KeychainItem { KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup) }

    func hasMemberKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)) != nil
    }

    func hasOwnerKey() throws -> Bool {
        try items.read(ownerItem) != nil
    }

    /// Installs an existing owner without replacing any identity already in the shared group.
    public func adoptOwner(signingReference: Data, agreementReference: Data) throws {
        guard try !hasOwnerKey() else { throw SessionError.destinationChanged }
        let secret = try ownerKeys.adoptedItem(signing: signingReference, agreement: agreementReference)
        let status = items.add(ownerItem, secret: secret, tag: nil)
        if status == errSecDuplicateItem { throw SessionError.destinationChanged }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain owner write failed") }
    }

    /// An interrupted adoption can resume with the same pair of handles.
    func requireAdoptedOwner(signing: Data, agreement: Data) throws {
        let expected = try ownerKeys.adoptedItem(signing: signing, agreement: agreement)
        guard let stored = try items.read(ownerItem),
              expected.withUnsafeBytes({ expected in stored.withUnsafeBytes { $0.elementsEqual(expected) } })
        else { throw SessionError.destinationChanged }
    }

    public func account() throws -> DeviceAccount? { try readNote()?.currentAccount }

    private struct Note: Codable {
        var revision: UUID
        var accounts: [DeviceAccount]
        var current: String?
        var tag: Data { Data(revision.uuidString.utf8) }
        var currentIndex: Int? { accounts.firstIndex { $0.account == current } }
        var currentAccount: DeviceAccount? { currentIndex.map { accounts[$0] } }

        mutating func select(_ account: DeviceAccount) {
            if let index = accounts.firstIndex(where: { $0.account == account.account }) {
                accounts[index] = account
            } else {
                accounts.append(account)
            }
            current = account.account
        }
    }

    private func readNote() throws -> Note? {
        guard let value = try items.read(note) else { return nil }
        return try JSONDecoder().decode(Note.self, from: value.withUnsafeBytes { Data($0) })
    }

    /// Stores a library note and marks it current, retaining the notes of other libraries.
    public func setAccount(_ account: DeviceAccount) throws {
        let old = try readNote()
        try storeAccount(account, replacing: old)
    }

    /// Create and join must never switch away from a library opened by another app in the meantime.
    func setAccountForOpening(_ account: DeviceAccount) throws {
        let old = try readNote()
        if let current = old?.current, current != account.account { throw SessionError.destinationChanged }
        try storeAccount(account, replacing: old)
    }

    func setAccountForAdoption(_ account: DeviceAccount) throws {
        let old = try readNote()
        guard old?.current == nil else { throw SessionError.destinationChanged }
        try storeAccount(account, replacing: old)
    }

    private func storeAccount(_ account: DeviceAccount, replacing old: Note?) throws {
        var new = old ?? Note(revision: UUID(), accounts: [], current: nil)
        new.select(account)
        try writeNote(new, replacing: old)
    }

    func updateAccount(_ id: String, _ update: (inout DeviceAccount) throws -> Void) throws {
        for _ in 0..<8 {
            guard let old = try readNote(), old.current == id, let index = old.currentIndex else {
                throw SessionError.destinationChanged
            }
            var new = old
            try update(&new.accounts[index])
            guard new.accounts[index] != old.accounts[index] else { return }
            do { try writeNote(new, replacing: old); return }
            catch SessionError.staleRevision { continue }
        }
        throw SessionError.staleRevision
    }

    private func writeNote(_ noteValue: Note, replacing old: Note?) throws {
        var new = noteValue
        new.revision = UUID()
        let bytes = try JSONEncoder().encode(new)
        let status: OSStatus
        if let old {
            status = items.update(note, data: bytes, matchingTag: old.tag, newTag: new.tag)
            if status == errSecItemNotFound { throw SessionError.staleRevision }
        } else {
            status = items.add(note, secret: SecretBytes(copying: bytes), tag: new.tag)
            if status == errSecDuplicateItem { throw SessionError.destinationChanged }
        }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain note write failed") }
    }

    public func clearAccount() throws { try items.remove(note) }

    func discardStaleAccount(_ expected: DeviceAccount?) throws {
        guard let old = try readNote(), let index = old.currentIndex else { return }
        if let expected {
            guard old.accounts[index] == expected else { throw SessionError.destinationChanged }
        } else {
            guard try !hasMemberKey() else { throw SessionError.destinationChanged }
        }
        var new = old
        new.accounts.remove(at: index)
        new.current = nil
        try writeNote(new, replacing: old)
    }

    /// Clears this library’s selection while keeping its note and keys for records saved aside.
    func deselect(_ account: String) throws {
        guard let old = try readNote(), old.current == account else { throw SessionError.destinationChanged }
        var new = old
        new.current = nil
        try writeNote(new, replacing: old)
    }

    public func forget() throws {
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup))
        try secrets.removeAll()
        try clearAccount()
        try items.remove(KeychainItem(service: Self.service + ".authority", account: nil, accessGroup: accessGroup))
    }
}

extension DeviceKeychain {
    private func historyItem(_ digest: String, _ index: Int) -> KeychainItem {
        KeychainItem(service: Self.service + ".authority", account: "\(digest).\(index)", accessGroup: accessGroup)
    }

    func readHistoryChunk(_ digest: String, _ index: Int) throws -> Data {
        guard let bytes = try items.read(historyItem(digest, index)) else {
            throw StorageError.unavailable("Shared authority is incomplete")
        }
        return bytes.withUnsafeBytes { Data($0) }
    }

    func writeHistoryChunk(_ digest: String, _ index: Int, bytes: Data) throws {
        let status = items.add(historyItem(digest, index), secret: SecretBytes(copying: bytes), tag: nil)
        if status == errSecDuplicateItem, try readHistoryChunk(digest, index) == bytes { return }
        guard status == errSecSuccess else { throw StorageError.unavailable("Shared authority write failed") }
    }
}

import Foundation
import Security

public struct DeviceAccount: Codable, Sendable, Equatable {
    public let account: String
    public let home: URL?
    public let homeLabel: String

    var memberID: String?
    var apps: [String] = []
    var history: DeviceAuthorityCopy?

    public init(account: String, home: URL?, homeLabel: String) {
        self.account = account; self.home = home; self.homeLabel = homeLabel
    }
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

    func hasMemberKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)) != nil
    }

    func hasOwnerKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup)) != nil
    }

    public func account() throws -> DeviceAccount? { try readNote()?.account }

    private struct Note: Codable {
        var revision: UUID
        var account: DeviceAccount
        var tag: Data { Data(revision.uuidString.utf8) }
    }

    private func readNote() throws -> Note? {
        guard let value = try items.read(note) else { return nil }
        return try JSONDecoder().decode(Note.self, from: value.withUnsafeBytes { Data($0) })
    }

    public func setAccount(_ account: DeviceAccount) throws {
        let old = try readNote()
        guard old == nil || old?.account.account == account.account else { throw SessionError.destinationChanged }
        try writeNote(account, replacing: old)
    }

    func updateAccount(_ id: String, _ update: (inout DeviceAccount) throws -> Void) throws {
        for _ in 0..<8 {
            guard let old = try readNote(), old.account.account == id else { throw SessionError.destinationChanged }
            var account = old.account
            try update(&account)
            guard account != old.account else { return }
            do { try writeNote(account, replacing: old); return }
            catch SessionError.staleRevision { continue }
        }
        throw SessionError.staleRevision
    }

    private func writeNote(_ account: DeviceAccount, replacing old: Note?) throws {
        let new = Note(revision: UUID(), account: account)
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
        guard let old = try readNote() else { return }
        if let expected {
            guard old.account == expected else { throw SessionError.destinationChanged }
        } else {
            guard try !hasMemberKey() else { throw SessionError.destinationChanged }
        }
        let status = items.remove(note, matchingTag: old.tag)
        guard status == errSecSuccess else { throw SessionError.destinationChanged }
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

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
    var joiningKeptLabel: String?
    var joiningKeptFrom: String?
    /// While this device asks to join this library: the library it was in before (its ID) and where its records were
    /// set aside, so a failed or stopped join puts that library back.
    var joiningInsteadOf: String?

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
    private let backend: KeychainKeys.Backend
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
        self.accessGroup = accessGroup; self.items = items; self.backend = backend
        keys = KeychainKeys(service: Self.service, account: "member", accessGroup: accessGroup, backend: backend, items: items)
        ownerKeys = KeychainKeys(service: Self.service, account: "owner", accessGroup: accessGroup, backend: backend, items: items)
        secrets = KeychainDeviceSecrets(service: Self.service + ".state", accessGroup: accessGroup, items: items)
    }

    func combineKey(for scope: String) -> KeychainKeys {
        KeychainKeys(service: Self.service + ".combine", account: scope, accessGroup: accessGroup, backend: backend, items: items)
    }

    func hasCombineKey(for scope: String) throws -> Bool {
        try items.read(KeychainItem(service: Self.service + ".combine", account: scope, accessGroup: accessGroup)) != nil
    }

    private var note: KeychainItem { KeychainItem(service: Self.service, account: "account", accessGroup: accessGroup) }

    func hasMemberKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)) != nil
    }

    /// A device that was removed from its library comes back with a new key: the removed one stays removed there. The
    /// next use makes the new key; every app on this device then uses it.
    func replaceMemberKey() throws {
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
    }

    func hasOwnerKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup)) != nil
    }

    public func account() throws -> DeviceAccount? { try readNote()?.currentAccount }

    func savedLibrary(_ id: String) throws -> DeviceAccount? {
        try readNote()?.accounts.first { $0.account == id }
    }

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

    func selectSuccessor(_ library: DeviceAccount, replacing id: String) throws {
        guard let old = try readNote(), old.current == id else { throw SessionError.destinationChanged }
        try storeAccount(library, replacing: old)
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

    func updateAccount(_ id: String, requiringSelection: Bool = true, _ update: (inout DeviceAccount) throws -> Void) throws {
        for _ in 0..<8 {
            guard let old = try readNote(), !requiringSelection || old.current == id,
                  let index = old.accounts.firstIndex(where: { $0.account == id }) else {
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

    /// A removed device has no open session. Bind Leave to the selection that showed the removal.
    func selectionRevision(for account: String, member: String) throws -> UUID {
        guard let note = try readNote(), let selected = note.currentAccount, selected.account == account,
              selected.memberID == member else { throw SessionError.destinationChanged }
        return note.revision
    }

    /// Clears this library’s selection while keeping its note and keys for records saved aside.
    func deselect(_ account: String, revision: UUID? = nil) throws {
        guard let old = try readNote(), old.current == account, revision == nil || old.revision == revision else {
            throw SessionError.destinationChanged
        }
        var new = old
        new.current = nil
        try writeNote(new, replacing: old)
    }

    /// Selects `id` again after a join was given up: its note was kept by `deselect`. Drops the given-up join's note
    /// (`abandoning`) when it is the current one. Refused when another library has been selected meanwhile.
    func reselect(_ id: String, abandoning target: String?) throws {
        guard let old = try readNote(), old.accounts.contains(where: { $0.account == id }),
              old.current == nil || (target != nil && old.current == target) else { throw SessionError.destinationChanged }
        var new = old
        if let target, target != id { new.accounts.removeAll { $0.account == target } }
        new.current = id
        try writeNote(new, replacing: old)
    }

    public func forget() throws {
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service + ".combine", account: nil, accessGroup: accessGroup))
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

// The names the person gave libraries on this device (`LibraryFlow.nameLibrary`), by library ID: one item in the
// device's shared group, so a name given in one LUFF app is the name every other app on the device shows.
extension DeviceKeychain {
    private var namesItem: KeychainItem { KeychainItem(service: Self.service, account: "library-names", accessGroup: accessGroup) }

    private struct GivenNames: Codable {
        var revision: UUID
        var names: [String: String]
        var tag: Data { Data(revision.uuidString.utf8) }
    }

    private func readNames() throws -> GivenNames? {
        guard let value = try items.read(namesItem) else { return nil }
        return try JSONDecoder().decode(GivenNames.self, from: value.withUnsafeBytes { Data($0) })
    }

    func libraryNames() -> [String: String] { (try? readNames())?.names ?? [:] }

    func setLibraryName(_ name: String, for id: String) throws {
        for _ in 0..<3 {
            let old = try readNames()
            var new = old ?? GivenNames(revision: UUID(), names: [:])
            new.names[id] = name
            new.revision = UUID()
            let bytes = try JSONEncoder().encode(new)
            let status = if let old {
                items.update(namesItem, data: bytes, matchingTag: old.tag, newTag: new.tag)
            } else {
                items.add(namesItem, secret: SecretBytes(copying: bytes), tag: new.tag)
            }
            if status == errSecSuccess { return }
            guard status == errSecItemNotFound || status == errSecDuplicateItem else {
                throw StorageError.unavailable("Keychain names write failed")
            }
        }
        throw SessionError.staleRevision
    }
}

// One process at a time changes a library's law from this device. Two LUFF apps share the device's owner key, and each
// declared the catalog from the same head at open: both signed the same position, and the one the home refused was left
// holding an entry no one else has. The lease is one item in the shared group, added atomically; an expired one (a
// process that died holding it) is taken over by tag, so two processes never both take it.
extension DeviceKeychain {
    private func authorityLeaseItem(_ library: String) -> KeychainItem {
        KeychainItem(service: Self.service + ".authority-lease", account: library, accessGroup: accessGroup)
    }

    private struct AuthorityLease: Codable {
        let holder: UUID
        let untilMs: Int64
        var tag: Data { Data(holder.uuidString.utf8) }
    }

    /// True when `holder` now holds the lease for `library` (until `nowMs + forMs`); false while another process does.
    func takeAuthorityLease(_ library: String, holder: UUID, nowMs: Int64, forMs: Int64 = 60_000) throws -> Bool {
        let item = authorityLeaseItem(library)
        let lease = AuthorityLease(holder: holder, untilMs: nowMs + forMs)
        let bytes = try JSONEncoder().encode(lease)
        var status = items.add(item, secret: SecretBytes(copying: bytes), tag: lease.tag)
        if status == errSecDuplicateItem {
            guard let held = try items.read(item),
                  let current = try? JSONDecoder().decode(AuthorityLease.self, from: held.withUnsafeBytes { Data($0) }),
                  current.untilMs < nowMs || current.holder == holder else { return false }
            guard items.remove(item, matchingTag: current.tag) == errSecSuccess else { return false }
            status = items.add(item, secret: SecretBytes(copying: bytes), tag: lease.tag)
            if status == errSecDuplicateItem { return false }
        }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain lease write failed") }
        return true
    }

    func releaseAuthorityLease(_ library: String, holder: UUID) {
        _ = items.remove(authorityLeaseItem(library), matchingTag: Data(holder.uuidString.utf8))
    }
}

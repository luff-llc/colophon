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
    /// This device's signed request while it asks to join: one for every app on the device, so that they all show the
    /// same check and the home is asked once.
    var joiningRequest: Data?
    /// The library's address came from a home's meeting place, and the person hasn't said yet that the device that
    /// answered shows the check of `joiningRequest`. Until then no app here stores or opens anything of this library. It is
    /// true for the library the device's note keeps as asked for (`DeviceKeychain.selected`), whatever is stored here.
    var comparesCheck: Bool?
    /// The person compared the check of this join: a new request, with a new check, is compared again.
    var comparedCheck: Bool?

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
        ownerKeys = KeychainKeys(service: Self.service, account: "owner", accessGroup: accessGroup, backend: backend,
                                 use: .whileUnlocked, items: items)
        secrets = KeychainDeviceSecrets(service: Self.service + ".state", accessGroup: accessGroup, items: items)
    }

    func combineKey(for scope: String) -> KeychainKeys {
        KeychainKeys(service: Self.service + ".combine", account: scope, accessGroup: accessGroup, backend: backend, items: items)
    }

    func hasCombineKey(for scope: String) throws -> Bool {
        try items.read(KeychainItem(service: Self.service + ".combine", account: scope, accessGroup: accessGroup)) != nil
    }

    /// A bring-in permission that ended stays ended for its key. The next request needs a new key, made on first use.
    func replaceCombineKey(for scope: String) throws {
        try items.remove(KeychainItem(service: Self.service + ".combine", account: scope, accessGroup: accessGroup))
    }

    private var note: KeychainItem { KeychainItem(service: Self.service, account: "account", accessGroup: accessGroup) }

    func hasMemberKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)) != nil
    }

    private static let earlierKeys = service + ".earlier"

    /// The device key that opens the records of library `id` kept on this device: the one it was let in with, also when
    /// the device has a new one since (`replaceMemberKey`).
    func keys(of id: String) throws -> KeychainKeys {
        guard let member = try savedLibrary(id)?.memberID,
              try items.read(KeychainItem(service: Self.earlierKeys, account: member, accessGroup: accessGroup)) != nil else { return keys }
        return KeychainKeys(service: Self.earlierKeys, account: member, accessGroup: accessGroup, backend: backend, items: items)
    }

    /// A device that was removed from its library comes back with a new key: the removed one, `member`, stays removed
    /// there. The next use makes the new key; every app on this device then uses it. The earlier one is kept, because what
    /// this device holds of its earlier libraries opens with nothing else. Does nothing when an app here did it already.
    func replaceMemberKey(_ member: String) async throws {
        let current = KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)
        guard let held = try items.read(current), try await KeyCustody.keyID(of: keys) == member else { return }
        let kept = items.add(KeychainItem(service: Self.earlierKeys, account: member, accessGroup: accessGroup), secret: held, tag: nil)
        guard kept == errSecSuccess || kept == errSecDuplicateItem else { throw StorageError.unavailable("Keychain: \(kept)") }
        // A saved library that doesn't say which key let this device in was opened with this one.
        if try readNote() != nil {
            try changeNote { note in
                // Another app here is in a library already, with the key it found.
                guard note.selected == nil else { throw SessionError.destinationChanged }
                for index in note.accounts.indices where note.accounts[index].memberID == nil {
                    note.accounts[index].memberID = member
                }
            }
        }
        try items.remove(current)
    }

    func hasOwnerKey() throws -> Bool {
        try items.read(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup)) != nil
    }

    /// The library this device is in, or was told to join by an address the person gave. One a home's meeting place named
    /// isn't, until the person has compared its check.
    public func account() throws -> DeviceAccount? { try readNote()?.currentAccount }

    /// `account()`, or the library this device asks for while its check isn't compared (`comparesCheck` is then true).
    func selected() throws -> DeviceAccount? { try readNote()?.selected }

    func savedLibrary(_ id: String) throws -> DeviceAccount? {
        try readNote()?.accounts.first { $0.account == id }
    }

    private struct Note: Codable {
        var revision: UUID
        var accounts: [DeviceAccount]
        var current: String?
        /// A library this device asks to join whose check the person hasn't compared yet. It is kept apart, never as
        /// `current`: an app with an earlier version, which knows nothing of the question, then finds no library to open,
        /// and one that writes the note without this only ends the join.
        var asked: DeviceAccount?
        var tag: Data { Data(revision.uuidString.utf8) }
        var currentIndex: Int? { accounts.firstIndex { $0.account == current } }
        var currentAccount: DeviceAccount? { currentIndex.map { accounts[$0] } }
        var selected: DeviceAccount? {
            if current != nil { return currentAccount }
            guard var asked else { return nil }
            asked.comparesCheck = true
            return asked
        }

        mutating func select(_ account: DeviceAccount) {
            if let index = accounts.firstIndex(where: { $0.account == account.account }) {
                accounts[index] = account
            } else {
                accounts.append(account)
            }
            current = account.account
            asked = nil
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
        if old?.current == nil, let asked = old?.asked, asked.account != account.account { throw SessionError.destinationChanged }
        guard account.comparesCheck == true else { return try storeAccount(account, replacing: old) }
        guard old?.current == nil else { throw SessionError.destinationChanged }
        var new = old ?? Note(revision: UUID(), accounts: [], current: nil)
        new.asked = account
        try writeNote(new, replacing: old)
    }

    func selectSuccessor(_ library: DeviceAccount, replacing id: String) throws {
        guard let old = try readNote(), old.current == id else { throw SessionError.destinationChanged }
        try storeAccount(library, replacing: old)
    }

    func setAccountForAdoption(_ account: DeviceAccount) throws {
        let old = try readNote()
        guard old?.selected == nil else { throw SessionError.destinationChanged }
        try storeAccount(account, replacing: old)
    }

    private func storeAccount(_ account: DeviceAccount, replacing old: Note?) throws {
        var new = old ?? Note(revision: UUID(), accounts: [], current: nil)
        new.select(account)
        try writeNote(new, replacing: old)
    }

    func updateAccount(_ id: String, requiringSelection: Bool = true, _ update: (inout DeviceAccount) throws -> Void) throws {
        try changeNote { note in
            if note.current == nil, var asked = note.asked, asked.account == id {
                try update(&asked)
                note.asked = asked
                return
            }
            guard !requiringSelection || note.current == id, let index = note.accounts.firstIndex(where: { $0.account == id }) else {
                throw SessionError.destinationChanged
            }
            try update(&note.accounts[index])
        }
    }

    /// One change of the note, made again on what another app wrote in the meantime. Nothing is written when `change`
    /// throws or changes nothing.
    private func changeNote(_ change: (inout Note) throws -> Void) throws {
        for _ in 0..<8 {
            guard let old = try readNote() else { throw SessionError.destinationChanged }
            var new = old
            try change(&new)
            guard new.accounts != old.accounts || new.current != old.current || new.asked != old.asked else { return }
            do { try writeNote(new, replacing: old); return }
            catch SessionError.staleRevision { continue }
        }
        throw SessionError.staleRevision
    }

    /// The person compared the check of `request`: the device now joins that library as any other. Refused when another
    /// app here stopped asking or asked again meanwhile, so an answer only ever counts for the check that was on screen.
    func confirmAsked(_ id: String, request: Data) throws {
        try changeNote { note in
            guard note.current == nil, var asked = note.asked, asked.account == id, asked.joiningRequest == request else {
                throw SessionError.destinationChanged
            }
            asked.comparesCheck = nil
            asked.comparedCheck = true
            note.select(asked)
        }
    }

    /// Stops asking for `id` with `request`, and selects the library the device had before when there was one. Whether
    /// there was. Refused once another app here opened the library, stopped asking or asked again: a screen from before
    /// that decides nothing.
    func stopAsking(for id: String, request: Data) throws -> Bool {
        var restored = false
        try changeNote { note in
            guard var asked = note.selected, asked.account == id, asked.joiningRequest == request else {
                throw SessionError.destinationChanged
            }
            let back = asked.joiningInsteadOf.flatMap { earlier in note.accounts.contains { $0.account == earlier } ? earlier : nil }
            if note.current == id {
                note.accounts.removeAll { $0.account == id }
                if back == nil {
                    asked.joiningInsteadOf = nil
                    asked.joiningRequest = nil
                    note.accounts.append(asked)
                }
            }
            note.asked = nil
            note.current = back
            restored = back != nil
        }
        return restored
    }

    /// `new` takes the place of the request that ended or was declined, for every app here. Another app may have asked
    /// again already: its request stands. So does a library that an app here opened since, which has no request any more.
    /// A check compared before was the earlier request's, so it is compared again.
    func askAgain(for id: String, ended: Data?, new: Data) throws {
        try changeNote { note in
            guard var asked = note.selected, asked.account == id else { throw SessionError.destinationChanged }
            guard let ended, asked.joiningRequest == ended else { return }
            asked.joiningRequest = new
            if asked.comparesCheck == true || asked.comparedCheck == true {
                asked.comparesCheck = true
                asked.comparedCheck = nil
                note.accounts.removeAll { $0.account == note.current }
                note.current = nil
                note.asked = asked
            } else {
                note.select(asked)
            }
        }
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
        guard let old = try readNote() else { return }
        if let expected, old.current == nil, old.selected == expected {
            var new = old
            new.asked = nil
            return try writeNote(new, replacing: old)
        }
        guard let index = old.currentIndex else { return }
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
        guard let old = try readNote(), old.selected?.account == account, revision == nil || old.revision == revision else {
            throw SessionError.destinationChanged
        }
        var new = old
        new.asked = nil
        new.current = nil
        try writeNote(new, replacing: old)
    }

    /// Selects `id` again after a join was given up: its note was kept by `deselect`. Drops the given-up join's note
    /// (`abandoning`) when it is the current one. Refused when another library has been selected meanwhile.
    func reselect(_ id: String, abandoning target: String?) throws {
        guard let old = try readNote(), old.accounts.contains(where: { $0.account == id }),
              old.selected == nil || (target != nil && old.selected?.account == target) else { throw SessionError.destinationChanged }
        var new = old
        new.asked = nil
        // What was kept of the target before this device asked for it stays: only a join of its own is dropped.
        if let target, target != id, old.current == target { new.accounts.removeAll { $0.account == target } }
        new.current = id
        try writeNote(new, replacing: old)
    }

    private var followAlongItem: KeychainItem { KeychainItem(service: Self.service, account: "followAlong", accessGroup: accessGroup) }

    /// Whether the person lets agents follow along with what they do on this device, in every app of the group. Off until
    /// they turn it on. The item names the library it was turned on for, whose agents they are: in another one it is off,
    /// also when the item could not be removed as the device left (`forget`). `library`: the one an app has open, which can
    /// still be an earlier one; nil is the one this device is in.
    func followsAlong(in library: String? = nil) throws -> Bool {
        guard let kept = try items.read(followAlongItem), let library = try library ?? account()?.account else { return false }
        return kept.withUnsafeBytes { Data($0) } == Data(library.utf8)
    }

    func setFollowsAlong(_ on: Bool, in library: String? = nil) throws {
        guard on else { return try items.remove(followAlongItem) }
        guard let library = try library ?? account()?.account else { throw SessionError.notReady }
        guard try !followsAlong(in: library) else { return }
        // What is there was turned on for another library.
        try items.remove(followAlongItem)
        let status = items.add(followAlongItem, secret: SecretBytes(copying: Data(library.utf8)), tag: nil)
        // Another app here turned it on in the same moment.
        if status == errSecDuplicateItem, try followsAlong(in: library) { return }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain: \(status)") }
    }

    public func forget() throws {
        // The keys go even when the switch can't be removed; that is reported once they are gone.
        let switched = Result { try items.remove(followAlongItem) }
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: KeychainKeys.publicAccount("owner"), accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service + ".combine", account: nil, accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.earlierKeys, account: nil, accessGroup: accessGroup))
        try secrets.removeAll()
        try clearAccount()
        try items.remove(KeychainItem(service: Self.service + ".authority", account: nil, accessGroup: accessGroup))
        try switched.get()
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

import CryptoKit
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
    /// The device key this library let in: it opened here with that key.
    var letInWith: String?
    /// While this device asks to join a library it had left: the key that library had let in, which is still this device's.
    /// When the home answers that it doesn't know the key, the library removed it meanwhile.
    var leftWith: String?
    /// While this device asks to be let in again: how far the library's history went at its home. A home that serves less,
    /// or another history, isn't believed.
    var knownHead: KnownHead?

    public init(account: String, home: URL?, homeLabel: String) {
        self.account = account; self.home = home; self.homeLabel = homeLabel
    }
}

/// An entry of a library's history that its home served: its number and its digest.
struct KnownHead: Codable, Sendable, Equatable {
    var seq: UInt64
    var digest: String

    static func further(_ one: Self?, _ other: Self?) -> Self? {
        guard let one, let other else { return one ?? other }
        return other.seq > one.seq ? other : one
    }
}

extension KnownHead {
    /// Where the history goes with `entry`, as its file or a home's answer holds it.
    init?(entry: Data) {
        guard let fields = try? JSONSerialization.jsonObject(with: entry) as? [String: Any] else { return nil }
        self.init(fields: fields)
    }
    private init?(fields: [String: Any]) {
        guard let text = fields["body"] as? String, let body = Data(base64Encoded: text),
              let seq = ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any])?["seq"] as? NSNumber else { return nil }
        self.init(seq: seq.uint64Value, digest: SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined())
    }
    /// The last entry of what was sent to a home's `/authority`.
    init?(sent body: Data) {
        guard let entries = ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any])?["entries"] as? [[String: Any]] else { return nil }
        let heads = entries.compactMap(Self.init(fields:))
        guard let last = heads.max(by: { $0.seq < $1.seq }) else { return nil }
        self = last
    }
    /// The end of a verified history, by its files.
    init?(verified files: [String: Data]) {
        guard let last = files.keys.filter({ DeviceAuthorityCopy.entrySeq($0) != nil }).max(), let entry = files[last] else { return nil }
        self.init(entry: entry)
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
    /// The key that takes the place of each earlier one, by that one's ID. It stays, so that two apps that make the change
    /// at the same time, however slow one is, both put the same key there.
    private static let laterKeys = service + ".later"

    /// The device key that opens the records of library `id` kept on this device: the one it was let in with, also when
    /// the device has a new one since (`finishReplacingKey`).
    func keys(of id: String) throws -> KeychainKeys { try savedLibrary(id).map(keys(for:)) ?? keys }

    /// The device key that opens the library of `note` here.
    func keys(for note: DeviceAccount) throws -> KeychainKeys {
        guard let member = note.memberID, try items.read(earlierKey(member)) != nil else { return keys }
        return KeychainKeys(service: Self.earlierKeys, account: member, accessGroup: accessGroup, backend: backend, items: items)
    }

    private func earlierKey(_ member: String) -> KeychainItem {
        KeychainItem(service: Self.earlierKeys, account: member, accessGroup: accessGroup)
    }

    /// Records were found here that this device had no key for. An item of its own beside the note, because an app with an
    /// earlier version writes the note without what it doesn't know. It says nothing of whose they are, so it stays.
    private var foundWithoutKey: KeychainItem { KeychainItem(service: Self.service, account: "found-without-key", accessGroup: accessGroup) }
    func noteFoundWithoutKey() throws {
        let status = items.add(foundWithoutKey, secret: SecretBytes(copying: Data([1])), tag: nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw StorageError.unavailable("Keychain: \(status)") }
    }
    func hasFoundWithoutKey() throws -> Bool { try items.read(foundWithoutKey) != nil }

    /// The keys this device had before the one it has now.
    func earlierMembers() throws -> [String] { try readNote()?.earlierMembers ?? [] }

    /// This device goes on asking library `id`, which removed its key `member`. The note says in one change that the
    /// library is asked and that a new key is owed: whatever stops the app next, `finishReplacingKey` makes the key
    /// before anything uses the removed one. `revision`: the selection that showed the removal. `knownHead`: the
    /// history the library's home is known to have.
    func goOnAsking(_ id: String, removed member: String, revision: UUID? = nil, knownHead: KnownHead?) throws {
        try changeNote { note in
            guard var asking = note.selected, asking.account == id, revision == nil || note.revision == revision else {
                throw SessionError.destinationChanged
            }
            note.owe(member)
            asking.memberID = nil
            asking.joiningRequest = nil
            asking.history = nil
            asking.ownerPasskey = nil
            asking.pendingLibraryKey = nil
            asking.apps = []
            // A library it was open instead of, long ago, is no place to go back to when the asking stops.
            if revision != nil { asking.joiningInsteadOf = nil }
            asking.letInWith = nil
            asking.leftWith = nil
            asking.knownHead = KnownHead.further(asking.knownHead, knownHead)
            if note.current == id { note.select(asking) } else { note.asked = asking }
            if let index = note.accounts.firstIndex(where: { $0.account == id }) { note.accounts[index].letInWith = nil }
        }
    }

    /// Library `id` removed `member`, this device's key, and this device asks it anew while another library is selected or
    /// none is.
    func oweNewKey(insteadOf member: String, in id: String) throws {
        try changeNote { note in
            note.owe(member)
            if let index = note.accounts.firstIndex(where: { $0.account == id }) { note.accounts[index].letInWith = nil }
        }
    }

    /// Makes the new key this device owes itself, if it does. A library never lets a removed key in again, so every app
    /// here goes on with the new one. The earlier one is kept, because what this device holds of its earlier libraries
    /// opens with nothing else. Every launch and every way to a library does this first; stopped at any point, the next
    /// one finishes it.
    func finishReplacingKey() async throws {
        guard let member = try readNote()?.removedKey else { return }
        let current = KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup)
        let later = KeychainItem(service: Self.laterKeys, account: member, accessGroup: accessGroup)
        if let held = try items.read(current), try await KeyCustody.keyID(of: keys) == member {
            let kept = items.add(earlierKey(member), secret: held, tag: nil)
            guard kept == errSecSuccess || kept == errSecDuplicateItem else { throw StorageError.unavailable("Keychain: \(kept)") }
            // Made here unless another app did.
            _ = try await KeychainKeys(service: Self.laterKeys, account: member, accessGroup: accessGroup, backend: backend,
                                       items: items).publicKeys()
            guard let next = try items.read(later) else { throw SessionError.staleRevision }
            // Another app that is as far writes the same key, and the item is never missing meanwhile. One that finished
            // and was removed again since has a third key there, which stays.
            if try await KeyCustody.keyID(of: keys) == member { try items.replace(current, with: next) }
        }
        // Only a key this device had: another was never here to be swapped.
        let had = try items.read(earlierKey(member)) != nil
        let new = try await KeyCustody.keyID(of: keys)
        guard new != member else { throw SessionError.staleRevision }
        try changeNote { note in
            guard note.removedKey == member else { return }
            note.removedKey = nil
            if had { note.earlierMembers = (note.earlierMembers ?? []).filter { $0 != member } + [member] }
            for index in note.accounts.indices where note.accounts[index].memberID == nil { note.accounts[index].memberID = new }
            if note.asked != nil, note.asked?.memberID == nil { note.asked?.memberID = new }
        }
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
        /// The device key a library removed, while this device still owes itself a new one.
        var removedKey: String?
        /// The keys this device had before, oldest first: what they wrote is this device's own.
        var earlierMembers: [String]?
        var tag: Data { Data(revision.uuidString.utf8) }
        var currentIndex: Int? { accounts.firstIndex { $0.account == current } }
        var currentAccount: DeviceAccount? { currentIndex.map { accounts[$0] } }
        var selected: DeviceAccount? {
            if current != nil { return currentAccount }
            guard var asked else { return nil }
            asked.comparesCheck = true
            return asked
        }

        mutating func owe(_ member: String) {
            removedKey = member
            // A saved library that doesn't say which key let this device in was opened with this one.
            for index in accounts.indices where accounts[index].memberID == nil { accounts[index].memberID = member }
        }

        /// The join of `id` is given up. What this device knew of that library before it asked stays.
        mutating func drop(_ id: String) {
            guard let index = accounts.firstIndex(where: { $0.account == id }) else { return }
            guard accounts[index].letInWith != nil else { accounts.remove(at: index); return }
            accounts[index].joiningInsteadOf = nil
            accounts[index].joiningRequest = nil
            accounts[index].leftWith = nil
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
            guard new.accounts != old.accounts || new.current != old.current || new.asked != old.asked
                    || new.removedKey != old.removedKey else { return }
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
                if back != nil {
                    note.drop(id)
                } else {
                    note.accounts.removeAll { $0.account == id }
                    asked.joiningInsteadOf = nil
                    asked.joiningRequest = nil
                    asked.leftWith = nil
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

    /// Clears this library’s selection while keeping its note and keys for records saved aside. `removed`: the key the
    /// library removed, when it did; the same change notes that a new one is owed (`finishReplacingKey`).
    func deselect(_ account: String, revision: UUID? = nil, removed member: String? = nil) throws {
        guard let old = try readNote(), old.selected?.account == account, revision == nil || old.revision == revision else {
            throw SessionError.destinationChanged
        }
        var new = old
        new.asked = nil
        new.current = nil
        if let member {
            new.owe(member)
            if let index = new.accounts.firstIndex(where: { $0.account == account }) { new.accounts[index].letInWith = nil }
        }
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
        if let target, target != id, old.current == target { new.drop(target) }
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

    /// `foundWithoutKey` stays: another app may still hold such records, and the item names nobody.
    public func forget() throws {
        // The keys go even when the switch can't be removed; that is reported once they are gone.
        let switched = Result { try items.remove(followAlongItem) }
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: "owner", accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service, account: KeychainKeys.publicAccount("owner"), accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.service + ".combine", account: nil, accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.earlierKeys, account: nil, accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.laterKeys, account: nil, accessGroup: accessGroup))
        try items.remove(KeychainItem(service: Self.historyMarks, account: nil, accessGroup: accessGroup))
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

// How far the history of each library went at its homes, as they told the apps of this device: one item for each library in
// the device's shared group, as the apps share the records. It only ever goes on, and stays when the library is left or its
// records are set aside, so a home that later serves less is found out by whichever app asks it. Only `forget()`, which
// erases all this device keeps, removes it: after that the device knows nothing of what a home had. An item that says nothing
// counts as none, as on Android, and the next sync writes it anew; a Keychain that can't be read now is thrown as it came.
extension DeviceKeychain {
    private static let historyMarks = service + ".history"
    private func historyMarkItem(_ library: String) -> KeychainItem {
        KeychainItem(service: Self.historyMarks, account: library, accessGroup: accessGroup)
    }
    private struct HistoryMark: Codable, Equatable {
        var seq: UInt64
        var digest: String
        var homes: [String]?
        var head: KnownHead { KnownHead(seq: seq, digest: digest) }
        var tag: Data { Data((["\(seq)", digest] + (homes ?? [])).joined(separator: " ").utf8) }
    }
    private func readHistoryMark(of library: String) throws -> HistoryMark? {
        guard let bytes = try items.read(historyMarkItem(library)) else { return nil }
        return try? JSONDecoder().decode(HistoryMark.self, from: bytes.withUnsafeBytes { Data($0) })
    }

    func historyMark(of library: String) throws -> KnownHead? { try readHistoryMark(of: library)?.head }

    /// The addresses of the homes that had the library's history as far as its mark goes.
    func historyHomes(of library: String) throws -> [String] { try readHistoryMark(of: library)?.homes ?? [] }

    /// Notes a history that the home at `home` served, as it was verified here.
    func keepShownHistory(of library: String, _ files: [String: Data], at home: URL) throws {
        if let head = KnownHead(verified: files) { try raiseHistoryMark(of: library, to: head, at: [home.absoluteString]) }
    }

    /// `homes`: the addresses that had the history as far as `head`.
    func raiseHistoryMark(of library: String, to head: KnownHead, at homes: [String] = []) throws {
        for _ in 0..<8 {
            let old = try readHistoryMark(of: library)
            var new = HistoryMark(seq: head.seq, digest: head.digest)
            if let old, KnownHead.further(old.head, head) == old.head {
                guard old.head == head else { return }
                new = old
            }
            for home in homes where new.homes?.contains(home) != true && (new.homes?.count ?? 0) < 8 { new.homes = (new.homes ?? []) + [home] }
            guard new != old else { return }
            let bytes = try JSONEncoder().encode(new)
            let status = if let old {
                items.update(historyMarkItem(library), data: bytes, matchingTag: old.tag, newTag: new.tag)
            } else {
                items.add(historyMarkItem(library), secret: SecretBytes(copying: bytes), tag: new.tag)
            }
            if status == errSecDuplicateItem, try readHistoryMark(of: library) == nil {
                // One that says nothing makes room for one that does.
                try items.remove(historyMarkItem(library))
                continue
            }
            if status == errSecSuccess { return }
            // Another app was here first: what it noted is read again.
            guard status == errSecItemNotFound || status == errSecDuplicateItem else {
                throw StorageError.unavailable("Keychain history mark write failed")
            }
        }
        throw SessionError.staleRevision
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

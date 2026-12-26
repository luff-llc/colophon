import Foundation
import Security

/// Where the 32-byte device-held key that seals saved state lives (spec §17.2). It is a cache key, not
/// an identity: losing it makes the engine replay the history. It must never leave this device.
public protocol DeviceSecretStore: Sendable {
    /// The key for `account`, created on first use, in memory the SDK owns and zeroes.
    func key(for account: String) throws -> SecretBytes
    func remove(account: String) throws
}

/// A process-lifetime store for tests and previews.
public final class MemoryDeviceSecrets: DeviceSecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: SecretBytes] = [:]
    public init() {}
    public func key(for account: String) throws -> SecretBytes {
        try lock.withLock {
            if let existing = keys[account] { return existing }
            let fresh = try SecretBytes.random(count: 32)
            keys[account] = fresh
            return fresh
        }
    }
    public func remove(account: String) throws { lock.withLock { keys[account] = nil } }
}

/// A generic-password Keychain item per account: `ThisDeviceOnly`, not synchronised, not in backups.
///
/// The class is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, on purpose: the key only seals a cache of
/// what the engine can rebuild from the records (losing it costs a replay, never data), and a session must open
/// for background work (an exchange pass, an App Intent, a share extension) while the device is locked after its
/// first unlock. `WhenUnlocked` would make every background open replay the history; `ThisDeviceOnly` keeps it
/// out of backups and off other devices, which is what protects it.
///
/// Copies the SDK cannot reach: on a read, the `CFData` that `SecItemCopyMatching` returns (it is copied into
/// `SecretBytes` at once and released, not zeroed: Security owns it); on a write, the Keychain's own buffers.
/// The new key itself is generated straight into `SecretBytes` and handed to the Keychain without a copy
/// (`CFDataCreateWithBytesNoCopy` over the owned memory, for the duration of `SecItemAdd`).
public struct KeychainDeviceSecrets: DeviceSecretStore {
    public let service: String
    private let accessGroup: String?
    private let items: any KeychainItemStore

    public init(service: String = "org.luff.colophon.device-key", accessGroup: String? = nil) {
        self.init(service: service, accessGroup: accessGroup, items: KeychainSecret())
    }
    init(service: String, accessGroup: String?, items: any KeychainItemStore) {
        self.service = service; self.accessGroup = accessGroup; self.items = items
    }
    public func key(for account: String) throws -> SecretBytes {
        let item = KeychainItem(service: service, account: account, accessGroup: accessGroup)
        if let existing = try items.read(item) {
            guard existing.count == 32 else { throw StorageError.unavailable("Keychain: the device key has the wrong length") }
            return existing
        }
        let fresh = try SecretBytes.random(count: 32)
        let created = items.add(item, secret: fresh, tag: nil)
        if created == errSecDuplicateItem { return try key(for: account) }
        guard created == errSecSuccess else { throw StorageError.unavailable("Keychain: \(created)") }
        return fresh
    }
    public func remove(account: String) throws {
        try items.remove(KeychainItem(service: service, account: account, accessGroup: accessGroup))
    }
    func removeAll() throws { try items.remove(KeychainItem(service: service, account: nil, accessGroup: accessGroup)) }
}

struct KeychainItem: Hashable, Sendable {
    let service: String
    let account: String?
    let accessGroup: String?

    var query: [String: Any] {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrSynchronizable as String: false]
        if let account { query[kSecAttrAccount as String] = account }
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }
}

protocol KeychainItemStore: Sendable {
    func read(_ item: KeychainItem) throws -> SecretBytes?
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus
    /// Puts `secret` in the place of what the item holds. The item keeps everything else.
    func replace(_ item: KeychainItem, with secret: SecretBytes) throws
    func remove(_ item: KeychainItem) throws
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus
}

struct KeychainSecret: KeychainItemStore {
    /// The item's data copied into `SecretBytes` straight from the returned `CFData`; nil when there is no item.
    func read(_ item: KeychainItem) throws -> SecretBytes? {
        var lookup = item.query
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        guard try Self.found(status) else { return nil }
        guard let value = result, CFGetTypeID(value) == CFDataGetTypeID() else {
            throw StorageError.unavailable("Keychain: \(status)")
        }
        let data = unsafeDowncast(value, to: CFData.self)
        let length = CFDataGetLength(data)
        guard length > 0, let bytes = CFDataGetBytePtr(data) else { return SecretBytes(count: 0) { _ in } }
        return SecretBytes(copying: UnsafeRawBufferPointer(start: bytes, count: length))
    }
    /// Whether the keychain has the item. Every answer but these two throws: a key is made only where there is none, never
    /// where one can't be read, as on a device that is locked.
    static func found(_ status: OSStatus) throws -> Bool {
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw StorageError.unavailable("Keychain: \(status)")
        }
    }
    /// Adds an item whose data is `secret`, lent without a copy for the duration of the call.
    func add(_ item: KeychainItem, secret: SecretBytes, tag: Data?) -> OSStatus {
        secret.withUnsafeBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  let data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, base, buffer.count, kCFAllocatorNull) else { return errSecParam }
            var add = item.query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            if let tag { add[kSecAttrGeneric as String] = tag }
            return SecItemAdd(add as CFDictionary, nil)
        }
    }
    func update(_ item: KeychainItem, data: Data, matchingTag: Data, newTag: Data) -> OSStatus {
        var query = item.query
        query[kSecAttrGeneric as String] = matchingTag
        return SecItemUpdate(query as CFDictionary, [kSecValueData as String: data, kSecAttrGeneric as String: newTag] as CFDictionary)
    }
    /// The secret is lent without a copy for the duration of the call.
    func replace(_ item: KeychainItem, with secret: SecretBytes) throws {
        let status = secret.withUnsafeBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  let data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, base, buffer.count, kCFAllocatorNull) else { return errSecParam }
            return SecItemUpdate(item.query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain: \(status)") }
    }
    func remove(_ item: KeychainItem, matchingTag: Data) -> OSStatus {
        var query = item.query
        query[kSecAttrGeneric as String] = matchingTag
        return SecItemDelete(query as CFDictionary)
    }
    func remove(_ item: KeychainItem) throws {
        let status = SecItemDelete(item.query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw StorageError.unavailable("Keychain: \(status)") }
    }
}

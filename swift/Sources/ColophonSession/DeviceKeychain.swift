import Foundation
import Security

public struct DeviceAccount: Codable, Sendable, Equatable {
    public let account: String
    public let home: URL
    public let homeLabel: String

    public init(account: String, home: URL, homeLabel: String) {
        self.account = account; self.home = home; self.homeLabel = homeLabel
    }
}

public struct DeviceKeychain: Sendable {
    private static let service = "works.luff.colophon.device"
    private let accessGroup: String
    private let items: any KeychainItemStore
    public let keys: KeychainKeys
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
        secrets = KeychainDeviceSecrets(service: Self.service + ".state", accessGroup: accessGroup, items: items)
    }

    private var note: KeychainItem { KeychainItem(service: Self.service, account: "account", accessGroup: accessGroup) }

    public func account() throws -> DeviceAccount? {
        guard let value = try items.read(note) else { return nil }
        return try JSONDecoder().decode(DeviceAccount.self, from: value.withUnsafeBytes { Data($0) })
    }

    public func setAccount(_ account: DeviceAccount) throws {
        let bytes = try JSONEncoder().encode(account)
        let tag = Data(account.account.utf8)
        var status = items.add(note, secret: bytes.withUnsafeBytes { SecretBytes(copying: $0) }, tag: tag)
        if status == errSecDuplicateItem {
            guard try self.account()?.account == account.account else { throw SessionError.destinationChanged }
            status = items.update(note, data: bytes, matchingTag: tag)
        }
        guard status == errSecSuccess else { throw StorageError.unavailable("Keychain: \(status)") }
    }

    public func clearAccount() throws { try items.remove(note) }

    public func forget() throws {
        try items.remove(KeychainItem(service: Self.service, account: "member", accessGroup: accessGroup))
        try secrets.removeAll()
        try clearAccount()
    }
}

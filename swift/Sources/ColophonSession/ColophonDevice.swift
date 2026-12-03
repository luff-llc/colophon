import Foundation

public struct DeviceApp: Sendable {
    public var deviceLabel: String
    public var namespaces: [String]
    public var deviceNamespaces: [String]
    public var libraryNamespaces: [String]
    public var records: StorageLocation
    public var privateContainer: URL
    public var keychain: DeviceKeychain
    public var now: @Sendable () -> Date
    public var homeTransport: (any HomeTransport)?

    public init(deviceLabel: String, namespaces: [String], deviceNamespaces: [String], libraryNamespaces: [String],
                records: StorageLocation, privateContainer: URL, keychain: DeviceKeychain,
                now: @escaping @Sendable () -> Date = { Date() }, homeTransport: (any HomeTransport)? = nil) {
        self.deviceLabel = deviceLabel; self.namespaces = namespaces; self.deviceNamespaces = deviceNamespaces
        self.libraryNamespaces = libraryNamespaces; self.records = records; self.privateContainer = privateContainer
        self.keychain = keychain; self.now = now; self.homeTransport = homeTransport
    }

    fileprivate func configuration(home: HomeConfiguration, owner: any AsyncKeyProvider = NoOwnerHere(),
                                   recoveryKeys: (any AsyncKeyProvider)? = nil, additionalControllers: [AdditionalController] = []) -> SessionConfiguration {
        SessionConfiguration(memberLabel: deviceLabel, memberKind: .device, namespaces: namespaces, requestNamespaces: deviceNamespaces,
            libraryNamespaces: libraryNamespaces, location: records, privateContainer: privateContainer, keys: keychain.keys,
            ownerController: owner, recoveryKeys: recoveryKeys, homes: [home], additionalControllers: additionalControllers,
            deviceSecrets: keychain.secrets, now: now)
    }
}

public enum DeviceOpening: Sendable {
    case opened(ColophonSession), waiting(DeviceRequest), noAccount
}

public struct DeviceRequest: Sendable {
    public let account: String
    public let home: String
    public let memberID: String
    public let request: Data
}

@MainActor public enum ColophonDevice {
    public static func open(_ app: DeviceApp) async throws -> DeviceOpening {
        try await open(app, owner: NoOwnerHere())
    }

    /// Opens with a controller the app supplies independently of the shared device identity.
    public static func open(_ app: DeviceApp, owner: any AsyncKeyProvider) async throws -> DeviceOpening {
        guard let note = try app.keychain.account() else { return .noAccount }
        let configuration = app.configuration(home: HomeConfiguration(endpoint: note.home, label: note.homeLabel, transport: app.homeTransport), owner: owner)
        let medium = try app.records.resolve()
        if try medium.listing(prefix: "authority/").isEmpty {
            let join = ColophonJoin.recovery(configuration: configuration, account: note.account, home: note.home)
            switch try await join.fetchDeviceHistory() {
            case .notAdmitted:
                let raw = try await join.request()
                let member = try accountRequestInfo(raw: raw).member
                guard try app.keychain.account() == note else { throw SessionError.destinationChanged }
                return .waiting(DeviceRequest(account: note.account, home: note.home.absoluteString, memberID: member, request: raw))
            case .admitted(let history):
                let member = try accountRequestInfo(raw: history.request).member
                guard try app.keychain.account() == note else { throw SessionError.destinationChanged }
                try await ColophonJoin.store(history.files, request: history.request, member: member, medium: medium)
            }
        }
        guard try app.keychain.account() == note else { throw SessionError.destinationChanged }
        let session = ColophonSession(configuration: configuration, expectedAccount: note.account)
        await session.restore()
        guard try app.keychain.account() == note else { throw SessionError.destinationChanged }
        if case .failed = session.phase {
            throw StorageError.unavailable(session.lastError ?? "The device session could not be restored.")
        }
        return .opened(session)
    }

    public static func create(_ app: DeviceApp, home: HomeConfiguration?, owner: any AsyncKeyProvider,
                              recoveryKeys: (any AsyncKeyProvider)? = nil, additionalControllers: [AdditionalController] = []) async throws -> ColophonSession {
        guard try app.keychain.account() == nil else { throw SessionError.destinationChanged }
        guard let home else { throw SessionError.noHome }
        guard home.isAllowed else { throw SessionError.insecureHome }
        let session = ColophonSession(configuration: app.configuration(home: home, owner: owner, recoveryKeys: recoveryKeys,
                                                                       additionalControllers: additionalControllers))
        await session.create()
        guard session.phase == .ready, let account = session.libraryID else {
            throw StorageError.unavailable(session.lastError ?? "The device session did not finish creating the account.")
        }
        try app.keychain.setAccount(DeviceAccount(account: account, home: home.endpoint, homeLabel: home.label))
        return session
    }

    public static func join(_ app: DeviceApp, account: String, home: URL, homeLabel: String) async throws -> DeviceOpening {
        if let note = try app.keychain.account() {
            guard note.account == account else { throw SessionError.destinationChanged }
            return try await open(app)
        }
        guard try app.records.resolve().listing(prefix: "authority/").isEmpty else { throw SessionError.destinationChanged }
        let configuration = app.configuration(home: HomeConfiguration(endpoint: home, label: homeLabel, transport: app.homeTransport))
        guard configuration.homes.allSatisfy(\.isAllowed) else { throw SessionError.insecureHome }
        let join = ColophonJoin.recovery(configuration: configuration, account: account, home: home)
        _ = try await join.request()
        try app.keychain.setAccount(DeviceAccount(account: account, home: home, homeLabel: homeLabel))
        return try await open(app)
    }

    public static func leave(_ app: DeviceApp) async throws {
        if let note = try app.keychain.account(),
           try !app.records.resolve().listing(prefix: "authority/").isEmpty {
            let home = HomeConfiguration(endpoint: note.home, label: note.homeLabel, transport: app.homeTransport)
            let session = ColophonSession(configuration: app.configuration(home: home), expectedAccount: note.account)
            try await session.leave()
        }
        try app.keychain.forget()
    }
}

private struct NoOwnerHere: AsyncKeyProvider {
    func assert(challenge: String, prfSalt: Data?) async throws -> KeyAssertion? { throw SessionError.ownerRequired }
    func prf(salt: Data) async throws -> SecretBytes? { throw SessionError.ownerRequired }
    func publicKeys() async throws -> KeyPublicPoints { throw SessionError.ownerRequired }
    func sign(body: Data) async throws -> Data { throw SessionError.ownerRequired }
    func sharedSecret(peer: Data) async throws -> SecretBytes { throw SessionError.ownerRequired }
}

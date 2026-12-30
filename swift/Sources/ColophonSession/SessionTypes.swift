import Foundation

@_exported import ColophonKit
@_exported import ColophonKitStorage

public enum SessionPhase: Equatable, Sendable {
    case opening, noLibrary, creating
    case waitingForDownload
    /// This device asked to join and is not approved yet. It shows no code of its own: the six-digit code
    /// appears only while it pairs with the approving device (`ColophonSession.beginJoinPairing()`).
    case waitingForApproval
    case denied
    case unavailable(reason: String)
    /// Authenticated content of a newer format than this client evaluates. Nothing is changed or lost.
    case updateRequired
    /// New in 0.5 (freeze package): this account was moved to a newer format. A layout raise (spec §20) became final in
    /// the history this device verified, so this app must be updated to continue with the account. It is a verified
    /// state, never a home's word or a refusal. What the device holds stays readable (`hasUsableContent`), as of the
    /// stop; nothing is written and no exchange runs; it persists across relaunch; `lock()` and `leave()` still work.
    /// `seq` is the raising activation's, `layout` the one it names (nil: an entry of a newer format, not a raise).
    case stopped(seq: UInt64, layout: UInt64?)
    case ready
    /// A refresh is in flight; previously verified content from this connection is still usable.
    case refreshing
    case retry
    /// New in 0.5: `lock()` ran (the app went to the background, or the engine was discarded). Content is
    /// hidden and no secret is held; `restore()`, `refresh()` or `unlock()` opens it again.
    case locked
    case failed(error: SessionFailure)
}

extension SessionPhase {
    /// True in the stopped phase (`stopped(seq:layout:)`): this app must be updated to continue with this account.
    public var isStopped: Bool { if case .stopped = self { true } else { false } }
}

public enum SessionFailure: Equatable, Sendable {
    case keysUnavailable(detail: String)
    case other(detail: String)
    public var message: String {
        switch self {
        case .keysUnavailable(let detail): "Your identity keys are unavailable. Unlock this device or restore key access, then retry. " + detail
        case .other(let detail): detail
        }
    }
}

/// What `ColophonSession.appointHomes` left the account with.
public enum HomesAppointment: Sendable, Equatable {
    /// The homes are current, the added controller (if any) is current with its own slot, and the session syncs with them.
    case done
    /// Not done yet: the library's law makes changes wait. `changes` are the waiting changes of this owner that carry what
    /// was asked, sorted (`SessionNotices.waiting` says until when). Call `appointHomes` again with the same arguments once
    /// they are due to finish.
    case pending(changes: [String])
}

public enum SessionError: Error, Equatable, Sendable {
    case notReady, staleRevision, destinationChanged, syncRequired, publicationUncertain, finalSyncDeclined
    case invalidCommand(String)
    public static var invalidCommand: Self { .invalidCommand("This command or extension envelope is invalid.") }
    /// The change that waited stays waiting (`enactChange`): made now, it would take back what someone wrote, or put out
    /// someone let in since.
    public static var wouldTakeBack: Self {
        .invalidCommand("This change would take back what someone wrote while it waited, or put out someone let in since. Call it off and make it again to keep that.")
    }
    /// The library's own rules make changes wait, and what was asked for has to take effect at once.
    static var needsProposal: Self { .invalidCommand("This library requires a proposal before a key can be removed.") }
    /// New in 0.5: the account was created without a home and the host did not opt out (spec §18).
    case noHome
    /// New in 0.5: a step needs the owner controller (the person's passkey or owner key) and this
    /// configuration holds none that the account's keyring names.
    case ownerRequired
    /// New in 0.5: a configured home's endpoint is not `https` (see `HomeConfiguration.allowsLoopbackHTTP`).
    case insecureHome
    /// The library's homes refused the change just made (their code, or `fork` where another device's change came first),
    /// so this device didn't keep it.
    case changeRefused(String)
    /// Other changes wait than the person read, or none does (`ColophonSession.cancelChanges(only:)`). Nothing was called
    /// off, and `notices.waiting` has what waits now.
    case waitingChanged
    /// These devices read the library now and couldn't after this change, so it wasn't made. Empty when that showed too
    /// late to say who.
    case leavesBehind([LibraryLeftBehind])
    /// The home with this name couldn't read this change, or the library, until it is updated, so nothing was made. Nobody
    /// can choose otherwise. Empty when its name isn't known. Only a hint about that home, never a fault of the library.
    case homeNeedsUpdate(String)
}

/// A command is bound to the context and revision observed before the user's action began.
/// What a screen saw when it read: the session it read from, the whole library's revision, and each namespace's
/// revision. A write bound to it is stale only when a namespace it touches (or the library's authority) moved since.
public struct ObservedRevision: Equatable, Sendable {
    public let context: UUID
    public let revision: UInt64
    /// Per-namespace revisions (and `colophon.authority`). Empty means "fence on the whole library's revision".
    public internal(set) var namespaces: [String: UInt64] = [:]
}

public struct DomainCommand: Codable, Equatable, Sendable {
    public let namespace: String
    public let kind: String
    public let payload: Data
    public init<Payload: Encodable & Sendable>(namespace: String, kind: String, payload: Payload) throws {
        self.namespace = namespace; self.kind = kind
        self.payload = try JSONEncoder().encode(payload)
    }
    public init(namespace: String, kind: String, payloadJSON: Data) throws {
        guard (try JSONSerialization.jsonObject(with: payloadJSON)) is [String: Any] else { throw SessionError.invalidCommand }
        self.namespace = namespace; self.kind = kind; self.payload = payloadJSON
    }
    public static func saveLink(id: String = UUID().uuidString, url: URL, title: String) throws -> Self {
        guard ["http", "https"].contains(url.scheme?.lowercased()), url.host != nil else { throw SessionError.invalidCommand }
        struct Link: Encodable, Sendable { let id: String; let url: String; let title: String }
        return try Self(namespace: "reading.saved", kind: "capture", payload: Link(id: id, url: url.absoluteString, title: title))
    }
}

public enum WriteReceipt: Equatable, Sendable {
    /// The signed record is durable in this device's store. Homes receive it on the next exchange.
    case saved(operationID: String)
    /// Not durable yet (an ingress envelope that must be retried). Retry publishes the same envelope.
    case queued
}

/// A home the account names, as this host reaches it.
public struct HomeConfiguration: Sendable {
    /// The home's base URL, as named in the account (`Home.endpoints`).
    public let endpoint: URL
    public let label: String
    /// Asks the home service for its own signed member request (§9.1) for a new account, to appoint it when
    /// this host creates the account. A request names the account, so it cannot exist before creation: the
    /// session calls this with the new account's ID. Nil: the home is not appointed here (it is reached only
    /// if the account already names it).
    public let request: (@Sendable (_ account: String) async throws -> Data)?
    public let transport: any HomeTransport
    /// Delivery routes to register with this home at setup (§17.5): at least two, reaching different devices or services.
    public let deliveryRoutes: [DeliveryRoute]
    /// Registers `routes` for `account` with the home; returns false when the home offers no registration. 0.5 gives
    /// notices no wire format, so the host supplies the call (the relay does not implement notices yet). Nil: not offered.
    public let registerRoutes: (@Sendable (_ account: String, _ routes: [DeliveryRoute]) async throws -> Bool)?
    /// Testing option: allow a plain `http` endpoint on a loopback address. Every other home must be `https`; a session
    /// neither appoints nor contacts one that is not (`HomeProblem.insecureEndpoint`).
    public let allowsLoopbackHTTP: Bool
    public init(endpoint: URL, label: String = "Home", request: (@Sendable (_ account: String) async throws -> Data)? = nil,
                transport: (any HomeTransport)? = nil, allowsLoopbackHTTP: Bool = false, deliveryRoutes: [DeliveryRoute] = [],
                registerRoutes: (@Sendable (_ account: String, _ routes: [DeliveryRoute]) async throws -> Bool)? = nil) {
        self.endpoint = endpoint; self.label = label; self.request = request
        self.deliveryRoutes = deliveryRoutes; self.registerRoutes = registerRoutes
        let loopback = allowsLoopbackHTTP || transport?.allowsLoopbackHTTP == true
        self.transport = transport ?? URLSessionHomeTransport(allowingLoopbackHTTP: loopback)
        self.allowsLoopbackHTTP = loopback
    }
    /// Whether this endpoint may be used (`https`, or loopback `http` with the testing option).
    public var isAllowed: Bool { HomeLimits.isAllowed(endpoint, allowingLoopbackHTTP: allowsLoopbackHTTP) }
}

enum LibraryExpiryFailure: LocalizedError {
    case home, duration

    var errorDescription: String? { message }

    var message: String {
        switch self {
        case .home: "Library expiry requires the configured staging home or a loopback home."
        case .duration: "Choose a library expiry of at least one minute within the supported date range."
        }
    }
}

extension LibraryExpirySpec {
    static func checked(_ duration: Duration?, home: HomeConfiguration?, now: Date) throws -> Self? {
        guard let duration else { return nil }
        guard let home, home.request != nil else { throw LibraryExpiryFailure.home }
        let parts = duration.components
        let seconds = Double(parts.seconds) + Double(parts.attoseconds) / 1e18
        let end = (now.timeIntervalSince1970 + seconds).rounded(.down) * 1_000
        guard duration >= .seconds(60), (0...253_402_300_799_000).contains(end) else {
            throw LibraryExpiryFailure.duration
        }
        let staging = ProcessInfo.processInfo.environment["COLOPHON_STAGING_PREFIX"]
            ?? Bundle.main.object(forInfoDictionaryKey: "ColophonStagingPrefix") as? String
        let spec = Self(home: home.endpoint.absoluteString, stagingPrefix: staging, expiresMs: UInt64(end))
        do { try accountCheckLibraryExpiry(expires: spec, nowMs: Int64(now.timeIntervalSince1970 * 1_000)) }
        catch { throw LibraryExpiryFailure.home }
        return spec
    }

    // The existing signed slot release addresses the library's own slot.
    func matchesRequest(_ raw: Data, library: String) -> Bool {
        guard var address = URLComponents(string: home) else { return false }
        address.path = "/v1/libraries/\(library)"
        guard let expected = address.url else { return false }
        let body = SessionWorker.requestBody(raw)
        return body.account == library
            && body.endpoints.map(SessionWorker.base) == [SessionWorker.base(expected.absoluteString)]
    }
}

/// Who may read an account's history at its homes (`policy.history`, spec §13.4).
public enum HistoryAccess: String, Sendable {
    /// Anyone.
    case everyone = "public"
    /// Callers presenting a valid call: current members and the controllers §13.4 names.
    case members
}

public struct SessionConfiguration: Sendable {
    /// Use the member alone when the device has no owner credential for this library.
    public static var noOwner: any AsyncKeyProvider { NoOwnerHere() }

    /// Inspect an existing local library without creating a request if its key has lost access.
    var combineSourceOnly = false
    #if DEBUG
    var rehearsal = false
    #endif
    public let memberLabel: String
    public let memberKind: AccountMemberKind
    public let namespaces: [String]
    /// Namespaces requested by the member, which may cover more than this app opens.
    public let requestNamespaces: [String]
    public let access: [AccessKind]
    /// Namespaces this member asks to suggest changes to (spec §10.1 `propose`): it reads them and proposes there, and a
    /// person with write access accepts or declines each change. Kept apart from `namespaces`, which it reads or writes
    /// with `access`. An app from another maker asks this way for the parts it must not change alone, such as becoming
    /// the default app for a kind of data (`library.default`).
    public let proposeNamespaces: [String]
    /// Services this member asks for (spec §10.1 `services`): each an audience and the purposes it may call there. Its
    /// request's terms then carry them, beside `records` when `namespaces` is not empty (a member that only signs calls,
    /// such as a test rig, asks for no namespace). `ColophonSession.signCall` signs only for what is asked here.
    public let services: [ServiceTerms]
    public let libraryNamespaces: [String]
    public let location: StorageLocation
    public let privateContainer: URL
    /// Device member key, shared by the publisher’s apps. Never reused as a controller or vault.
    public let keys: any AsyncKeyProvider
    /// Owner controller provider, separate from the content member. Hosts own persistence and presence policy.
    public let ownerController: any AsyncKeyProvider
    /// Optional host-persisted recovery-kit controller (`recover` only, with its own sealed slot).
    public let recoveryKeys: (any AsyncKeyProvider)?
    /// The homes to appoint at creation and to exchange with. Spec §18: a host creates every account with
    /// at least one and warns when there is none. Empty and `createWithoutHome` false makes `create()`
    /// refuse with `SessionError.noHome`.
    public let homes: [HomeConfiguration]
    /// Explicit opt-out of §18 (tests, an account that will be given a home later). The account then
    /// reports `Notices.noHome` until a home is appointed.
    public let createWithoutHome: Bool
    /// Further controllers to create the account with (the reference setup has several control keys).
    public let additionalControllers: [AdditionalController]
    /// Where the 32-byte device-held key that seals saved state is kept (per account).
    public let deviceSecrets: any DeviceSecretStore
    /// The clock, for tests. Everything the engine judges by time uses it.
    public let now: @Sendable () -> Date
    /// `recoveryDelay` for a new account, in seconds (`policy.recoveryDelay`; spec §18: at least 3,600 with a home).
    public let recoveryDelay: Int?
    /// `policy.history` for a new account (spec §13.4): who may read the history at a home. Nil: the default policy's.
    public let history: HistoryAccess?
    /// `policy.headQuorum` for a new account (spec §12.3): how many homes' fresh heads a call needs. Nil: the default.
    public let headQuorum: Int?
    /// The process's one owner of background work (`Library` hands its own to every session it opens). A session made
    /// alone gets one of its own.
    public var scheduler = LibraryScheduler()
    /// The app's name as the library's homes note it, for people who look who follows the library. Nil: the bundle's. An
    /// extension or widget gives the name of the app it belongs to.
    public var appName: String?
    /// The keys this device had before the one it has now, from its own Keychain note: what they wrote is its own.
    /// `nil` when the note couldn't be read.
    var earlierMembers: [String]? = []
    /// Whether those are all it had. Until the kit has said so, the engine keeps here what anyone who is out left unsent.
    var knowsEarlierMembers = false
    /// Every namespace this member opens and reads: the ones it reads or writes, then the ones it proposes in.
    public var openedNamespaces: [String] { namespaces + proposeNamespaces }
    /// Whether the owner key alone is enough to sign the controller's own steps (no other control key).
    public init(memberLabel: String, memberKind: AccountMemberKind = .device, namespaces: [String], requestNamespaces: [String]? = nil, access: [AccessKind] = [.read, .write],
                proposeNamespaces: [String] = [], services: [ServiceTerms] = [], libraryNamespaces: [String]? = nil, location: StorageLocation, privateContainer: URL,
                keys: any AsyncKeyProvider, ownerController: any AsyncKeyProvider, recoveryKeys: (any AsyncKeyProvider)? = nil,
                homes: [HomeConfiguration] = [], createWithoutHome: Bool = false, additionalControllers: [AdditionalController] = [],
                deviceSecrets: any DeviceSecretStore = KeychainDeviceSecrets(), recoveryDelay: Int? = nil,
                history: HistoryAccess? = nil, headQuorum: Int? = nil,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.history = history; self.headQuorum = headQuorum
        self.ownerController = ownerController; self.homes = homes; self.createWithoutHome = createWithoutHome
        self.additionalControllers = additionalControllers
        self.memberLabel = memberLabel; self.memberKind = memberKind; self.namespaces = namespaces
        self.access = access; self.proposeNamespaces = proposeNamespaces.filter { !namespaces.contains($0) }; self.services = services; self.libraryNamespaces = libraryNamespaces ?? namespaces
        self.requestNamespaces = requestNamespaces ?? namespaces; self.deviceSecrets = deviceSecrets; self.recoveryDelay = recoveryDelay; self.now = now
        self.location = location; self.privateContainer = privateContainer; self.keys = keys; self.recoveryKeys = recoveryKeys
    }
}

/// Restrictions on requested record access. A nil field keeps the request’s value.
public struct RecordGrantOptions: Equatable, Sendable {
    public let namespaces: [String]?
    public let access: [AccessKind]?
    public let expires: String?
    public let writeBudget: UInt64?

    public init(namespaces: [String]?, access: [AccessKind]?, expires: String?, writeBudget: UInt64?) {
        self.namespaces = namespaces
        self.access = access
        self.expires = expires
        self.writeBudget = writeBudget
    }
}

/// One `services` entry of a member's terms (spec §10.1): an audience and the purposes (or `["*"]`) it may call there.
public struct ServiceTerms: Equatable, Hashable, Sendable {
    public let audience: String
    public let purposes: [String]
    public init(audience: String, purposes: [String]) { self.audience = audience; self.purposes = purposes }
}

/// What an approver grants of a request beside `RecordGrantOptions`, narrowing it (spec §10.1, §10.3): `services` names the
/// services given, each an audience the request names with purposes it asks (nil: none). Once a service is named, the
/// request's records are given only when the `RecordGrantOptions` name `namespaces` or an `access`. `sessions: false` gives
/// the services without letting the member start sessions of its own there. `expires` (a §2.2 date) and `conditionsJSON` (a
/// JSON array of §10.4 predicates) are added. Importing or serving the library is never given. A grant wider than the
/// request is `SessionError.invalidCommand`, and nothing is signed.
public struct ServiceGrant: Equatable, Sendable {
    public let services: [ServiceTerms]?
    public let sessions: Bool
    public let expires: String?
    public let conditionsJSON: String?
    public init(services: [ServiceTerms]? = nil, sessions: Bool = true, expires: String? = nil, conditionsJSON: String? = nil) {
        self.services = services; self.sessions = sessions; self.expires = expires; self.conditionsJSON = conditionsJSON
    }
}

/// A home's door refused a provisioning request (`ColophonSession.provisionRequest`): `status` is the HTTP status and
/// `code` the `result` it gave when valid (for a refused grant call, the core's code, such as `refused:revoked`; a 403 is
/// final, never retried on another path). `retryAfterSeconds` is its `Retry-After`.
public struct ProvisionRefusal: Error, Equatable, Sendable {
    public let status: Int
    public let code: String?
    public let retryAfterSeconds: Int?
}

/// A further controller the account is created with (spec §18: each device's owner key, a passkey per platform,
/// recovery keys). It signs its own possession proof at creation, so its provider is needed then.
public struct AdditionalController: Sendable {
    public let provider: any AsyncKeyProvider
    public let label: String
    public let roles: [ControllerRole]
    public init(provider: any AsyncKeyProvider, label: String, roles: [ControllerRole] = [.approve, .control]) {
        self.provider = provider; self.label = label; self.roles = roles
    }
}

/// A change an app or agent with propose access suggested (spec §11.6), waiting for a person: its operation, namespace,
/// kind, who suggested it (a member's key ID) and the payload as signed (JSON). A chat app's suggestion in a 1.0 library
/// has the kind `colophon.suggest`, also when it is one change: `alone` is that change. Whoever suggests writes the name
/// and the title in such a payload, so show `chatApp` and `list`, never the payload's `from` and `list`.
public struct Suggestion: Equatable, Sendable, Identifiable {
    public let id: String
    public let namespace: String
    public let kind: String
    public let proposer: String
    public let payload: Data
    /// The chat app that asked the suggester for it.
    public let chatApp: ChatApp?
    /// The list it is on, when a chat app suggested several at once.
    public let list: List?
    public init(id: String, namespace: String, kind: String, proposer: String, payload: Data, chatApp: ChatApp? = nil, list: List? = nil) {
        self.id = id; self.namespace = namespace; self.kind = kind; self.proposer = proposer; self.payload = payload
        self.chatApp = chatApp; self.list = list
    }

    /// A chat app as one plain line of text may name it.
    public struct ChatApp: Equatable, Sendable {
        /// Its pairing's ID, without dashes.
        public let id: String
        /// What it calls itself: its own claim, so say it as one.
        public let callsItself: String
        public init(id: String, callsItself: String) { self.id = id; self.callsItself = callsItself }
    }

    public struct List: Equatable, Sendable {
        public let id: String
        /// The chat app's words for it, fit to show.
        public let title: String?
        public init(id: String, title: String?) { self.id = id; self.title = title }
    }

    /// The change itself where this is a `colophon.suggest` of just one; otherwise the suggestion as it is. It keeps the
    /// ID, and only that is needed to answer it. One that is left out where its record is there already (`ifThere`) stays
    /// as it is too: a yes may then change nothing, which `ColophonSession.review` says.
    public var alone: Suggestion {
        guard self.kind == "colophon.suggest",
              let object = try? JSONSerialization.jsonObject(with: self.payload) as? [String: Any],
              let children = object["children"] as? [[String: Any]], children.count == 1,
              children[0]["ifThere"] == nil, let changeKind = children[0]["kind"] as? String, let value = children[0]["payload"],
              let change = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys]) else { return self }
        return Suggestion(id: id, namespace: namespace, kind: changeKind, proposer: proposer, payload: change, chatApp: chatApp, list: list)
    }
}

/// A member's request for access, as an approver sees it. It carries no code: approving it spends a
/// confirmed pairing for exactly its key (spec §9.1): from the six-digit code (`beginApproval`,
/// `approvalCode`), from scanning the request on the joining device's screen (`scanRequest`), or from
/// comparing the check of a request that came another way (`relayedRequest`, `confirmPairing`).
public struct AccessRequest: Equatable, Sendable, Identifiable {
    /// The member's key ID.
    public let id: String
    public let label: String
    public let kind: AccountMemberKind
    public let termsJSON: String
    /// The request exactly as signed (the canonical envelope); the joining device shows it as a QR
    /// code (`ColophonSession.exportRequest()`) for the approving device to scan.
    public let record: Data
    public init(id: String, label: String, kind: AccountMemberKind, termsJSON: String, record: Data) {
        self.id = id; self.label = label; self.kind = kind; self.termsJSON = termsJSON; self.record = record
    }
    /// The namespaces the request asks for, read from its terms.
    public var namespaces: [String] { records.map(\.namespace) }
    /// The access it asks for: read, plus write when any record entry asks for it.
    public var access: [AccessKind] { writeNamespaces.isEmpty ? [.read] : [.read, .write] }
    /// The namespaces it asks to change.
    public var writeNamespaces: [String] { records.filter { $0.access == "write" }.map(\.namespace) }
    /// The namespaces it asks to suggest changes to (`propose` access, spec §11.6): its changes wait for a person.
    public var proposeNamespaces: [String] { records.filter { $0.access == "propose" }.map(\.namespace) }
    /// The end the request itself asks for (`terms.expires`), if any.
    public var requestedEnd: Date? {
        guard let object = try? JSONSerialization.jsonObject(with: Data(termsJSON.utf8)) as? [String: Any],
              let text = object["expires"] as? String else { return nil }
        return try? Date(text, strategy: .iso8601)
    }
    /// The services it asks for (spec §10.1), read from its terms.
    public var services: [ServiceTerms] { SessionWorker.requestedServices(termsJSON) }
    /// It asks for something Let a Device In never gives (`SessionWorker.letInTerms`): sessions of its own that sign for its
    /// services (`terms.depth`), importing, serving the library, or a term this version doesn't know.
    var asksForMore: Bool {
        guard let terms = (try? JSONSerialization.jsonObject(with: Data(termsJSON.utf8))) as? [String: Any] else { return false }
        return terms.contains { key, value in
            // Sessions sign only for services, so `depth` asks for nothing without them.
            if key == "depth" { return (value as? NSNumber)?.intValue != 0 && !services.isEmpty }
            return !SessionWorker.letInFields.contains(key)
        }
    }
    /// How many changes it may make in all, and whether it sets conditions on its own access.
    var limits: (writes: UInt64?, conditions: Bool) {
        let terms = (try? JSONSerialization.jsonObject(with: Data(termsJSON.utf8))) as? [String: Any]
        return ((terms?["writes"] as? NSNumber)?.uint64Value, terms?["conditions"] != nil)
    }
    struct Record: Decodable, Sendable {
        let namespace: String
        let access: String
        let kinds: [String]?
    }
    private struct Terms: Decodable {
        let records: [Record]?
    }
    private var records: [Record] { (try? readRecords()) ?? [] }
    func readRecords() throws -> [Record] {
        try JSONDecoder().decode(Terms.self, from: Data(termsJSON.utf8)).records ?? []
    }
}

/// The approving device's half of the six-digit code (§7.3): the session it opened when the joining
/// device's commitment arrived, and the nonce to send back. Send `nonce`; when the joining device's
/// reveal arrives, `ColophonSession.approvalCode(pairing:e:nb:)` gives the code both screens show.
public struct ApprovalStart: @unchecked Sendable {
    public let pairing: AccountPairing
    public let nonce: Data
}

/// A request scanned from the joining device's screen, with the confirmed pairing that scan made
/// (§7.3, §9.1): `ColophonSession.approve(_:pairing:grant:)` spends it. Nothing is stored for it.
public struct ScannedRequest: @unchecked Sendable {
    public let request: AccessRequest
    public let pairing: AccountPairing
}

/// A request that came another way than this device's camera: through a home, a message or the clipboard
/// (`ColophonSession.relayedRequest(_:)`). Its pairing approves nothing until the person has compared `check` with what
/// the asking device shows of its own request (`accountRequestCheck(request:)`) and `ColophonSession.confirmPairing(_:)`
/// ran; when they differ, `ColophonSession.rejectPairing(_:)`. Nothing is stored for it.
public struct RelayedRequest: @unchecked Sendable {
    public let request: AccessRequest
    public let pairing: AccountPairing
    /// Twelve characters in three groups, such as `K7QF 9M2T XC4D`.
    public let check: String
}

/// A change of law waiting out the library's delay. Whoever may cancel it can until it takes effect
/// (`ColophonSession.cancelChanges(only:)`).
public struct WaitingChange: Equatable, Sendable, Decodable {
    public struct Key: Equatable, Sendable, Decodable {
        public let id: String
        public let label: String
        public init(id: String, label: String) { self.id = id; self.label = label }
        public init(from decoder: any Decoder) throws {
            var pair = try decoder.unkeyedContainer()
            id = try pair.decode(String.self); label = try pair.decode(String.self)
        }
    }
    /// What `enactChange` takes once `dueMs` has passed.
    public let id: String
    /// The key that signed it.
    public let by: String
    public let issuedMs: Int64
    /// A home recorded it, which is what its delay counts from: `dueMs` is exact. Before that it is the earliest it can be.
    public let recorded: Bool
    /// When it can take effect.
    public let dueMs: Int64
    /// A recovery: it waits the recovery delay.
    public let recovery: Bool
    /// The members it lets in.
    public let admits: [Key]
    /// The members whose access it ends.
    public let removes: [String]
    /// It ends someone's writing, as far as this device can tell now. What they wrote since it was signed is not taken back unasked (`enactChange`).
    public let endsWriting: Bool
    /// The members it gives more.
    public let widens: [String]
    /// The library's own keys it adds.
    public let addsKeys: [Key]
    /// Those of `addsKeys` that may change the library's rules; the others only let someone in.
    public let addsOwners: [String]
    /// Those of `addsKeys` that may let others in only within limits of their own.
    public let addsLimited: [String]
    /// The library's own keys it removes.
    public let dropsKeys: [String]
    /// It takes that one key out and does nothing beside it: removing the key again finishes it (`removeLibraryKey`).
    public let removesKeyOnly: Bool
    /// It changes which homes keep the library, or which one orders it.
    public let homes: Bool
    /// The addresses of the homes it lets in.
    public let homeEndpoints: [String]
    /// What else it does to the library's rules, each in words: waits, who may change, cancel or recover, and what stays
    /// with other limits.
    public let rules: [String]
    /// The request (base64) of the one it lets in, when it does nothing beside that.
    let letsInOnly: String?
    public init(id: String, by: String, issuedMs: Int64, recorded: Bool = true, dueMs: Int64, recovery: Bool = false, admits: [Key] = [], removes: [String] = [], endsWriting: Bool = false,
                widens: [String] = [], addsKeys: [Key] = [], addsOwners: [String] = [], addsLimited: [String] = [], dropsKeys: [String] = [], removesKeyOnly: Bool = false, homes: Bool = false, homeEndpoints: [String] = [], rules: [String] = []) {
        self.id = id; self.by = by; self.issuedMs = issuedMs; self.recorded = recorded; self.dueMs = dueMs; self.recovery = recovery; self.admits = admits
        self.removes = removes; self.endsWriting = endsWriting; self.widens = widens; self.addsKeys = addsKeys; self.addsOwners = addsOwners; self.addsLimited = addsLimited; self.dropsKeys = dropsKeys; self.removesKeyOnly = removesKeyOnly; self.homes = homes
        self.homeEndpoints = homeEndpoints; self.rules = rules
        letsInOnly = nil
    }
    /// The request by which it lets `member` in, when it does nothing beside it and that says the same as `request`: a
    /// sign-in with the passkey makes its request anew each time.
    func ownRequest(of member: String, like request: Data) -> Data? {
        guard let letsInOnly, admits.map(\.id) == [member], let own = Data(base64Encoded: letsInOnly),
              OwnRequest.saysTheSame(own, request) else { return nil }
        return own
    }
    /// `lawWaitingJson`'s rows.
    static func list(_ json: String) throws -> [WaitingChange] {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode([WaitingChange].self, from: Data(json.utf8))
    }
}

/// What became of a stop of the changes that wait. The stop was signed: what it called off no longer waits on this device.
public struct StoppedChanges: Equatable, Sendable {
    /// Those the person read that no longer waited: each took effect, or was called off before.
    public var gone: [String]
    /// The library's homes have the stop, or there are none. Until then it counts on this device only, and what it called
    /// off can still take effect.
    public var isAtHome: Bool
    /// Something else waits by now, which this stop did not call off: `notices.waiting` has it.
    public var moreWaits: Bool
    /// There is nothing more to say than that all of it was stopped.
    public var isPlain: Bool { gone.isEmpty && isAtHome && !moreWaits }
    public init(gone: [String] = [], isAtHome: Bool = true, moreWaits: Bool = false) {
        self.gone = gone; self.isAtHome = isAtHome; self.moreWaits = moreWaits
    }
}

extension Pending {
    /// Whether this change, signed before libraries had a law, may still take effect by itself. One that is past its time
    /// and still not in force never will; neither will one whose time no home has said within a week. What it was signed
    /// for may then be signed again. A veto alone doesn't say so: it may have reached the homes too late. One that came in
    /// time takes the change off the list once the library records it.
    func stillWaits(at nowMs: Int64) -> Bool {
        let week = issuedMs.addingReportingOverflow(7 * 86_400_000)
        return (dueMs ?? (week.overflow ? .max : week.partialValue)) > nowMs
    }
}

/// What a person may be shown about this account that is not content (§17.5, §18).
public struct SessionNotices: Equatable, Sendable {
    public let notices: Notices
    /// Changes of law waiting out the library's delay.
    public let waiting: [WaitingChange]
    /// This device holds a key that may call them off.
    public let mayCancelWaiting: Bool
    /// Changes the homes refused (`SessionError.changeRefused`) that were made after all. Nobody should make them
    /// again. Answered as `cameSecond` is.
    public let madeAfterAll: [LostChange]
    /// The code with which the homes refused what this device does for the library by itself. It tries again a day later,
    /// when the library changes, or with `retryHeldOff`.
    public let heldOff: String?
    /// The changes in `waiting` that this app's own session signed. One signed elsewhere with a key this device also holds
    /// (a synced passkey) is not among them.
    package let madeHere: Set<String>
    /// This app's own permission to bring items in waits too. It is not in `waiting`, and a stop of the changes there stops
    /// it with them: say so before (`LibraryFlowWords.StopChange.message(bringIn:)`).
    public let stopsBringIn: Bool
    public init(notices: Notices, waiting: [WaitingChange] = [], mayCancelWaiting: Bool = false, madeAfterAll: [LostChange] = [], heldOff: String? = nil,
                stopsBringIn: Bool = false) {
        self.init(notices: notices, waiting: waiting, mayCancelWaiting: mayCancelWaiting, madeAfterAll: madeAfterAll, heldOff: heldOff,
                  stopsBringIn: stopsBringIn, madeHere: [])
    }
    package init(notices: Notices, waiting: [WaitingChange], mayCancelWaiting: Bool, madeAfterAll: [LostChange] = [], heldOff: String? = nil,
                 stopsBringIn: Bool = false, madeHere: Set<String>) {
        self.notices = notices; self.waiting = waiting; self.mayCancelWaiting = mayCancelWaiting
        self.madeAfterAll = madeAfterAll; self.heldOff = heldOff; self.stopsBringIn = stopsBringIn; self.madeHere = madeHere
    }
    /// Transitions not yet shown or still pending, with signers, first-seen seq, deadline and `vetoable`.
    public var pending: [Pending] { notices.pending }

    /// When a waiting change that adds one of these keys to the library can take effect; nil when none waits. A change
    /// signed by a version from before libraries had a law waits in `pending`, not among the changes of law.
    func addsKeyDue(_ ids: Set<String>) -> Int64? {
        waiting.first { $0.addsKeys.contains { ids.contains($0.id) } }?.dueMs ?? earlierAddition(ids)?.dueMs
    }
    /// The change that adds one of these keys and was signed before libraries had a law, while the library lists it.
    func earlierAddition(_ ids: Set<String>) -> Pending? {
        pending.first { !ids.isDisjoint(with: $0.adds) }
    }
    /// Whether adding this key can be finished here now: nothing waits for it any more, or what waits may take effect. One
    /// that still waits is never signed a second time.
    func canFinishAdding(_ id: String, at nowMs: Int64) -> Bool {
        if let change = waiting.first(where: { $0.addsKeys.contains { $0.id == id } }) { return change.recorded && change.dueMs <= nowMs }
        return !(earlierAddition([id])?.stillWaits(at: nowMs) ?? false)
    }
    private func earlierRemoval(_ id: String) -> Pending? { pending.first { $0.removes.contains(id) } }

    /// Whether a waiting change removes this key. Its time may not be known yet (`dropsKeyDue`).
    func dropsKey(_ id: String) -> Bool {
        waiting.contains { $0.dropsKeys.contains(id) } || earlierRemoval(id) != nil
    }
    /// The same for a waiting change that removes this key.
    func dropsKeyDue(_ id: String) -> Int64? {
        waiting.first { $0.dropsKeys.contains(id) }?.dueMs ?? earlierRemoval(id)?.dueMs
    }
    /// Changes to the library's keys, homes and recovery that no key on this device signed and the person has not seen.
    public var unseenActivations: [SeenActivation] { notices.activations }
    /// The account names no home: warn (spec §18, guide §5). Without a home there is no witness of time or order.
    public var noHome: Bool { notices.noHome }
    public var owed: [Owed] { notices.owed }
    /// Changes made on this device that lost to another device's, and what it wrote under them.
    public var cameSecond: CameSecond? { notices.cameSecond }
    /// Changes made on this device that wait for older ones no home has. Say so: until then nobody has them, this device
    /// neither.
    public var heldBack: [HeldBack] { notices.heldBack }
    public static let empty = SessionNotices(notices: Notices(pending: [], activations: [], owed: [], controllersWithoutSlot: [], vaultRetiring: false, noHome: false, cameSecond: nil, heldBack: []))
}

extension SessionError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .syncRequired: "Sync with all of this library’s homes before changing access."
        case .finalSyncDeclined: "The owner declined the final sync. Access is unchanged."
        case .publicationUncertain: "Publication needs review. Refresh and inspect the ledger before retrying this action."
        case .notReady: "The library is not ready. Restore access and retry."
        case .staleRevision: "The library changed while this action was open. Review the current values and try again."
        case .destinationChanged: "The selected library or member changed. Start this action again."
        case .invalidCommand(let reason): reason
        case .noHome: "This account has no home. Without one there is no witness of time or order for your changes; add a home before relying on it."
        case .ownerRequired: "This step needs the account owner's key."
        case .changeRefused("fork"): "Another device changed the library at the same moment, so the library’s home didn’t take this change. Look at the library and make it again if you still want it."
        case .changeRefused("noAnswer"): "The library’s home didn’t answer, and this change counts only once the home has it, so this device didn’t keep it. The home may have the change all the same: sync and look before you make it again."
        case .changeRefused("notSent"): "The library’s home couldn’t be asked just now, and this change counts only once the home has it. Nothing was sent. Make it again when the home can be reached."
        case .changeRefused("partly"): "The library’s home took only the first part of this change. That part is made, and the rest isn’t. Sync and look at the library before you make the rest again."
        case .changeRefused(let code): "The library’s home didn’t take this change (\(code.hasPrefix("refused:") ? String(code.dropFirst(8)) : code)), so this device didn’t keep it either."
        case .waitingChanged: "What waits is not what was read, or nothing waits any more, so nothing was called off. See what waits now."
        case .insecureHome: "A home must be reached over HTTPS. This one is not, so it was not used."
        case .leavesBehind(let who) where !who.isEmpty && who.allSatisfy(\.stillFollows):
            "Some devices wouldn’t show this change until they are updated, so it was not made."
        case .leavesBehind: "Some devices couldn’t follow the library after this change, so it was not made."
        case .homeNeedsUpdate(let home):
            "\(home.isEmpty ? "The library’s home" : "“\(home)”") needs an update first. It couldn’t read this, so nothing was changed."
        }
    }
}

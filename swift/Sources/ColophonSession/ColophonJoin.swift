import CryptoKit
import Foundation

/// What `ColophonJoin.fetchHistory()` found.
public enum JoinHistory: Sendable, Equatable {
    /// Not yet admitted, or no longer admitted; the home's answer is the same for both by design. The home refused the
    /// read with `403 refused:revoked` (the result spec 0.5 gives a key no current grant names, before an approval and
    /// after a revocation alike), or the history it served names no member with this ID. A host shows that it is waiting
    /// for approval and, at its own deadline, that the device was not approved or is no longer allowed.
    case notAdmitted
    /// The accepted history. Only `fetchHistory()` makes one, after every acceptance condition held.
    case admitted(AdmittedHistory)
}

/// A history `ColophonJoin.fetchHistory()` accepted: it verified from seq 1 as the account's, holds the given entry at its
/// seq, ends at a fresh head signed by a current home serving at the base, and grants this member from its exact request.
/// Nothing in it reaches the host before then: it has no public initialiser.
public struct AdmittedHistory: Sendable, Equatable {
    /// The authority entries and their law receipts to store before the session is opened.
    public let files: [String: Data]
    let request: Data
    init(files: [String: Data], request: Data) { self.files = files; self.request = request }

    /// The passkey of controller `keyID` in this accepted history, when it is a current WebAuthn controller; nil for a
    /// removed, provisional, suspended or raw controller, or one the keyring does not hold. `KeyDescriptor(passkey:)`
    /// (ColophonKeys) turns it into a descriptor a passkey provider takes.
    public func ownerDescriptor(keyID: String, now: Date = Date()) throws -> OwnerPasskey? {
        let (authority, receipts) = DeviceAuthorityCopy.history(files)
        do {
            let view = try accountCurrentWebauthnController(entries: authority + receipts, id: keyID, nowMs: Int64((now.timeIntervalSince1970 * 1000).rounded()))
            return view.flatMap { OwnerPasskey(view: $0) }
        } catch { throw ColophonError.wrap(error) }
    }
}

/// A history read with a passkey before admission and accepted (`ColophonJoin.readHistoryWithPasskey` makes one only
/// after every acceptance condition held): it verified from seq 1 as the account's, holds the given entry, ends at a
/// fresh head signed by a current home serving at the base, and names the passkey that read it as a current WebAuthn
/// controller. It has no public initialiser.
public struct PasskeyHistory: Sendable {
    /// The authority entries and their law receipts to store before a session is opened.
    public let files: [String: Data]
    /// The passkey that read the history, as the history names it: restore it as the owner controller
    /// (`KeyDescriptor(passkey:)` in ColophonKeys).
    public let signer: OwnerPasskey
    /// The same controller's ID, label, roles and whether it holds a slot of its own.
    public let signerController: PasskeyControllerView
    /// Every current WebAuthn controller at the tip, the signer included.
    public let controllers: [PasskeyControllerView]
}

/// Why a join at an invite's head failed. Anything here is an error, never "not admitted".
public enum JoinError: Error, Equatable, Sendable {
    /// The home refused the read for another reason than "not a member" (its status, and the `result` it gave, validated).
    case refused(status: UInt32, code: String?)
    /// The fetched history was not accepted (`code` as the core gives it): another account or digest at the invite's seq
    /// (`refused:fork`), a history shorter than the signed head (`refused:rollback`), this member revoked
    /// (`refused:revoked`) or expired (`refused:expired`), a grant of another request (`refused:conflict`), a history that
    /// does not reach the invite's head or a head that stayed behind (`unavailable`), or a page that is not one.
    case rejected(code: String, detail: String)
    /// The passkey let this device in, and the library's own rules make that wait: until `until`, when known. The same
    /// sign-in after that finishes it. `again`: it waited before, and that was stopped, or another change to the library
    /// came first.
    case waits(until: Date?, again: Bool)
    /// The request stored at `requests/<member ID>.json` names another account (an earlier join on this medium).
    case otherRequest(path: String)
}

/// Joining an account at an invite's head (Colophon 0.5.2): a device that holds only the account ID, the home's base, the
/// invite's head `(seq, entry digest)` and its own member keys asks to join and, once approved, fetches and verifies the
/// account's history from the home.
///
/// - `request()` makes this device's signed membership request exactly as the session does and stores it at
///   `requests/<member ID>.json` in the configuration's storage (or returns the one stored there), so a session opened
///   later with the same configuration finds and reuses it. Show it as the request QR code.
/// - `fetchHistory()` reads `GET {home}/authority` page by page, each with a `colophon.history.read` call signed by the
///   member key whose `asOf` is the invite's head, and `GET {home}/head`. It accepts the history only when it verifies
///   completely, is the account's, holds the invite's head at its seq, ends at the home's signed head and grants this
///   member from exactly the stored request, still current. Write the files to the storage, then open the session.
///
/// The transport is the configured home whose endpoint is `home` (same base), else HTTPS with no loopback.
public struct ColophonJoin: Sendable {
    /// The result a home gives a call from a key no grant names (spec 0.5 keeps it; `refused:notGranted` is reserved).
    public static let waitingCode = "refused:revoked"
    static let maxPages = 4096
    /// Reads of the history and head in one `fetchHistory()` when the signed head moved meanwhile.
    public static let attempts = 3
    /// Spec §2.4's portability floor for envelopes: the most entry bytes a joining device holds.
    public static let maxHistoryBytes = 256 * 1024 * 1024
    /// The total number of authority entries and receipts a joining device accepts.
    public static let maxEntries = 1 << 18

    /// The joining device's bounds, checked while paging (the core checks them again): the bytes so far plus this page's
    /// within `maxBytes`, and the entries so far plus this page's within `maxEntries`. Pure; paging passes the fixed
    /// `maxHistoryBytes` and `maxEntries`. Returns the new byte total.
    static func bounded(bytes: Int, count: Int, page: [ByteString], maxBytes: Int, maxEntries: Int) throws -> Int {
        let total = bytes + page.reduce(0) { $0 + $1.bytes.count }
        guard total <= maxBytes, count + page.count <= maxEntries else {
            throw JoinError.rejected(code: "unavailable", detail: "the history passes what a joining device holds (2^18 entries, 256 MiB)")
        }
        return total
    }

    public let configuration: SessionConfiguration
    public let account: String
    public let home: URL
    public let seq: UInt64
    public let head: String
    private let keys: any AsyncKeyProvider
    private let base: String
    private let homeConfiguration: HomeConfiguration
    /// `(seq, head)` is what the home itself had, as this device noted it, and not an invite's: a home that serves less went back.
    var homeHadIt = false

    public init(configuration: SessionConfiguration, account: String, home: URL, seq: UInt64, head: String) {
        self.configuration = configuration; self.account = account; self.home = home; self.seq = seq; self.head = head
        keys = SessionKeys(base: configuration.keys)
        let base = Self.trimmed(home.absoluteString)
        self.base = base
        homeConfiguration = configuration.homes.first { Self.trimmed($0.endpoint.absoluteString) == base }
            ?? HomeConfiguration(endpoint: URL(string: base + "/") ?? home)
    }
    private static func trimmed(_ s: String) -> String { var s = s; while s.hasSuffix("/") { s.removeLast() }; return s }
    private var nowMs: Int64 { Int64((configuration.now().timeIntervalSince1970 * 1000).rounded()) }

    /// This device's member ID (the key ID of its member signing key).
    public func memberID() async throws -> String { try await KeyCustody.keyID(of: keys) }

    /// The signed request, made as the session's own (stored once in the storage, then reused).
    public func request() async throws -> Data {
        let id = try await memberID()
        let raw = try await OwnRequest.ensure(configuration, medium: try configuration.location.resolve(), keys: keys, account: account,
                                              memberID: id, nowMs: nowMs)
        guard OwnRequest.account(raw) == account else { throw JoinError.otherRequest(path: OwnRequest.path(id)) }
        return raw
    }

    /// Stores an admitted history (from `fetchHistory()`) in this join's storage beside this device's request, so a
    /// `ColophonSession` opened on the same configuration restores the library. An app that joins with its own keys (not
    /// the shared device flow) calls this once, then opens the session. An entry already stored must hold the same bytes.
    public func store(_ history: AdmittedHistory) async throws {
        try await Self.store(history.files, request: history.request, member: try await memberID(), medium: try configuration.location.resolve())
    }

    /// Fetch and verify the history. `.notAdmitted` while this member is not (or no longer) admitted; `JoinError` for any
    /// other refusal or a history that is not accepted; a transport failure is thrown as it came (`HomeTransportError`).
    /// A home whose signed head moved while the history was read (`unavailable`: behind; `refused:rollback`: beyond what
    /// was served) is read again, at most `attempts` times in all; a home that keeps serving less than it signed then
    /// fails with `refused:rollback`.
    public func fetchHistory() async throws -> JoinHistory {
        let original = try await request()
        return try await fetchHistory(using: original)
    }

    // A sibling app can recover the approved request from the signed authority branch.
    func fetchDeviceHistory() async throws -> JoinHistory {
        try await fetchHistory(using: nil)
    }

    #if DEBUG
    func fetchExistingMemberHistory(request: Data) async throws -> [String: Data] {
        guard case .admitted(let history) = try await fetchHistory(using: request) else {
            throw SessionError.notReady
        }
        return history.files
    }
    #endif

    private struct Readback {
        let home: String
        let parent: (account: String, sequence: UInt64, digest: String)
        let fallback: (auth: any PasskeyAuthenticator, key: OwnerPasskey)?
    }

    // Only interpreted after accountVerifyAtHead verified this exact head and branch.
    private struct VerifiedTip: Decodable {
        struct Envelope: Decodable { let body: Data }
        struct Position: Decodable { let seq: UInt64; let digest: String }
        let by: String
        let authority: Position
    }

    private func fetchHistory(using original: Data?, checking readback: Readback? = nil) async throws -> JoinHistory {
        let member = try await memberID()
        var attempt = 0
        while true {
            attempt += 1
            let entries: [ByteString]
            let byDevice: Bool
            if let pages = try await readHistory() {
                entries = pages
                byDevice = true
            } else if let fallback = readback?.fallback, let credential = fallback.key.view.credential {
                // A members-only home refuses the unadmitted key. A passkey read may
                // prove displacement but cannot substitute for the device's admission.
                entries = try await passkeyPages(fallback.auth, credential: credential,
                                                 candidates: [fallback.key.view.signing]).1
                byDevice = false
            } else { return .notAdmitted }
            let signedHead = try await get("/head", authorization: nil)
            let headBytes = signedHead.status == 200 ? signedHead.body : Data()
            let raw: Data
            if let granted = original ?? Self.grantedRequest(in: entries, member: member) { raw = granted }
            else { raw = try await request() }
            let verdict: JoinedHistory
            do {
                verdict = try accountVerifyAtHead(account: account, seq: readback?.parent.sequence ?? seq,
                                                  head: readback?.parent.digest ?? head, member: member, request: raw, base: base,
                                                  signedHead: headBytes, entries: entries, nowMs: nowMs)
            } catch {
                if signedHead.status != 200 { throw refused(signedHead) }
                let e = ColophonError.wrap(error)
                guard let typed = e as? ColophonError else { throw e }
                if typed.code == "unavailable" || typed.code == "refused:rollback", attempt < Self.attempts { continue }
                if readback == nil { throw rejected(typed, entries: entries) }
                throw JoinError.rejected(code: typed.code, detail: typed.detail)
            }
            // This is a verified absence, unlike a refusal to read the history. A signed
            // successor of the grant's parent without this member occupies its slot.
            if !verdict.admitted, let readback,
               let envelope = try? JSONDecoder().decode(VerifiedTip.Envelope.self, from: headBytes),
               let tip = try? JSONDecoder().decode(VerifiedTip.self, from: envelope.body),
               tip.by == readback.home, tip.authority.seq > readback.parent.sequence {
                throw StagedGrantFork(anchor: (tip.authority.seq, tip.authority.digest))
            }
            guard verdict.admitted, byDevice else { return .notAdmitted }
            return .admitted(AdmittedHistory(files: Dictionary(uniqueKeysWithValues: verdict.stores.map { ($0.path, $0.bytes) }), request: raw))
        }
    }

    private static func grantedRequest(in entries: [ByteString], member: String) -> Data? {
        func body(_ bytes: Data) -> [String: Any]? {
            guard let envelope = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                  let text = envelope["body"] as? String, let bytes = Data(base64Encoded: text) else { return nil }
            return try? JSONSerialization.jsonObject(with: bytes) as? [String: Any]
        }
        func request(_ value: Any?) -> Data? {
            guard let text = value as? String, let raw = Data(base64Encoded: text),
                  let info = try? accountRequestInfo(raw: raw), info.member == member else { return nil }
            return raw
        }
        for entry in entries.reversed() {
            guard let fields = body(entry.bytes) else { continue }
            switch fields["kind"] as? String {
            case "grant":
                if let raw = request(fields["request"]) { return raw }
            case "law":
                // The core verifies this candidate against the final branch and the signed head.
                for admission in fields["members"] as? [[String: Any]] ?? [] {
                    if let raw = request(admission["request"]) { return raw }
                }
            case "activate":
                guard let text = fields["transition"] as? String, let bytes = Data(base64Encoded: text),
                      let change = body(bytes)?["change"] as? [String: Any],
                      let grant = change["grant"] as? [String: Any] else { continue }
                if let raw = request(grant["request"]) { return raw }
            default: break
            }
        }
        return nil
    }

    /// Receipts count toward both bounds, but only authority entries advance the home's cursor.
    private struct HistoryPages {
        private(set) var objects: [ByteString] = []
        private(set) var more = true
        private var after: UInt64 = 0
        private var pages = 0
        private var bytes = 0

        mutating func nextPath() throws -> String {
            guard pages < ColophonJoin.maxPages else { throw JoinError.rejected(code: "malformed", detail: "the history has too many pages") }
            pages += 1
            return accountHistoryPagePath(after: after)
        }

        mutating func append(_ body: Data) throws {
            let page: HistoryPage
            do { page = try accountHistoryPage(body: body) } catch {
                let e = ColophonError.wrap(error)
                throw JoinError.rejected(code: (e as? ColophonError)?.code ?? "malformed", detail: (e as? ColophonError)?.detail ?? "")
            }
            if page.more && page.entries.isEmpty { throw JoinError.rejected(code: "malformed", detail: "a history page made no progress") }
            let batch = page.entries + page.receipts
            bytes = try ColophonJoin.bounded(bytes: bytes, count: objects.count, page: batch,
                                             maxBytes: ColophonJoin.maxHistoryBytes, maxEntries: ColophonJoin.maxEntries)
            objects += batch
            after += UInt64(page.entries.count)
            more = page.more
        }
    }

    /// Every page of the history, or nil when the home refuses the read as from a non-member.
    private func readHistory() async throws -> [ByteString]? {
        let signing = try await keys.publicKeys().signing
        var history = HistoryPages()
        while history.more {
            let path = try history.nextPath()
            let call: HistoryReadCall
            do {
                let created = try accountFormatDate(ms: nowMs)
                let prepared = try withEntropy(32) { id in
                    try AccountHistoryRead.prepare(spec: HistoryReadSpec(account: account, asOfSeq: seq, asOfDigest: head, signing: signing,
                        audience: base, path: path, requestId: Data(Array(id)), created: created))
                }
                let signature = try await keys.sign(body: try prepared.step().body)
                call = try prepared.finish(signature: Signature(signature: signature, authenticatorData: nil, clientData: nil))
            } catch { throw ColophonError.wrap(error) }
            let answer = try await get(path, authorization: call.authorization)
            if answer.status == 403, HomeRefusal.result(of: answer.body) == Self.waitingCode { return nil }
            guard answer.status == 200 else { throw try await unread(answer) }
            try history.append(answer.body)
        }
        return history.objects
    }

    /// A recovery (Colophon 0.5.7): a device that knows only the account ID and its home's base reads the history at the
    /// genesis, `(1, account)` (the account ID is the genesis body's digest, spec 0.5 §5.1), which every history of the
    /// account holds. Use `readHistoryWithPasskey` and `approveOwnJoinWithPasskey` on it, or `recoverWithPasskey`.
    public static func recovery(configuration: SessionConfiguration, account: String, home: URL) -> ColophonJoin {
        ColophonJoin(configuration: configuration, account: account, home: home, seq: 1, head: account)
    }

    /// Recover an account onto this device with its passkey, from its home alone (Colophon 0.5.7): the history is read and
    /// verified with the passkey (`readHistoryWithPasskey` at the genesis), stored, and this device's new member is
    /// approved by the passkey and opened (`approveOwnJoinWithPasskey`). `open` makes the session with the passkey as its
    /// owner controller.
    @MainActor public static func recoverWithPasskey(configuration: SessionConfiguration, account: String, home: URL,
                                                     passkey: any PasskeyAuthenticator, ownerKeyID: String? = nil,
                                                     open: @MainActor (OwnerPasskey) async throws -> ColophonSession) async throws -> ColophonSession {
        try await recovery(configuration: configuration, account: account, home: home)
            .approveOwnJoinWithPasskey(passkey, ownerKeyID: ownerKeyID, open: open)
    }

    /// Read and verify the history with a passkey, before this device is a member (Colophon 0.5.7, spec 0.5 §12.3 and
    /// §13.4): a home serves the history to a current controller holding `approve`, `control` or `recover`. Works for an
    /// invite's head and, with `recovery(configuration:account:home:)`, for a device that knows only the account and its
    /// home.
    ///
    /// A discoverable get returns no public key, so the passkey is asked first over a challenge this device chose, and its
    /// signing point is recovered from that assertion (`ownerKeyID`, an invite's owner key ID, picks it at once; without
    /// one, the first read's assertion settles which of the two candidate points it is). Each page is then read with its
    /// own `colophon.history.read` call signed by that passkey (`asOf` the given entry), and the history is accepted only
    /// when it verifies completely, is the account's, holds the given entry, ends at the home's fresh signed head and
    /// names the passkey as a current WebAuthn controller. The person is asked once to identify the passkey and once per
    /// page of 64 entries (once more without `ownerKeyID` half of the time).
    ///
    /// Nothing is stored. A home that refuses the passkey (`403 refused:revoked`: not a current controller of this
    /// account) or a history that is not accepted throws `JoinError`; a passkey failure is thrown as the authenticator gave it.
    public func readHistoryWithPasskey(_ passkey: any PasskeyAuthenticator, ownerKeyID: String? = nil) async throws -> PasskeyHistory {
        let first = try await Self.discover(passkey)
        return try await readHistoryWithPasskey(passkey, first: first, ownerKeyID: ownerKeyID)
    }

    // The first assertion can also supply the account lookup hint before the join knows its destination.
    static func discover(_ passkey: any PasskeyAuthenticator) async throws -> (body: Data, get: PasskeyGet) {
        // Identify: one get over a body this device chose, never sent anywhere.
        var body = Data(count: 32)
        let status = body.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard status == errSecSuccess else { throw JoinError.rejected(code: "unavailable", detail: "no randomness") }
        let assertion = try await passkey.get(challenge: base64url(Data(SHA256.hash(data: body))), credential: nil)
        return (body, assertion)
    }

    func readHistoryWithPasskey(_ passkey: any PasskeyAuthenticator, first discovery: (body: Data, get: PasskeyGet),
                                ownerKeyID: String? = nil) async throws -> PasskeyHistory {
        let first = discovery.get
        var candidates = try points(discovery.body, rp: passkey.rp, first, keyID: ownerKeyID)
        var attempt = 0
        while true {
            attempt += 1
            let (point, entries) = try await passkeyPages(passkey, credential: first.credential, candidates: candidates)
            candidates = [point]
            let signedHead = try await get("/head", authorization: nil)
            guard signedHead.status == 200 else { throw refused(signedHead) }
            let verdict: PasskeyHistoryView
            do {
                verdict = try accountVerifyWithPasskey(account: account, seq: seq, head: head, signing: point, base: base,
                                                       signedHead: signedHead.body, entries: entries, nowMs: nowMs)
            } catch {
                let e = ColophonError.wrap(error)
                guard let typed = e as? ColophonError else { throw e }
                if typed.code == "unavailable" || typed.code == "refused:rollback", attempt < Self.attempts { continue }
                throw rejected(typed, entries: entries)
            }
            guard let signer = OwnerPasskey(view: verdict.signer.key) else {
                throw JoinError.rejected(code: "malformed", detail: "the signer is not a passkey the history names")
            }
            guard verdict.signer.key.rp == passkey.rp else {
                throw JoinError.rejected(code: "badSignature", detail: "the history names the passkey under another relying party")
            }
            guard verdict.signer.key.credential == first.credential else {
                throw JoinError.rejected(code: "badSignature", detail: "the passkey's credential is not the one the history names")
            }
            return PasskeyHistory(files: Dictionary(uniqueKeysWithValues: verdict.stores.map { ($0.path, $0.bytes) }), signer: signer,
                                  signerController: verdict.signer, controllers: verdict.controllers)
        }
    }

    /// Approve this device's own request with a passkey, without another device (Colophon 0.5.7):
    /// `readHistoryWithPasskey`, then the accepted history is stored in the configuration's storage beside this device's
    /// request, `open` makes the session that holds the passkey as its owner controller (restore it from
    /// `PasskeyHistory.signer`; lock any other session open on this storage first), and that session approves its own
    /// request (`ColophonSession.approveOwnRequest(expected:)`: exactly the request this join stored, for this account; the
    /// passkey opens its own slot and signs the grant) and syncs. Returns the session, ready, once the home holds the grant
    /// (this member's own key reads the history there); otherwise `JoinError.rejected` `unavailable`, with the grant stored
    /// on this device for the session's next sync to publish.
    ///
    /// The passkey must hold `approve` or `control` and a slot of its own (a `recover`-only key proposes recovery with a
    /// delay instead, which this does not do): otherwise `JoinError.rejected` `refused:outOfScope` before anything is
    /// stored or signed.
    @MainActor public func approveOwnJoinWithPasskey(_ passkey: any PasskeyAuthenticator, ownerKeyID: String? = nil,
                                                     open: @MainActor (OwnerPasskey) async throws -> ColophonSession) async throws -> ColophonSession {
        let history = try await readHistoryWithPasskey(passkey, ownerKeyID: ownerKeyID)
        return try await approveOwnJoinWithPasskey(history: history, open: open).session
    }

    struct StagedGrantFork: Error {
        let anchor: (seq: UInt64, digest: String)
    }

    @MainActor func approveOwnJoinWithPasskey(history: PasskeyHistory,
                                             retryWith passkey: (any PasskeyAuthenticator)? = nil,
                                             open: @MainActor (OwnerPasskey) async throws -> ColophonSession)
        async throws -> (session: ColophonSession, history: AdmittedHistory) {
        let roles = history.signerController.roles
        guard roles.contains(.approve) || roles.contains(.control) else {
            throw JoinError.rejected(code: "refused:outOfScope", detail: "the passkey holds neither approve nor control")
        }
        guard history.signerController.ownSlot else {
            throw JoinError.rejected(code: "refused:outOfScope", detail: "the passkey holds no slot of its own")
        }
        var request = try await request()
        let member = try await memberID()
        try await Self.store(history.files, request: request, member: member, medium: try configuration.location.resolve())
        let session = try await open(history.signer)
        let owner = try await KeyCustody.keyID(of: session.worker.configuration.ownerController)
        guard owner == history.signerController.id else {
            throw JoinError.rejected(code: "refused:conflict", detail: "the session's owner controller is not this passkey")
        }
        guard try await KeyCustody.keyID(of: session.worker.configuration.keys) == member else {
            throw JoinError.rejected(code: "refused:conflict", detail: "the session's member key is not this device's")
        }
        // The session must sign on exactly the history verified here: its storage holds every
        // verified entry, byte for byte, and no other authority entry.
        try await Self.holdsExactly(history.files, medium: try session.worker.configuration.location.resolve())
        await session.restore()
        guard session.libraryID == account else {
            throw JoinError.rejected(code: "refused:conflict", detail: "the session opened another account")
        }
        let homes = session.homes
        let sole = passkey != nil && homes.count == 1 ? homes.first : nil
        let parent = sole == nil ? nil : try? await session.acceptedAuthorityHead()
        // A home that took another change first refuses the grant, and then nothing of it is kept here.
        var refused: (any Error)?
        do {
            if try await session.worker.lawDelay() > 0 {
                try await letInAfterTheWait(session, member: member, owner: owner, request: &request)
            } else {
                try await session.approveOwnRequest(expected: request)
            }
        } catch let error as SessionError {
            guard case .changeRefused = error, parent != nil else { throw error }
            refused = error
        }
        let staged = sole == nil || refused != nil ? nil : try? await session.acceptedAuthorityHead()
        for pass in 1...Self.attempts {
            await session.syncNow()
            var readback: Readback?
            // Pulls start after the staged grant. Where another entry came first, the session goes on from that
            // one and the grant did not happen; two can skip the first and stall. Any signal needs independent proof.
            let now = staged == nil ? nil : try? await session.acceptedAuthorityHead()
            if let sole, let parent, refused != nil || staged?.sequence == parent.sequence + 1,
               session.homes == homes, sole.endpoints.contains(where: { Self.trimmed($0) == base }),
               refused != nil || now?.digest != staged?.digest || session.homeFaults.contains(where: {
                   $0.home == sole.id && $0.fault.home == sole.id &&
                   ($0.fault.kind == .fork || ($0.fault.kind == .noProgress && $0.fault.feed == "authority"))
               }) {
                readback = Readback(home: sole.id, parent: parent,
                                    fallback: pass == Self.attempts ? passkey.map { ($0, history.signer) } : nil)
            }
            if case .admitted(let accepted) = try await fetchHistory(using: request, checking: readback) {
                return (session, accepted)
            }
        }
        throw refused ?? JoinError.rejected(code: "unavailable",
                                            detail: "this device could not confirm its membership with the home")
    }

    /// Where the library's changes wait, letting this device in waits too: the passkey signs that once, and the first
    /// sign-in after the wait puts it in force. Until then `JoinError.waits`. Anyone with a key of the library may stop it
    /// meanwhile. An earlier sign-in made the request it is let in by, which `request` is then: the home's history names it.
    @MainActor private func letInAfterTheWait(_ session: ColophonSession, member: String, owner: String, request: inout Data) async throws {
        // Only one that does nothing else: it takes nothing from anyone, so what this device doesn't hold can't stop it.
        let worker = session.worker
        var found = try await worker.waitingAdmission(of: member, by: owner, request: request)
        var again = false
        if found == nil {
            if try await !worker.isAdmissionWaiting(of: member) {
                again = try LibraryRecords.names(member, in: worker.configuration.location.resolve())
            }
            try await session.approveOwnRequest(expected: request)
        }
        if found?.recorded != true {
            await session.syncNow()
            found = try await worker.waitingAdmission(of: member, by: owner, request: request)
        }
        guard let waiting = found else { throw JoinError.waits(until: nil, again: again) }
        guard waiting.recorded, waiting.dueMs <= nowMs else {
            let until = waiting.recorded || waiting.dueMs > nowMs ? DeviceLibraryFlow.date(waiting.dueMs) : nil
            throw JoinError.waits(until: until, again: again)
        }
        guard let own = waiting.ownRequest(of: member, like: request) else { throw SessionError.invalidCommand }
        request = own
        try await session.enactChange(waiting.id, asSigned: true)
    }

    /// The files of an accepted history, stored where they are missing; one already stored must hold the same bytes.
    @concurrent static func store(_ files: [String: Data], request: Data, member: String, medium: any RecordMedium) async throws {
        let held = Set(try medium.listing().map(\.path))
        var writes: [MediumWrite] = []
        for (path, bytes) in files.sorted(by: { $0.key < $1.key }) {
            if held.contains(path) {
                guard try medium.read(path) == bytes else { throw JoinError.rejected(code: "refused:fork", detail: "\(path) holds another entry") }
            } else { writes.append(MediumWrite(path: path, bytes: bytes)) }
        }
        let requestPath = OwnRequest.path(member)
        if !held.contains(requestPath) { writes.append(MediumWrite(path: requestPath, bytes: request)) }
        if !writes.isEmpty { try medium.write(writes) }
    }

    private static func holdsExactly(_ files: [String: Data], medium: any RecordMedium) async throws {
        let authority = Set(try medium.listing().map(\.path).filter { $0.hasPrefix("authority/") })
        let expected = Set(files.keys.filter { $0.hasPrefix("authority/") })
        guard authority == expected, try files.allSatisfy({ try medium.read($0.key) == $0.value }) else {
            throw JoinError.rejected(code: "refused:conflict", detail: "the session's storage holds another history")
        }
    }

    /// The candidate points of a passkey assertion over `body` (exactly one with `keyID`).
    private func points(_ body: Data, rp: String, _ get: PasskeyGet, keyID: String?) throws -> [Data] {
        do {
            return try accountPasskeyPoints(body: body, rp: rp, authenticatorData: get.authenticatorData, clientData: get.clientData,
                                            signature: get.signature, keyId: keyID).map(\.bytes)
        } catch {
            let e = ColophonError.wrap(error)
            throw JoinError.rejected(code: (e as? ColophonError)?.code ?? "badSignature", detail: (e as? ColophonError)?.detail ?? "")
        }
    }

    /// Every page of the history read with the passkey, and the passkey's point. With two candidates the first page's
    /// assertion, recovered again over its own body, names the one true point; a call made with the other is signed again
    /// with it (one more get), never sent.
    private func passkeyPages(_ passkey: any PasskeyAuthenticator, credential: Data, candidates: [Data]) async throws -> (Data, [ByteString]) {
        guard var point = candidates.first else { throw JoinError.rejected(code: "badSignature", detail: "no candidate point") }
        var known = candidates.count == 1
        var history = HistoryPages()
        while history.more {
            let path = try history.nextPath()
            var call: HistoryReadCall?
            while call == nil {
                let prepared: AccountHistoryRead
                let step: AccountSigningStep
                do {
                    let created = try accountFormatDate(ms: nowMs)
                    prepared = try withEntropy(32) { id in
                        try AccountHistoryRead.preparePasskey(spec: HistoryReadSpec(account: account, asOfSeq: seq, asOfDigest: head,
                            signing: point, audience: base, path: path, requestId: Data(Array(id)), created: created))
                    }
                    step = try prepared.step()
                } catch { throw ColophonError.wrap(error) }
                guard let challenge = step.challenge else { throw JoinError.rejected(code: "malformed", detail: "a passkey read has no challenge") }
                let signed = try await passkey.get(challenge: challenge, credential: credential)
                guard signed.credential == credential else { throw JoinError.rejected(code: "badSignature", detail: "another passkey answered") }
                if !known {
                    let again = try points(step.body, rp: passkey.rp, signed, keyID: nil)
                    let truth = candidates.filter { again.contains($0) }
                    guard truth.count == 1 else { throw JoinError.rejected(code: "badSignature", detail: "the passkey's assertions name no one key") }
                    known = true
                    if truth[0] != point { point = truth[0]; continue }
                }
                do {
                    call = try prepared.finish(signature: Signature(signature: signed.signature, authenticatorData: signed.authenticatorData,
                                                                    clientData: signed.clientData))
                } catch {
                    let e = ColophonError.wrap(error)
                    throw JoinError.rejected(code: (e as? ColophonError)?.code ?? "badSignature", detail: (e as? ColophonError)?.detail ?? "")
                }
            }
            guard let call else { continue }
            let answer = try await get(path, authorization: call.authorization)
            guard answer.status == 200 else { throw try await unread(answer) }
            try history.append(answer.body)
        }
        return (point, history.objects)
    }

    private static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func get(_ path: String, authorization: String?) async throws -> HttpAnswer {
        let url = base + path
        guard homeConfiguration.isAllowed else { throw HomeTransportError.insecureEndpoint(homeConfiguration.endpoint.absoluteString) }
        // A signed read says what this app reads, as the session's do, or the home would take it for an older app's.
        let headers = authorization.map {
            [Header(name: "Authorization", value: $0),
             Header(name: LibraryReads.header, value: accountReadsHeader(app: configuration.appName ?? SessionConfiguration.bundleAppName,
                                                                         version: SessionConfiguration.bundleAppVersion))]
        } ?? []
        let answer = try await homeConfiguration.transport.send(HttpRequest(ticket: 0, home: "", method: .get, url: url, headers: headers, body: Data()))
        let limit = HomeLimits.responseBytes(for: url)
        if answer.body.count > limit { throw HomeTransportError.responseTooLarge(limit: limit) }
        return answer
    }

    private static let showsLess = JoinError.rejected(code: "refused:rollback", detail: "the home serves less than it did")

    private func rejected(_ e: ColophonError, entries: [ByteString]) -> JoinError {
        if homeHadIt, e.code == "unavailable", !entries.contains(where: { (KnownHead(entry: $0.bytes)?.seq ?? 0) >= seq }) { return Self.showsLess }
        return .rejected(code: e.code, detail: e.detail)
    }

    /// A home answers no read at an entry it doesn't hold, and says the same where it can't judge the read for another cause, as
    /// one that is no home of the library any more. Its own head tells: one that had the entry went back only where that ends
    /// before it. A head of another library says nothing of this one.
    private func unread(_ answer: HttpAnswer) async throws -> JoinError {
        guard homeHadIt, answer.status == 403, HomeRefusal.result(of: answer.body) == "unavailable" else { return refused(answer) }
        let now = try await get("/head", authorization: nil)
        guard now.status == 200, let envelope = try? JSONDecoder().decode(VerifiedTip.Envelope.self, from: now.body),
              let ends = try? JSONDecoder().decode(ShownTip.self, from: envelope.body),
              ends.account == account, ends.authority.seq < seq else { return refused(answer) }
        return Self.showsLess
    }
    /// How far a home says its history goes, before anything of it is believed.
    private struct ShownTip: Decodable {
        struct Position: Decodable { let seq: UInt64 }
        let account: String
        let authority: Position
    }

    private func refused(_ answer: HttpAnswer) -> JoinError { .refused(status: answer.status, code: HomeRefusal.result(of: answer.body)) }
}

import CryptoKit
import Foundation
@testable import ColophonSession

/// An in-process home, for unit tests that need a home the test controls: one that is offline, answers past its bound,
/// is not `https`, offers (or does not offer) delivery-route registration, or never receipts so a change goes dead.
/// It is NOT the home the SDK is proven against: two devices syncing through a home that requires calls run against the
/// real relay (`RelayHome`, `RelayJourneyTests`). Its admission is partial: `POST /authority` is checked with
/// `accountVerifyHistory`; it receipts transitions and vetoes posted to `/pending` and signs heads with its own key; with
/// `requireCalls` it checks a call's shape, audience, purpose, args, replay, signature and membership. It has none of the
/// relay's replay shares, rate limits, links, controller calls or per-namespace write grants.
final class SimHome: HomeTransport, @unchecked Sendable {
    let key = P256.Signing.PrivateKey()
    let agreement = P256.KeyAgreement.PrivateKey()
    let base: String
    private let lock = NSLock()
    private var account: String?
    private var entries: [UInt64: Data] = [:]
    private(set) var files: [String: Data] = [:]
    private var log: [String] = []
    private(set) var requestLog: [String] = []
    private(set) var pendingObjects: [Data] = []
    private var pendingList: [[String: Any]] = []
    var online = true
    /// Answers a request instead of the home when it returns an answer (a refusal, a 503, a `Retry-After`).
    var answer: (@Sendable (HttpRequest) -> HttpAnswer?)?
    /// Whether reading records and the change feed needs a call.
    var requireCalls = false
    /// What it says it reads to a caller outside the library (`LibraryReads.require`); nil: a home from before the header.
    /// The library's own exchanges aren't told, so to them it is a home that keeps no list of who follows, except while it
    /// holds nothing: what it has taken doesn't show yet what it reads, and a pass may stop there before it takes any.
    var reads: String? = accountReadsHeader(app: "", version: "")
    /// The apps this home can push to; nil for a home without an Apple push key, whose base names none.
    var pushApps: [String]?
    /// Notice routes by ID, each with the member that registered it. They always need a call.
    private var routes: [String: (route: [String: String], by: String)] = [:]
    var routeAddresses: [String] { lock.withLock { routes.values.compactMap { $0.route["address"] }.sorted() } }
    /// Every call that was refused, with its reason, and every call accepted.
    private(set) var refusedCalls: [String] = []
    private(set) var acceptedCalls = 0
    private var seenRequests: Set<String> = []
    private var membersCache: (count: Int, members: [String: Bool])?
    var now: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }

    init(base: String = "https://home.example") { self.base = base }
    var id: String { (try? accountKeyId(signing: key.publicKey.x963Representation)) ?? "" }

    /// The home's own member request (§9.1) for the account to appoint it.
    func memberRequest(account: String, createdMs: Int64, terms: String = #"{"serves":["home"]}"#) throws -> Data {
        let spec = RequestSpec(account: account, signing: key.publicKey.x963Representation, agreement: agreement.publicKey.x963Representation,
            label: "Home", kind: .server, termsJson: terms, created: try accountFormatDate(ms: createdMs), custody: nil, operator: nil, endpoints: [base + "/"])
        let request = try AccountRequest.prepare(spec: spec)
        let step = try request.step()
        let signature = try key.signature(for: step.body).rawRepresentation
        return try request.finish(signature: Signature(signature: signature, authenticatorData: nil, clientData: nil)).raw
    }
    func setAccount(_ id: String) { lock.withLock { account = id } }
    func holds(prefix: String) -> [String] { lock.withLock { files.keys.filter { $0.hasPrefix(prefix) }.sorted() } }
    var entryCount: Int { lock.withLock { entries.count } }

    private static func canonical(_ value: Any) -> Data {
        (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed])) ?? Data()
    }
    private static func hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private func entrySeq(_ bytes: Data) -> UInt64? {
        guard let object = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any], let body = object["body"] as? String,
              let decoded = Data(base64Encoded: body), let inner = try? JSONSerialization.jsonObject(with: decoded) as? [String: Any] else { return nil }
        if account == nil, let a = inner["account"] as? String { account = a }
        return (inner["seq"] as? NSNumber)?.uint64Value
    }
    /// Like the relay, a signed receipt for each change of law and act, by sequence: a waiting change's delay counts from it.
    private var lawReceipts: [UInt64: Any] = [:]
    private func recordLaw(_ entry: Data, seq: UInt64) {
        guard let account, let object = try? JSONSerialization.jsonObject(with: entry) as? [String: Any], let text = object["body"] as? String,
              let body = Data(base64Encoded: text), let inner = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              inner["kind"] as? String == "law", ["propose", "proposeRecovery", "act"].contains(inner["operation"] as? String ?? "") else { return }
        let received = max(now(), Self.parseDate((inner["issued"] as? String) ?? "") ?? now())
        let receiptBody = Self.canonical(["protocol": "colophon/receipt/5", "account": account, "object": Self.hex(body),
                                          "received": (try? accountFormatDate(ms: received)) ?? "", "by": id])
        guard let signature = try? key.signature(for: receiptBody).rawRepresentation else { return }
        let receipt = ["body": receiptBody.base64EncodedString(), "signature": signature.base64EncodedString()]
        lawReceipts[seq] = receipt
        // Listed too, for a device that had no answer with it, as after a change it offered before it kept it.
        pendingList.append(["seq": pendingList.count + 1, "digest": Self.hex(body), "kind": "receipt", "envelope": receipt])
    }
    // Like the relay, serve the stored signature. Two witnesses of the same
    // head must embed identical evidence when they independently record final.
    private var signedHead: (body: Data, envelope: Data)?
    /// This home shows its history only up to this entry, with a head of its own over it, as one that went back.
    var showsUpTo: UInt64?
    /// The head this home signs instead of its own: an earlier entry's, as from an old backup, or another entry in the
    /// same place.
    enum WrongHead: Sendable { case earlier, other }
    var wrongHead: WrongHead?
    /// The list of waiting objects never ends: every page has one nobody can use, and says that more follow.
    var pendingNeverEnds = false
    private func headEnvelope() -> Data? {
        guard let last = entries.keys.max(), case let seq = wrongHead == .earlier ? max(last, 1) - 1 : min(last, showsUpTo ?? last), let entry = entries[seq], let account,
              let object = try? JSONSerialization.jsonObject(with: entry) as? [String: Any], let body = object["body"] as? String,
              let decoded = Data(base64Encoded: body) else { return nil }
        let head: [String: Any] = ["protocol": "colophon/head/5", "account": account, "authority": ["seq": seq, "digest": Self.hex(wrongHead == .other ? decoded + Data([32]) : decoded)],
                                   "by": id, "issued": (try? accountFormatDate(ms: now())) ?? ""]
        let headBody = Self.canonical(head)
        if let signedHead, signedHead.body == headBody { return signedHead.envelope }
        guard let signature = try? key.signature(for: headBody).rawRepresentation else { return nil }
        let envelope = Self.canonical(["body": headBody.base64EncodedString(), "signature": signature.base64EncodedString()])
        signedHead = (headBody, envelope)
        return envelope
    }
    private func response(_ status: Int, _ value: Any = [String: Any]()) -> HttpAnswer {
        HttpAnswer(status: UInt32(status), headers: [], body: Self.canonical(value))
    }
    private func query(_ text: Substring, _ name: String) -> String? {
        text.split(separator: "&").compactMap { pair -> String? in
            let parts = pair.split(separator: "=", maxSplits: 1)
            return parts.count == 2 && parts[0] == name ? String(parts[1]) : nil
        }.first
    }

    func send(_ request: HttpRequest) async throws -> HttpAnswer {
        let given = try answered(request)
        let holdsNothing = given.status == 404 && request.url == base + "/head"
        guard request.home.isEmpty || holdsNothing, let reads else { return given }
        return HttpAnswer(status: given.status, headers: given.headers + [Header(name: LibraryReads.header, value: reads)], body: given.body)
    }
    private func answered(_ request: HttpRequest) throws -> HttpAnswer {
        try lock.withLock {
            guard online else { throw HomeTransportError.offline("the home is offline") }
            if let answer, let given = answer(request) { requestLog.append("ANSWERED \(request.url)"); return given }
            guard request.url.hasPrefix(base) else { return response(404) }
            let rest = String(request.url.dropFirst(base.count))
            let parts = rest.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
            let path = String(parts[0]); let queryText = parts.count > 1 ? parts[1] : ""
            let method = switch request.method { case .get: "GET"; case .post: "POST"; case .put: "PUT" }
            requestLog.append("\(method) \(path)")
            func header(_ name: String) -> String? { request.headers.first { $0.name.lowercased() == name.lowercased() }?.value }
            // Records, blob chunks and the change feed always need a call (§13.4). The history is served as under
            // `policy.history: public`: under `members` the engine's first pass asks for `/authority` before `/head`, and
            // `begin_call` needs a fresh head, so no call can be built (a core ordering gap, reported in the PR).
            // Writes take a call when one is sent and are otherwise admitted: the core's `begin_call` refuses a member's
            // `colophon.home.write` whose terms do not grant it (§12.3 step 7), although §14 lets any member write paths
            // under its own author ID, so the host cannot sign one yet (a core gap, reported in the PR).
            let isWrite = method != "GET"
            let needsCall = (path.hasPrefix("/records/") && !path.hasPrefix("/records/heads/") || path == "/changes")
                && (!isWrite || header("Authorization") != nil)
            if requireCalls, needsCall, account != nil {
                if let refusal = admitCall(header("Authorization"), method: method, path: rest, body: request.body) { return refusal }
            }
            if path == "/routes", let refusal = admitCall(header("Authorization"), method: method, path: rest, body: request.body) { return refusal }
            switch (method, path) {
            case ("GET", ""):
                guard let pushApps else { return response(200) }
                return response(200, ["push": ["apns": pushApps]])
            case ("GET", "/routes"):
                return response(200, ["routes": routes.map { id, held in
                    ["id": id, "kind": held.route["kind"] ?? "", "reaches": held.route["reaches"] ?? "", "by": held.by]
                }])
            case ("POST", "/routes"):
                guard header("Content-Type") == "application/json", let by = Self.caller(header("Authorization")),
                      let route = try? JSONSerialization.jsonObject(with: request.body) as? [String: String],
                      Set(route.keys) == ["kind", "address", "reaches"], let kind = route["kind"], let address = route["address"]
                else { return response(400) }
                let id = Self.hex(Data([by, kind, address].joined(separator: "\0").utf8))
                let created = routes.updateValue((route, by), forKey: id) == nil
                return response(created ? 201 : 200, ["id": id])
            case ("GET", "/head"):
                guard let head = headEnvelope() else { return response(404) }
                return HttpAnswer(status: 200, headers: [], body: head)
            case ("GET", "/authority"):
                // As a home does: it answers no read at an entry it doesn't hold.
                if let shown = showsUpTo, let at = Self.asOf(header("Authorization")), at > shown { return response(403, ["result": "unavailable"]) }
                let after = UInt64(query(queryText, "after") ?? "0") ?? 0
                let limit = min(64, Int(query(queryText, "limit") ?? "64") ?? 64)
                let all = entries.keys.sorted().filter { $0 > after && $0 <= showsUpTo ?? .max }
                let page = all.prefix(limit).compactMap { entries[$0] }.compactMap { try? JSONSerialization.jsonObject(with: $0) }
                return response(200, ["entries": page, "receipts": all.prefix(limit).compactMap { lawReceipts[$0] }, "more": all.count > limit])
            case ("POST", "/authority"):
                guard let object = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any], let incoming = object["entries"] as? [Any] else { return response(422) }
                // Admission: the history these entries extend must verify.
                var proposed = entries
                for entry in incoming {
                    let bytes = Self.canonical(entry)
                    guard let seq = entrySeq(bytes) else { return response(422, ["result": "malformed"]) }
                    if proposed[seq] == nil { proposed[seq] = bytes }
                }
                let ordered = proposed.keys.sorted().compactMap { proposed[$0] }.map { ByteString(bytes: $0) }
                if let report = try? accountVerifyHistory(objects: AuthorityObjects(entries: ordered, pending: [], heads: []), nowMs: now()),
                   report.account == nil {
                    return response(422, ["result": report.code])
                }
                var taken: [UInt64] = []
                for entry in incoming {
                    let bytes = Self.canonical(entry)
                    guard let seq = entrySeq(bytes) else { return response(422, ["result": "malformed"]) }
                    taken.append(seq)
                    if let existing = entries[seq], existing != bytes {
                        return HttpAnswer(status: 409, headers: [], body: headEnvelope() ?? Self.canonical([String: Any]()))
                    }
                    if entries[seq] == nil { entries[seq] = bytes; recordLaw(bytes, seq: seq); store("authority/" + String(format: "%08llu", seq) + ".json", bytes) }
                }
                let head = headEnvelope().flatMap { try? JSONSerialization.jsonObject(with: $0) } ?? NSNull()
                return response(200, ["head": head, "receipts": taken.compactMap { lawReceipts[$0] }])
            case ("GET", "/pending"):
                let after = Int(query(queryText, "after") ?? "0") ?? 0
                if pendingNeverEnds { return response(200, ["objects": [["seq": after + 1, "envelope": ["none": true]] as [String: Any]], "more": true]) }
                let page = pendingList.filter { ($0["seq"] as? Int ?? 0) > after }
                return response(200, ["objects": page, "more": false])
            case ("POST", "/pending"):
                var receipts: [Any] = []
                if let object = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any], let objects = object["objects"] as? [Any] {
                    for item in objects {
                        pendingObjects.append(Self.canonical(item))
                        guard let envelope = item as? [String: Any], let text = envelope["body"] as? String, let body = Data(base64Encoded: text),
                              let inner = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let account,
                              let proto = inner["protocol"] as? String, proto.hasSuffix("/transition/5") || proto.hasSuffix("/veto/5") else { continue }
                        let digest = Self.hex(body)
                        // Like the relay, keep the first envelope and sign only newly admitted objects.
                        if pendingList.contains(where: { $0["digest"] as? String == digest }) { continue }
                        let issuedMs = Self.parseDate((inner["issued"] as? String) ?? "") ?? now()
                        let receiptBody = Self.canonical(["protocol": "colophon/receipt/5", "account": account, "object": digest,
                                                          "received": (try? accountFormatDate(ms: max(now(), issuedMs))) ?? "", "by": id])
                        guard let signature = try? key.signature(for: receiptBody).rawRepresentation else { continue }
                        let receipt: [String: Any] = ["body": receiptBody.base64EncodedString(), "signature": signature.base64EncodedString()]
                        receipts.append(receipt)
                        let kind = proto.hasSuffix("/veto/5") ? "veto" : "transition"
                        pendingList.append(["seq": pendingList.count + 1, "digest": digest, "kind": kind, "envelope": item])
                        pendingList.append(["seq": pendingList.count + 1, "digest": digest, "kind": "receipt", "envelope": receipt])
                    }
                }
                return response(200, ["receipts": receipts])
            case ("GET", "/changes"):
                let after = Int(query(queryText, "after") ?? "0") ?? 0
                let limit = min(500, Int(query(queryText, "limit") ?? "500") ?? 500)
                if after > log.count { return response(410) }
                let slice = log[after...]
                let page = slice.prefix(limit).map { ["path": $0, "size": files[$0]?.count ?? 0, "sha256": Self.hex(files[$0] ?? Data())] as [String: Any] }
                return response(200, ["entries": page, "cursor": String(after + page.count), "more": slice.count > limit])
            default:
                guard path.hasPrefix("/records/") else { return response(404) }
                let record = String(path.dropFirst("/records/".count))
                if method == "GET" { return files[record].map { HttpAnswer(status: 200, headers: [], body: $0) } ?? response(404) }
                guard method == "PUT" else { return response(404) }
                if record.hasPrefix("blobs/"), Self.hex(request.body) != String(record.dropFirst(6)) { return response(400) }
                let live = record.hasPrefix("state/")
                switch (files[record], header("If-None-Match"), header("If-Match")) {
                case (nil, .some, nil): store(record, request.body); return response(201)
                case (.some(let old), .some, nil) where !live: return old == request.body ? response(200) : response(412)
                case (.some(let old), nil, .some(let match)) where live:
                    if "\"\(Self.hex(old))\"" == match { store(record, request.body); return response(200) }
                    return response(412)
                case (.some(let old), .some, nil) where live: return old == request.body ? response(200) : response(412)
                default: return response(428)
                }
            }
        }
    }
    func delete(url: String, headers: [Header]) async throws -> HttpAnswer {
        try lock.withLock {
            guard online else { throw HomeTransportError.offline("the home is offline") }
            guard url.hasPrefix(base + "/routes/") else { return response(405) }
            let path = String(url.dropFirst(base.count)), id = String(path.dropFirst("/routes/".count))
            requestLog.append("DELETE \(path)")
            let authorization = headers.first { $0.name.lowercased() == "authorization" }?.value
            if let refusal = admitCall(authorization, method: "DELETE", path: path, body: Data()) { return refusal }
            guard let held = routes[id] else { return response(404) }
            guard held.by == Self.caller(authorization) else { return response(403, ["result": "refused:notGranted"]) }
            routes[id] = nil
            return HttpAnswer(status: 204, headers: [], body: Data())
        }
    }
    private static func call(_ authorization: String?) -> [String: Any]? {
        guard let text = authorization?.dropFirst("Colophon ".count), let raw = base64url(String(text)),
              let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let body = (envelope["body"] as? String).flatMap({ Data(base64Encoded: $0) }) else { return nil }
        return try? JSONSerialization.jsonObject(with: body) as? [String: Any]
    }
    /// The member an admitted call names, as a home lists it.
    static func caller(_ authorization: String?) -> String? {
        ((call(authorization)?["signer"] as? [String: Any])?["member"] as? String).map { "member:" + $0 }
    }
    /// The entry at which a call reads the history.
    static func asOf(_ authorization: String?) -> UInt64? {
        ((call(authorization)?["asOf"] as? [String: Any])?["seq"] as? NSNumber)?.uint64Value
    }
    /// The §12.3 checks a home makes of a call for this request (nil: admitted).
    private func admitCall(_ authorization: String?, method: String, path: String, body: Data) -> HttpAnswer? {
        func refuse(_ result: String) -> HttpAnswer { refusedCalls.append(result); return response(403, ["result": result]) }
        guard let authorization, authorization.hasPrefix("Colophon ") else {
            return HttpAnswer(status: 401, headers: [Header(name: "WWW-Authenticate", value: "Colophon")], body: Data())
        }
        let encoded = String(authorization.dropFirst("Colophon ".count))
        guard let raw = Self.base64url(encoded), let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let bodyText = envelope["body"] as? String, let callBody = Data(base64Encoded: bodyText),
              let signatureText = envelope["signature"] as? String, let signature = Data(base64Encoded: signatureText),
              let call = try? JSONSerialization.jsonObject(with: callBody) as? [String: Any] else { return refuse("malformed") }
        guard call["protocol"] as? String == "colophon/call/5", call["account"] as? String == account else { return refuse("malformed") }
        guard (call["audience"] as? String).map({ $0.hasSuffix("/") ? String($0.dropLast()) : $0 }) == base else { return refuse("refused:audience") }
        guard call["purpose"] as? String == (method == "GET" ? "colophon.home.read" : "colophon.home.write") else { return refuse("refused:outOfScope") }
        guard let args = call["args"] as? [String: Any], args.count == 3, args["method"] as? String == method, args["path"] as? String == path,
              args["body"] as? String == Self.hex(body) else { return refuse("refused:outOfScope") }
        guard let requestID = call["requestId"] as? String, !seenRequests.contains(requestID) else { return refuse("refused:replay") }
        guard let keyText = call["key"] as? String, let key = Data(base64Encoded: keyText),
              let signer = (call["signer"] as? [String: Any])?["member"] as? String,
              (try? accountKeyId(signing: key)) == signer else { return refuse("badSignature") }
        guard let publicKey = try? P256.Signing.PublicKey(x963Representation: key),
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
              publicKey.isValidSignature(ecdsa, for: callBody) else { return refuse("badSignature") }
        guard members()[signer] == true else { return refuse("refused:revoked") }
        seenRequests.insert(requestID)
        acceptedCalls += 1
        return nil
    }

    /// Current members of the history this home holds (ID to "not revoked"), read by an engine opened over its files.
    private func members() -> [String: Bool] {
        if let cache = membersCache, cache.count == entries.count { return cache.members }
        guard let account else { return [:] }
        var held: [String: Data] = [:]
        for (seq, bytes) in entries { held["authority/" + String(format: "%08llu", seq) + ".json"] = bytes }
        let source = HeldSource(files: held)
        let listing = held.keys.sorted().map { ListedPath(path: $0, version: nil) }
        guard let engine = try? withEntropy(32, { key in
            try AccountEngine.open(source: source, listing: listing, identity: AccountIdentity(kind: .member, id: id), account: account,
                                   namespaces: [], batch: 0, saved: SavedState(verifier: Data(), checkpoint: Data(), parts: [], kept: []), key: key, nowMs: now())
        }), let list = try? engine.members() else { return [:] }
        let result = Dictionary(list.map { ($0.id, $0.revokedAt == nil) }, uniquingKeysWith: { $1 })
        membersCache = (entries.count, result)
        return result
    }
    static func base64url(_ text: String) -> Data? {
        var base = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base += String(repeating: "=", count: (4 - base.count % 4) % 4)
        return Data(base64Encoded: base)
    }

    private static func parseDate(_ text: String) -> Int64? {
        let plain = ISO8601DateFormatter(); let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return (plain.date(from: text) ?? fractional.date(from: text)).map { Int64($0.timeIntervalSince1970 * 1000) }
    }
    private func store(_ path: String, _ bytes: Data) { files[path] = bytes; log.append(path) }
}

/// The home's own files as a record source for its engine.
private final class HeldSource: HostSource, @unchecked Sendable {
    let files: [String: Data]
    init(files: [String: Data]) { self.files = files }
    func read(path: String) throws -> Data {
        guard let bytes = files[path] else { throw StorageError.unavailable("Missing record: " + path) }
        return bytes
    }
    func readMany(paths: [String]) throws -> [HostRead] {
        paths.map { path in
            do { return HostRead(bytes: try read(path: path), error: nil) }
            catch { return HostRead(bytes: Data(), error: String(describing: error)) }
        }
    }
    func readBlob(path: String) throws -> Data { Data() }
}

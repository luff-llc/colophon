import ColophonKit
import CryptoKit
import Foundation
import Security

/// A library home's inbox of devices asking to join, and a home's meeting place for a device that has no library
/// address yet (`colophon_core::v05::inbox`; the reference home's README, "Devices asking to join"). Only bytes move
/// here: the home decides who may list and decline, and every bound.
///
/// - A device asking to join posts its own signed request (`post`) and reads its answer (`status`): waiting, or
///   declined with the date. Both are open; the envelope proves itself.
/// - The library's keys and devices list the waiting requests (`list`) and decline one (`decline`), each with a
///   `colophon.home.read` call by their own key (`ColophonSession.inboxCall(method:path:)`).
/// - A new device shows a short code and opens a meeting under its hash (`openMeeting`); a device of the library
///   answers with the library's address (`answerMeeting`); the new device then sends its request there
///   (`deliverMeeting`), and the answering device reads it (`readMeeting`).
public enum HomeInbox {
    /// What a home says about one device's request.
    public struct Status: Sendable, Equatable {
        public var asked: Date
        public var ends: Date
        /// When a device of the library answered "Don't Allow"; nil while it waits.
        public var declined: Date?
    }

    /// One request the home lists as waiting, as it gave it: checked again by whoever reads it.
    public struct Entry: Sendable, Equatable {
        public var id: String
        public var request: Data
        public var asked: Date
        public var ends: Date
        /// What the app that posted it says it reads (`accountReadsOf`), for a warning before it is let in and for nothing
        /// else. Nil when it said nothing, or the home doesn't tell.
        public var reads: UInt32? = nil
    }

    /// An open meeting.
    public struct Meeting: Sendable, Equatable {
        /// What the new device calls itself.
        public var label: String
        public var ends: Date
        /// The library the answering device named (its ID and its place at its home), and its own name.
        public var answer: (account: String, home: URL, from: String)?
        /// The device answered with an address that no home can have, so there is nothing to join.
        var answerNamesNoHome = false
        /// The new device's signed request for that library, once sent.
        public var request: Data?
        /// What the new device's app says it reads, as `Entry.reads`.
        public var reads: UInt32? = nil
        public static func == (a: Meeting, b: Meeting) -> Bool {
            a.label == b.label && a.ends == b.ends && a.request == b.request && a.reads == b.reads
                && a.answer?.account == b.answer?.account && a.answer?.home == b.answer?.home && a.answer?.from == b.answer?.from
        }
    }

    public enum Failure: Error, Sendable, Equatable {
        /// The home keeps no inbox or meeting place (an older home), or nothing is held under that ID.
        case notFound
        /// The home refused: `code` is its word (`otherLibrary`, `ended`, `taken`, `outOfScope`, …).
        case refused(status: UInt32, code: String?)
    }

    // MARK: Short codes

    /// Crockford's base32: no I, L, O or U, so a code read aloud or typed by hand is not mistaken.
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    /// A new short code, 8 characters (40 bits), shown as `K7Q4-MP2X`.
    public static func newCode() -> String {
        var bytes = [UInt8](repeating: 0, count: 8)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            var generator = SystemRandomNumberGenerator()
            for i in bytes.indices { bytes[i] = UInt8.random(in: 0...255, using: &generator) }
        }
        let chars = bytes.map { alphabet[Int($0) & 31] }
        return String(chars[0..<4]) + "-" + String(chars[4..<8])
    }

    /// The meeting ID of a code as a person types it, the home's rule (`inbox::meeting_id`): letters and digits,
    /// upper-cased, `O` read as `0` and `I`/`L` as `1`, dashes and spaces ignored; 8 to 16 characters. Nil otherwise.
    public static func meetingID(code: String) -> String? {
        var clean = ""
        for typed in code {
            // Only ASCII has a capital here: elsewhere another letter could turn into one of the code's.
            guard typed.isASCII, let c = typed.uppercased().first else { return nil }
            switch c {
            case "O": clean.append("0")
            case "I", "L": clean.append("1")
            case "-", " ": continue
            case _ where (c.isNumber || (c.isLetter && c != "U")): clean.append(c)
            default: return nil
            }
        }
        guard (8...16).contains(clean.count) else { return nil }
        let digest = SHA256.hash(data: Data("colophon/meeting/1\n\(clean)".utf8))
        let hex = Array("0123456789abcdef")
        return String(digest.flatMap { [hex[Int($0 >> 4)], hex[Int($0 & 15)]] })
    }

    /// Where a home keeps its meeting place: the origin of a library's place (`https://host/v1/libraries/<id>`) or of
    /// the app's default home base.
    public static func meetingPlace(_ home: URL) -> String? {
        guard let scheme = home.scheme, let host = home.host() else { return nil }
        let port = home.port.map { ":\($0)" } ?? ""
        return "\(scheme)://\(host)\(port)/v1/meetings"
    }

    // MARK: The inbox

    static func trimmed(_ base: URL) -> String {
        var s = base.absoluteString
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    private static func send(_ transport: any HomeTransport, _ method: HttpMethod, _ url: String, authorization: String? = nil,
                             reads: String? = nil, body: Data = Data()) async throws -> HttpAnswer {
        guard let parsed = URL(string: url), HomeLimits.isAllowed(parsed, allowingLoopbackHTTP: false) || isLoopbackTest(parsed) else {
            throw HomeTransportError.insecureEndpoint(url)
        }
        var headers: [Header] = []
        if method != .get { headers.append(Header(name: "Content-Type", value: "application/json")) }
        if let reads { headers.append(Header(name: LibraryReads.header, value: reads)) }
        if let authorization { headers.append(Header(name: "Authorization", value: authorization)) }
        let answer = try await transport.send(HttpRequest(ticket: 0, home: "", method: method, url: url, headers: headers, body: body))
        guard answer.body.count <= 1 << 20 else { throw HomeTransportError.responseTooLarge(limit: 1 << 20) }
        return answer
    }
    /// The in-process homes of the tests answer on loopback; a URLSession transport refuses plain http anyway.
    private static func isLoopbackTest(_ url: URL) -> Bool {
        url.scheme == "http" && HomeLimits.isLoopbackLiteral(url.host() ?? "")
    }

    private static func object(_ answer: HttpAnswer) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: answer.body)) as? [String: Any] ?? [:]
    }
    private static func failure(_ answer: HttpAnswer) -> Failure {
        if answer.status == 404 || answer.status == 405 { return .notFound }
        return .refused(status: answer.status, code: object(answer)["result"] as? String)
    }
    private static func date(_ value: Any?) -> Date? {
        (value as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue / 1000) }
    }
    private static func reads(_ fields: [String: Any]) -> UInt32? { (fields["reads"] as? NSNumber)?.uint32Value }
    private static func status(_ fields: [String: Any]) -> Status? {
        guard let asked = date(fields["askedMs"]), let ends = date(fields["endsMs"]) else { return nil }
        return Status(asked: asked, ends: ends, declined: date(fields["declinedMs"]))
    }

    /// Posts this device's signed request to its library's home (`base`, the library's place there). `reads` is what this
    /// app reads (`accountReadsHeader(app:version:)`): the home keeps it beside the request, so whoever lets this device in
    /// is told when the app is too old for the library.
    public static func post(request: Data, base: URL, transport: any HomeTransport, reads: String? = nil) async throws -> Status {
        let answer = try await send(transport, .post, trimmed(base) + "/requests", reads: reads, body: request)
        guard answer.status == 200 || answer.status == 201, let status = status(object(answer)) else { throw failure(answer) }
        return status
    }

    /// The home's answer to this device's request. `Failure.notFound` when the home holds none (it ended, or the home
    /// keeps no inbox).
    public static func status(memberID: String, base: URL, transport: any HomeTransport) async throws -> Status {
        let answer = try await send(transport, .get, trimmed(base) + "/requests/" + memberID)
        guard answer.status == 200, let status = status(object(answer)) else { throw failure(answer) }
        return status
    }

    /// The waiting requests, read with `authorization` (`Colophon <call>` for `GET /requests`).
    public static func list(base: URL, authorization: String, transport: any HomeTransport) async throws -> [Entry] {
        let answer = try await send(transport, .get, trimmed(base) + "/requests", authorization: authorization)
        guard answer.status == 200 else { throw failure(answer) }
        let rows = object(answer)["requests"] as? [[String: Any]] ?? []
        return rows.compactMap { row in
            guard let id = row["id"] as? String, let text = row["request"] as? String, let request = Data(base64Encoded: text),
                  let asked = date(row["askedMs"]), let ends = date(row["endsMs"]) else { return nil }
            return Entry(id: id, request: request, asked: asked, ends: ends, reads: reads(row))
        }
    }

    /// "Don't Allow" for the request of `id`, with `authorization` for `POST /requests/<id>/decline`.
    public static func decline(id: String, base: URL, authorization: String, transport: any HomeTransport) async throws -> Status {
        let answer = try await send(transport, .post, trimmed(base) + "/requests/\(id)/decline", authorization: authorization)
        guard answer.status == 200, let status = status(object(answer)) else { throw failure(answer) }
        return status
    }

    // MARK: The meeting place

    private static func meeting(_ fields: [String: Any]) -> Meeting? {
        guard let label = fields["label"] as? String, let ends = date(fields["endsMs"]) else { return nil }
        var meeting = Meeting(label: label, ends: ends, answer: nil, request: nil)
        if let answer = fields["answer"] as? [String: Any], let account = answer["account"] as? String,
           let text = answer["home"] as? String, let from = answer["from"] as? String {
            // Loopback http is judged where the answer is used, by what the app allows.
            if let home = DeviceLibraryFlow.parseAddress("\(account) \(text)", allowingLoopbackHTTP: true)?.home { meeting.answer = (account, home, from) }
            else { meeting.answerNamesNoHome = true }
        }
        meeting.request = (fields["request"] as? String).flatMap { Data(base64Encoded: $0) }
        meeting.reads = reads(fields)
        return meeting
    }
    private static func json(_ value: [String: String]) -> Data {
        (try? JSONSerialization.data(withJSONObject: value)) ?? Data()
    }

    public static func openMeeting(id: String, label: String, place: String, transport: any HomeTransport) async throws -> Meeting {
        let answer = try await send(transport, .put, "\(place)/\(id)", body: json(["label": label]))
        guard answer.status == 201, let meeting = meeting(object(answer)) else { throw failure(answer) }
        return meeting
    }
    public static func readMeeting(id: String, place: String, transport: any HomeTransport) async throws -> Meeting {
        let answer = try await send(transport, .get, "\(place)/\(id)")
        guard answer.status == 200, let meeting = meeting(object(answer)) else { throw failure(answer) }
        return meeting
    }
    public static func answerMeeting(id: String, account: String, home: URL, from: String, place: String,
                                     transport: any HomeTransport) async throws -> Meeting {
        let body = json(["account": account, "home": trimmed(home), "from": from])
        let answer = try await send(transport, .post, "\(place)/\(id)/answer", body: body)
        guard answer.status == 200, let meeting = meeting(object(answer)) else { throw failure(answer) }
        return meeting
    }
    /// Sends this device's signed request to the device that answered. `reads` as for `post`.
    public static func deliverMeeting(id: String, request: Data, place: String, transport: any HomeTransport, reads: String? = nil) async throws {
        let answer = try await send(transport, .post, "\(place)/\(id)/request", reads: reads, body: request)
        guard answer.status == 200 else { throw failure(answer) }
    }
    public static func closeMeeting(id: String, place: String, transport: any HomeTransport) async {
        _ = try? await send(transport, .post, "\(place)/\(id)/close")
    }
}

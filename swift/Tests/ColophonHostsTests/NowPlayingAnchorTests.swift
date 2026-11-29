import Foundation
import Testing
import ColophonKit
import ColophonListeningKit

/// `conformance/0.6-sessions/now-playing-anchor.json` through the shipped library: the core's decoders
/// (`nowPlayingDecodeAnchor`, `nowPlayingDecodePresence`) and translation (`nowPlayingProjection`) as the Swift binding
/// exposes them, and the kit's `NowPlayingAnchor(decoding:)` over them. Every verdict and every translation, exactly.
@Suite struct NowPlayingAnchorTests {
    static let file = ShippingSurfaceTests.root.appendingPathComponent("conformance/0.6-sessions/now-playing-anchor.json")

    struct Vectors: Decodable {
        struct A: Decodable {
            let at: Int64, episode: String, playing: Bool, positionMs: Int64, ratePermille: Int64, show: String
            /// The canonical text of these fields (the translation cases give fields; their IDs are plain ASCII).
            var canonical: Data {
                let o: [String: Any] = ["at": at, "episode": episode, "playing": playing, "positionMs": positionMs, "ratePermille": ratePermille, "show": show]
                return (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
            }
            func matches(_ a: ColophonListeningKit.NowPlayingAnchor) -> Bool {
                [a.at, a.positionMs, a.ratePermille] == [at, positionMs, ratePermille] && a.episode == episode && a.show == show && a.playing == playing
            }
        }
        struct P: Decodable { let label: String; let playing: Bool }
        struct Encode: Decodable { let name: String; let anchor: A; let text: String }
        struct Presence: Decodable { let name: String; let presence: P; let text: String }
        struct Decode: Decodable {
            let name: String, kind: String, text: String?, base64: String?, valid: Bool, error: String?, anchor: A?, presence: P?
            var bytes: Data { base64.flatMap { Data(base64Encoded: $0) } ?? Data((text ?? "").utf8) }
        }
        /// A signed 64-bit input: a JSON number, or a decimal string beyond ±(2^53 − 1).
        struct Wide: Decodable {
            let value: Int64
            init(from decoder: any Decoder) throws {
                let c = try decoder.singleValueContainer()
                if let n = try? c.decode(Int64.self) { value = n; return }
                guard let v = Int64(try c.decode(String.self)) else {
                    throw DecodingError.dataCorruptedError(in: c, debugDescription: "not a signed 64-bit integer")
                }
                value = v
            }
        }
        struct Translate: Decodable {
            struct Expect: Decodable { let ageMs: Int64, capped: Bool, elapsedMs: Int64, errorBoundMs: Int64, positionMs: Int64 }
            let name: String, anchor: A, nowMs: Wide, offsetMs: Wide, offsetErrorMs: Wide, sampleAgeMs: Wide, maximumProjectionMs: Wide
            let expect: Expect
        }
        struct Rules: Decodable { let errorOrder: [String]; let maximumBytes: Int }
        let format: String
        let rules: Rules
        let encode: [Encode]
        let presence: [Presence]
        let decode: [Decode]
        let translate: [Translate]
    }
    static func vectors() throws -> Vectors { try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: file)) }

    @Test func theFileIsTheOneThisKitImplements() throws {
        let v = try Self.vectors()
        #expect(v.format == "colophon/now-playing-anchor-vectors/6")
        let order = NowPlayingCodingError.allCases.map(\.rawValue)
        #expect(v.rules.errorOrder == order)
        #expect(v.rules.maximumBytes == 8_192)
        #expect(v.encode.count == 8 && v.presence.count == 2 && v.decode.count == 80 && v.translate.count == 36)
    }

    @Test func everyCanonicalTextReadsBackToItsFieldsAndBytes() throws {
        for c in try Self.vectors().encode {
            let bytes = Data(c.text.utf8)
            let anchor = try ColophonListeningKit.NowPlayingAnchor(decoding: bytes)
            #expect(c.anchor.matches(anchor) && anchor.encoded == bytes, "\(c.name)")
        }
        for c in try Self.vectors().presence {
            let p = try nowPlayingDecodePresence(bytes: Data(c.text.utf8))
            #expect(p.label == c.presence.label && p.playing == c.presence.playing, "\(c.name)")
        }
    }

    /// The core's verdict for `bytes`: "valid" or its error code.
    static func verdict(_ bytes: Data, kind: String) -> String {
        do {
            if kind == "anchor" { _ = try nowPlayingDecodeAnchor(bytes: bytes) } else { _ = try nowPlayingDecodePresence(bytes: bytes) }
            return "valid"
        } catch {
            guard let e = ColophonError.wrap(error) as? ColophonError else { return "?" }
            return e.code.hasPrefix("nowPlaying:") ? String(e.code.dropFirst("nowPlaying:".count)) : e.code
        }
    }

    @Test func everyInputGetsItsVerdict() throws {
        for c in try Self.vectors().decode {
            #expect(Self.verdict(c.bytes, kind: c.kind) == (c.valid ? "valid" : c.error ?? "?"), "\(c.name)")
            if c.kind == "anchor", c.valid, let a = c.anchor {
                #expect(a.matches(try ColophonListeningKit.NowPlayingAnchor(decoding: c.bytes)), "\(c.name)")
            }
            if c.kind == "anchor", !c.valid {
                let mapped = Result { () throws(NowPlayingCodingError) in try ColophonListeningKit.NowPlayingAnchor(decoding: c.bytes) }
                if case .failure(let e) = mapped { #expect(e.rawValue == c.error, "\(c.name)") } else { Issue.record("\(c.name) read") }
            }
        }
    }

    @Test func everyTranslationIsExact() throws {
        for c in try Self.vectors().translate {
            let p = try nowPlayingProjection(bytes: c.anchor.canonical, nowMs: c.nowMs.value, offsetMs: c.offsetMs.value, errorMs: c.offsetErrorMs.value,
                                             sampleAgeMs: c.sampleAgeMs.value, maximumProjectionMs: c.maximumProjectionMs.value)
            let got: [Int64] = [p.ageMs, Int64(p.elapsedMs), Int64(p.positionMs), Int64(p.errorBoundMs), p.capped ? 1 : 0]
            let want: [Int64] = [c.expect.ageMs, c.expect.elapsedMs, c.expect.positionMs, c.expect.errorBoundMs, c.expect.capped ? 1 : 0]
            #expect(got == want, "\(c.name)")
        }
    }
}

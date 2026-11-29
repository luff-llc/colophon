import Foundation
import ColophonKit

/// Why bytes are not a `now-playing` anchor or presence value, or why a playback value breaks the anchor's rules. The
/// core judges them (sessions §S12, in this order): `tooLarge`, `syntax`, `duplicateField`, `notObject`,
/// `unknownField`, `missingField`, `wrongType`, `outOfRange`, `badText`, `notCanonical`.
public enum NowPlayingCodingError: String, Error, Sendable, Equatable, CaseIterable {
    case tooLarge, syntax, duplicateField, notObject, unknownField, missingField, wrongType, outOfRange, badText, notCanonical

    /// The core's `nowPlaying:<code>` refusal, or nil for any other error.
    init?(_ error: any Error) {
        guard let e = ColophonError.wrap(error) as? ColophonError, e.code.hasPrefix("nowPlaying:"),
              let code = NowPlayingCodingError(rawValue: String(e.code.dropFirst("nowPlaying:".count))) else { return nil }
        self = code
    }
}

/// An anchor of the `listening.podcasts/now-playing` cell (sessions §S12): where playback was, on the clock of the device
/// that published it. Applications read anchors; the core makes them.
public struct NowPlayingAnchor: Sendable, Hashable {
    public let episode: String
    public let show: String
    /// The position, in milliseconds, at `at`.
    public let positionMs: Int64
    /// The playback rate in thousandths (1,000 is normal speed).
    public let ratePermille: Int64
    public let playing: Bool
    /// The publishing device's monotonic clock (sessions §S7), in milliseconds, when `positionMs` was true.
    public let at: Int64
    /// Its canonical bytes, when they are known: an anchor read with `init(decoding:)`, and this device's own
    /// `state.localAnchor`. Keep them to pass back as `NowPlayingOptions.restoredAnchor` after a restart.
    public let encoded: Data?

    /// Reads an anchor from exactly its canonical bytes (the core's strict reader).
    public init(decoding data: Data) throws(NowPlayingCodingError) {
        let a: ColophonKit.NowPlayingAnchor
        do { a = try nowPlayingDecodeAnchor(bytes: data) } catch { throw NowPlayingCodingError(error) ?? .syntax }
        self.init(a, encoded: data)
    }
    init(_ a: ColophonKit.NowPlayingAnchor, encoded: Data?) {
        episode = a.episode; show = a.show; positionMs = Int64(a.positionMs); ratePermille = Int64(a.ratePermille)
        playing = a.playing; at = Int64(a.at); self.encoded = encoded
    }
    /// Anchors are equal when their six fields are; whether the bytes are known does not matter.
    public static func == (a: NowPlayingAnchor, b: NowPlayingAnchor) -> Bool {
        a.episode == b.episode && a.show == b.show && a.positionMs == b.positionMs && a.ratePermille == b.ratePermille
            && a.playing == b.playing && a.at == b.at
    }
    public func hash(into h: inout Hasher) {
        h.combine(episode); h.combine(show); h.combine(positionMs); h.combine(ratePermille); h.combine(playing); h.combine(at)
    }
    init(episode: String, show: String, positionMs: Int64, ratePermille: Int64, playing: Bool, at: Int64, encoded: Data?) {
        self.episode = episode; self.show = show; self.positionMs = positionMs; self.ratePermille = ratePermille
        self.playing = playing; self.at = at; self.encoded = encoded
    }
}

/// How an anchor translates to this device's clock (sessions §S12), as the core computed it.
public struct NowPlayingProjection: Sendable, Hashable {
    /// The position to start from now.
    public let positionMs: Int64
    /// The anchor's age on the publisher's clock; negative when the offset's error exceeds the anchor's true age.
    public let ageMs: Int64
    /// The time projected forward (0 for a paused anchor).
    public let elapsedMs: Int64
    /// The anchor was playing and older than the longest projection: the projection stopped there.
    public let capped: Bool
    /// How far `positionMs` can be from the publisher's own projection at this instant.
    public let errorBoundMs: Int64
}

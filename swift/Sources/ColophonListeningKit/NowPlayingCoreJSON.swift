import Foundation

/// Reads the JSON the core's `NowPlayingCore` writes (`state_json()` and each effect's `json`,
/// docs/now-playing-core.md §4) into the kit's public values. It decides nothing: a field it cannot read is absent.
enum NowPlayingCoreJSON {
    typealias Object = [String: Any]

    static func object(_ text: String) -> Object? {
        (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? Object
    }
    static func int(_ v: Any?) -> Int64? { (v as? NSNumber)?.int64Value }

    static func anchor(_ v: Any?, encoded: Data? = nil) -> NowPlayingAnchor? {
        guard let o = v as? Object, let episode = o["episode"] as? String, let show = o["show"] as? String,
              let position = int(o["positionMs"]), let rate = int(o["ratePermille"]), let playing = o["playing"] as? Bool,
              let at = int(o["at"]) else { return nil }
        return NowPlayingAnchor(episode: episode, show: show, positionMs: position, ratePermille: rate, playing: playing, at: at,
                                encoded: encoded)
    }
    static func member(_ v: Any?) -> NowPlayingMember? {
        guard let o = v as? Object, let id = o["id"] as? String else { return nil }
        return NowPlayingMember(id: id, label: o["label"] as? String, isThisDevice: o["isThisDevice"] as? Bool ?? false)
    }
    static func unavailable(_ v: Any?) -> NowPlayingUnavailable {
        let o = v as? Object ?? [:]
        switch o["kind"] as? String {
        case "starting": return .starting
        case "streamDown": return .streamDown
        case "notEntitled": return .notEntitled
        case "readOnly": return .readOnly
        case "couldNotJoin": return .couldNotJoin(o["detail"] as? String ?? "")
        case "cellFailed": return .cellFailed(o["reason"] as? String ?? "")
        case "closed": return .closed
        case "noAnswer": return .noAnswer
        case "tooManyRequests": return .tooManyRequests
        case "exhausted": return .exhausted
        default: return .couldNotJoin("unknown reason \(o["kind"] as? String ?? "")")
        }
    }
    static func availability(_ v: Any?) -> NowPlayingAvailability {
        let o = v as? Object ?? [:]
        return o["kind"] as? String == "available" ? .available : .unavailable(unavailable(o["reason"]))
    }
    static func projection(_ v: Any?) -> NowPlayingProjection? {
        guard let o = v as? Object, let p = int(o["positionMs"]), let age = int(o["ageMs"]), let e = int(o["elapsedMs"]),
              let capped = o["capped"] as? Bool, let bound = int(o["errorBoundMs"]) else { return nil }
        return NowPlayingProjection(positionMs: p, ageMs: age, elapsedMs: e, capped: capped, errorBoundMs: bound)
    }
    static func start(_ v: Any?) -> NowPlayingStart? {
        guard let o = v as? Object, let anchor = anchor(o["anchor"]), let position = int(o["positionMs"]) else { return nil }
        let s = o["source"] as? Object ?? [:]
        let source: NowPlayingStart.Source
        switch s["kind"] as? String {
        case "passed": source = .passed(from: s["from"] as? String ?? "")
        case "taken": source = .taken(from: s["from"] as? String)
        case "held": source = .held
        default: source = .local
        }
        return NowPlayingStart(source: source, anchor: anchor, publisher: o["publisher"] as? String, projection: projection(o["projection"]),
                               positionMs: position)
    }
    static func outcome(_ v: Any?) -> NowPlayingRequestOutcome {
        let o = v as? Object ?? [:]
        switch o["kind"] as? String {
        case "play": return .play(start(o["start"]))
        case "playLocally": return .playLocally(unavailable(o["reason"]), start(o["start"]))
        case "declined":
            return .declined(by: member(o["by"]) ?? NowPlayingMember(id: "", label: nil, isThisDevice: false))
        default: return .cancelled
        }
    }
    static func pauseReason(_ v: Any?) -> NowPlayingPauseReason {
        let o = v as? Object ?? [:]
        switch o["kind"] as? String {
        case "passed": return .passed(to: member(o["to"]) ?? NowPlayingMember(id: "", label: nil, isThisDevice: false))
        case "displaced": return .displaced(by: member(o["by"]))
        case "superseded": return .superseded
        case "failed": return .failed(o["reason"] as? String ?? "")
        default: return .ended
        }
    }
    static func positionSource(_ v: Any?) -> NowPlayingPositionSource? {
        guard let o = v as? Object else { return nil }
        if o["kind"] as? String == "player" { return .player }
        switch o["fallback"] as? String {
        case "noProvider": return .lastUpdate(.noProvider)
        case "timedOut": return .lastUpdate(.timedOut)
        case "nothingLoaded": return .lastUpdate(.nothingLoaded)
        default: return .lastUpdate(.invalidReading)
        }
    }
    /// `state_json()`, with the canonical bytes of this device's own anchor (`local_anchor()`).
    static func state(_ text: String, localAnchor: Data?) -> NowPlayingState? {
        guard let o = object(text) else { return nil }
        var s = NowPlayingState()
        s.availability = availability(o["availability"])
        s.holder = member(o["holder"])
        s.isHolder = o["isHolder"] as? Bool ?? false
        s.gated = o["gated"] as? Bool ?? false
        s.holderLapsed = o["holderLapsed"] as? Bool ?? false
        s.lastAnchor = anchor(o["lastAnchor"])
        s.localAnchor = anchor(o["localAnchor"], encoded: localAnchor)
        s.requesting = o["requesting"] as? Bool ?? false
        s.lastStop = positionSource(o["lastStop"])
        s.writesPassiveProgress = o["writesPassiveProgress"] as? Bool ?? false
        return s
    }
}

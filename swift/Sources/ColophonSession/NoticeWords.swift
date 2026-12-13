import Foundation

/// The words the specification asks a host to say (spec §17.5, §18; guide §5).
enum NoticeWords {
    static let waiting = "Waiting protects who holds the keys to your library. It doesn’t protect anything a stolen key could already read."
    static let notYou = "If this wasn’t you, open Settings > Library and check its keys."
    static func signedBy(_ labels: [String]) -> String {
        let names = labels.map { $0.isEmpty ? "a key" : $0 }
        return "Signed by " + (names.isEmpty ? "a key" : names.formatted(.list(type: .and)))
    }
    static func signedElsewhere(_ count: Int) -> String {
        count == 1 ? "Signed by a key that isn’t on this device." : "Signed by \(count) keys that aren’t on this device."
    }
    static func keys(_ verb: String, _ count: Int) -> String { "\(verb) \(count) \(count == 1 ? "key" : "keys")" }
    /// What a change did, from the parts of its change.
    static func changed(_ components: [String]) -> String {
        let parts = components.sorted().map { part -> String in
            switch part {
            case "keyring": "changed which keys hold it"
            case "grant": "let a device or app in"
            case "renew", "widen": "changed what a device or app can reach"
            case "revoke": "took a device or app out"
            case "homes": "changed where it is kept"
            case "policy": "changed how long key changes wait"
            default: "changed its settings"
            }
        }
        let unique = parts.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        return "It " + (unique.isEmpty ? "changed its settings" : unique.formatted(.list(type: .and))) + "."
    }
    static func dead(receipted: Int, quorum: Int) -> String {
        "Only \(receipted) of the \(quorum) homes this library needs receipted this change within 5 minutes, so it will not take effect. Sign it again to retry."
    }
    static func vetoDeadline(_ ms: Int64?) -> String {
        guard let ms else { return "The deadline is not known yet." }
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        return "You can say no until " + date.formatted(date: .abbreviated, time: .shortened) + "."
    }
}

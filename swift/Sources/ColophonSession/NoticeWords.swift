import Foundation

/// The words the specification asks a host to say (spec §17.5, §18; guide §5).
enum NoticeWords {
    static let waiting = "Waiting protects who holds the keys to your library. It doesn’t protect anything a stolen key could already read."
    static func dead(receipted: Int, quorum: Int) -> String {
        "Only \(receipted) of the \(quorum) homes this library needs recorded this change within 5 minutes, so it will not take effect. Sign it again to try again."
    }
    /// "12 Dec 2026 at 09:14", from milliseconds since 1970.
    static func date<T: BinaryInteger>(_ ms: T) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .shortened)
    }
    /// "Adds a key", "Removes 2 keys".
    static func keys(_ count: Int, verb: String) -> String { count == 1 ? "\(verb) a key" : "\(verb) \(count) keys" }
    static func vetoDeadline(_ ms: Int64?) -> String {
        guard let ms else { return "The deadline is not known yet." }
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        return "You can say no until " + date.formatted(date: .abbreviated, time: .shortened) + "."
    }
}

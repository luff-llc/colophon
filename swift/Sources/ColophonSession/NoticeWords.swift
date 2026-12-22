import Foundation

/// The words the specification asks a host to say (spec §17.5, §18; guide §5).
enum NoticeWords {
    static let waiting = "Waiting protects who holds the keys to your library. It doesn’t protect anything a stolen key could already read."
    static func dead(receipted: Int, quorum: Int) -> String {
        "Only \(receipted) of the \(quorum) homes this library needs receipted this change within 5 minutes, so it will not take effect. Sign it again to retry."
    }
    static func vetoDeadline(_ ms: Int64?) -> String {
        guard let ms else { return "The deadline is not known yet." }
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        return "You can say no until " + date.formatted(date: .abbreviated, time: .shortened) + "."
    }
}

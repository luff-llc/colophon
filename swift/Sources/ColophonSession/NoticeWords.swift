import Foundation

/// The words the specification asks a host to say (spec §17.5, §18; guide §5), in the words a person uses: keys and
/// devices by name, dates, never IDs, history entries or protocol verbs.
enum NoticeWords {
    static let waiting = "Waiting protects who holds the keys to your library. It doesn’t protect anything a stolen key could already read."
    static let changeWaiting = "A change to your library’s keys is waiting"
    static let keyBeingAdded = "A key is being added to your library"
    static let keyBeingRemoved = "A key is being removed from your library"
    static let yourKeyWaiting = "Your new key is waiting"
    static let madeHere = "You made this change on this device."
    static let unnamedKey = "a key without a name"
    static let stop = "Stop This Change"
    static let deadTitle = "A change to your library’s keys didn’t go through"
    static func dead(receipted: Int, quorum: Int) -> String {
        "Only \(receipted) of the \(quorum) homes your library needs got this change in time, so it won’t take effect. Sign it again on this device to try again."
    }
    static func vetoDeadline(_ ms: Int64?, now: Date = Date()) -> String {
        guard let ms else { return "If this wasn’t you, stop it now." }
        return "If this wasn’t you, tap Stop This Change before " + when(ms, now: now) + "."
    }
    /// "on 16 Dec at 14:05", or "today at 14:05".
    static func when(_ ms: Int64, now: Date) -> String {
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        let time = date.formatted(date: .omitted, time: .shortened)
        if Calendar.current.isDate(date, inSameDayAs: now) { return "today at " + time }
        return "on " + date.formatted(.dateTime.day().month()) + " at " + time
    }
    static func list(_ names: [String]) -> String { names.formatted(.list(type: .and)) }

    // Why a notice's button didn't finish (`LibraryActionModel`), never the error's own text.
    static let offline = "Couldn’t reach your home, so nothing was sent. Try again when this device is online."
    static let needsKey = "Only a device that can change your library’s keys can do this, such as the one that made it."
    static let changed = "Your library changed while this was open. Look at it again and try once more."
    static let didNotFinish = "That didn’t finish. Nothing changed. Try again."
}

import Foundation

/// The words the specification asks a host to say (spec §17.5, §18; guide §5), in the words a person uses: keys and
/// devices by name, dates, never IDs, history entries or protocol verbs. Dates and lists are `LibraryFlowWords`' own
/// (`when`, `time`, `andList`), so a notice card and the library screens say a time the same way.
enum NoticeWords {
    static let waiting = "Waiting protects who holds the keys to your library. It doesn’t protect anything a stolen key could already read."
    static let changeWaiting = "A change to your library’s keys is waiting"
    static let keyBeingAdded = "A key is being added to your library"
    static let keyBeingRemoved = "A key is being removed from your library"
    static let yourKeyWaiting = "Your new key is waiting"
    static let madeHere = "You made this change on this device."
    static let madeWithKeyHeldHere = "Made with a key this device also holds."
    static let stopCounts = "Stopping it counts once your home has it."
    static let unnamedKey = "a key without a name"
    static let libraryChangeWaiting = "A change to your library is waiting"
    static let homesWaiting = "A change to your library’s homes is waiting"
    static let accessWaiting = "A change to who can use your library is waiting"

    /// The title of a waiting change, on its card and in its notification.
    static func title(_ pending: Pending) -> String {
        !pending.adds.isEmpty ? keyBeingAdded : !pending.removes.isEmpty ? keyBeingRemoved
            : pending.components == ["homes"] ? homesWaiting
            : pending.components == ["grant"] ? accessWaiting : pending.components.contains("keyring") ? changeWaiting : libraryChangeWaiting
    }
    static func title(_ change: WaitingChange) -> String {
        !change.addsKeys.isEmpty ? keyBeingAdded : !change.dropsKeys.isEmpty ? keyBeingRemoved
            : change.homes ? homesWaiting
            : !(change.admits.isEmpty && change.removes.isEmpty && change.widens.isEmpty) ? accessWaiting : libraryChangeWaiting
    }

    static func vetoDeadline(_ ms: Int64?, now: Date = Date()) -> String {
        guard let ms else { return "If this wasn’t you, stop it now." }
        return stopIt(before: ms, now: now)
    }
    static func stopIt(before ms: Int64, now: Date = Date()) -> String {
        "If this wasn’t you, tap \(LibraryFlowWords.StopChange.button) before " + LibraryFlowWords.time(DeviceLibraryFlow.date(ms), now: now) + "."
    }

    /// Shown while more than one change waits: calling one off calls them all off.
    static let stopsAll = "\(LibraryFlowWords.StopChange.button) stops every change that is waiting, not only this one."

    static let cameSecond = "A change you made didn’t happen"
    static let cameSecondWhy = "Another of your devices changed the library first. Make your change again if you still want it."
    static let cameTooLateWhy = "Your library’s home takes a change only within five minutes, and this device couldn’t reach it in time. If this keeps happening, check that its date and time are right. Make your change again if you still want it."
    static let cameSecondOrTooLateWhy = "Another of your devices changed the library first, or this device couldn’t reach your library’s home within five minutes. Make your changes again if you still want them."
    /// Why these changes didn't happen.
    static func why(_ changes: [LostChange]) -> String {
        let late = changes.count(where: \.tooLate)
        return late == 0 ? cameSecondWhy : late == changes.count ? cameTooLateWhy : cameSecondOrTooLateWhy
    }
    static let madeAfterAll = "A change you made did happen"
    static let madeAfterAllWhy = "You were told your library’s home didn’t take it, but it did. Don’t make it again."
    static let heldOff = "Your library’s home refuses a change"
    static let heldOffWhy = "This device has something to finish in your library, and the home didn’t take it. It tries again in a day, or when the library changes."
    static let writingWaits = "Some of what you wrote here is waiting"
    static func held(_ count: UInt64) -> String {
        "What you write on this device stays here until you remove them again or let them stay."
            + (count == 0 ? "" : count == 1 ? " 1 thing is waiting." : " \(count) things are waiting.")
    }
    static func waits(_ count: UInt64) -> String {
        (count == 1 ? "1 thing" : "\(count) things") + " you wrote on this device after a change that didn’t happen can’t reach your other devices yet. Nothing is deleted."
    }

    // Why a notice's button didn't finish (`LibraryActionModel`), never the error's own text.
    static let offline = "Couldn’t reach your home, so nothing was sent. Try again when this device is online."
    static let needsKey = "Only a device that can change your library’s keys can do this, such as the one that made it."
    static let changed = "Your library changed while this was open. Look at it again and try once more."
    static let waitingChanged = "What waits changed since you read it, so nothing was stopped. Read all of it again, then stop it."
    static let noLongerWaits = "That change isn’t waiting any more: it took effect, or someone stopped it."
    static let onlyBringInWaits = "That change isn’t waiting any more: it took effect, or someone stopped it. What still waits is what you asked for here: permission to bring your items in."
    /// Everything there is to say of a stop that was made, never one part in place of another.
    static func stopped(_ stopped: StoppedChanges) -> String {
        var lines = ["Everything " + (stopped.gone.isEmpty ? "that was" : "still") + " waiting was stopped" + (stopped.isAtHome ? "." : " on this device.")]
        if !stopped.isAtHome { lines.append("Your home hasn’t confirmed it yet, so it could still take effect. Keep this device online.") }
        if !stopped.gone.isEmpty { lines.append("Something you read wasn’t waiting any more: it took effect, or someone stopped it. Check your keys and devices.") }
        if stopped.moreWaits { lines.append("Something else is waiting now. Read it, then stop it.") }
        return lines.joined(separator: " ")
    }
    static let leavesBehind = "Some of your devices couldn’t follow your library after this, so nothing changed. Update the app on them, then try again."
    static let wontShow = "Some of your devices wouldn’t show this, so nothing changed. Update the app on them, then try again."
    /// `home` is its name; empty when it isn't known.
    static func homeNeedsUpdate(_ home: String) -> String {
        let named = home.isEmpty ? "Your library’s home" : "“\(home)”"
        return "\(named) needs an update first. It couldn’t read your library after this, so nothing changed."
    }
    static let didNotFinish = "That didn’t finish. Nothing changed. Try again."
}

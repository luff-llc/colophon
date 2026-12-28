import Foundation
import Observation

/// What a notice's control does. The view's buttons call `GateModel.perform` with it; nothing else is wired in the view.
public enum GateAction: Hashable, Sendable {
    case veto(String)
    case acknowledgeActivation(UInt64)
    case answerCameSecond([String])
    case retryHeldOff
    case writeAgain
    /// Calls off all that waits, which are these when the card was made.
    case cancelChanges([String])
    /// Calls off all that waits, read or not. Does nothing unless the model offers it (`LibraryActionModel.offersStopAll`).
    case cancelAllChanges
    case removeFollowUp(UInt64)
    case keepFollowUp(UInt64)
}

/// One control the person can use: its words, its accessibility identifier, its weight, what it does.
public struct GateControl: Equatable, Identifiable, Sendable {
    public enum Weight: Equatable, Sendable { case prominent, normal, destructive, cancel }
    public let action: GateAction
    public let title: String
    public let identifier: String
    public let weight: Weight
    /// What to ask before `perform`. Nil: nothing to ask.
    public let confirmation: Confirmation?
    public struct Confirmation: Equatable, Sendable { public let title, message, button: String }
    public var id: String { identifier }
    init(_ action: GateAction, _ title: String, _ identifier: String, _ weight: Weight = .normal, confirmation: Confirmation? = nil) {
        self.action = action; self.title = title; self.identifier = identifier; self.weight = weight; self.confirmation = confirmation
    }
}

/// A notice above the content (spec §17.5, §18; guide §5): one value per thing the person must see.
public struct NoticeCard: Equatable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let lines: [String]
    public let controls: [GateControl]
}

/// A waiting change in the words of a notification.
package struct WaitingNotification: Equatable, Sendable {
    /// The waiting change's own ID.
    package let change: String
    package let title: String
    let dueMs: Int64?

    /// What can be done about it is on the app's card, which knows it at the time it is read.
    package var body: String {
        let when = dueMs.map { "It can take effect from about \(DeviceLibraryFlow.date($0).formatted(date: .abbreviated, time: .shortened)). " } ?? ""
        return when + "If you don’t know of it, open the app now."
    }
}

/// The security notices of an open session, as pure functions of its published state.
public enum GateModel {
    // MARK: Notices

    /// Every notice, in the order a person should read them. A library on one device with no home is an ordinary
    /// state (the passkey nudge and the Library page speak to it), so it raises no card; nor does a home that
    /// cannot send notices, which the Home page says. A change
    /// is waiting (with its way to stop it, which the screen confirms first), changes took effect.
    /// Keys and devices are named by `names` (`LibrarySessionSource.keyNames`), never by ID; `mine` are the keys this
    /// device holds or is adding (`LibraryFlow.ownKeyIDs`), so the person's own change doesn't read like someone else's.
    /// Pass `LibraryActionModel.offersStopAll`: a card then offers to stop everything too, so that whoever keeps making
    /// changes can't hold off a stop.
    public static func notices(_ notices: SessionNotices, duties: HostDuties = .none, names: [String: String] = [:],
                               mine: Set<String> = [], offersStopAll: Bool, now: Date = Date()) -> [NoticeCard] {
        var cards: [NoticeCard] = []
        func name(_ id: String, _ label: String? = nil) -> String {
            let known = (label?.isEmpty == false ? label : nil) ?? names[id]
            return known.map { "“\($0)”" } ?? NoticeWords.unnamedKey
        }
        for pending in notices.pending {
            let ownChange = !pending.signers.isEmpty && pending.signers.allSatisfy { mine.contains($0.id) }
            var lines: [String] = []
            if !pending.adds.isEmpty { lines.append("Adds " + LibraryFlowWords.andList(pending.adds.map { name($0) }) + " as a key.") }
            if !pending.removes.isEmpty { lines.append("Removes " + LibraryFlowWords.andList(pending.removes.map { name($0) }) + ".") }
            lines.append(ownChange ? NoticeWords.madeWithKeyHeldHere
                         : "Made by " + LibraryFlowWords.andList(pending.signers.map { name($0.id, $0.label) }) + ".")
            if let due = pending.dueMs { lines.append("It takes effect " + LibraryFlowWords.when(DeviceLibraryFlow.date(due), now: now) + ".") }
            if pending.vetoable, !ownChange { lines.append(NoticeWords.vetoDeadline(pending.vetoDeadlineMs, now: now)) }
            for submission in duties.submissions {
                if pending.vetoes.contains(submission.object) { lines.append(submission.words) }
            }
            lines.append(NoticeWords.waiting)
            let controls = pending.vetoable ? [GateControl(.veto(pending.digest), LibraryFlowWords.StopChange.button, "library.notice.veto.\(pending.digest.prefix(8))", .destructive)] : []
            cards.append(NoticeCard(id: "library.notice.pending.\(pending.digest.prefix(8))", title: title(pending, mine: mine),
                                    lines: lines, controls: controls))
        }
        for change in notices.waiting {
            // A key held here can also sign elsewhere, such as a synced passkey.
            let madeHere = notices.madeHere.contains(change.id), ownKeySigned = mine.contains(change.by)
            var lines = LibraryFlowWords.effects(LibraryWaitingChange.Effects(change) { id, label in
                .init(name: (label?.isEmpty == false ? label : nil) ?? names[id])
            }, thisDevice: "this device")
            lines.append(madeHere ? NoticeWords.madeHere : ownKeySigned ? NoticeWords.madeWithKeyHeldHere : "Made by " + name(change.by) + ".")
            lines.append("It takes effect " + LibraryFlowWords.when(DeviceLibraryFlow.date(change.dueMs), now: now)
                         + (change.recorded ? "." : ", or shortly after."))
            if notices.mayCancelWaiting, !madeHere { lines.append(NoticeWords.stopIt(before: change.dueMs, now: now)) }
            if notices.mayCancelWaiting, notices.waiting.count > 1 { lines.append(NoticeWords.stopsAll) }
            if notices.mayCancelWaiting { lines.append(NoticeWords.stopCounts) }
            lines.append(NoticeWords.waiting)
            var controls: [GateControl] = []
            if notices.mayCancelWaiting {
                controls.append(GateControl(.cancelChanges(notices.waiting.map(\.id)), LibraryFlowWords.StopChange.button, "library.notice.cancel.\(change.id.prefix(8))", .destructive,
                                            confirmation: .init(title: LibraryFlowWords.StopChange.title, message: LibraryFlowWords.StopChange.message(bringIn: notices.stopsBringIn),
                                                                button: LibraryFlowWords.StopChange.button)))
                if offersStopAll {
                    controls.append(GateControl(.cancelAllChanges, LibraryFlowWords.StopAllChanges.button, "library.notice.cancelAll.\(change.id.prefix(8))", .destructive,
                                                confirmation: .init(title: LibraryFlowWords.StopAllChanges.title, message: LibraryFlowWords.StopAllChanges.message(bringIn: notices.stopsBringIn),
                                                                    button: LibraryFlowWords.StopAllChanges.button)))
                }
            }
            cards.append(NoticeCard(id: "library.notice.waiting.\(change.id.prefix(8))", title: title(change, mine: mine), lines: lines, controls: controls))
        }
        if let second = notices.cameSecond {
            let changed = !second.changes.isEmpty, stays = !second.stillIn.isEmpty
            var lines = second.changes.map(\.text)
            if stays {
                lines.append(LibraryFlowWords.andList(second.stillIn.map { name($0) }) + (second.stillIn.count == 1 ? " is" : " are") + " still in your library.")
                lines.append(NoticeWords.held(second.held))
            }
            if changed { lines.append(NoticeWords.why(second.changes)) }
            if second.waiting > 0 { lines.append(NoticeWords.waits(second.waiting)) }
            let again = GateControl(.writeAgain, "Write It Again", "library.notice.cameSecond.writeAgain")
            let answer = GateControl(.answerCameSecond(second.changes.map(\.id)), stays ? "Let Them Stay" : "I’ve Seen This", "library.notice.cameSecond.answer")
            cards.append(NoticeCard(id: "library.notice.cameSecond", title: changed ? NoticeWords.cameSecond : NoticeWords.writingWaits, lines: lines,
                                    controls: (changed ? [answer] : []) + (second.again > 0 ? [again] : [])))
        }
        if !notices.madeAfterAll.isEmpty {
            cards.append(NoticeCard(id: "library.notice.madeAfterAll", title: NoticeWords.madeAfterAll, lines: notices.madeAfterAll.map(\.text) + [NoticeWords.madeAfterAllWhy],
                                    controls: [GateControl(.answerCameSecond(notices.madeAfterAll.map(\.id)), "I’ve Seen This", "library.notice.madeAfterAll.answer")]))
        }
        if notices.heldOff != nil {
            cards.append(NoticeCard(id: "library.notice.heldOff", title: NoticeWords.heldOff, lines: [NoticeWords.heldOffWhy],
                                    controls: [GateControl(.retryHeldOff, "Try Again Now", "library.notice.heldOff.retry")]))
        }
        for removal in duties.removals {
            var lines = ["A key you removed (" + LibraryFlowWords.andList(removal.removed.map { name($0) })
                         + ") let others in while its removal was waiting."]
            if !removal.members.isEmpty { lines.append("Devices, apps and agents it let in: " + LibraryFlowWords.andList(removal.members.map { name($0.id, $0.label) }) + ".") }
            if !removal.controllers.isEmpty { lines.append("Keys it added: " + LibraryFlowWords.andList(removal.controllers.map { name($0.id, $0.label) }) + ".") }
            lines.append("Remove them unless you let them in yourself.")
            cards.append(NoticeCard(id: "library.notice.removal.\(removal.seq)", title: "Remove what the removed key let in?", lines: lines,
                controls: [GateControl(.removeFollowUp(removal.seq), "Remove Them", "library.notice.removeFollowUp.\(removal.seq)", .destructive),
                           GateControl(.keepFollowUp(removal.seq), "Keep Them", "library.notice.keepFollowUp.\(removal.seq)")]))
        }
        for activation in notices.unseenActivations {
            var lines = ["Made by " + LibraryFlowWords.andList(activation.signers.map { name($0) }) + ", not by a key on this device."]
            if activation.receipted.isEmpty { lines.append("No home has recorded it yet.") }
            for receipt in activation.receipted.sorted(by: { $0.receivedMs < $1.receivedMs }) {
                let home = duties.homeLabels[receipt.home] ?? "Your home"
                lines.append("\(home) recorded it " + LibraryFlowWords.when(DeviceLibraryFlow.date(receipt.receivedMs), now: now) + ".")
            }
            lines.append("If you didn’t expect it, look at Library > Keys and remove any key you don’t know.")
            lines.append(NoticeWords.waiting)
            cards.append(NoticeCard(id: "library.notice.activation.\(activation.seq)", title: "A change to your library’s keys took effect",
                                    lines: lines, controls: [GateControl(.acknowledgeActivation(activation.seq), "I’ve Seen This", "library.notice.acknowledge.\(activation.seq)")]))
        }
        return cards
    }

    // MARK: Told while the app is not in front

    /// What a notification says of each waiting change this app's session didn't sign. It can show on a locked screen and be
    /// read days later: it names no device or key, and its times carry their date.
    package static func waitingNotifications(_ notices: SessionNotices, mine: Set<String> = []) -> [WaitingNotification] {
        // Until its homes have recorded it, a pending change has no time and can't take effect: it is told of once it has one.
        notices.pending.filter { $0.dueMs != nil }.map { WaitingNotification(change: $0.digest, title: title($0, mine: mine), dueMs: $0.dueMs) }
            + notices.waiting.filter { !notices.madeHere.contains($0.id) }
                .map { WaitingNotification(change: $0.id, title: title($0, mine: mine), dueMs: $0.dueMs) }
    }

    private static func title(_ change: Pending, mine: Set<String>) -> String {
        !change.adds.isEmpty && change.adds.allSatisfy { mine.contains($0) } ? NoticeWords.yourKeyWaiting : NoticeWords.title(change)
    }
    private static func title(_ change: WaitingChange, mine: Set<String>) -> String {
        !change.addsKeys.isEmpty && change.addsKeys.allSatisfy { mine.contains($0.id) } ? NoticeWords.yourKeyWaiting : NoticeWords.title(change)
    }

    // MARK: Acting

    /// What every control does. The only place a gate control reaches the session or the host.
    @MainActor public static func perform(_ action: GateAction, session: any LibrarySessionSource, model: LibraryActionModel) async {
        switch action {
        case .veto(let digest): await model.run { try await session.veto(digest) }
        case .acknowledgeActivation(let seq): await model.run { await session.acknowledgeActivation(seq: seq) }
        case .answerCameSecond(let changes): await model.run { await session.answerCameSecond(changes) }
        case .retryHeldOff: await model.run { await session.retryHeldOff() }
        case .writeAgain: await model.run { try await session.writeAgain() }
        case .cancelChanges(let shown): await stop(session, model) { try await session.cancelChanges(only: shown) }
        case .cancelAllChanges:
            guard model.offersStopAll else { return }
            await stop(session, model) { try await session.cancelAllChanges() }
        case .removeFollowUp(let seq): await model.run { try await session.removeFollowUp(seq: seq) }
        case .keepFollowUp(let seq): await model.run { try await session.keepFollowUp(seq: seq) }
        }
    }
    @MainActor private static func stop(_ session: any LibrarySessionSource, _ model: LibraryActionModel,
                                        _ cancel: @MainActor () async throws -> StoppedChanges) async {
        await model.run {
            do {
                let stopped = try await cancel()
                model.offersStopAll = stopped.moreWaits
                if !stopped.isPlain { model.tell(NoticeWords.stopped(stopped)) }
            } catch SessionError.waitingChanged {
                model.offersStopAll = !session.notices.waiting.isEmpty
                guard model.offersStopAll else {
                    return model.tell(session.notices.stopsBringIn ? NoticeWords.onlyBringInWaits : NoticeWords.noLongerWaits)
                }
                throw SessionError.waitingChanged
            }
        }
        if model.offersStopAll { endOffer(session, model) }
    }
    /// The offer to stop everything ends when nothing waits any more, whoever saw to that.
    @MainActor private static func endOffer(_ session: any LibrarySessionSource, _ model: LibraryActionModel) {
        let again: @MainActor @Sendable () -> Void = { [weak session, weak model] in
            guard let session, let model, model.offersStopAll else { return }
            endOffer(session, model)
        }
        let waits = withObservationTracking { !session.notices.waiting.isEmpty } onChange: { Task { @MainActor in again() } }
        if !waits { model.offersStopAll = false }
    }
}

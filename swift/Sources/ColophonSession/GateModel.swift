import Foundation

/// When the gate locks the session after the scene leaves the foreground.
public enum BackgroundLock: Equatable, Sendable {
    /// Lock this long after the scene goes inactive or to the background (`.zero`: at once). Returning first cancels it.
    case after(Duration)
    /// Never lock on scene changes (the host locks itself, or the content is not sensitive).
    case never
    /// Lock as soon as the scene goes inactive or to the background (for content an app hides behind its own lock; the
    /// library gate's default is `.never`).
    public static let immediately = BackgroundLock.after(.zero)
}

/// The scene's phase as the gate reads it (SwiftUI's `ScenePhase`, without SwiftUI).
public enum GateScene: Equatable, Sendable { case active, inactive, background }

/// What the gate does when the scene changes.
public enum GateSceneStep: Equatable, Sendable {
    case lock(after: Duration)
    case unlock
    case refresh
    case nothing
}

/// What a notice's control does. The view's buttons call `GateModel.perform` with it; nothing else is wired in the view.
public enum GateAction: Hashable, Sendable {
    case veto(String)
    case acknowledgeActivation(UInt64)
    case resign(String)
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
    public var id: String { identifier }
    init(_ action: GateAction, _ title: String, _ identifier: String, _ weight: Weight = .normal) {
        self.action = action; self.title = title; self.identifier = identifier; self.weight = weight
    }
}

/// A notice above the content (spec §17.5, §18; guide §5): one value per thing the person must see.
public struct NoticeCard: Equatable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let lines: [String]
    public let controls: [GateControl]
}

/// The scene lock and the security notices of an open session, as pure functions of its published state.
public enum GateModel {
    // MARK: Scene

    /// `staysOpen` is the session's (`ColophonSession.staysOpen`): a session whose namespaces the library granted an
    /// app for everyday use is not locked when the scene leaves the foreground.
    public static func sceneStep(_ scene: GateScene, phase: SessionPhase, policy: BackgroundLock, staysOpen: Bool = false) -> GateSceneStep {
        switch scene {
        case .active: return phase == .locked ? .unlock : .refresh
        case .inactive, .background:
            guard case .after(let delay) = policy, phase != .locked, !staysOpen else { return .nothing }
            return .lock(after: delay)
        }
    }

    // MARK: Notices

    /// Every notice, in the order a person should read them. A library on one device with no home is an ordinary
    /// state (the passkey nudge and the Library page speak to it), so it raises no card; nor does a home that
    /// cannot send notices, which the Home page says. A change
    /// is waiting (with its veto, which the screen confirms first), a change is dead, changes took effect.
    /// Keys and devices are named by `names` (`LibrarySessionSource.keyNames`), never by ID; `mine` are the keys this
    /// device holds or is adding (`LibraryFlow.ownKeyIDs`), so the person's own change doesn't read like someone else's.
    public static func notices(_ notices: SessionNotices, duties: HostDuties = .none, names: [String: String] = [:],
                               mine: Set<String> = [], now: Date = Date()) -> [NoticeCard] {
        var cards: [NoticeCard] = []
        let dead = Set(duties.deadTransitions.map(\.digest))
        func name(_ id: String, _ label: String? = nil) -> String {
            let known = (label?.isEmpty == false ? label : nil) ?? names[id]
            return known.map { "“\($0)”" } ?? NoticeWords.unnamedKey
        }
        for pending in notices.pending where !dead.contains(pending.digest) {
            let ownChange = !pending.signers.isEmpty && pending.signers.allSatisfy { mine.contains($0.id) }
            let ownKey = !pending.adds.isEmpty && pending.adds.allSatisfy { mine.contains($0) }
            var lines: [String] = []
            if !pending.adds.isEmpty { lines.append("Adds " + LibraryFlowWords.andList(pending.adds.map { name($0) }) + " as a key.") }
            if !pending.removes.isEmpty { lines.append("Removes " + LibraryFlowWords.andList(pending.removes.map { name($0) }) + ".") }
            lines.append(ownChange ? NoticeWords.madeHere
                         : "Made by " + LibraryFlowWords.andList(pending.signers.map { name($0.id, $0.label) }) + ".")
            if let due = pending.dueMs { lines.append("It takes effect " + LibraryFlowWords.when(DeviceLibraryFlow.date(due), now: now) + ".") }
            if pending.vetoable, !ownChange { lines.append(NoticeWords.vetoDeadline(pending.vetoDeadlineMs, now: now)) }
            for submission in duties.submissions {
                if (submission.kind == .transition && submission.object == pending.digest)
                    || (submission.kind == .veto && pending.vetoes.contains(submission.object)) {
                    lines.append(submission.words)
                }
            }
            lines.append(NoticeWords.waiting)
            let controls = pending.vetoable ? [GateControl(.veto(pending.digest), LibraryFlowWords.StopChange.button, "library.notice.veto.\(pending.digest.prefix(8))", .destructive)] : []
            let title = ownKey ? NoticeWords.yourKeyWaiting
                : !pending.adds.isEmpty ? NoticeWords.keyBeingAdded
                : !pending.removes.isEmpty ? NoticeWords.keyBeingRemoved
                : NoticeWords.changeWaiting
            cards.append(NoticeCard(id: "library.notice.pending.\(pending.digest.prefix(8))", title: title,
                                    lines: lines, controls: controls))
        }
        for transition in duties.deadTransitions {
            cards.append(NoticeCard(id: "library.notice.dead.\(transition.digest.prefix(8))", title: NoticeWords.deadTitle,
                lines: [NoticeWords.dead(receipted: transition.receipted, quorum: transition.quorum)],
                controls: transition.canResign ? [GateControl(.resign(transition.digest), "Sign It Again", "library.notice.resign.\(transition.digest.prefix(8))", .prominent)] : []))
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

    // MARK: Acting

    /// What every control does. The only place a gate control reaches the session or the host.
    @MainActor public static func perform(_ action: GateAction, session: any LibrarySessionSource, model: LibraryActionModel) async {
        switch action {
        case .veto(let digest): await model.run { try await session.veto(digest) }
        case .acknowledgeActivation(let seq): await model.run { await session.acknowledgeActivation(seq: seq) }
        case .resign(let digest): await model.run { try await session.resign(digest) }
        case .removeFollowUp(let seq): await model.run { try await session.removeFollowUp(seq: seq) }
        case .keepFollowUp(let seq): await model.run { try await session.keepFollowUp(seq: seq) }
        }
    }
}

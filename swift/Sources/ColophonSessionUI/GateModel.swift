import ColophonSession
import Foundation

/// When the gate locks the session after the scene leaves the foreground.
public enum BackgroundLock: Equatable, Sendable {
    /// Lock this long after the scene goes inactive or to the background (`.zero`: at once). Returning first cancels it.
    case after(Duration)
    /// Never lock on scene changes (the host locks itself, or the content is not sensitive).
    case never
    /// The default: lock as soon as the scene goes inactive or to the background.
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
    public init(_ action: GateAction, _ title: String, _ identifier: String, _ weight: Weight = .normal) {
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

/// The scene lock and the security notices of an open session, as pure functions of its published state. `LibraryFlowGate`
/// and `NoticesView` render exactly these values; the tests check them.
public enum GateModel {
    // MARK: Scene

    public static func sceneStep(_ scene: GateScene, phase: SessionPhase, policy: BackgroundLock) -> GateSceneStep {
        switch scene {
        case .active: return phase == .locked ? .unlock : .refresh
        case .inactive, .background:
            guard case .after(let delay) = policy, phase != .locked else { return .nothing }
            return .lock(after: delay)
        }
    }

    // MARK: Notices

    /// Every notice, in the order a person should read them: the account has no home, it rests on one device, a change
    /// is waiting (with its one-tap veto), a change is dead, changes took effect.
    public static func notices(_ notices: SessionNotices, duties: HostDuties = .none, now: Date = Date()) -> [NoticeCard] {
        var cards: [NoticeCard] = []
        if notices.noHome { cards.append(NoticeCard(id: "library.notice.noHome", title: "No home", lines: [NoticeWords.noHome], controls: [])) }
        if duties.soleDevice {
            cards.append(NoticeCard(id: "library.notice.oneDevice", title: "One device", lines: [NoticeWords.oneDevice], controls: []))
        }
        for route in duties.routes where !route.registered {
            cards.append(NoticeCard(id: "library.notice.routes.\(route.home.prefix(8))", title: "Notices from \(route.label)",
                                    lines: [route.detail], controls: []))
        }
        let dead = Set(duties.deadTransitions.map(\.digest))
        for pending in notices.pending where !dead.contains(pending.digest) {
            var lines = ["Signed by " + pending.signers.map { "\($0.label) (\(String($0.id.prefix(8))))" }.joined(separator: ", ")]
            if let seen = pending.firstSeenSeq { lines.append("First seen at history entry \(seen)") }
            lines.append(NoticeWords.vetoDeadline(pending.vetoDeadlineMs))
            if !pending.adds.isEmpty { lines.append("Adds " + pending.adds.map { String($0.prefix(8)) }.joined(separator: ", ")) }
            if !pending.removes.isEmpty { lines.append("Removes " + pending.removes.map { String($0.prefix(8)) }.joined(separator: ", ")) }
            if let submission = duties.submissions.first(where: { $0.object == pending.digest }) { lines.append(submission.words) }
            lines.append(NoticeWords.waiting)
            let controls = pending.vetoable ? [GateControl(.veto(pending.digest), "Veto", "library.notice.veto.\(pending.digest.prefix(8))", .destructive)] : []
            cards.append(NoticeCard(id: "library.notice.pending.\(pending.digest.prefix(8))", title: "A change to your library’s keys is waiting",
                                    lines: lines, controls: controls))
        }
        for transition in duties.deadTransitions {
            cards.append(NoticeCard(id: "library.notice.dead.\(transition.digest.prefix(8))", title: "A change did not take hold",
                lines: [NoticeWords.dead(receipted: transition.receipted, quorum: transition.quorum)],
                controls: transition.canResign ? [GateControl(.resign(transition.digest), "Sign It Again", "library.notice.resign.\(transition.digest.prefix(8))", .prominent)] : []))
        }
        for removal in duties.removals {
            var lines = ["A key that was removed (\(removal.removed.map { String($0.prefix(8)) }.joined(separator: ", "))) had admitted others while its removal was pending."]
            if !removal.members.isEmpty { lines.append("Members: " + removal.members.map { "\($0.label) (\(String($0.id.prefix(8))))" }.joined(separator: ", ")) }
            if !removal.controllers.isEmpty { lines.append("Keys: " + removal.controllers.map { "\($0.label) (\(String($0.id.prefix(8))))" }.joined(separator: ", ")) }
            lines.append("Remove them unless you added them yourself.")
            cards.append(NoticeCard(id: "library.notice.removal.\(removal.seq)", title: "Remove what the removed key added?", lines: lines,
                controls: [GateControl(.removeFollowUp(removal.seq), "Remove Them", "library.notice.removeFollowUp.\(removal.seq)", .destructive),
                           GateControl(.keepFollowUp(removal.seq), "Keep Them", "library.notice.keepFollowUp.\(removal.seq)")]))
        }
        for activation in notices.unseenActivations {
            var lines = ["Entry \(activation.seq)", "Signed by " + activation.signers.map { String($0.prefix(8)) }.joined(separator: ", ")]
            if activation.receipted.isEmpty { lines.append("No home has receipted it.") }
            for receipt in activation.receipted.sorted(by: { $0.receivedMs < $1.receivedMs }) {
                let name = duties.homeLabels[receipt.home] ?? String(receipt.home.prefix(8))
                lines.append("\(name) receipted it " + Date(timeIntervalSince1970: Double(receipt.receivedMs) / 1000).formatted(date: .abbreviated, time: .standard) + ".")
            }
            lines.append(NoticeWords.waiting)
            cards.append(NoticeCard(id: "library.notice.activation.\(activation.seq)", title: "This change took effect, and no key on this device signed it",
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

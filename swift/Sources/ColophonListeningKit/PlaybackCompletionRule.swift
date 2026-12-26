import ColophonSession
import Foundation

/// Finishes that wait in the outbox, one after another (`completePlayback`).
///
/// - Up Next: the command only takes the ended episodes out, whatever else the queue holds, but the core compares the
///   whole queue it names. It is named as it is when the finish is made, so an earlier finish, or another device's
///   edit, neither refuses the finish nor is undone by it.
/// - The episode's position and state: the heads the finish expects follow only changes this outbox itself made after
///   the finish's writer read them (the start of the same visit, a checkpoint). A newer position or state from another
///   device still refuses the finish.
public struct PlaybackCompletionRule: OutboxRule {
    public init() {}

    public func covers(_ command: DomainCommand) -> Bool {
        command.namespace == CompletePlayback.namespace && command.kind == CompletePlayback.kind
    }

    public func following(_ landed: DomainCommand, as operationID: String, _ command: DomainCommand) -> DomainCommand {
        guard covers(command), let moves = Self.moves(of: landed),
              var completion = try? JSONDecoder().decode(CompletePlayback.self, from: command.payload) else { return command }
        var changed = false
        for move in moves {
            for index in completion.events.indices where completion.events[index].episode == move.episode {
                if move.position == completion.events[index].expectedPosition {
                    completion.events[index].expectedPosition = .value(operationID)
                    changed = true
                }
                if move.state == completion.events[index].expectedState {
                    completion.events[index].expectedState = .value(operationID)
                    changed = true
                }
            }
        }
        return changed ? (try? completion.domainCommand()) ?? command : command
    }

    public func current(_ command: DomainCommand, in session: ColophonSession) async throws -> DomainCommand {
        guard var completion = try? JSONDecoder().decode(CompletePlayback.self, from: command.payload) else { return command }
        var episodes: [String] = []
        var query = QueueQuery(limit: 100)
        while true {
            let bytes = try await session.query(namespace: QueueQuery.namespace, name: QueueQuery.name,
                                                arguments: JSONEncoder().encode(query))
            switch try? JSONDecoder().decode(DomainQueryResult<Order>.self, from: bytes) {
            case .success(_, let order):
                episodes += order.page.rows.map(\.id)
                if let next = order.page.next { query.cursor = next; continue }
                completion.baseQueue = episodes
                completion.expect = order.head.map { .value($0) } ?? .null
                return (try? completion.domainCommand()) ?? command
            case .failure(.staleCursor):
                throw SessionError.staleRevision
            case .failure, nil:
                // Up Next can't be read: the finish goes as its writer made it, never holding back what waits after it.
                return command
            }
        }
    }

    private struct QueuedID: Codable, Equatable, Sendable { let id: String }
    private struct Order: Codable, Equatable, Sendable { let head: String?; let page: DomainPage<QueuedID> }

    /// The heads a landed change moved, each by the head it expected there. Nil where it moved none, or named none.
    private struct Move {
        let episode: String
        var position: DomainNullable<String>?
        var state: DomainNullable<String>?
    }

    private static func moves(of landed: DomainCommand) -> [Move]? {
        guard landed.namespace == CompletePlayback.namespace else { return nil }
        let decoder = JSONDecoder()
        switch landed.kind {
        case SetState.kind:
            guard let change = try? decoder.decode(SetState.self, from: landed.payload) else { return nil }
            // A state written without an expectation is an episode's first: its writer saw none.
            return [Move(episode: change.id, state: change.expect ?? .null)]
        case Position.kind:
            guard let change = try? decoder.decode(Position.self, from: landed.payload) else { return nil }
            return [Move(episode: change.id, position: change.expect)]
        case RecoverPosition.kind:
            guard let change = try? decoder.decode(RecoverPosition.self, from: landed.payload) else { return nil }
            return [Move(episode: change.id, position: change.expectedPosition,
                         state: change.inProgress == true ? change.expectedState : nil)]
        case CompletePlayback.kind:
            guard let change = try? decoder.decode(CompletePlayback.self, from: landed.payload) else { return nil }
            return change.events.map { Move(episode: $0.episode, position: $0.expectedPosition, state: $0.expectedState) }
        default:
            return nil
        }
    }
}

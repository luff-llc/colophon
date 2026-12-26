import Foundation

/// How a kind's compare-and-set heads follow the changes that went into the library before it while it waited.
///
/// A change that waits names the heads its writer saw. Changes the same outbox kept before it move those heads as they
/// land, so without a rule the later one conflicts with this device's own earlier one. A rule may follow only this
/// outbox's own changes (`following`), or read what doesn't guard anything the change overwrites (`current`): a head
/// another device moved must still refuse the change.
public protocol OutboxRule: Sendable {
    /// Whether this rule speaks for `command`. Such a command is applied alone, after everything taken before it.
    func covers(_ command: DomainCommand) -> Bool

    /// `command`, not made yet, after `landed` (taken before it) went into the library as `operationID`. For a command that
    /// waits, the result is kept on disk in the same save that removes `landed`, so it survives the process ending between
    /// the two. Asked too when `command` is taken after `landed` went in: its writer may not have read that yet, and then
    /// still names the head `landed` replaced.
    func following(_ landed: DomainCommand, as operationID: String, _ command: DomainCommand) -> DomainCommand

    /// `command` as it is made now, over what `session` holds. The write that follows is refused, and this is asked
    /// again, if the library moves in between.
    func current(_ command: DomainCommand, in session: ColophonSession) async throws -> DomainCommand
}

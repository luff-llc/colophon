import Foundation

/// The parts of an open session the shared screens use beside `LibraryFlow`: the scene lock and the notices a person must
/// see about changes to their library's keys. `ColophonSession` conforms; tests use a fake. Getters perform no I/O.
@MainActor public protocol LibrarySessionSource: AnyObject {
    var phase: SessionPhase { get }
    /// What a person must be shown that is not content (pending changes, unseen activations, no home).
    var notices: SessionNotices { get }
    /// What the host must do and say beyond `notices` (§17.5).
    var duties: HostDuties { get }
    /// The names of the library's keys and members by ID, so notices name them (`GateModel.notices(names:)`).
    var keyNames: [String: String] { get }
    /// One call to veto a pending change; the session stores it and submits it to every home.
    func veto(_ transition: String) async throws
    /// The person saw one activation. Pending transitions are not affected.
    func acknowledgeActivation(seq: UInt64) async
    /// The person was told of these changes that came second, and lets who they would have ended stay.
    func answerCameSecond(_ changes: [String]) async
    /// Tries now what the homes refused of this device's own work for the library.
    func retryHeldOff() async
    /// Writes again what was written here after a change that came second.
    func writeAgain() async throws
    /// Calls off every waiting change of law, when the person read each (`only`). Otherwise it throws
    /// `SessionError.waitingChanged`. The result says whether the homes have the stop.
    func cancelChanges(only: [String]) async throws -> StoppedChanges
    /// Calls off every waiting change of law, read or not.
    func cancelAllChanges() async throws -> StoppedChanges
    /// The removal follow-up's one action, and keeping what a removed key admitted (§17.5).
    func removeFollowUp(seq: UInt64) async throws
    func keepFollowUp(seq: UInt64) async throws
    /// Opens a locked session again.
    func unlock() async
    /// Hides the content and drops every secret the engine holds (the gate calls it when the scene leaves).
    func lock() async
    func refresh() async
}

public extension LibrarySessionSource {
    var keyNames: [String: String] { [:] }
}

extension ColophonSession: LibrarySessionSource {
    /// The name of every key and member the library knows, by ID, for notices that name them.
    public var keyNames: [String: String] {
        var names: [String: String] = [:]
        for member in members where !member.label.isEmpty { names[member.id] = member.label }
        for key in libraryKeys where !key.label.isEmpty { names[key.id] = key.label }
        return names
    }
}

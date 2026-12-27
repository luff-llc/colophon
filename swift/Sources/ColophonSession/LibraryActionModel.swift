import ColophonKeys
import Foundation
import Observation

/// Serializes user gestures on the security notices and keeps their errors, without automatic retries of authority actions.
@Observable @MainActor public final class LibraryActionModel {
    public private(set) var isWorking = false
    public private(set) var error: String?
    /// What the person should know of an action that did finish. Show it where `error` is shown, not as a failure.
    public private(set) var news: String?
    /// The last stop found other changes waiting than its card showed, and stopped nothing: `GateModel.notices` then
    /// offers to stop everything too (`offersStopAll`), until nothing waits.
    public internal(set) var offersStopAll = false
    public init() {}
    func clearError() { error = nil }
    func tell(_ words: String) { news = words }
    func report(_ failure: any Error) {
        let cocoa = failure as NSError
        if failure is CancellationError || (cocoa.domain == NSCocoaErrorDomain && cocoa.code == NSUserCancelledError) { return }
        if case KeyProviderError.cancelled = failure { return }
        error = Self.words(for: failure)
    }
    /// A sentence for the person: why it didn't finish and what to do, never the error's own text.
    static func words(for failure: any Error) -> String {
        switch failure {
        case HomeTransportError.offline, SessionError.syncRequired, SessionError.publicationUncertain, SessionError.noHome:
            NoticeWords.offline
        case SessionError.ownerRequired: NoticeWords.needsKey
        case SessionError.waitingChanged: NoticeWords.waitingChanged
        case SessionError.staleRevision, SessionError.destinationChanged, SessionError.changeRefused: NoticeWords.changed
        // These cards have no way to ask, so the change stays undone.
        case SessionError.leavesBehind(let who) where !who.isEmpty && who.allSatisfy(\.stillFollows): NoticeWords.wontShow
        case SessionError.leavesBehind(let who) where who.contains(where: \.isHome):
            NoticeWords.homeNeedsUpdate(who.filter(\.isHome).map(\.name).joined(separator: ", "))
        case SessionError.leavesBehind: NoticeWords.leavesBehind
        case SessionError.homeNeedsUpdate(let home): NoticeWords.homeNeedsUpdate(home)
        default: NoticeWords.didNotFinish
        }
    }
    @discardableResult func run(_ operation: @MainActor () async throws -> Void) async -> Bool {
        guard !isWorking else { return false }
        isWorking = true; error = nil; news = nil
        defer { isWorking = false }
        do { try Task.checkCancellation(); try await operation(); return true }
        catch { report(error); return false }
    }
}

import Foundation

// A change some devices couldn't follow the library after: kept until the person answers, then run again or dropped.
extension DeviceLibraryFlow {
    /// Keeps `change` for the person's word when `error` says who it would leave behind. False for every other error, and
    /// when nobody can be named: the caller says those as it always did.
    func asks(_ error: any Error, toRun change: @escaping @MainActor () async -> Void) -> Bool {
        guard case SessionError.leavesBehind(let who) = error, !who.isEmpty else { return false }
        Self.log.notice("a change waits for the person's word: \(who.count, privacy: .public) couldn't follow it")
        leavingBehind = LibraryLeavingBehind(who: who)
        changeLeavingBehind = change
        return true
    }

    /// Runs the `rest` of a change whose first part is made. When the rest waits for the person's word, only the rest runs
    /// again: the first part would find its work done and fail. It runs only in the library it was asked about. It returns
    /// also when it only asked, so nothing may come after it.
    ///
    /// `undone` says what the library still holds that the rest was to change, nil once nothing. The person hears it when the
    /// rest fails, and when they answer no or go on to something else.
    func finish(in session: ColophonSession, undone: @escaping @MainActor (ColophonSession) -> LibraryNotice? = { _ in nil },
                _ rest: @escaping @MainActor (ColophonSession) async throws -> Void) async throws {
        let library = session.libraryID
        do { try await rest(session) } catch {
            if asks(error, toRun: { [weak self] in
                await self?.manage { [weak self] session in
                    guard session.libraryID == library else { throw SessionError.destinationChanged }
                    try await self?.finish(in: session, undone: undone, rest)
                }
            }) {
                undoneLeavingBehind = { [weak self] in
                    guard let session = self?.session, session.libraryID == library else { return nil }
                    return undone(session)
                }
                return
            }
            guard undone(session) != nil else { throw error }
            // What the library holds now says how far it got, not the step that failed.
            await session.refresh()
            _ = failed(error)
            if let left = undone(session) { notice = left }
        }
    }

    /// Takes the open question away, and gives what says what stays undone without its answer.
    @discardableResult func dropQuestion() -> (@MainActor () -> LibraryNotice?)? {
        let undone = undoneLeavingBehind
        leavingBehind = nil
        changeLeavingBehind = nil
        undoneLeavingBehind = nil
        return undone
    }

    public func continueLeavingBehind() async {
        guard !isWorking, let asked = leavingBehind, let change = changeLeavingBehind else { return }
        dropQuestion()
        // Only for the devices shown: if another one turned up meanwhile, the change asks again.
        await LeavingBehindWord.$agreed.withValue(Set(asked.who.map(\.id))) { await change() }
    }

    public func keepEveryone() {
        if let left = dropQuestion()?() { notice = left }
    }
}

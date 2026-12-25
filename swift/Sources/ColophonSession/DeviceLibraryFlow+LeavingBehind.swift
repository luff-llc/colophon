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

    public func continueLeavingBehind() async {
        guard !isWorking, let asked = leavingBehind, let change = changeLeavingBehind else { return }
        keepEveryone()
        // Only for the devices shown: if another one turned up meanwhile, the change asks again.
        await LeavingBehindWord.$agreed.withValue(Set(asked.who.map(\.id))) { await change() }
    }

    public func keepEveryone() {
        leavingBehind = nil
        changeLeavingBehind = nil
    }
}

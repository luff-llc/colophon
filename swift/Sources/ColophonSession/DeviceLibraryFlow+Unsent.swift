import Foundation

// What this device wrote with a key it no longer has, and that never reached the library.
extension DeviceLibraryFlow {
    /// Looks again at what an earlier key of this device left unsent. It runs by itself when a library opens and when its
    /// devices or keys change; call it after `ColophonSession.writeUnsent`.
    public func checkUnsent() async {
        guard let session else { return }
        await refreshUnsent(session)
    }

    func refreshUnsent(_ session: ColophonSession) async {
        let found: UnsentChanges
        do { found = try await session.unsentChanges() } catch {
            // What was said before still holds as far as anyone knows.
            if self.session === session { unsentUnread = true }
            return
        }
        guard self.session === session else { return }
        unsentUnread = false
        let names = Dictionary(session.members.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let next = LibraryUnsent(found) { names[$0] ?? "" }
        if unsent != next { unsent = next }
    }
}

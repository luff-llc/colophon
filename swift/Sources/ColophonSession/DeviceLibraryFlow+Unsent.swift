import Foundation

// What this device wrote with a key it no longer has, and that never reached the library.
extension DeviceLibraryFlow {
    /// Looks again at what an earlier key of this device left unsent. It runs by itself when a library opens, when its
    /// devices or keys change, and while something is left after each sync; call it after
    /// `ColophonSession.writeUnsent`, `keepOut`, `bringBack` and `stopTelling`.
    public func checkUnsent() async {
        guard let session else { return }
        await refreshUnsent(session, syncing: true)
    }

    /// Without `syncing` it starts no exchange: it looks at what the last whole sync left, and not before there was one.
    func refreshUnsent(_ session: ColophonSession, syncing: Bool = false) async {
        guard session.worker.configuration.earlierMembers?.isEmpty != true else { return }
        let found: UnsentChanges
        do {
            if syncing { found = try await session.unsentChanges() } else {
                guard case .synced(at: _?) = Self.syncStatus(of: session) else { return }
                found = try await session.worker.unsentChanges()
            }
        } catch {
            // What was said before still holds as far as anyone knows.
            if self.session === session { unsentUnread = true }
            return
        }
        guard self.session === session else { return }
        unsentUnread = false
        unsentLeft = !(found.changes.isEmpty && found.keptOut.isEmpty && found.unreadable.isEmpty && found.unsettled.isEmpty && found.waiting.isEmpty)
        let rows = Dictionary(devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let names = Dictionary(session.members.map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let removes = canChangeKeys && !changesWait
        let next = LibraryUnsent(found) { id, count in
            LibraryUnsent.Waiting(id: id, name: rows[id]?.name ?? names[id] ?? "", count: count, added: rows[id]?.added,
                                  lastSeen: rows[id]?.lastSeen, canRemoveHere: removes && rows[id] != nil)
        }
        if unsent != next { unsent = next }
        if unsentKeptOut != found.keptOut.count { unsentKeptOut = found.keptOut.count }
    }
}

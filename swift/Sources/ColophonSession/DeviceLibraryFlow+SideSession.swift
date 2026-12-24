import Foundation

// A collection the app doesn't open, opened for one task and closed again: what `add` and `look` share. The side session
// has a folder of its own beside the app's, so its saved state never replaces the open session's, and one runs at a time:
// two of them would keep the same folder.
extension DeviceLibraryFlow {
    /// A session over one collection the app doesn't open, and the open session it was made beside.
    struct SideSession {
        let session: ColophonSession
        let open: ColophonSession
        /// The library both must hold.
        let library: String
        /// The collection's folder on this device.
        let container: URL
        /// This device holds a key of the library.
        let isKey: Bool
    }

    /// Opens `space` beside the open session. `asking`: the person just agreed to a change of access, so the device's
    /// library key comes with it; without it the session can't sign one. Nil when no library is open, it is being brought
    /// together with another one, or the app opens that collection itself.
    func openSide(_ space: String, asking: Bool) async throws -> SideSession? {
        guard allowsDeviceLibraryActions, let open = session, open.hasUsableContent, !open.holdsWrites,
              let library = open.libraryID, !app.namespaces.contains(space) else { return nil }
        var part = app
        part.namespaces = [space]
        part.privateContainer = ownApp.privateContainer.appendingPathComponent("Adding", isDirectory: true)
            .appendingPathComponent(library, isDirectory: true).appendingPathComponent(space, isDirectory: true)
        // The open session's background work is not this one's.
        part.scheduler = LibraryScheduler()
        let isKey = (try? part.keychain.hasOwnerKey()) == true
        // The key is there only for a change of access the person agreed to.
        let owner: any AsyncKeyProvider = asking && isKey ? part.keychain.ownerKeys : NoOwnerHere()
        guard case .opened(let side) = try await ColophonDevice.open(part, owner: owner) else { return nil }
        return SideSession(session: side, open: open, library: library, container: part.privateContainer, isKey: isKey)
    }

    /// The app still works on the library `side` was opened for.
    func isCurrent(_ side: SideSession) -> Bool {
        side.session.libraryID == side.library && session === side.open
    }

    /// Runs `work` after the side session before it has closed. The answer comes back at once; `closing` ends the session
    /// `work` opened behind it, and the next one waits for that. `cancels`: a cancelled caller ends the work too.
    func inTurn<Outcome: Sendable>(cancels: Bool, _ work: @escaping @MainActor () async -> (Outcome, ColophonSession?),
                                   closing: @escaping @MainActor (ColophonSession) async -> Void) async -> Outcome {
        let before = adding
        let task = Task { () -> (Outcome, ColophonSession?) in
            await before?.value
            return await work()
        }
        adding = Task {
            guard let side = await task.value.1 else { return }
            await closing(side)
        }
        return await withTaskCancellationHandler { await task.value.0 } onCancel: { if cancels { task.cancel() } }
    }

    /// What this device's member may do in `session`'s library, while it is a member.
    static func ownGrant(in session: ColophonSession) -> AccountGrant? {
        session.members.first { $0.id == session.memberID && $0.revokedAt == nil && !$0.provisional }?.grant
    }
}

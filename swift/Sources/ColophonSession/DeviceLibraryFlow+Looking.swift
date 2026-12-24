import Foundation

/// Looking into a collection the app doesn't open.
///
/// An app that suggests something from what the person did elsewhere needs a few records of another collection, now and
/// then. It never opens that collection with its own: the collection opens beside the app's session, in a folder of its
/// own, is read once and closes again (`openSide`). The open session goes on as it was.
extension DeviceLibraryFlow {
    public enum LookOutcome<Value: Sendable>: Sendable {
        case looked(Value)
        /// This device may not read that collection. `canAllow`: it holds a key of the library, so the person can let it
        /// here (`look(in:allowing:_:)`). Nothing was changed.
        case needsAccess(canAllow: Bool)
        /// The library isn't open, is being brought together with another one, or doesn't keep that collection.
        case unavailable
        /// The read failed, or nothing of the collection has reached this device yet and its home couldn't be asked.
        case failed
    }

    /// How long a look waits for the home before it reads what this device keeps.
    nonisolated static let lookSyncLimit: Duration = .seconds(8)
    /// When a look last finished a sync of its collection, in that collection's folder.
    private nonisolated static let lookedFile = "looked.json"

    /// Reads `namespace` once. It answers from what this device keeps, and asks the home first, for a few seconds at most,
    /// when that is empty or older than `recentSyncWindow` and the home answers. `allowing`: the person just agreed that
    /// this device may read the collection, so a device that holds a key of the library signs that first, for reading only;
    /// without it, access is never widened.
    ///
    /// `read` gets a session over that collection alone, which refuses writes, and must finish with it: the session is
    /// closed afterwards. When the app already opens the collection, `read` gets the open session. Looks and `add` take
    /// turns, so `read` must not call either.
    public func look<Value: Sendable>(in namespace: String, allowing: Bool = false,
                                      _ read: @escaping @Sendable (ColophonSession) async throws -> Value) async -> LookOutcome<Value> {
        if app.namespaces.contains(namespace) { return await lookInOpen(namespace, read) }
        return await inTurn(cancels: true) {
            await self.lookNow(in: namespace, allowing: allowing, read)
        } closing: { side in
            side.stopSync()
            await side.lock()
        }
    }

    private func lookInOpen<Value: Sendable>(_ space: String,
                                             _ read: @Sendable (ColophonSession) async throws -> Value) async -> LookOutcome<Value> {
        guard let open = session, open.hasUsableContent else { return .unavailable }
        do {
            if !Self.reads(space, in: open) {
                guard try await open.declaredNamespaces().contains(space) else { return .unavailable }
                // The library's access page changes what the app's own session may do, never a look.
                return .needsAccess(canAllow: false)
            }
            let value = try await read(open)
            return session === open ? .looked(value) : .unavailable
        } catch {
            Self.log.error("looking in \(space, privacy: .public) failed: \(Self.kind(of: error), privacy: .public)")
            return .failed
        }
    }

    private func lookNow<Value: Sendable>(in space: String, allowing: Bool, _ read: @Sendable (ColophonSession) async throws -> Value)
        async -> (LookOutcome<Value>, ColophonSession?) {
        var opened: ColophonSession?
        do {
            try Task.checkCancellation()
            guard let part = try await openSide(space, asking: allowing) else { return (.unavailable, nil) }
            let side = part.session
            opened = side
            // One pass at most, and only when this look asks for it.
            side.stopSync()
            guard isCurrent(part) else { return (.unavailable, side) }
            var justAllowed = false
            if !Self.reads(space, in: side) {
                guard try await side.declaredNamespaces().contains(space) else { return (.unavailable, side) }
                // A limit the owner set on this device is lifted on the library's access page, not from here.
                guard part.isKey, let grant = Self.ownGrant(in: side), !grant.limited, !grant.import, grant.writeBudget == nil else {
                    return (.needsAccess(canAllow: false), side)
                }
                guard allowing else { return (.needsAccess(canAllow: true), side) }
                try await letRead(space, in: side)
                guard Self.reads(space, in: side) else { return (.needsAccess(canAllow: false), side) }
                justAllowed = true
            }
            guard try await hasSomethingToRead(space, in: part, justAllowed: justAllowed) else { return (.failed, side) }
            guard isCurrent(part), !part.open.holdsWrites else { return (.unavailable, side) }
            // Ends a pass that outlasted its limit and refuses writes, so `read` sees one state and changes nothing.
            try await side.holdWrites()
            guard side.hasUsableContent else { return (.failed, side) }
            let value = try await read(side)
            return (session === part.open ? .looked(value) : .unavailable, side)
        } catch {
            Self.log.error("looking in \(space, privacy: .public) failed: \(Self.kind(of: error), privacy: .public)")
            return (.failed, opened)
        }
    }

    /// Brings the collection up to date when that is due and possible. False when nothing of it ever reached this device:
    /// an empty answer would say the person has nothing there.
    private func hasSomethingToRead(_ space: String, in part: SideSession, justAllowed: Bool) async throws -> Bool {
        let side = part.session, file = part.container.appendingPathComponent(Self.lookedFile)
        guard side.hasConfiguredHomes else { return true }
        let last = Self.lastSync(of: part.library, in: file)
        if !justAllowed, isRecent(last) { return true }
        // The open session knows when the home isn't answering; a look then costs no wait.
        if !isOffline {
            let pass = Task { await side.syncNow() }
            if await Self.finishes(pass, within: Self.lookSyncLimit), await pass.value {
                Self.keepSync(of: part.library, at: settings.now(), in: file)
                return true
            }
        }
        if last != nil { return true }
        return try await side.worker.operationCounts()[space, default: 0] > 0
    }

    private func letRead(_ space: String, in side: ColophonSession) async throws {
        guard let member = side.memberID else { throw SessionError.notReady }
        let records = [["namespace": space, "access": "read"]]
        let arguments = try JSONSerialization.data(withJSONObject: ["member": member, "records": records], options: [.sortedKeys])
        try await side.editAccess(arguments: arguments, reviewed: nil)
    }

    private static func reads(_ space: String, in session: ColophonSession) -> Bool {
        ownGrant(in: session)?.readable.contains(space) == true
    }
}

extension DeviceLibraryFlow.LookOutcome: Equatable where Value: Equatable {}

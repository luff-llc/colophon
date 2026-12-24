import Foundation

/// Adding one record to a collection the app doesn't open.
///
/// An app opens only the collections it shows, and keeps those open for everyday use. Now and then it has something for
/// another one: a book an episode or an article suggested. Opening that collection for good would make every launch
/// read it, so it is opened for the one change, in a folder of its own, and closed again. It has to be read first: the
/// device's key writes there from its other apps too, and a change is signed after the last one it made.
extension DeviceLibraryFlow {
    public enum AddOutcome: Sendable, Equatable {
        /// Made in this device's copy of the library; a library with a home sends it at once when it can.
        case added
        /// This device may not change that collection. `canAllow`: it holds a key of the library, so the person can let it
        /// here (`add(_:allowing:)`). Nothing was changed.
        case needsAccess(canAllow: Bool)
        /// The library isn't open, is being brought together with another one, or doesn't keep that collection.
        case unavailable
        case failed
    }

    /// Adds `command`'s record. `allowing`: the person just agreed that this device may change its collection, so a device
    /// that holds a key of the library signs that first; without it, access is never widened. One at a time.
    public func add(_ command: DomainCommand, allowing: Bool = false) async -> AddOutcome {
        await inTurn(cancels: false) {
            await self.addNow(command, allowing: allowing)
        } closing: { side in
            if side.hasConfiguredHomes { _ = await side.syncNow() }
            side.stopSync()
            await side.lock()
        }
    }

    private func addNow(_ command: DomainCommand, allowing: Bool) async -> (AddOutcome, ColophonSession?) {
        let space = command.namespace
        var opened: ColophonSession?
        do {
            guard let part = try await openSide(space, asking: allowing) else { return (.unavailable, nil) }
            let side = part.session
            opened = side
            guard isCurrent(part) else { return (.unavailable, side) }
            if !Self.writes(space, in: side) {
                guard try await side.declaredNamespaces().contains(space) else { return (.unavailable, side) }
                guard allowing, part.isKey else { return (.needsAccess(canAllow: part.isKey), side) }
                // Already declared, so this only widens what this device may change.
                try await side.ensureCatalog([CatalogNamespace(namespace: space, kindsJSON: "[]")])
                guard Self.writes(space, in: side) else { return (.needsAccess(canAllow: false), side) }
            }
            // Another app's change, or a sync, can land between the read and the write.
            for attempt in 1...3 {
                guard session === part.open, !part.open.holdsWrites else { return (.unavailable, side) }
                do {
                    try await side.perform(command, observed: side.observedRevision)
                    return (.added, side)
                } catch SessionError.staleRevision where attempt < 3 { continue }
            }
            return (.failed, side)
        } catch {
            Self.log.error("adding to \(space, privacy: .public) failed: \(Self.kind(of: error), privacy: .public)")
            return (.failed, opened)
        }
    }

    private static func writes(_ space: String, in session: ColophonSession) -> Bool {
        ownGrant(in: session)?.writable.contains(space) == true
    }
}

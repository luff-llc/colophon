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
        let before = adding
        let work = Task { () -> (AddOutcome, ColophonSession?) in
            await before?.value
            return await self.addNow(command, allowing: allowing)
        }
        adding = Task {
            guard let side = await work.value.1 else { return }
            if side.hasConfiguredHomes { _ = await side.syncNow() }
            side.stopSync()
            await side.lock()
        }
        return await work.value.0
    }

    private func addNow(_ command: DomainCommand, allowing: Bool) async -> (AddOutcome, ColophonSession?) {
        let space = command.namespace
        guard allowsDeviceLibraryActions, let open = session, open.hasUsableContent, !open.holdsWrites,
              let library = open.libraryID, !app.namespaces.contains(space) else { return (.unavailable, nil) }
        var part = app
        part.namespaces = [space]
        part.privateContainer = ownApp.privateContainer.appendingPathComponent("Adding", isDirectory: true)
            .appendingPathComponent(library, isDirectory: true).appendingPathComponent(space, isDirectory: true)
        // While the app stays on its earlier library, the device's key opens the kept one.
        guard (try? part.keychain.selected())?.account == library else { return (.unavailable, nil) }
        // The open session's background work is not this one's.
        part.scheduler = LibraryScheduler()
        let isKey = (try? part.keychain.hasOwnerKey()) == true
        var opened: ColophonSession?
        do {
            // The key is there only for a change of access the person agreed to.
            let owner: any AsyncKeyProvider = allowing && isKey ? part.keychain.ownerKeys : NoOwnerHere()
            guard case .opened(let side) = try await ColophonDevice.open(part, owner: owner) else { return (.unavailable, nil) }
            opened = side
            guard side.libraryID == library, session === open else { return (.unavailable, side) }
            if !Self.writes(space, in: side) {
                guard try await side.declaredNamespaces().contains(space) else { return (.unavailable, side) }
                guard allowing, isKey else { return (.needsAccess(canAllow: isKey), side) }
                // Already declared, so this only widens what this device may change.
                try await side.ensureCatalog([CatalogNamespace(namespace: space, kindsJSON: "[]")])
                guard Self.writes(space, in: side) else { return (.needsAccess(canAllow: false), side) }
            }
            // Another app's change, or a sync, can land between the read and the write.
            for attempt in 1...3 {
                guard session === open, !open.holdsWrites else { return (.unavailable, side) }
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
        session.members.first { $0.id == session.memberID && $0.revokedAt == nil && !$0.provisional }?
            .grant?.writable.contains(space) == true
    }
}

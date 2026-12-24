import Foundation

/// Whether this app may keep its own parts of the library on this device (`DeviceLibraryFlow.openParts`).
public enum PartsAccess: Equatable, Sendable {
    /// The library has the parts and this device changes them.
    case open
    /// This device can add them once the person says so: call `openParts(_:asking: true)` from a button. A passkey is
    /// asked for, or the library's rules make the change wait first.
    case asksPerson
    /// The change is signed and the library's rules make it wait until this date.
    case waits(until: Date)
    /// Only a key of the library can add them, and this device isn't one. `inLibrary`: the library already has the parts
    /// and only this device's access is missing.
    case needsKey(inLibrary: Bool)
    /// A person limited what this device may do. Nothing here lifts that.
    case limited
    /// No library is open, or it could not be asked just now. Try again on the next open.
    case unavailable
}

/// The parts only some apps keep (`LibraryCatalog.parts`: workouts, workout plans). A library doesn't have them until such
/// an app opens it, and an app must not list them in `DeviceApp.deviceNamespaces` or `libraryNamespaces`: every app on an
/// Apple device shares one key and one request, and a device that doesn't know the parts would refuse the whole request.
extension DeviceLibraryFlow {
    /// Adds `parts` to the open library where it lacks them and lets this app write them on this device.
    ///
    /// Call it when a library is open, and again when it changes. It costs one local read when nothing is missing. It
    /// never asks for a passkey unless `asking`, never narrows another app's access and never lifts a limit a person set.
    /// Changes the app writes through its outbox meanwhile are kept and go in once the parts are open.
    public func openParts(_ parts: [CatalogNamespace], asking: Bool = false) async -> PartsAccess {
        guard allowsDeviceLibraryActions, let session, session.phase != .locked, session.hasUsableContent, !parts.isEmpty,
              let member = session.memberID else { return .unavailable }
        let names = parts.map(\.namespace)
        func grant() -> AccountGrant? { session.members.first { $0.id == member && $0.revokedAt == nil }?.grant }
        func isOpen() -> Bool { grant().map { Set(names).isSubset(of: $0.writable) } == true }
        if isOpen() { return .open }
        guard let held = grant() else { return .unavailable }
        guard !held.limited, !held.import, held.writeBudget == nil else { return .limited }
        do {
            guard canChangeKeys else {
                let declared = try await session.declaredNamespaces()
                return .needsKey(inLibrary: Set(names).isSubset(of: declared))
            }
            // Signed before and not in force yet: signing again would only add a second change that waits.
            if let waiting = Self.waits(session, member: member) { return waiting }
            if !asking {
                let silent = await session.worker.ownerSignsSilently()
                guard silent, try await session.worker.lawDelay() == 0 else { return .asksPerson }
            }
            try await session.ensureParts(parts, app: settings.appName, asking: asking)
        } catch {
            Self.log.notice("parts not opened: \(Self.kind(of: error), privacy: .public)")
            return Self.notice(for: error) == .passkeyCancelled ? .asksPerson : .unavailable
        }
        guard self.session === session else { return .unavailable }
        session.requestSync()
        if isOpen() {
            // The first app on this key has no entry in the library's rules yet; every later one was written above.
            await keepEverydayUse(session)
            return .open
        }
        return Self.waits(session, member: member) ?? .unavailable
    }

    private static func waits(_ session: ColophonSession, member: String) -> PartsAccess? {
        session.notices.waiting.filter { $0.widens.contains(member) }.map(\.dueMs).min()
            .map { .waits(until: Date(timeIntervalSince1970: Double($0) / 1_000)) }
    }
}

extension ColophonSession {
    /// False only for a part some apps keep (`LibraryCatalog.appParts`) that this device's access doesn't name yet.
    func hasOpened(_ namespace: String) -> Bool {
        guard LibraryCatalog.appParts.contains(namespace) else { return true }
        return members.first { $0.id == memberID && $0.revokedAt == nil }?.grant?.namespaces.contains(namespace) == true
    }
}

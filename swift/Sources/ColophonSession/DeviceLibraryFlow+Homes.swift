import ColophonKit
import ColophonKeys
import Foundation
import os

// The homes the library names, and adding one, making one the main home, and removing one.
extension DeviceLibraryFlow {
    /// Every home the verified history names, the main one first.
    public var homes: [LibraryHome] {
        guard let session else { return [] }
        let outdated = Set(session.homeIssues.filter {
            if case .authorityDeferred = $0.problem { true } else { false }
        }.map(\.home))
        let unreachable = Set(session.homeIssues.map(\.home)).subtracting(outdated)
        let defaultBase = SessionWorker.base(settings.defaultHomeBase.absoluteString)
        let listedHomes = session.homes.filter { $0.status != .unknown }
        // A library's only home is its main one, whether or not the history marks it: there is nothing to choose.
        let onlyOne = listedHomes.count == 1
        return listedHomes.compactMap { listed -> LibraryHome? in
            guard let first = listed.endpoints.first, let address = URL(string: first) else { return nil }
            let isDefault = SessionWorker.base(first).hasPrefix(defaultBase)
            let name = isDefault ? settings.defaultHomeLabel : (listed.label.isEmpty ? (address.host() ?? first) : listed.label)
            var home = LibraryHome(id: listed.id, name: name, address: address, isDefault: isDefault,
                                   isMain: listed.primary || onlyOne, unreachable: unreachable.contains(listed.id))
            home.needsUpdate = outdated.contains(listed.id)
            return home
        }
        .sorted { $0.isMain && !$1.isMain }
    }

    // MARK: Homes

    public func addHome(address: URL, setupCode: String?) async {
        await manage { session in
            guard let account = session.libraryID else { throw SessionError.notReady }
            guard HomeLimits.isAllowed(address, allowingLoopbackHTTP: allowsLoopbackHome), let host = address.host(), !host.isEmpty else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            // With one key a lost home could never be removed (spec §20, "A lost home in a one-unit account").
            guard keys.filter(\.changesKeys).count >= 2 else {
                notice = LibraryNotice(kind: .homeNeedsSecondKey)
                return
            }
            var parts = URLComponents()
            parts.scheme = address.scheme?.lowercased(); parts.host = host; parts.port = address.port
            guard let origin = parts.url else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            let provisioning = HomeProvisioning(origin: origin, bearerToken: setupCode)
            let homeAddress = provisioning.libraries.appendingPathComponent(account)
            guard !homes.contains(where: { SessionWorker.base($0.address.absoluteString) == SessionWorker.base(homeAddress.absoluteString) }) else { return }
            let configuration = HomeConfiguration(endpoint: homeAddress, label: host, request: { requested in
                guard requested == account else { throw SessionError.destinationChanged }
                return try await provisioning.request(account: requested, home: homeAddress)
            }, transport: app.homeTransport)
            guard configuration.isAllowed else {
                notice = LibraryNotice(kind: .homeAddressInvalid)
                return
            }
            let outcome: HomesAppointment
            do {
                outcome = try await session.appointHomes([configuration], cosigners: try otherOwnerKeys(in: session))
            } catch let refused as HomeProvisioning.Refused {
                notice = LibraryNotice(kind: Self.notice(for: refused))
                return
            } catch is URLError {
                notice = LibraryNotice(kind: .homeRefused)
                return
            }
            let synced = await session.syncNow()
            // Waiting only when the library does not yet name the home as current (a change that waits out the delay).
            guard outcome == .done || homes.contains(where: { SessionWorker.base($0.address.absoluteString) == SessionWorker.base(homeAddress.absoluteString) }) else {
                notice = LibraryNotice(kind: .keyPending)
                return
            }
            if !synced { notice = LibraryNotice(kind: .notSyncing) }
        }
    }

    public func makeMainHome(_ id: String) async {
        await manage { session in
            guard homes.contains(where: { $0.id == id && !$0.isMain }) else { return }
            guard let change = SessionWorker.canonicalJSON(["policy": ["primaryHome": id]]) else { throw SessionError.invalidCommand }
            try await session.proposeTransition(change, cosigners: try otherOwnerKeys(in: session))
            _ = await session.syncNow()
        }
    }

    public func removeHome(_ id: String) async {
        await manage { session in
            let current = homes
            guard current.count > 1, let target = current.first(where: { $0.id == id }), !target.isMain else {
                notice = LibraryNotice(kind: .homeCannotRemove)
                return
            }
            // Signed with every key this device can ask for, so a home that is gone is not needed as a witness (§8.7).
            guard let change = SessionWorker.canonicalJSON(["homes": ["revoke": [id]]]) else { throw SessionError.invalidCommand }
            try await session.proposeTransition(change, cosigners: try otherOwnerKeys(in: session))
            _ = await session.syncNow()
        }
    }
}

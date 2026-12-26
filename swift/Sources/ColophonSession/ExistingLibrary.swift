import ColophonKit
import Foundation

/// The library already held by this app. Its old session uses the existing owner to admit the
/// signed device request and add `deviceOwner` with control, approve and recover roles. Use
/// `ColophonSession.addController(_:label:roles:)` with a label such as "iPhone (shared)". Where the library's rules
/// make a change wait, repeat it once the change is in force to provision the controller's slot.
/// For a local library the old session and DeviceApp use the same record store. Sync both changes
/// to the existing home if hosted, then lock the old session before returning.
/// A retry can present the same request and owner again, so skip any admission steps already recorded.
public struct ExistingLibrary: Sendable {
    let account: String
    let home: URL?
    let homeLabel: String
    /// Supplies the old app’s keys when it has a different identity from this device.
    let sourceSession: ColophonSession?
    let oldMemberID: String
    let admit: @MainActor @Sendable (_ request: Data, _ deviceOwner: any AsyncKeyProvider) async throws -> Void

    public init(account: String, home: URL?, homeLabel: String, oldMemberID: String, sourceSession: ColophonSession? = nil,
                admit: @escaping @MainActor @Sendable (_ request: Data, _ deviceOwner: any AsyncKeyProvider) async throws -> Void) {
        self.account = account
        self.home = home
        self.homeLabel = homeLabel
        self.sourceSession = sourceSession
        self.oldMemberID = oldMemberID
        self.admit = admit
    }
}

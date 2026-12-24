import Foundation

/// What an app tells `DeviceLibraryFlow` about itself: its name, its default home and passkey relying party, and the
/// services that provision, locate or find a hosted library.
public struct LibraryFlowSettings: Sendable {
    public let appName: String
    public let defaultHomeBase: URL
    public let defaultHomeLabel: String
    public let relyingParty: String
    /// The relying party for external keys, distinct from the discoverable passkey relying party.
    /// If omitted, uses the default home's host when distinct.
    public let securityKeyRelyingParty: String?
    public let otherApps: [String]
    public let nudgeItemCount: Int
    public let nudgeAge: TimeInterval
    public let now: @Sendable () -> Date
    /// Returns the app’s currently visible item count for the passkey nudge, if available.
    public let itemCount: (@MainActor @Sendable (ColophonSession) -> Int)?
    /// Returns the default home's signed request for this library before registering a passkey.
    public let homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)?
    /// Where a library the app's service hosts lives, by its ID (what a passkey gives): its place on a home, or nil to
    /// try the default home. Passkey sign-in asks it first, so a library on another home opens with the passkey alone.
    public let locate: (@Sendable (_ account: String) async -> URL?)?
    /// The library the person's purchase pays for (no setup code), or a rented home's setup code sets up, as
    /// `HomeProvisioning.find(setupCode:)` answers: its place, or why none was found. Set only by an app that sells
    /// access: an app that sells nothing offers no Find My Library at all (nothing sells a rented home yet).
    public let findHosted: (@Sendable (_ setupCode: String?) async -> HomeProvisioning.HostedLookup)?

    /// What this device is, for its own key's row ("This iPhone"). Nil: the platform's word (iPhone, iPad, Mac).
    public var deviceKind: String? = nil

    /// How long an opening waits for iCloud to send the library's files without any arriving.
    public var downloadPatience: Duration = .seconds(60)

    /// The first rows of the app's first screen, to show while the library next opens (`DeviceLibraryFlow.openingScreen`),
    /// or nil when there is nothing to keep. Asked each time the library's state is saved. An app that sets none keeps none.
    public var openingScreen: (@MainActor @Sendable (ColophonSession) -> OpeningScreen?)? = nil

    #if DEBUG
    /// Lifetime for libraries created by UI tests on a staging or loopback home.
    public var testLibraryExpiry: Duration? = nil
    #endif

    public init(appName: String, defaultHomeBase: URL, defaultHomeLabel: String, relyingParty: String,
                otherApps: [String] = [], nudgeItemCount: Int = 20, nudgeAge: TimeInterval = 7 * 86_400,
                now: @escaping @Sendable () -> Date = { Date() },
                itemCount: (@MainActor @Sendable (ColophonSession) -> Int)? = nil,
                securityKeyRelyingParty: String? = nil,
                homeRequest: (@Sendable (_ account: String, _ home: URL) async throws -> Data)? = nil,
                locate: (@Sendable (_ account: String) async -> URL?)? = nil,
                findHosted: (@Sendable (_ setupCode: String?) async -> HomeProvisioning.HostedLookup)? = nil) {
        self.appName = appName
        self.defaultHomeBase = defaultHomeBase
        self.defaultHomeLabel = defaultHomeLabel
        self.relyingParty = relyingParty
        self.securityKeyRelyingParty = securityKeyRelyingParty
        self.otherApps = otherApps
        self.nudgeItemCount = nudgeItemCount
        self.nudgeAge = nudgeAge
        self.now = now
        self.itemCount = itemCount
        self.homeRequest = homeRequest
        self.locate = locate
        self.findHosted = findHosted
    }
}

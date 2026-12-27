import ColophonKit
import Foundation

/// How an app on a device keeps up with the library, as the library's home noted it.
public enum LibraryFollowing: Sendable, Equatable {
    /// It read everything.
    case current
    /// It hasn't been here since the last change; nothing wrong is known.
    case away
    /// It keeps calling and gets no further.
    case stopped(since: Date?)
    /// What came after asks for a newer version than it has.
    case needsUpdate(since: Date?)

    /// Which of two apps under one device its row shows: the higher.
    var rank: Int {
        switch self {
        case .current: 0
        case .away: 1
        case .stopped: 2
        case .needsUpdate: 3
        }
    }
}

/// An app on a device that reads the library now and couldn't read it, or wouldn't show all of it, after a change.
public struct LibraryLeftBehind: Sendable, Equatable, Identifiable {
    public var id: String
    /// The device's name in the library.
    public var name: String
    /// The app and its version, when it said them.
    public var app: String?
    public var version: String?
    /// Nil when no home has seen it.
    public var lastSeen: Date?
    /// It goes on following the library, and only won't show what this change writes.
    public var stillFollows: Bool
    /// It is a home of the library that can't read a change which only takes access away: the person may go ahead without it.
    /// It takes neither that change nor a later one until it is updated.
    public var isHome: Bool
    public init(id: String, name: String, app: String? = nil, version: String? = nil, lastSeen: Date? = nil, stillFollows: Bool = false,
                isHome: Bool = false) {
        self.id = id; self.name = name; self.app = app; self.version = version; self.lastSeen = lastSeen
        self.stillFollows = stillFollows; self.isHome = isHome
    }
}

/// A change that waits for the person's word because some devices couldn't follow the library after it.
public struct LibraryLeavingBehind: Sendable, Equatable, Identifiable {
    public var id: UUID
    public var who: [LibraryLeftBehind]
    public init(id: UUID = UUID(), who: [LibraryLeftBehind]) { self.id = id; self.who = who }
}

/// This app's own access to its data was removed or ran out, while the device is still in the library.
public struct LibraryOwnAccessEnded: Sendable, Equatable {
    /// Someone took it away; false when its time ended.
    public var removed: Bool
    public var since: Date?
    /// This device holds a key that can give the access back (`LibraryFlow.giveOwnAccessBack()`).
    public var canGiveBack: Bool
    public init(removed: Bool, since: Date? = nil, canGiveBack: Bool) {
        self.removed = removed; self.since = since; self.canGiveBack = canGiveBack
    }
}

/// The devices a person agreed to leave behind, for the length of the change they agreed to (`SessionWorker.finish`).
enum LeavingBehindWord {
    /// `LibraryLeftBehind.id` of each one shown.
    @TaskLocal static var agreed: Set<String> = []

    /// Runs what the person agreed to leave `who` behind for, besides those a word already given names.
    static func given<T>(_ who: [LibraryLeftBehind], isolation: isolated (any Actor)? = #isolation, _ operation: () async throws -> T) async rethrows -> T {
        try await $agreed.withValue(agreed.union(who.map(\.id)), operation: operation)
    }
    /// Runs what no person asked for just now. It never carries the word given for the change it may run beside.
    static func withheld<T>(isolation: isolated (any Actor)? = #isolation, _ operation: () async throws -> T) async rethrows -> T {
        try await $agreed.withValue([], operation: operation)
    }
}

/// One row of the engine's `readersJson`: one app under one member or key.
struct LibraryFollower: Decodable, Equatable, Sendable {
    let id: String
    let key: Bool
    let app: String
    let lastMs: Int64
    let sinceMs: Int64?
    let follows: String

    var following: LibraryFollowing {
        let since = sinceMs.map(DeviceLibraryFlow.date)
        return switch follows {
        case "current": .current
        case "stuck": .stopped(since: since)
        case "needsUpdate": .needsUpdate(since: since)
        default: .away
        }
    }
    static func list(_ json: String) throws -> [Self] { try JSONDecoder().decode([Self].self, from: Data(json.utf8)) }
}

extension [LibraryFollower] {
    /// How the member or key IDs in `ids` stand together: the app that is worst off, and the newest call of any.
    func standing(of ids: Set<String>) -> (following: LibraryFollowing?, app: String?, lastSeen: Date?) {
        let rows = filter { ids.contains($0.id) }
        // Of two that are as badly off, the one that called last.
        let worst = rows.max { ($0.following.rank, $0.lastMs) < ($1.following.rank, $1.lastMs) }
        return (worst?.following, worst.flatMap { $0.app.isEmpty ? nil : $0.app },
                rows.map(\.lastMs).max().map(DeviceLibraryFlow.date))
    }
}

/// One row of the engine's `leftBehindJson`.
struct LeftBehindRow: Decodable, Equatable, Sendable {
    let id: String
    let label: String
    let app: String
    let version: String
    let lastMs: Int64?
    /// It only wouldn't show what the change writes.
    let follows: Bool?
    /// It is a home, not a device.
    let home: Bool?

    var shown: LibraryLeftBehind {
        // Several apps can stand under one ID.
        LibraryLeftBehind(id: app.isEmpty ? id : "\(id)/\(app)", name: label, app: app.isEmpty ? nil : app,
                          version: version.isEmpty ? nil : version, lastSeen: lastMs.map(DeviceLibraryFlow.date), stillFollows: follows ?? false,
                          isHome: home ?? false)
    }
    static func list(_ json: String) throws -> [Self] { try JSONDecoder().decode([Self].self, from: Data(json.utf8)) }
}

/// This app can't use its own collections although the terms this device was let in with name them.
struct OwnAccess: Equatable, Sendable {
    /// `own` are the app's collections. Nil when the app has what it needs, or when a person limited the whole device: then
    /// nothing was taken from the app.
    init?(own: [String], grant: AccountGrant) {
        guard !grant.limited, !grant.import else { return nil }
        let own = own.filter { $0 != ColophonSession.deviceNamespace && grant.namespaces.contains($0) }
        let written = own.filter { grant.declaredWritable.contains($0) }
        let unwritable = written.filter { !grant.writable.contains($0) && !grant.proposalOnly.contains($0) }
        // One part it can't read stops the app; one it can only read doesn't.
        guard own.contains(where: { !grant.readable.contains($0) }) || (!written.isEmpty && unwritable.count == written.count)
        else { return nil }
    }
}

extension SessionConfiguration {
    /// The name people see under the app's icon. An extension has its own, so its host passes `appName`.
    static let bundleAppName: String = bundleText("CFBundleDisplayName") ?? bundleText("CFBundleName") ?? ProcessInfo.processInfo.processName
    /// "1.2 (34)".
    static let bundleAppVersion: String = appVersion(short: bundleText("CFBundleShortVersionString"), build: bundleText("CFBundleVersion"))

    static func appVersion(short: String?, build: String?) -> String {
        switch (short, build) {
        case (let short?, let build?): "\(short) (\(build))"
        case (let one?, nil), (nil, let one?): one
        case (nil, nil): ""
        }
    }
    private static func bundleText(_ key: String) -> String? {
        (Bundle.main.object(forInfoDictionaryKey: key) as? String).flatMap { $0.isEmpty ? nil : $0 }
    }
}

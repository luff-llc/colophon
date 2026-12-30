import Foundation
import Observation

/// An in-memory `LibraryFlow` for SwiftUI previews and tests. It never opens a file, makes a key or signs a record. Put
/// it in any state with `init(state:)`, or let it walk one of the main journeys from `start()` with `init(journey:)`.
@Observable @MainActor public final class PreviewLibraryFlow: LibraryFlow {
    /// The journeys a person can take at first launch.
    enum Journey: Sendable, Equatable {
        /// First app, first device: the library is made silently.
        case newPerson
        /// A second app on a device whose other app made the library; then Add Passkey.
        case secondApp(otherApps: [String])
        /// A new device with a passkey: the system sheet appears by itself, then "Welcome back".
        case newDeviceWithPasskey(itemsOnTheirWay: Int)
        /// A new device with no passkey: it behaves as a new person until the person asks another device, then waits until
        /// `approveFromOtherDevice()`.
        case newDeviceWaiting(approvers: [String])
        /// Records of a library and no key: set aside, then a fresh library.
        case foundRecords(unsentItems: Int)
    }

    public private(set) var state: LibraryState
    public var session: ColophonSession? { nil }
    public func suggestions() async -> (rows: [LibrarySuggestion], complete: Bool) { ([], true) }
    public private(set) var isWorking = false
    public private(set) var notice: LibraryNotice?
    public private(set) var protection: LibraryProtection
    public var isOffline = false
    public var passkeyNudgeDue = false
    public var followAlong: Bool? = false
    public func setFollowAlong(_ on: Bool) { followAlong = on }
    public internal(set) var canAskAnotherDevice = true
    /// Devices waiting at the home, for a preview of Let a Device In and the Library page's notice.
    public var waitingRequests: [LibraryJoinRequest] = []
    /// The changes that wait, for a preview of Waiting Changes.
    public var waitingChanges: [LibraryWaitingChange] = []
    public var stopsBringIn = false
    /// Whether the app that asks to come in is new enough, for `read(code:)` and `letIn(shortCode:)`.
    public var appAge = LibraryAppAge.fine
    /// The question about devices a change would leave behind, for a preview of it.
    public var leavingBehind: LibraryLeavingBehind?
    /// The short code From Another Device shows, for a preview of that screen.
    public var anotherDevice: AnotherDeviceCode?
    public private(set) var awaitingCodeFrom: String?
    public private(set) var letInProblem: LetInProblem?
    public internal(set) var canSignInWithPasskey = true
    public internal(set) var unsentItemsIfLeft: Int?
    public var unsent: LibraryUnsent?
    public var unsentKeptOut = 0
    public private(set) var keys: [LibraryKey]
    public private(set) var devices: [LibraryDevice]
    public private(set) var access: [LibraryAccess]
    public private(set) var home: LibraryHome? {
        didSet { if extraHomes.isEmpty, let home { mainHomeID = home.id.isEmpty ? "main" : home.id } }
    }
    /// Homes added in the preview, after `home`.
    private var extraHomes: [LibraryHome] = []
    private var mainHomeID = "main"
    public var homes: [LibraryHome] {
        guard let home else { return [] }
        let first = LibraryHome(id: home.id.isEmpty ? "main" : home.id, name: home.name, address: home.address,
                                isDefault: home.isDefault, isMain: false, unreachable: false)
        return ([first] + extraHomes)
            .map { var h = $0; h.isMain = h.id == mainHomeID; return h }
            .sorted { $0.isMain && !$1.isMain }
    }

    /// Whether a passkey for the library can be found on this device (for `signInWithPasskey()`).
    var passkeyHere: Bool
    /// The next passkey sheet is cancelled by the person.
    var cancelsNextPasskey = false
    private(set) var journey: Journey?
    /// What was called, in order, for tests.
    private(set) var calls: [String] = []
    /// Asked to be let in, and how many times it checked.
    private(set) var checks = 0
    private var approved = false
    private var allowed: String?
    private var setAside = 0

    static let device = "iPhone"
    static let day: TimeInterval = 86_400

    public init(state: LibraryState = .open(.returning), protection: LibraryProtection = .passkey, passkeyHere: Bool = false) {
        self.state = state
        self.protection = protection
        self.passkeyHere = passkeyHere
        let now = Date()
        keys = [LibraryKey(id: "device", kind: .thisDevice, name: "This \(Self.device)", made: now.addingTimeInterval(-30 * Self.day),
                           lastUsed: now, changesKeys: protection == .thisDeviceOnly, isLastOwner: protection == .thisDeviceOnly)]
        devices = [LibraryDevice(id: "device", name: "Sam’s \(Self.device)", isThisDevice: true, added: now.addingTimeInterval(-30 * Self.day), lastSeen: now)]
        access = []
        if protection != .thisDeviceOnly {
            keys.append(LibraryKey(id: "passkey", kind: .passkey, name: "Passkey (iCloud Keychain)", made: now.addingTimeInterval(-24 * Self.day),
                                   lastUsed: now.addingTimeInterval(-Self.day), changesKeys: true, isLastOwner: false))
            devices.append(LibraryDevice(id: "mac", name: "Sam’s Mac", isThisDevice: false, added: now.addingTimeInterval(-20 * Self.day),
                                         lastSeen: now.addingTimeInterval(-2 * Self.day)))
            access = [LibraryAccess(id: "reader", name: "Reading assistant", reads: ["books", "notes"], changes: [], ends: now.addingTimeInterval(30 * Self.day)),
                      LibraryAccess(id: "sepia", name: "Sepia", reads: ["notes"], changes: ["notes"], ends: nil)]
            home = LibraryHome(name: "LUFF", address: URL(string: "https://home.example")!, isDefault: true)
        }
    }

    /// A flow that walks `journey` from `start()`.
    convenience init(journey: Journey) {
        let passkey: Bool = if case .newDeviceWithPasskey = journey { true } else { false }
        self.init(state: .starting, protection: .thisDeviceOnly, passkeyHere: passkey)
        self.journey = journey
    }

    /// A launch that couldn't read the library with the person's decision, for a preview of that screen:
    /// `PreviewLibraryFlow(state: .cannotOpen(.choiceUnread(PreviewLibraryFlow.unreadChoice)))`.
    public nonisolated static let unreadChoice = UnreadChoice(pair: LibraryPair(source: "earlier", kept: "kept"), unread: .earlier,
        unreadName: "Reader’s library", otherName: "your library", needsUpdate: false, choiceKnown: false)

    func put(_ state: LibraryState) { self.state = state }
    public func show(_ kind: LibraryNotice.Kind) { notice = LibraryNotice(kind: kind) }

    // MARK: LibraryFlow

    public func start() async {
        calls.append("start")
        // Without a journey the flow stays in the state it was put in.
        guard let journey else { return }
        switch journey {
        case .newPerson, .newDeviceWaiting: state = .open(.created)
        case .secondApp(let apps): state = .open(.sharedWithOtherApps(otherApps: apps, protection: protection))
        case .newDeviceWithPasskey(let count):
            state = .signingIn
            await Task.yield()
            letIn(count)
        case .foundRecords(let unsent): state = .foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: unsent))
        }
    }

    public func acknowledgeArrival() {
        calls.append("acknowledgeArrival")
        if case .open = state { state = .open(.returning) }
    }
    public func dismissNotice() { notice = nil }
    public func passkeyNudgeShown() async { calls.append("passkeyNudgeShown"); passkeyNudgeDue = false }

    public func addPasskey() async {
        calls.append("addPasskey")
        await work {
            if cancelsNextPasskey { cancelsNextPasskey = false; notice = LibraryNotice(kind: .passkeyCancelled); return }
            let now = Date()
            keys.append(LibraryKey(id: "passkey-\(keys.count)", kind: .passkey, name: "Passkey (iCloud Keychain)", made: now, lastUsed: now,
                                   changesKeys: true, isLastOwner: false))
            keys = keys.map { key in var key = key; key.isLastOwner = false; return key }
            protection = .passkey
            home = LibraryHome(name: "LUFF", address: URL(string: "https://home.example")!, isDefault: true)
        }
    }

    public func signInWithPasskey(home: String) async {
        calls.append("signInWithPasskey(home:)")
        await signInWithPasskey()
    }

    public func signInWithPasskey() async {
        calls.append("signInWithPasskey")
        let before = state
        state = .signingIn
        await Task.yield()
        if cancelsNextPasskey { cancelsNextPasskey = false; state = before; notice = LibraryNotice(kind: .passkeyCancelled); return }
        guard passkeyHere else { state = before; notice = LibraryNotice(kind: .passkeyNotHere); return }
        letIn(743)
    }

    public func addSecurityKey(named name: String) async {
        calls.append("addSecurityKey")
        await work {
            keys.append(LibraryKey(id: "security-\(keys.count)", kind: .securityKey, name: name, made: Date(), lastUsed: Date(),
                                   changesKeys: true, isLastOwner: false))
        }
    }

    public func replaceKey(_ id: String) async {
        calls.append("replaceKey")
        await work {
            guard let index = keys.firstIndex(where: { $0.id == id }),
                  keys[index].kind == .passkey || keys[index].kind == .securityKey else {
                show(.notAvailableYet)
                return
            }
            if cancelsNextPasskey { cancelsNextPasskey = false; show(.passkeyCancelled); return }
            keys[index].id = UUID().uuidString
            keys[index].made = Date()
            keys[index].lastUsed = Date()
        }
    }

    /// The library's keys for a preview of "Keys for <library>" ("a computer holds the only key", say).
    public func showKeys(_ keys: [LibraryKey]) { self.keys = keys }
    public var keySetup: LibraryKeySetup? {
        LibraryKeySetup.from(keys, slotted: Set(keys.map(\.id)), deviceName: "This \(Self.device)", computer: { $0.name })
    }
    public private(set) var keyApproval: LibraryKeyApproval?
    public func makeThisDeviceAKey() async {
        calls.append("makeThisDeviceAKey")
        let computer = keys.first { $0.kind == .computer }?.name ?? "the computer that made your library"
        keyApproval = LibraryKeyApproval(computer: computer, command: "colophon keys add eyJrZXlSZXF1ZXN0IjoxfQ")
    }
    public func checkKeys() async {
        calls.append("checkKeys")
        guard keyApproval != nil else { return }
        keyApproval = nil
        keys.removeAll { $0.kind == .thisDevice }
        keys.insert(LibraryKey(id: "device", kind: .thisDevice, name: "This \(Self.device)", made: Date(), lastUsed: Date(),
                               changesKeys: true, isLastOwner: false), at: 0)
    }
    public func nameLibrary(_ id: String, _ name: String) async {
        calls.append("nameLibrary")
    }

    public func retireComputerKeys() async {
        calls.append("retireComputerKeys")
        guard let setup = keySetup else { return }
        keys.removeAll { key in setup.retirable.contains { $0.id == key.id } }
    }

    public func removeKey(_ id: String) async {
        calls.append("removeKey")
        await work {
            guard let key = keys.first(where: { $0.id == id }), !key.isLastOwner else { notice = LibraryNotice(kind: .couldNotFinish); return }
            keys.removeAll { $0.id == id }
        }
    }

    public func finishChange(_ shown: LibraryWaitingChange) async {
        calls.append("finishChange")
        await work {
            guard let change = waitingChanges.first(where: { $0.id == shown.id }) else { show(.changeNoLongerWaits); return }
            guard change.does == shown.does else { show(.changeReadsDifferently); return }
            switch change.finish {
            case .now: waitingChanges.removeAll { $0.id == shown.id }
            case .later: show(.changeWaiting(until: change.isRecorded ? change.due : nil))
            case .elsewhere: show(.changeNotFinishedHere)
            }
        }
    }
    public func stopChanges(_ shown: [LibraryWaitingChange]) async {
        calls.append("stopChanges")
        await work {
            guard !waitingChanges.isEmpty else { show(.changeNoLongerWaits); return }
            guard LibraryWaitingChange.same(shown, waitingChanges) else { show(.waitingChanged); return }
            let gone = shown.map(\.id).filter { read in !waitingChanges.contains { $0.id == read } }
            if !gone.isEmpty { show(.changesStopped(StoppedChanges(gone: gone))) }
            waitingChanges = []
        }
    }
    public func stopAllChanges() async {
        calls.append("stopAllChanges")
        await work { waitingChanges = [] }
    }
    /// A sample of a change whose wait is over: it removes one key and lets a tablet in.
    public static func sampleWaitingChange(now: Date = Date()) -> LibraryWaitingChange {
        var does = LibraryWaitingChange.Effects()
        does.removesKeys = [.init(name: "Sam’s Mac")]
        does.letsIn = [.init(name: "Sam’s iPad")]
        return LibraryWaitingChange(id: "change", madeBy: .init(name: "Sam’s iPhone"), does: does, isRecorded: true,
                                    due: now.addingTimeInterval(-3600), finish: .now)
    }

    public func askAnotherDevice() async {
        calls.append("askAnotherDevice")
        let approvers: [String] = if case .newDeviceWaiting(let names) = journey { names } else { ["Sam’s iPad"] }
        var waiting = WaitingForDevice(code: "https://id.example/join#preview-request-0123456789abcdef", link: URL(string: "https://id.example/join#preview"),
                                       approvers: approvers, canUsePasskey: passkeyHere)
        waiting.check = Self.sampleCheck
        waiting.comparesCheck = true
        state = .waiting(waiting)
    }

    /// The other device scanned the code and allowed this one.
    func approveFromOtherDevice() { approved = true }

    public func checkAgain() async {
        calls.append("checkAgain")
        checks += 1
        guard approved, case .waiting(var waiting) = state else { return }
        guard waiting.comparesCheck else { return letIn(743) }
        waiting.wasLetIn = true
        state = .waiting(waiting)
    }

    public func joiningCheckMatches(_ shown: WaitingForDevice) async {
        calls.append("joiningCheckMatches")
        guard case .waiting(var waiting) = state, waiting.comparesCheck, waiting.code == shown.code else { return }
        waiting.comparesCheck = false
        state = .waiting(waiting)
        if approved { letIn(743) }
    }
    public func joiningCheckDiffers(_ shown: WaitingForDevice) async {
        calls.append("joiningCheckDiffers")
        guard case .waiting(let waiting) = state, waiting.comparesCheck, waiting.code == shown.code else { return }
        state = .open(.created)
        notice = LibraryNotice(kind: .joiningCheckDiffered(restored: false))
    }

    public func stopWaiting() async {
        calls.append("stopWaiting")
        if case .waiting = state { state = .open(.created) }
    }

    public func read(code: String, from source: CodeSource) async -> DeviceAsking? {
        calls.append("read")
        guard code.contains("preview-request") else { return nil }
        return asking(from: source)
    }
    private func asking(from source: CodeSource) -> DeviceAsking {
        var asking = DeviceAsking(id: Self.sampleRequestID, name: "Sam’s iPad", reads: ["books", "notes"], changes: ["books"])
        asking.appAge = appAge
        if source == .relayed { asking.check = Self.sampleCheck }
        asking.comparesCheck = source == .relayed
        reviewed = asking.reviewID
        unconfirmed = asking.comparesCheck
        return asking
    }
    /// A sample of the check both devices show.
    public static let sampleCheck = "K7QF 9M2T XC4D"
    /// The request under review, the last one read; nil once its check differed. An older copy counts for nothing.
    private var reviewed: UUID?
    private var unconfirmed = false

    public func confirmCheck(of asking: DeviceAsking) async -> DeviceAsking? {
        calls.append("confirmCheckOf")
        guard reviewed == asking.reviewID else { return nil }
        unconfirmed = false
        var asking = asking
        asking.comparesCheck = false
        return asking
    }
    public func checkDoesNotMatch(of asking: DeviceAsking) async {
        calls.append("checkDoesNotMatchOf")
        guard reviewed == asking.reviewID else { return }
        reviewed = nil
        waitingRequests.removeAll { $0.id == asking.id }
        notice = LibraryNotice(kind: .checkDiffered(name: asking.name, kind: asking.kind))
    }
    @discardableResult public func allow(_ asking: DeviceAsking) async -> Bool {
        calls.append("allow")
        guard reviewed == asking.reviewID, !unconfirmed else {
            notice = LibraryNotice(kind: .checkNotCompared(name: asking.name))
            return false
        }
        allowed = asking.id
        await work {
            var device = LibraryDevice(id: asking.id, name: asking.name, isThisDevice: false, added: Date(), lastSeen: Date())
            device.services = asking.allowedServices
            devices.append(device)
        }
        return devices.contains { $0.id == asking.id }
    }
    public func wasAllowed(_ asking: DeviceAsking) -> Bool { allowed == asking.id }
    public func continueLeavingBehind() async { calls.append("continueLeavingBehind"); leavingBehind = nil }
    public func keepEveryone() { calls.append("keepEveryone"); leavingBehind = nil }
    public func refuse(_ asking: DeviceAsking) async { calls.append("refuse") }
    public func dontAllow(_ request: LibraryJoinRequest) async {
        calls.append("dontAllow")
        waitingRequests.removeAll { $0.id == request.id }
    }
    public func letIn(shortCode: String) async -> DeviceAsking? {
        calls.append("letInShortCode")
        guard HomeInbox.meetingID(code: shortCode) != nil else {
            letInProblem = .codeNotFound
            return nil
        }
        letInProblem = nil
        return asking(from: .relayed)
    }
    public func stopAskingAnotherDevice() async {
        calls.append("stopAskingAnotherDevice")
        anotherDevice = nil
    }
    private static let sampleRequestID = "0123456789abcdef0123456789abcdef"
    /// A sample of a device waiting at the home, asked an hour ago.
    public static func sampleJoinRequest(now: Date = Date()) -> LibraryJoinRequest {
        LibraryJoinRequest(id: sampleRequestID, name: "Sam’s iPad", reads: ["reading.books", "reading.notes"],
                           changes: ["reading.books"], asked: now.addingTimeInterval(-3600), ends: now.addingTimeInterval(7 * day - 3600),
                           code: "preview-request")
    }
    public func removeDevice(_ shown: LibraryDevice, alsoKey: Bool) async {
        calls.append("removeDevice")
        await work {
            devices.removeAll { $0.id == shown.id && !$0.isThisDevice }
            if alsoKey, let key = shown.offeredKey { keys.removeAll { $0.id == key.id } }
            else if shown.mayHoldKey { show(.deviceMayHoldKey(name: shown.name, key: shown.mayHoldKeyName)) }
        }
    }
    public func removeAccess(_ shown: LibraryAccess) async {
        calls.append("removeAccess")
        await work { access.removeAll { $0.id == shown.id } }
    }

    public func addHome(address: String, setupCode: String?) async {
        calls.append("addHome")
        guard keys.filter(\.changesKeys).count >= 2 else { notice = LibraryNotice(kind: .homeNeedsSecondKey); return }
        guard let address = DeviceLibraryFlow.typedHome(address, allowingLoopbackHTTP: false), let host = address.host() else { notice = LibraryNotice(kind: .homeAddressInvalid); return }
        await work { extraHomes.append(LibraryHome(id: host, name: host, address: address, isDefault: false, isMain: false, unreachable: false)) }
    }

    public func makeMainHome(_ id: String) async {
        calls.append("makeMainHome")
        await work { if homes.contains(where: { $0.id == id }) { mainHomeID = id } }
    }

    public func removeHome(_ id: String) async {
        calls.append("removeHome")
        guard homes.count > 1, id != mainHomeID else { notice = LibraryNotice(kind: .homeCannotRemove); return }
        await work {
            if extraHomes.contains(where: { $0.id == id }) { extraHomes.removeAll { $0.id == id } }
            else if let next = extraHomes.first {
                extraHomes.removeFirst()
                home = LibraryHome(id: next.id, name: next.name, address: next.address, isDefault: false, isMain: true, unreachable: false)
            }
        }
    }

    public func setAsideAndContinue() async {
        calls.append("setAsideAndContinue")
        guard case .foundRecords(let found) = state else { return }
        setAside += found.unsentItems
        state = .open(.created)
    }

    public func getFreshCopy() async {
        calls.append("getFreshCopy")
        guard case .cannotOpen(.copyDamaged(homeHasIt: true)) = state else { return }
        state = .open(.returning)
    }

    public func leave() async {
        calls.append("leave")
        state = .open(.created)
        protection = .thisDeviceOnly
    }

    public func askToBeLetInAgain(withPasskey: Bool) async {
        calls.append("askToBeLetInAgain")
        if withPasskey { return letIn(743) }
        var waiting = WaitingForDevice(code: "https://id.example/join#preview-request-0123456789abcdef", link: URL(string: "https://id.example/join#preview"),
                                       approvers: ["Sam’s iPad"], canUsePasskey: passkeyHere)
        waiting.check = Self.sampleCheck
        state = .waiting(waiting)
    }

    /// Items moved aside by `setAsideAndContinue()`, never deleted.
    var itemsSetAside: Int { setAside }

    // MARK: Helpers

    private func letIn(_ count: Int) {
        protection = passkeyHere ? .passkey : protection
        state = .open(.welcomedBack(itemsOnTheirWay: count))
    }

    private func work(_ body: () -> Void) async {
        isWorking = true
        await Task.yield()
        body()
        isWorking = false
    }
}

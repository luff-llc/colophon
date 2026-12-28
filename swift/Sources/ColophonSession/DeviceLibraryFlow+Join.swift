import ColophonKit
import ColophonKeys
import Foundation
import os

// Using another library on this device: by its address or a purchase, waiting to be let in, and putting back the
// library this device had when the join fails or stops.
extension DeviceLibraryFlow {
    /// After `useLibrary(address:)`: opens the library once the request was approved, or stays in `.waiting`. A check
    /// that can't reach the home keeps the code up and says so; a request past its end stops being checked.
    public func checkAgain() async {
        guard case .waiting(var waiting) = state else { return unavailableAction() }
        // A check already running answers this one too.
        guard !isWorking else { return }
        if waiting.hasEnded { return }
        if !waiting.wasLetIn, let ends = waiting.ends, ends <= settings.now() {
            // Past its end no device allows the request: the screen offers Ask Again and Stop Asking instead.
            waiting.hasEnded = true
            waiting.comparesCheck = false
            state = .waiting(waiting)
            return
        }
        await performLaunch(quietPasskey: false, checking: true)
    }

    /// Gives up on the library this device asked to join. The library it had before is put back when there was one;
    /// otherwise the app opens a new library of its own on this device.
    public func stopWaiting() async {
        guard case .waiting = state, !isWorking else { return unavailableAction() }
        guard let restored = await stopAsking(forgettingRequest: false) else { return }
        if case .open = state { notice = LibraryNotice(kind: .joinStopped(restored: restored)) }
    }

    /// They Match, for the joining device: the device that answered this one's code shows the same check as `shown`, the
    /// screen the person looked at. The library then opens as soon as this device is let in. It may be answered before that.
    public func joiningCheckMatches(_ shown: WaitingForDevice) async {
        // Not in the screen's task: an answer isn't dropped because the screen goes away.
        await Task { await untilIdle() }.value
        guard !isWorking, let library = Self.requestedLibrary(shown), comparing(shown) else { return }
        do {
            guard let request = Self.requestEnvelope(shown.code) else { throw SessionError.destinationChanged }
            try app.keychain.confirmAsked(library, request: request)
        } catch SessionError.destinationChanged {
            // Another app here went on without this one: the launch below shows what it left.
        } catch {
            notice = failed(error)
            return
        }
        await performLaunch(quietPasskey: false, checking: true)
    }

    /// They Don't Match, for the joining device: nothing of that library opens here. This device stops asking, forgets the
    /// request, and has the library it had before again (or a new one).
    public func joiningCheckDiffers(_ shown: WaitingForDevice) async {
        // Not in the screen's task: an answer isn't dropped because the screen goes away.
        await Task { await untilIdle() }.value
        guard !isWorking, comparing(shown), let restored = await stopAsking(forgettingRequest: true) else { return }
        if case .open = state { notice = LibraryNotice(kind: .joiningCheckDiffered(restored: restored)) }
    }

    /// `shown` is still what this device asks the person about.
    private func comparing(_ shown: WaitingForDevice) -> Bool {
        guard case .waiting(let waiting) = state else { return false }
        return waiting.comparesCheck && waiting.code == shown.code
    }

    /// The library a waiting screen's request asks to join.
    private static func requestedLibrary(_ waiting: WaitingForDevice) -> String? {
        requestEnvelope(waiting.code).flatMap(OwnRequest.account)
    }

    /// While this app waited, another app on this device stopped asking or opened another library: this app stops waiting
    /// too, and its next launch opens what the device now has. False while the device still asks for the library shown.
    func leftWaiting() throws -> Bool {
        guard case .waiting(let waiting) = state, let library = Self.requestedLibrary(waiting),
              try app.keychain.selected()?.account != library else { return false }
        app = ownApp
        asideLibraries = nil
        atHome = nil
        answeredMeeting = nil
        state = .starting
        return true
    }

    /// The request to show when that library's home gives no usable answer and its check isn't compared yet.
    static func uncomparedRequest(_ note: DeviceAccount?, member: String, library: String) -> DeviceRequest? {
        guard let note, note.account == library, note.comparesCheck == true, let home = note.home, let raw = note.joiningRequest,
              OwnRequest.account(raw) == library, (try? accountRequestInfo(raw: raw))?.member == member else { return nil }
        var request = DeviceRequest(account: library, home: home.absoluteString, memberID: member, request: raw)
        request.cannotReachHome = true
        return request
    }

    /// Gives up the join on the screen and opens what this device had before it. Whether that library is back; nil when
    /// nothing was given up: another app here opened the library, stopped asking or asked again, and that is shown instead.
    private func stopAsking(forgettingRequest: Bool) async -> Bool? {
        guard case .waiting(let shown) = state, let library = Self.requestedLibrary(shown),
              let request = Self.requestEnvelope(shown.code) else { return nil }
        let member = try? accountRequestInfo(raw: request).member
        let restored: Bool
        do {
            restored = try app.keychain.stopAsking(for: library, request: request)
        } catch SessionError.destinationChanged {
            do { _ = try leftWaiting() } catch { notice = failed(error); return nil }
            await performLaunch(quietPasskey: false, checking: true)
            return nil
        } catch {
            notice = failed(error)
            return nil
        }
        isWorking = true
        atHome = nil
        if forgettingRequest, let member { try? OwnRequest.remove(medium: app.records.resolve(), memberID: member) }
        if let meeting = answeredMeeting {
            answeredMeeting = nil
            await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
        }
        if restored {
            // Asked by address: nothing was moved, so the earlier library is only selected again.
            app = ownApp
            asideLibraries = nil
        }
        state = .starting
        isWorking = false
        await performLaunch(quietPasskey: false)
        return restored
    }

    /// Makes a new request after the last one ended unanswered, and waits again.
    public func askAgain() async {
        guard case .waiting(let waiting) = state, waiting.hasEnded || waiting.declined != nil, !isWorking else {
            return unavailableAction()
        }
        isWorking = true
        defer { isWorking = false }
        // The new request takes the declined or ended one's place at the home, with no answer yet.
        atHome = nil
        do {
            guard try !leftWaiting() else { return try await launch(tryQuietPasskey: false, expires: nil) }
            guard let note = try app.keychain.selected() else { throw SessionError.destinationChanged }
            // The ended request is this device's own, unanswered: a new one (a new `created`) takes its place, for every
            // app here. Another app may have asked again already: that request is the one to show.
            let ended = Self.requestEnvelope(waiting.code)
            let new = try await OwnRequest.make(app.configuration(home: nil), keys: app.keychain.keys(for: note), account: note.account,
                                                nowMs: Int64((settings.now().timeIntervalSince1970 * 1000).rounded()))
            try app.keychain.askAgain(for: note.account, ended: ended, new: new)
            try await launch(tryQuietPasskey: false, expires: nil)
        } catch {
            notice = failed(error)
        }
    }

    public var canUseAnotherLibrary: Bool {
        guard allowsDeviceLibraryActions, case .open = state, let session, !isWorking else { return false }
        // Another device or app still using this library holds it here. The library's home is a
        // member too, and so are requests that were never approved and grants that ended: none of
        // them is someone using it (Sepia's gate 9: a new library with a home hid this choice).
        let nowMs = Int64(settings.now().timeIntervalSince1970 * 1000)
        let others = session.members.filter {
            $0.id != session.memberID && $0.revokedAt == nil && !$0.home && !$0.provisional
                && ($0.expiresMs.map { $0 > nowMs } ?? true)
        }
        // What is in the library does not hide this choice: every way to another library confirms first, naming what
        // the library on this device holds in every app (`contentsIfSetAside()`), and puts it back if the join fails.
        return others.isEmpty
    }

    public func contentsIfSetAside() async -> LibraryContents? {
        guard canUseAnotherLibrary || canSignInWithPasskey, let account = session?.libraryID,
              let parts = try? await LibraryRecords.contents(app.records), !parts.isEmpty else { return nil }
        let note = try? app.keychain.selected()
        let apps = note?.account == account ? note?.apps ?? [] : []
        return LibraryContents(parts: parts, otherApps: apps.filter { $0 != settings.appName })
    }

    public var signInNeedsLeaveFirst: Bool {
        guard allowsDeviceLibraryActions, let session, case .open = state else { return false }
        return !canSignInWithPasskey && session.hasUsableContent && (home != nil || !session.homes.isEmpty)
    }

    /// Puts back the library a join set aside, and selects it again. False when it could not be put back: its records
    /// stay in the set-aside folder, untouched.
    func putBack(_ aside: SetAsideRecords, library: String, abandoning target: String?,
                 discarding: [String] = []) async -> Bool {
        do {
            try await LibraryRecords.putBack(aside, to: app.records, privateContainer: app.privateContainer, discarding: discarding)
            try app.keychain.reselect(library, abandoning: target)
            return true
        } catch {
            Self.log.error("put back failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            return false
        }
    }

    /// Why a join failed, in the words a person reads.
    static func joinProblem(for error: any Error) -> JoinProblem {
        switch error {
        case HomeTransportError.offline: .offline
        case JoinError.refused(status: 429, code: _), JoinError.refused(status: 503, code: _): .homeBusy
        case JoinError.refused, HomeTransportError.invalidRequest, HomeTransportError.insecureEndpoint, SessionError.insecureHome,
             JoinError.rejected(code: "unavailable", detail: _): .homeUnreachable
        default: .other
        }
    }

    /// The verified history names this device as removed, or its access as ended (not "not yet let in").
    static func isRemoval(_ error: any Error) -> Bool {
        if case JoinError.rejected(let code, _) = error { return code == "refused:revoked" || code == "refused:expired" }
        return false
    }

    public var canFindHostedLibrary: Bool { settings.findHosted != nil && canUseAnotherLibrary }

    /// Finds the library the person's purchase pays for, or that a rented home's setup code sets up, and asks to join
    /// it, as `useLibrary(address:)` does. Nothing is set aside when nothing is found, and the notice says why. Cancelling
    /// the calling task stops the lookup.
    public func findHostedLibrary(setupCode: String?) async {
        guard let find = settings.findHosted, canUseAnotherLibrary, !isWorking else { return }
        let code = setupCode.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.flatMap { $0.isEmpty ? nil : $0 }
        isWorking = true
        notice = nil
        let lookup = await find(code)
        isWorking = false
        guard !Task.isCancelled else { return }
        switch lookup {
        case .failed(let failure): notice = LibraryNotice(kind: .hostedLookup(failure))
        case .found(let account, let home): await useLibrary(address: Self.address(account: account, home: home))
        }
    }

    /// The note left behind once a join is given up must not promise a put-back the next time it is used.
    private static func forgetPutBack(_ keychain: DeviceKeychain, _ account: String) {
        try? keychain.updateAccount(account) { note in
            note.joiningInsteadOf = nil
            note.joiningRequest = nil
        }
    }

    public func useLibrary(address: String) async {
        guard !isWorking else { return }
        guard let target = Self.parseAddress(address, allowingLoopbackHTTP: allowsLoopbackHome) else {
            notice = LibraryNotice(kind: .notALibraryAddress)
            return
        }
        guard canUseAnotherLibrary else { return unavailableAction() }
        await switchLibrary(to: target, comparesCheck: false) // the person gave the address
    }

    /// Whether `text` has the shape of a library address (`<library ID> <https home>`), for a screen to check as it is typed.
    public nonisolated static func isLibraryAddress(_ text: String) -> Bool { parseAddress(text) != nil }

    /// Asks to join `target`, keeping this app's records where they are: the joined library opens beside them (as the
    /// kept library of a bring-in does), so once this device is let in the journey offers to bring them in, and a
    /// join that fails or is given up only selects the earlier library again. Nothing is moved or set aside.
    /// `comparesCheck`: the address came from a home's meeting place, so nothing opens before `joiningCheckMatches`.
    func switchLibrary(to target: (account: String, home: URL), comparesCheck: Bool) async {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return }
        isWorking = true
        notice = nil
        dropQuestion()
        let previous: (library: String, records: String)
        do {
            // The selected library is the open one, or, while a journey works on the earlier library, the kept one: a
            // failed join selects it again.
            guard target.account != session.libraryID, let account = session.libraryID,
                  let selected = try app.keychain.selected()?.account, target.account != selected,
                  selected == account || asideLibraries == LibraryPair(source: account, kept: selected)
            else { throw SessionError.destinationChanged }
            guard let records = try await LibraryRecords.inspect(ownApp.records, now: settings.now()).account
            else { throw SessionError.destinationChanged }
            await dropApproval(in: session)
            await session.lock()
            await addingSession?.lock()
            do { try app.keychain.deselect(selected) } catch { await session.unlock(); throw error }
            self.session = nil
            pendingApproval = nil
            waitingRequests = []
            home = nil
            state = .starting
            previous = (selected, records)
        } catch {
            notice = failed(error)
            isWorking = false
            return
        }
        defer { isWorking = false }
        do {
            let kept = try keptApp(target.account)
            let opening = try await ColophonDevice.join(kept, account: target.account, home: target.home,
                                                        homeLabel: target.home.host() ?? "") { note in
                // Remember the library to go back to, so Stop Asking can after a relaunch too, and that this app's own
                // records stay beside the joined library while it waits.
                note.joiningInsteadOf = previous.library
                note.joiningKeptFrom = previous.records
                note.comparesCheck = comparesCheck ? true : nil
            }
            app = kept
            asideLibraries = LibraryPair(source: previous.records, kept: target.account)
            switch opening {
            case .waiting(let request):
                state = .waiting(waitingScreen(for: request, note: try? app.keychain.selected()))
                await askAtHome(request)
            case .noAccount: throw SessionError.destinationChanged
            case .opened(let candidate):
                candidate.stopSync()
                await performLaunch(quietPasskey: false)
            }
        } catch {
            Self.log.error("join failed: \(Self.kind(of: error), privacy: .public)")
            Self.trace(error)
            let problem = Self.joinProblem(for: error)
            app = ownApp
            asideLibraries = nil
            // Nothing was joined: the library this device had is selected again, as it was.
            let restored = (try? app.keychain.reselect(previous.library, abandoning: target.account)) != nil
            if !restored, let note = try? app.keychain.selected(), note.account == target.account {
                Self.forgetPutBack(app.keychain, note.account)
                try? app.keychain.deselect(note.account)
            }
            await performLaunch(quietPasskey: false)
            notice = LibraryNotice(kind: .joinFailed(problem, restored: restored))
        }
    }

    /// A home the person typed for passkey sign-in: a home's address (`https://host`, the library's place there named by
    /// `account`) or a whole library address (`<library ID> <home address>`), which then names its own library.
    nonisolated static func parseHome(_ text: String, account: String, allowingLoopbackHTTP: Bool = false) -> (account: String, home: URL)? {
        if let whole = parseAddress(text, allowingLoopbackHTTP: allowingLoopbackHTTP) { return whole }
        return parseAddress("\(account) \(text)", allowingLoopbackHTTP: allowingLoopbackHTTP)
    }

    /// `<library ID> <https home>`: a 64-hex library ID and its home. The home is usually its origin
    /// (`https://host`), and the library's place there is named by its ID, so an address carries no name; a full URL of
    /// a place someone named is taken as given.
    /// `allowingLoopbackHTTP` also takes a plain `http` home on this machine, for a test home (`allowsLoopbackHome`).
    nonisolated static func parseAddress(_ text: String, allowingLoopbackHTTP: Bool = false) -> (account: String, home: URL)? {
        guard let library = accountTypedLibrary(typed: text, loopbackHttp: allowingLoopbackHTTP), let space = library.firstIndex(of: " "),
              let home = URL(string: String(library[library.index(after: space)...])) else { return nil }
        return (String(library[..<space]), home)
    }

    /// A library and its place as another library's history names them. The place is used as it is recorded; only
    /// a home's origin is given the library's place there.
    nonisolated static func recordedPlace(of account: String, at address: String, allowingLoopbackHTTP: Bool = false) -> (account: String, home: URL)? {
        guard let library = parseAddress("\(account) \(address)", allowingLoopbackHTTP: allowingLoopbackHTTP), let recorded = URL(string: address) else { return nil }
        // A record from before 1.0 may spell the home's origin in a way no call can: then the one that calls use.
        let spelled = library.home.absoluteString
        let end = spelled.dropFirst("https://".count).firstIndex(of: "/") ?? spelled.endIndex
        let named = address.hasPrefix(spelled[..<end] + "/")
        return named && recorded.path(percentEncoded: true) != "/" ? (library.account, recorded) : library
    }

    /// The address of a home as signed calls spell it; nil where no home can have the one typed. The core reads the
    /// text before `URL` does, because `URL` turns letters from other alphabets into ones that pass.
    /// `allowingLoopbackHTTP` also takes a plain `http` home on this machine.
    nonisolated static func typedHome(_ typed: String, allowingLoopbackHTTP: Bool) -> URL? {
        accountTypedAddress(typed: typed, loopbackHttp: allowingLoopbackHTTP).flatMap { URL(string: $0) }
    }

    /// One spelling for an address as a history holds it, to compare it with a typed one.
    nonisolated static func place(_ address: String) -> String {
        accountTypedAddress(typed: address, loopbackHttp: true) ?? SessionWorker.base(address)
    }

    /// The address another device or app takes: `<library ID> <home>`, with the home's origin when the library's place
    /// there is named by its ID.
    nonisolated static func address(account: String, home: URL) -> String {
        var place = home.absoluteString
        while place.hasSuffix("/") { place.removeLast() }
        let suffix = "/v1/libraries/" + account
        if place.hasSuffix(suffix), home.path(percentEncoded: false).trimmingCharacters(in: ["/"]) == "v1/libraries/" + account {
            return "\(account) \(place.dropLast(suffix.count))"
        }
        // Any other place is given exactly as the home names it, so the joining device asks the same place.
        return "\(account) \(home.absoluteString)"
    }

    /// How long a device's request to join can be allowed after it was made. The `colophon` CLI keeps the same rule
    /// (`colophon_core::v05::members::JOIN_REQUEST_LIFETIME_MS`): a device allows no request older than this, and the
    /// waiting device shows when its request ends and offers to ask again.
    public nonisolated static let requestLifetime: TimeInterval = 7 * 86_400

    /// When a device's request to join (an envelope) stops being one a device allows: its `created` plus
    /// `requestLifetime`. Nil for an app's or agent's request, which keeps no such end.
    nonisolated static func requestEnd(_ raw: Data) -> Date? {
        guard let envelope = try? JSONSerialization.jsonObject(with: raw) as? [String: Any], let text = envelope["body"] as? String,
              let body = Data(base64Encoded: text), let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              value["kind"] as? String == "device",
              let created = value["created"] as? String, let made = try? Date(created, strategy: .iso8601) else { return nil }
        return made.addingTimeInterval(requestLifetime)
    }

    /// The waiting screen for a request: its envelope as one base64url line, which `colophon approve` and another
    /// device's Let a Device In read.
    static func waiting(for request: DeviceRequest, keptLabel: String? = nil) -> WaitingForDevice {
        var waiting = WaitingForDevice(code: SessionWorker.base64url(request.request), link: nil, approvers: [], canUsePasskey: false)
        waiting.keptLibraryLabel = keptLabel
        waiting.ends = requestEnd(request.request)
        waiting.check = try? accountRequestCheck(request: request.request)
        return waiting
    }

    /// The waiting screen with what this device knows: whether a passkey can be asked for here, whether stopping puts a
    /// library back, and whether the request has ended.
    func waitingScreen(for request: DeviceRequest, note: DeviceAccount?) -> WaitingForDevice {
        var waiting = Self.waiting(for: request, keptLabel: note?.joiningKeptLabel)
        waiting.canUsePasskey = ceremonies.supportsPRF(kind: .passkey)
        waiting.putsBackLibrary = note?.joiningInsteadOf != nil
        waiting.hasEnded = waiting.ends.map { $0 <= settings.now() } ?? false
        if let atHome, atHome.member == request.memberID {
            waiting.atHome = atHome.kept
            waiting.declined = atHome.declined
        }
        waiting.answeredBy = answeredMeeting?.from
        if request.wasLetIn {
            waiting.wasLetIn = true
            waiting.hasEnded = false
            waiting.declined = nil
        }
        waiting.comparesCheck = note?.comparesCheck == true && !waiting.hasEnded && waiting.declined == nil
        return waiting
    }

    /// Puts this device's request in its library's home's inbox, so the library's devices see it without scanning, and
    /// reads the answer there on each check: a Don't Allow shows on the waiting screen. A home that keeps no inbox, or
    /// can't be reached, leaves the code as the way in. A meeting a device of the library answered gets the request too.
    func askAtHome(_ request: DeviceRequest) async {
        guard let base = URL(string: request.home) else { return }
        let transport = inboxTransport
        let reads = accountReadsHeader(app: settings.appName, version: SessionConfiguration.bundleAppVersion)
        var answer: HomeInbox.Status?
        // Let in already: the home lists it no more, and asking again would only list it once more.
        if request.wasLetIn {
            atHome = nil
        } else if atHome?.member == request.memberID, atHome?.kept == true {
            answer = try? await HomeInbox.status(memberID: request.memberID, base: base, transport: transport)
        }
        if !request.wasLetIn {
            if answer == nil { answer = try? await HomeInbox.post(request: request.request, base: base, transport: transport, reads: reads) }
            atHome = (request.memberID, answer != nil, answer?.declined)
        }
        if let meeting = answeredMeeting, !meeting.delivered, OwnRequest.account(request.request) == request.account {
            if (try? await HomeInbox.deliverMeeting(id: meeting.id, request: request.request, place: meeting.place,
                                                     transport: transport, reads: reads)) != nil {
                answeredMeeting?.delivered = true
            }
        }
        guard case .waiting(var waiting) = state, waiting.code == SessionWorker.base64url(request.request) else { return }
        waiting.atHome = answer != nil
        waiting.declined = answer?.declined
        if waiting.declined != nil { waiting.comparesCheck = false }
        waiting.answeredBy = answeredMeeting?.from
        state = .waiting(waiting)
    }
}

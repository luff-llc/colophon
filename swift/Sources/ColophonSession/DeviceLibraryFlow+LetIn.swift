import ColophonKit
import ColophonKeys
import Foundation
import os

// Letting a device in: devices waiting at the home, a short code from another device, and a code or link read here.
extension DeviceLibraryFlow {
    // MARK: Devices waiting at the home

    public func refreshRequests() async {
        guard allowsDeviceLibraryActions, let session, case .open = state, session.hasConfiguredHomes else {
            waitingRequests = []
            return
        }
        let context = session.context
        do {
            let call = try await session.inboxCall(method: "GET", path: "/requests")
            let entries = try await HomeInbox.list(base: call.home, authorization: call.authorization, transport: inboxTransport)
            let needs = await libraryNeeds(in: session)
            guard session.context == context, self.session === session else { return }
            let now = settings.now()
            waitingRequests = entries.compactMap { Self.joinRequest($0, library: session.libraryID, needs: needs, now: now) }
                .filter { $0.id != session.memberID }
                .sorted { $0.asked < $1.asked }
        } catch HomeInbox.Failure.notFound {
            // The home keeps no inbox: requests come by code only.
            waitingRequests = []
        } catch {
            // Offline or refused: the last list stays until a read succeeds.
            Self.trace(error)
        }
    }

    public func watchRequests(every interval: Duration) async {
        while !Task.isCancelled {
            await refreshRequests()
            do { try await Task.sleep(for: interval) } catch { return }
        }
    }

    /// A request as the inbox keeps it, checked again here: signed by the key it names, a device's, for this library, and
    /// not ended, and one whose words can be shown as they are. Anything else is left out, whatever the home says.
    nonisolated static func joinRequest(_ entry: HomeInbox.Entry, library: String?, needs: UInt32 = 0, now: Date) -> LibraryJoinRequest? {
        guard let library, let info = try? accountRequestInfo(raw: entry.request), info.member == entry.id, info.kind == .device,
              OwnRequest.account(entry.request) == library, let ends = requestEnd(entry.request), ends > now,
              accountRequestIsPlain(request: entry.request) else { return nil }
        let asked = AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: entry.request)
        var request = LibraryJoinRequest(id: info.member, name: accountShownName(name: info.label), reads: asked.namespaces, changes: asked.writeNamespaces,
                                         suggests: asked.proposeNamespaces, services: asked.services, asksForMore: asked.asksForMore,
                                         asked: entry.asked, ends: ends, code: SessionWorker.base64url(entry.request))
        request.appReads = entry.reads
        request.appAge = LibraryAppAge(reads: entry.reads, needs: needs)
        return request
    }

    /// What an app has to read to open this library; 0 when any version will do, or when that can't be told now.
    private func libraryNeeds(in session: ColophonSession) async -> UInt32 { (try? await session.worker.libraryNeeds()) ?? 0 }

    public func dontAllow(_ request: LibraryJoinRequest) async {
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return
        }
        // Counts from now on, also while its check is being confirmed.
        if let approval = pendingApproval, approval.asking.id == request.id { turnAway(approval.asking) }
        let listed = waitingRequests.contains { $0.id == request.id }
        await untilIdle()
        // Allowed or turned away while this waited: that answer stands.
        if listed, !waitingRequests.contains(where: { $0.id == request.id }) {
            // The row can also have gone because the request ended or was answered elsewhere: its review ends too.
            if let session, let approval = pendingApproval, approval.asking.id == request.id { await dropApproval(in: session) }
            return
        }
        await manage { [self] session in
            if let approval = pendingApproval, approval.asking.id == request.id {
                pendingApproval = nil
                try? await session.abandonApproval(approval.pairing)
            }
            try await declineAtHome(request.id, in: session)
        }
    }

    private func declineAtHome(_ id: String, in session: ColophonSession) async throws {
        let call = try await session.inboxCall(method: "POST", path: "/requests/\(id)/decline")
        _ = try await HomeInbox.decline(id: id, base: call.home, authorization: call.authorization, transport: inboxTransport)
        waitingRequests.removeAll { $0.id == id }
    }

    // MARK: From Another Device, by a short code

    public func askAnotherDevice() async {
        guard canAskAnotherDevice, !isWorking, let place = HomeInbox.meetingPlace(settings.defaultHomeBase) else {
            return unavailableAction()
        }
        isWorking = true
        defer { isWorking = false }
        let transport = inboxTransport
        if let meeting { await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: transport) }
        meeting = nil
        anotherDevice = nil
        // A code already showing elsewhere is taken (409): another one is drawn.
        for _ in 0..<3 {
            let code = HomeInbox.newCode()
            guard let id = HomeInbox.meetingID(code: code) else { continue }
            do {
                let opened = try await HomeInbox.openMeeting(id: id, label: app.deviceLabel, place: place, transport: transport)
                meeting = (id, place)
                anotherDevice = AnotherDeviceCode(code: code, ends: opened.ends)
                return
            } catch HomeInbox.Failure.refused(status: 409, code: _) {
                continue
            } catch {
                notice = failed(error)
                return
            }
        }
        notice = LibraryNotice(kind: .couldNotFinish)
    }

    public func watchAnotherDevice(every interval: Duration) async {
        while !Task.isCancelled, let meeting, var code = anotherDevice {
            if code.ends <= settings.now() { return endAnotherDevice() }
            do {
                let read = try await HomeInbox.readMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
                guard self.meeting?.id == meeting.id else { return }
                if read.answerNamesNoHome { return endAnotherDevice() }
                if let answer = read.answer {
                    guard let target = Self.parseAddress("\(answer.account) \(answer.home.absoluteString)", allowingLoopbackHTTP: allowsLoopbackHome) else {
                        return endAnotherDevice()
                    }
                    self.meeting = nil
                    anotherDevice = nil
                    answeredMeeting = (meeting.id, meeting.place, accountShownName(name: answer.from), false)
                    // The same join as a typed address: what this device holds is set aside, and put back if it fails.
                    // It runs outside this watch: the screen that watches goes away as the join starts, and its task's
                    // cancellation would cancel the join's requests, which then read as "not online".
                    // The home's meeting place named the library, so the person compares the check before it opens.
                    await Task { await self.switchLibrary(to: target, comparesCheck: true) }.value
                    if case .waiting = state { return }
                    answeredMeeting = nil
                    await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport)
                    return
                }
                code.cannotReachHome = false
            } catch HomeInbox.Failure.notFound {
                return endAnotherDevice()
            } catch {
                code.cannotReachHome = true
            }
            if self.meeting?.id == meeting.id { anotherDevice = code }
            do { try await Task.sleep(for: interval) } catch { return }
        }
    }

    private func endAnotherDevice() {
        meeting = nil
        anotherDevice?.hasEnded = true
    }

    /// When this device's own key, still being added after the library's wait (Make This iPhone a Key), takes effect.
    /// Until then the device signs as a key it isn't yet, so it can't let a device in (Wave 4d: Sepia stopped here,
    /// before anything reached the home, with "That didn't finish"). Nil when no such change waits.
    func ownKeyWaits(in session: ColophonSession) async -> Date? {
        let mine = Set([deviceOwnerID, deviceKeyID].compactMap { $0 })
        guard !mine.isEmpty, !session.libraryKeys.contains(where: { mine.contains($0.id) && !$0.provisional }) else { return nil }
        return session.notices.addsKeyDue(mine).map(Self.date)
    }

    public func stopAskingAnotherDevice() async {
        if let meeting { await HomeInbox.closeMeeting(id: meeting.id, place: meeting.place, transport: inboxTransport) }
        meeting = nil
        anotherDevice = nil
    }

    public func letIn(shortCode: String) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session, let account = session.libraryID, let home else { return nil }
        if let due = await ownKeyWaits(in: session) {
            notice = LibraryNotice(kind: .waitsForKeyChange(due: due))
            return nil
        }
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return nil
        }
        letInProblem = .codeNotFound
        guard let id = HomeInbox.meetingID(code: shortCode), let place = HomeInbox.meetingPlace(settings.defaultHomeBase) else {
            return nil
        }
        let context = session.context
        let transport = inboxTransport
        do {
            var meeting = try await HomeInbox.answerMeeting(id: id, account: account, home: home.address, from: app.deviceLabel,
                                                            place: place, transport: transport)
            awaitingCodeFrom = accountShownName(name: meeting.label)
            defer { awaitingCodeFrom = nil }
            while meeting.request == nil {
                guard meeting.ends > settings.now() else { return nil }
                try await Task.sleep(for: .seconds(2))
                meeting = try await HomeInbox.readMeeting(id: id, place: place, transport: transport)
            }
            await HomeInbox.closeMeeting(id: id, place: place, transport: transport)
            guard let request = meeting.request, self.session === session, session.context == context else { return nil }
            return await read(code: SessionWorker.base64url(request), from: .relayed, appReads: meeting.reads)
        } catch is CancellationError {
            letInProblem = nil
            await HomeInbox.closeMeeting(id: id, place: place, transport: transport)
            return nil
        } catch HomeInbox.Failure.notFound {
            return nil
        } catch HomeInbox.Failure.refused(status: 409, code: _) {
            // Answered by another device already.
            return nil
        } catch {
            Self.trace(error)
            letInProblem = .cannotReachHome
            return nil
        }
    }

    public func read(code: String, from source: CodeSource) async -> DeviceAsking? { await read(code: code, from: source, appReads: nil) }
    /// `appReads` is what the asking app said it reads. A code scanned or pasted doesn't say, unless the same device also
    /// waits at the home.
    private func read(code: String, from source: CodeSource, appReads: UInt32?) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return nil }
        isWorking = true
        letInProblem = .notARequest
        defer { isWorking = false }
        await dropApproval(in: session)
        let context = session.context
        guard let envelope = Self.requestEnvelope(code) else { return nil }
        // Tell apart the codes people mix up, before the request is checked.
        if let object = try? JSONSerialization.jsonObject(with: envelope) as? [String: Any], object["keyRequest"] != nil {
            letInProblem = .keyRequest
            return nil
        }
        if let named = OwnRequest.account(envelope), named != session.libraryID {
            letInProblem = .otherLibrary
            return nil
        }
        if let ends = Self.requestEnd(envelope), ends <= settings.now() {
            letInProblem = .ended(ends)
            return nil
        }
        // Everything that can turn the request away is read first: reviewing one counts toward five an hour.
        guard let info = try? accountRequestInfo(raw: envelope) else { return nil }
        guard accountRequestIsPlain(request: envelope) else {
            // One that isn't written the one way a request is has no check either: it stays "not a request".
            if (try? accountRequestCheck(request: envelope)) != nil { letInProblem = .notPlain }
            return nil
        }
        let kind: DeviceAsking.Kind? = switch info.kind {
        case .device: .device
        case .app: .app
        case .agent: .agent
        default: nil
        }
        guard let kind, info.member != session.memberID else {
            if info.member == session.memberID { letInProblem = .thisDevice }
            return nil
        }
        let request = AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: info.raw)
        var asking = DeviceAsking(id: request.id, name: accountShownName(name: request.label), kind: kind, reads: request.namespaces,
                                  changes: request.writeNamespaces, suggests: request.proposeNamespaces,
                                  ends: request.requestedEnd)
        asking.services = request.services
        asking.appAge = LibraryAppAge(reads: appReads ?? waitingRequests.first { $0.id == request.id }?.appReads,
                                      needs: await libraryNeeds(in: session))
        asking.asksForMore = request.asksForMore
        let limits = request.limits
        asking.writes = limits.writes; asking.hasConditions = limits.conditions
        do {
            guard let records = try? request.readRecords() else { return nil }
            for record in records where record.access == "write" || record.access == "propose" {
                let kinds = record.kinds ?? []
                // An agent always says what it may do; a device or an app where its request limits it.
                if kind != .agent, kinds.isEmpty { continue }
                let usual = kind == .agent ? try? accountAgentDefaultKinds(namespace: record.namespace, access: record.access) : kinds
                guard let defaults = usual else { return nil }
                asking.operations.append(.init(namespace: record.namespace, suggests: record.access == "propose",
                                               usual: kinds.filter { defaults.contains($0) },
                                               extra: kinds.filter { !defaults.contains($0) }))
            }
        }
        let began = settings.now()
        do {
            let reviewed: (request: AccessRequest, pairing: AccountPairing)
            switch source {
            case .camera:
                let scanned = try await session.scanRequest(envelope)
                reviewed = (scanned.request, scanned.pairing)
                // Nothing to compare here, but the other device may ask: one that showed a short code first does.
                if kind == .device { asking.check = try? accountRequestCheck(request: envelope) }
            case .relayed:
                let relayed = try await session.relayedRequest(envelope)
                reviewed = (relayed.request, relayed.pairing)
                asking.check = relayed.check
                asking.comparesCheck = true
            }
            guard session.context == context, self.session === session else {
                try? await session.abandonApproval(reviewed.pairing)
                return nil
            }
            pendingApproval = (asking, reviewed.request, reviewed.pairing, context)
            reviewStarted = began
        } catch {
            Self.trace(error)
            if case AccountError.Refused(let code, _, _) = error {
                if code == "pairing:busy" { letInProblem = .comparingAnother }
                if code == "pairing:limit" { letInProblem = .tooManyTries }
            }
            return nil
        }
        letInProblem = nil
        return asking
    }

    /// Waits for what the flow is doing: a person's answer about a check is never dropped because the home is slow.
    func untilIdle() async {
        while isWorking, !Task.isCancelled { try? await Task.sleep(for: .milliseconds(50)) }
    }

    /// The approval `asking` was read for, when it is still the one being reviewed.
    private func approval(of asking: DeviceAsking, in session: ColophonSession) throws
        -> (asking: DeviceAsking, request: AccessRequest, pairing: AccountPairing, context: UUID) {
        guard let approval = pendingApproval, approval.asking.reviewID == asking.reviewID,
              approval.asking.id == asking.id, approval.context == session.context else {
            throw SessionError.destinationChanged
        }
        return approval
    }

    /// Gives up the review under way, before its library is locked or another request is read: a comparison that nobody can
    /// finish any more would keep the next one waiting for ten minutes.
    func dropApproval(in session: ColophonSession) async {
        guard let approval = pendingApproval else { return }
        pendingApproval = nil
        try? await session.abandonApproval(approval.pairing)
    }

    /// Whether the review can still end in an approval: the core takes one for ten minutes after the request was read.
    /// Later it is given up, and the notice says to read the request again.
    private func isInTime(_ asking: DeviceAsking, in session: ColophonSession) async -> Bool {
        guard settings.now().timeIntervalSince(reviewStarted) >= Self.reviewLasts else { return true }
        await dropApproval(in: session)
        notice = LibraryNotice(kind: .checkTooLate(name: asking.name))
        return false
    }
    /// The core's `CONFIRMED_PAIRING_LIFETIME_MS`.
    static let reviewLasts: TimeInterval = 10 * 60

    public func confirmCheck(of asking: DeviceAsking) async -> DeviceAsking? {
        var confirmed: DeviceAsking?
        await untilIdle()
        await manage { [self] session in
            var approval = try approval(of: asking, in: session)
            guard turnedAway != asking.reviewID, await isInTime(asking, in: session) else { return }
            if approval.asking.comparesCheck {
                do { try await session.confirmPairing(approval.pairing) } catch {
                    // The session holds it no more: it is read again.
                    pendingApproval = nil
                    throw error
                }
                guard pendingApproval?.asking.reviewID == asking.reviewID else { throw SessionError.destinationChanged }
                approval.asking.comparesCheck = false
                pendingApproval = approval
            }
            // They Don't Match or Don't Allow was chosen meanwhile: it ends the review as soon as this is done.
            guard turnedAway != asking.reviewID else { return }
            // What was read, not the caller's copy of it; only the services the screen allows and the end the person may
            // have chosen are kept.
            var shown = approval.asking
            shown.comparesCheck = false
            shown.allowedServices = asking.allowedServices
            if let ends = asking.ends { shown.ends = ends }
            confirmed = shown
        }
        return confirmed
    }

    /// Nothing lets the review of `asking` in from now on, also when a confirmation is under way. An older one changes
    /// nothing for the review that took its place.
    private func turnAway(_ asking: DeviceAsking) {
        if pendingApproval?.asking.reviewID == asking.reviewID { turnedAway = asking.reviewID }
    }

    public func checkDoesNotMatch(of asking: DeviceAsking) async {
        turnAway(asking)
        await untilIdle()
        await manage { [self] session in
            let approval = try approval(of: asking, in: session)
            pendingApproval = nil
            // The answer stands even when it can't be written down: nothing approves this request any more.
            do { try await session.rejectPairing(approval.pairing) } catch { Self.trace(error) }
            // Told at the home too, when it waits there. When that fails its row stays, for Don't Allow.
            // Only this very request: the same device may have asked anew since.
            let code = SessionWorker.base64url(approval.request.record)
            do {
                let call = try await session.inboxCall(method: "GET", path: "/requests")
                let held = try await HomeInbox.list(base: call.home, authorization: call.authorization, transport: inboxTransport)
                if held.contains(where: { $0.id == asking.id && SessionWorker.base64url($0.request) == code }) {
                    try await declineAtHome(asking.id, in: session)
                }
            } catch { Self.trace(error) }
            notice = LibraryNotice(kind: .checkDiffered(name: asking.name, kind: asking.kind))
        }
    }

    /// The signed request a code carries: the envelope's JSON as another device's QR code shows it, or the same bytes as
    /// one base64url line, as the `colophon` CLI, Galley and the web join print it. Nil for anything else.
    nonisolated static func requestEnvelope(_ code: String) -> Data? {
        let text = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.utf8.count <= 1 << 17 else { return nil }
        if text.hasPrefix("{") { return text.utf8.count <= 1 << 16 ? Data(text.utf8) : nil }
        guard text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard let bytes = Data(base64Encoded: base64), bytes.count <= 1 << 16, bytes.first == UInt8(ascii: "{") else { return nil }
        return bytes
    }

    /// Allows the request read by `read(code:from:)`, once its check was compared (`confirmCheck(of:)`) unless the camera
    /// read it. `asking.ends` may be earlier than the end the request asked for, never
    /// later and never removed when it asked for one; the access then ends at that time (`terms.expires`).
    /// Of the services it asks for, exactly `asking.allowedServices` are given: one the request doesn't hold is refused.
    /// A notice says when the request got less than it asked for, or nothing.
    ///
    /// True only once the access is saved. While the flow is busy or the library is closed nothing is saved, and
    /// `notice` says so: the sheet must never say someone was let in because no failure was reported.
    @discardableResult public func allow(_ asking: DeviceAsking) async -> Bool {
        if let session, let due = await ownKeyWaits(in: session) {
            notice = LibraryNotice(kind: .waitsForKeyChange(due: due))
            return false
        }
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return false
        }
        var started = false, saved = false
        await manage { [self] session in
            started = true
            let approval = try approval(of: asking, in: session)
            guard turnedAway != asking.reviewID, await isInTime(asking, in: session) else { return }
            // What the flow holds decides, never the caller's copy.
            guard !approval.asking.comparesCheck else {
                notice = LibraryNotice(kind: .checkNotCompared(name: asking.name))
                return
            }
            if let asked = approval.asking.askedEnd, asking.ends.map({ $0 > asked }) ?? true { throw SessionError.invalidCommand }
            // What the flow read decides what was asked, never the caller's copy; the caller says only what it showed.
            var answered = approval.asking
            answered.allowedServices = asking.allowedServices
            if answered.reads.isEmpty, answered.allowedServices.isEmpty, !answered.services.isEmpty {
                notice = LibraryNotice(kind: .noServiceAllowed(name: answered.name))
                return
            }
            let grant = asking.ends.map {
                RecordGrantOptions(namespaces: nil, access: nil, expires: Self.termsDate($0), writeBudget: nil)
            }
            // Refused before the review is spent, so the screen can still answer it.
            _ = try SessionWorker.letInTerms(requestTerms: approval.request.termsJSON, services: answered.allowedServices, grant: grant)
            // Looked at again: the person may have turned it away since.
            guard turnedAway != asking.reviewID else { return }
            pendingApproval = nil
            do {
                try await session.letIn(approval.request, pairing: approval.pairing,
                                        services: answered.allowedServices, grant: grant)
            } catch let error where SessionWorker.leavesOut(error) {
                // The review is spent whatever the answer. The very same request, whose check was settled, is paired again, so
                // the change can run again when the person goes ahead, or once a home is updated. `reviewStarted` stays: the
                // ten minutes count from when the person was shown the request, not from this.
                if turnedAway != asking.reviewID, let again = try? await pairAgain(approval, in: session) {
                    if turnedAway != asking.reviewID, pendingApproval == nil, session.context == approval.context {
                        pendingApproval = (approval.asking, approval.request, again, approval.context)
                    } else {
                        try? await session.abandonApproval(again)
                    }
                }
                throw error
            }
            allowedReview = asking.reviewID
            saved = true
            waitingRequests.removeAll { $0.id == asking.id }
            var sent = true
            if session.hasConfiguredHomes {
                // The other device reads its admission from the home: until the change is there, it keeps waiting.
                sent = await session.sync() == .synced
            }
            // Rules that make changes wait: nothing is let in yet, whatever else there is to say.
            let waits = session.notices.waiting.filter { $0.admits.contains { $0.id == asking.id } }.min { $0.dueMs < $1.dueMs }
            if let waits {
                notice = LibraryNotice(kind: .letInWaits(name: asking.name, due: Self.date(waits.dueMs)))
            } else if !answered.servicesLeftOut.isEmpty || answered.asksForMore {
                notice = LibraryNotice(kind: .letInWithLess(name: asking.name, sent: sent))
            } else if !sent {
                notice = LibraryNotice(kind: .letInNotSent(name: asking.name))
            }
        }
        if !started { notice = LibraryNotice(kind: .couldNotFinish) }
        return saved
    }

    /// A new pairing for the bytes this flow kept, in the way they came: read by the camera, or with the check the person
    /// said both devices show. That word counts for exactly those bytes, which the check is made of: were anything else
    /// paired, the person would be asked again.
    private func pairAgain(_ approval: (asking: DeviceAsking, request: AccessRequest, pairing: AccountPairing, context: UUID),
                           in session: ColophonSession) async throws -> AccountPairing {
        guard let check = approval.asking.check else { return try await session.scanRequest(approval.request.record).pairing }
        let again = try await session.relayedRequest(approval.request.record)
        guard again.request.record == approval.request.record, again.check == check, !approval.asking.comparesCheck else {
            try? await session.abandonApproval(again.pairing)
            throw SessionError.destinationChanged
        }
        try await session.confirmPairing(again.pairing)
        return again.pairing
    }

    public func wasAllowed(_ asking: DeviceAsking) -> Bool { allowedReview == asking.reviewID }

    /// A date as terms write it (spec 0.5 §2: UTC `YYYY-MM-DDTHH:mm:ssZ`).
    nonisolated static func termsDate(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle())
    }

    public func refuse(_ asking: DeviceAsking) async {
        turnAway(asking)
        await untilIdle()
        // Allowed or given up while this waited: there is nothing left to refuse, and what was said about it stands.
        guard pendingApproval?.asking.reviewID == asking.reviewID else { return }
        await manage { [self] session in
            let approval = try approval(of: asking, in: session)
            pendingApproval = nil
            try await session.abandonApproval(approval.pairing)
            // A request that also waits at the home is declined there, so the asking device hears the answer.
            if waitingRequests.contains(where: { $0.id == asking.id }) { try? await declineAtHome(asking.id, in: session) }
        }
    }
}

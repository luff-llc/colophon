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
    /// not ended. Anything else is left out, whatever the home says.
    nonisolated static func joinRequest(_ entry: HomeInbox.Entry, library: String?, needs: UInt32 = 0, now: Date) -> LibraryJoinRequest? {
        guard let library, let info = try? accountRequestInfo(raw: entry.request), info.member == entry.id, info.kind == .device,
              OwnRequest.account(entry.request) == library, let ends = requestEnd(entry.request), ends > now else { return nil }
        let asked = AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: entry.request)
        var request = LibraryJoinRequest(id: info.member, name: info.label, reads: asked.namespaces, changes: asked.writeNamespaces,
                                         suggests: asked.proposeNamespaces, asked: entry.asked, ends: ends,
                                         code: SessionWorker.base64url(entry.request))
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
        await manage { [self] session in
            if let approval = pendingApproval, approval.asking.id == request.id {
                pendingApproval = nil
                try? await session.abandonApproval(approval.scanned.pairing)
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
                if let answer = read.answer {
                    guard let target = Self.parseAddress("\(answer.account) \(answer.home.absoluteString)", allowingLoopbackHTTP: allowsLoopbackHome) else {
                        return endAnotherDevice()
                    }
                    self.meeting = nil
                    anotherDevice = nil
                    answeredMeeting = (meeting.id, meeting.place, answer.from, false)
                    // The same join as a typed address: what this device holds is set aside, and put back if it fails.
                    // It runs outside this watch: the screen that watches goes away as the join starts, and its task's
                    // cancellation would cancel the join's requests, which then read as "not online".
                    await Task { await self.switchLibrary(to: target) }.value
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
        return session.notices.waiting.first { $0.addsKeys.contains { mine.contains($0.id) } }.map { Self.date($0.dueMs) }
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
            awaitingCodeFrom = meeting.label
            defer { awaitingCodeFrom = nil }
            while meeting.request == nil {
                guard meeting.ends > settings.now() else { return nil }
                try await Task.sleep(for: .seconds(2))
                meeting = try await HomeInbox.readMeeting(id: id, place: place, transport: transport)
            }
            await HomeInbox.closeMeeting(id: id, place: place, transport: transport)
            guard let request = meeting.request, self.session === session, session.context == context else { return nil }
            return await read(code: SessionWorker.base64url(request), appReads: meeting.reads)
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

    public func read(code: String) async -> DeviceAsking? { await read(code: code, appReads: nil) }
    /// `appReads` is what the asking app said it reads. A code scanned or pasted doesn't say, unless the same device also
    /// waits at the home.
    private func read(code: String, appReads: UInt32?) async -> DeviceAsking? {
        guard allowsDeviceLibraryActions, !isWorking, let session else { return nil }
        isWorking = true
        letInProblem = .notARequest
        defer { isWorking = false }
        if let pendingApproval { try? await session.abandonApproval(pendingApproval.scanned.pairing) }
        pendingApproval = nil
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
        guard let scanned = try? await session.scanRequest(envelope), session.context == context else { return nil }
        let request = scanned.request
        let kind: DeviceAsking.Kind? = switch request.kind {
        case .device: .device
        case .app: .app
        case .agent: .agent
        default: nil
        }
        guard let kind, request.id != session.memberID else {
            if request.id == session.memberID { letInProblem = .thisDevice }
            try? await session.abandonApproval(scanned.pairing)
            return nil
        }
        letInProblem = nil
        var asking = DeviceAsking(id: request.id, name: request.label, kind: kind, reads: request.namespaces,
                                  changes: request.writeNamespaces, suggests: request.proposeNamespaces,
                                  ends: request.requestedEnd)
        asking.services = request.services
        asking.appAge = LibraryAppAge(reads: appReads ?? waitingRequests.first { $0.id == request.id }?.appReads,
                                      needs: await libraryNeeds(in: session))
        if kind == .agent {
            guard let records = try? request.readRecords() else {
                try? await session.abandonApproval(scanned.pairing)
                letInProblem = .notARequest
                return nil
            }
            for record in records where record.access == "write" || record.access == "propose" {
                guard let defaults = try? accountAgentDefaultKinds(namespace: record.namespace, access: record.access) else {
                    try? await session.abandonApproval(scanned.pairing)
                    letInProblem = .notARequest
                    return nil
                }
                let kinds = record.kinds ?? []
                asking.operations.append(.init(namespace: record.namespace, suggests: record.access == "propose",
                                               usual: kinds.filter { defaults.contains($0) },
                                               extra: kinds.filter { !defaults.contains($0) }))
            }
        }
        pendingApproval = (asking, scanned, context)
        return asking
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

    /// Allows the request read by `read(code:)`. `asking.ends` may be earlier than the end the request asked for, never
    /// later and never removed when it asked for one; the access then ends at that time (`terms.expires`).
    public func allow(_ asking: DeviceAsking) async {
        if let session, let due = await ownKeyWaits(in: session) {
            notice = LibraryNotice(kind: .waitsForKeyChange(due: due))
            return
        }
        guard canLetDevicesIn else {
            notice = LibraryNotice(kind: .cannotLetIn)
            return
        }
        await manage { [self] session in
            guard let approval = pendingApproval, approval.asking.reviewID == asking.reviewID,
                  approval.asking.id == asking.id, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            if let asked = approval.asking.askedEnd, asking.ends.map({ $0 > asked }) ?? true { throw SessionError.invalidCommand }
            pendingApproval = nil
            let grant = asking.ends.map {
                RecordGrantOptions(namespaces: nil, access: nil, expires: Self.termsDate($0), writeBudget: nil)
            }
            do {
                try await session.approve(approval.scanned.request, pairing: approval.scanned.pairing, grant: grant)
            } catch let error where SessionWorker.leavesOut(error) {
                // The confirmed code is spent whatever the answer. The same request is read again, so the change can run
                // again when the person goes ahead, or once a home is updated.
                if let again = try? await session.scanRequest(approval.scanned.request.record) {
                    pendingApproval = (approval.asking, again, approval.context)
                }
                throw error
            }
            allowedReview = asking.reviewID
            waitingRequests.removeAll { $0.id == asking.id }
            if session.hasConfiguredHomes {
                await session.syncNow()
                // The other device reads its admission from the home: until the change is there, it keeps waiting.
                if isOffline || !session.homeFaults.isEmpty { notice = LibraryNotice(kind: .letInNotSent(name: asking.name)) }
            }
        }
    }

    public func wasAllowed(_ asking: DeviceAsking) -> Bool { allowedReview == asking.reviewID }

    /// A date as terms write it (spec 0.5 §2: UTC `YYYY-MM-DDTHH:mm:ssZ`).
    nonisolated static func termsDate(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle())
    }

    public func refuse(_ asking: DeviceAsking) async {
        await manage { [self] session in
            guard let approval = pendingApproval, approval.asking.reviewID == asking.reviewID,
                  approval.asking.id == asking.id, approval.context == session.context else {
                throw SessionError.destinationChanged
            }
            pendingApproval = nil
            try await session.abandonApproval(approval.scanned.pairing)
            // A request that also waits at the home is declined there, so the asking device hears the answer.
            if waitingRequests.contains(where: { $0.id == asking.id }) { try? await declineAtHome(asking.id, in: session) }
        }
    }
}

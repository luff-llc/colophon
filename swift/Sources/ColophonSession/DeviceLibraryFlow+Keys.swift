import ColophonKit
import ColophonKeys
import ColophonKitStorage
import Foundation
import os
#if canImport(UIKit)
import UIKit
#endif

// The library's keys, devices and access as the screens list them, with their dates; adding, replacing and removing
// keys (and a key that waits the library's delay); removing a device and changing what a device, app or agent can use.
extension DeviceLibraryFlow {
    public var keys: [LibraryKey] {
        guard let session else { return [] }
        return keys(in: session)
    }

    /// The keys of `session`'s library as the screens list them: the open library's, or the kept one's during a bring-in.
    func keys(in session: ColophonSession) -> [LibraryKey] {
        let ownerSlots = session.libraryOwnerSlots
        let waiting = session.notices.waiting
        let dates = entryDates
        let followers = session.followers.filter(\.key)
        var rows = session.libraryKeys.filter { !$0.provisional }.map { controller in
            let kind: LibraryKey.Kind = switch controller.form {
            case .webauthn: controller.key.rp == settings.relyingParty ? .passkey : .securityKey
            // This device's key in any library is its one owner key (`deviceKeyID`), whichever library is open.
            default: controller.id == deviceOwnerID || controller.id == deviceKeyID ? .thisDevice
                : isComputerKey(controller, in: session) ? .computer : .otherDevice
            }
            var key = LibraryKey(id: controller.id, kind: kind, name: keyName(controller, kind: kind, in: session),
                                 made: dates[controller.addedSeq], lastUsed: followers.standing(of: [controller.id]).lastSeen,
                                 changesKeys: controller.roles.contains(.control) && !controller.suspended,
                                 isLastOwner: !ownerSlots.contains { !$0.contains(controller.id) })
            if let removal = waiting.first(where: { $0.dropsKeys.contains(controller.id) }) {
                key.isBeingRemoved = true
                // Until a home recorded it, it can't be finished, whatever the clock says.
                if removal.recorded || removal.dueMs > Int64(settings.now().timeIntervalSince1970 * 1000) { key.removingAt = Self.date(removal.dueMs) }
                key.isRemovedWithMore = !removal.removesKeyOnly
            } else if session.notices.dropsKey(controller.id) {
                key.isBeingRemoved = true
                key.removingAt = session.notices.dropsKeyDue(controller.id).map(Self.date)
            }
            key.isOfRemovedDevice = kind != .thisDevice && removedDevice(of: controller, in: session) != nil
            if kind != .thisDevice, !key.isOfRemovedDevice, let maker = maker(of: controller, in: session), maker.revokedAt != nil {
                key.mayBeOfRemovedDevice = true
                key.removedDeviceMayBeBack = mayBeBack(maker, in: session)
            }
            return key
        }
        // The key this device is still adding is not one yet: shown as waiting, with its date.
        if session === self.session, let held = pendingKeyHeld, let waiting = pendingKey, !rows.contains(where: { $0.id == held.id }) {
            var key = LibraryKey(id: held.id, kind: held.kind == .passkey ? .passkey : .securityKey,
                                 name: held.kind == .passkey ? Self.passkeyRow : Self.securityKeyRow,
                                 made: nil, lastUsed: nil, changesKeys: false, isLastOwner: false)
            key.isWaiting = true
            key.waitingUntil = waiting.until
            rows.append(key)
        }
        return rows
    }

    static let passkeyRow = "Passkey"
    static let securityKeyRow = "Security key"

    /// A key's name as its row shows it: never the label a tool or an app gave it ("Owner", a library's or a home's
    /// name). This device's own key is "This iPhone"; another device's key, that device's name among the library's
    /// devices; a passkey or a security key, its kind (the row gives its date).
    private func keyName(_ controller: Controller, kind: LibraryKey.Kind, in session: ColophonSession) -> String {
        switch kind {
        case .thisDevice: thisDeviceRow
        case .passkey: Self.passkeyRow
        case .securityKey: Self.securityKeyRow
        case .computer, .printed: computerName(of: controller, in: session)
        case .otherDevice: otherDeviceName(of: controller, in: session)
        }
    }

    public var devices: [LibraryDevice] {
        let members = currentMembers.filter { $0.kind == .device }
        let deviceKeys = (session?.libraryKeys ?? []).filter { $0.form != .webauthn && !$0.provisional }
        let dates = entryDates
        let followers = session?.followers ?? []
        let becomesKey = session.map { becomesKeyToEndAccess(in: $0) } ?? false
        return members.map { member in
            var device = LibraryDevice(id: member.id, name: member.label, isThisDevice: member.id == session?.memberID,
                                       added: dates[member.since], lastSeen: nil)
            let key = deviceKey(of: member, among: deviceKeys, in: session)
            (device.keyID, device.mayHoldKey) = (key.id, key.mayHold)
            if let possible = key.possible, let session {
                device.mayHoldKeyName = keys(in: session).first { $0.id == possible }?.name
                device.offeredKey = offeredKey(possible, of: member, in: session)
            }
            // Its apps sign with its own key and, when it holds one, with a key of the library: one device all the same.
            let standing = followers.standing(of: Set([member.id, device.keyID].compactMap { $0 }))
            (device.following, device.followingApp, device.lastSeen) = (standing.following, standing.app, standing.lastSeen)
            device.reads = member.grant?.readable ?? []
            device.changes = member.grant?.writable ?? []
            device.suggests = member.grant?.proposalOnly ?? []
            device.ends = Self.end(member.expiresMs)
            device.services = services(of: member)
            device.makesThisDeviceAKey = !device.isThisDevice && becomesKey
            return device
        }
    }

    /// The services a member may sign for; nil when they can't be listed. A member that only brings another library in has none.
    private func services(of member: AccountMember) -> [ServiceTerms]? {
        member.grant?.import == true ? [] : session?.memberServices[member.id]
    }

    /// The key of the library a device holds: the one that names it as its holder (`keyRequest` does), or, for a key
    /// made before keys named their device, the one with its name, added while the device was in, when nobody else who was
    /// ever let in, device, app or agent, had a name that reads like it. Someone who only asks is no member, so
    /// a request under that name changes nothing. Otherwise a key that reads like the device is only one it may hold, and
    /// so is the key the library was made with, for its first device (`maker`).
    private func deviceKey(of member: AccountMember, among keys: [Controller], in session: ColophonSession?) -> (id: String?, mayHold: Bool, possible: String?) {
        if member.id == session?.memberID {
            return (keys.first { $0.id == deviceOwnerID }?.id, false, nil)
        }
        let made = session.flatMap { session in keys.first { $0.id != deviceOwnerID && maker(of: $0, in: session)?.id == member.id }?.id }
        if let held = keys.first(where: { $0.holder == member.id }) { return (held.id, made != nil, made) }
        let alike = keys.filter { key in
            key.holder == nil && key.id != deviceOwnerID && accountLabelsReadAlike(a: key.label, b: member.label)
                && session.flatMap { toolsDevice(of: key, in: $0) } == nil
        }
        guard let key = alike.first else { return (nil, made != nil, made) }
        let others = (session?.members ?? []).contains { !$0.provisional && $0.id != member.id && accountLabelsReadAlike(a: $0.label, b: member.label) }
        let its = alike.count == 1 && key.label == member.label && key.addedSeq >= member.since && !others
        if its { return (key.id, made != nil && made != key.id, made == key.id ? nil : made) }
        return (nil, true, made ?? (alike.count == 1 ? key.id : nil))
    }

    /// Whether one whose name reads like `label` is in the library, other than `but`.
    private func isIn(_ label: String, in session: ColophonSession, but: String? = nil) -> Bool {
        session.members.contains { $0.id != but && $0.revokedAt == nil && !$0.provisional && accountLabelsReadAlike(a: $0.label, b: label) }
    }
    /// Whether `gone` may be back: another one with its name is in the library, or one that was let in since, under any name.
    private func mayBeBack(_ gone: AccountMember, in session: ColophonSession) -> Bool {
        if isIn(gone.label, in: session, but: session.memberID) { return true }
        guard let left = gone.revokedAt else { return false }
        return session.members.contains { ($0.kind == .device || $0.kind == .app) && $0.id != session.memberID && $0.revokedAt == nil && !$0.provisional && $0.since > left }
    }
    /// The key `id`, which `member` may hold, where it can go with that device if the person says so: only the one the library
    /// was made with, not one that has its name alone. The computer that made
    /// the library works with its key, and another one with the device's name may be who uses it.
    private func offeredKey(_ id: String, of member: AccountMember, in session: ColophonSession) -> LibraryKey? {
        let name = member.label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let made = session.libraryKeys.first(where: { $0.id == id }), maker(of: made, in: session)?.id == member.id,
              canChangeKeys, !name.hasSuffix("'s device"), !name.hasSuffix("’s device"), !isIn(member.label, in: session, but: member.id) else { return nil }
        return keys(in: session).first { $0.id == id && !$0.isLastOwner && !$0.isBeingRemoved && $0.kind == .otherDevice }
    }

    /// The computer that works with `key`, while it is in: the `colophon` tool calls the device it makes "<key's label>'s device".
    /// It can have come after another first device, one whose name the key has or not: it is this one's key all the same.
    private func toolsDevice(of key: Controller, in session: ColophonSession) -> AccountMember? {
        guard key.holder == nil, key.form != .webauthn else { return nil }
        let names = Self.cliDeviceLabels(for: key.label.trimmingCharacters(in: .whitespacesAndNewlines)).map { $0.lowercased() }
        return session.members.first {
            $0.kind == .device && $0.revokedAt == nil && !$0.provisional && names.contains($0.label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        }
    }

    /// Who may hold `key` because they made the library: a computer called after the key (`toolsDevice`), else the first device,
    /// app or agent let in, removed or not. While another key that names no holder has the same name, a computer called after it
    /// may work with that one, so it doesn't count. Only for a key the
    /// library was made with that changes keys and names no holder, as every one did before a new library's key named its
    /// device. Nothing in the library proves it, so such a key goes with them only when the person says so.
    private func maker(of key: Controller, in session: ColophonSession) -> AccountMember? {
        guard key.holder == nil, key.form != .webauthn, !key.provisional, key.addedSeq == 1, key.roles.contains(.control) else { return nil }
        func name(_ key: Controller) -> String { key.label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let isAlone = !session.libraryKeys.contains { $0.id != key.id && $0.holder == nil && $0.form != .webauthn && name($0) == name(key) }
        if isAlone, let computer = toolsDevice(of: key, in: session) { return computer }
        guard let first = session.members.filter({ [.device, .app, .agent].contains($0.kind) && !$0.provisional }).min(by: { $0.since < $1.since })
        else { return nil }
        // Let in again under the same ID, it holds the key now.
        return session.members.first { $0.id == first.id && $0.revokedAt == nil } ?? first
    }

    /// The device `key` was made for, when it was removed from the library: by the rule that says which key goes with a device.
    /// A key that names no device was there before that one left. A device let in again is another entry, so its earlier key
    /// still counts as the removed one's.
    private func removedDevice(of key: Controller, in session: ColophonSession) -> AccountMember? {
        guard key.form != .webauthn, !key.provisional else { return nil }
        let keys = session.libraryKeys.filter { $0.form != .webauthn && !$0.provisional }
        return session.members.first { member in
            guard member.kind == .device, !member.provisional, let left = member.revokedAt, key.holder != nil || key.addedSeq < left,
                  !session.members.contains(where: { $0.id == member.id && $0.revokedAt == nil }) else { return false }
            return deviceKey(of: member, among: keys, in: session).id == key.id
        }
    }

    public var access: [LibraryAccess] {
        let now = settings.now()
        let followers = session?.followers ?? []
        let becomesKey = session.map { becomesKeyToEndAccess(in: $0) } ?? false
        return (session?.members ?? []).filter {
            ($0.kind == .app || $0.kind == .agent) && $0.revokedAt == nil && !$0.provisional
        }.map { member in
            var access = LibraryAccess(id: member.id, name: member.label, reads: member.grant?.readable ?? [],
                                       changes: member.grant?.writable ?? [], suggests: member.grant?.proposalOnly ?? [],
                                       ends: Self.end(member.expiresMs))
            // Access that ran out stays listed, so the person sees when it ended and can give it again.
            access.hasEnded = access.ends.map { $0 < now } ?? false
            // They are read from what a renewal would give back: none holds once the access ended.
            access.services = access.hasEnded ? [] : services(of: member)
            access.isAgent = member.kind == .agent
            access.makesThisDeviceAKey = becomesKey
            if let session, let made = session.libraryKeys.first(where: { $0.id != deviceOwnerID && maker(of: $0, in: session)?.id == member.id }) {
                access.mayHoldKey = true
                access.mayHoldKeyName = keys(in: session).first { $0.id == made.id }?.name
            }
            access.account = session?.libraryID
            access.grantSequence = member.since
            let standing = followers.standing(of: [member.id])
            (access.following, access.followingApp, access.lastSeen) = (standing.following, standing.app, standing.lastSeen)
            return access
        }
    }

    /// The parts this app can give access to.
    public var accessParts: [String] { app.namespaces.filter { $0 != ColophonSession.deviceNamespace } }

    private var currentMembers: [AccountMember] {
        let now = settings.now().timeIntervalSince1970 * 1000
        return (session?.members ?? []).filter { member in
            member.revokedAt == nil && !member.provisional && (member.expiresMs.map { Double($0) >= now } ?? true)
        }
    }

    /// The protocol's last date (9999-12-31T23:59:59Z): an end there is no end.
    private static let noEndMs: Int64 = 253_402_300_799_000

    nonisolated static func date(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }

    private static func end(_ ms: Int64?) -> Date? {
        guard let ms, ms < noEndMs else { return nil }
        return date(ms)
    }

    // MARK: Dates and this device's key, kept current as the library changes

    /// While a library is open: dates its entries, and notices this device becoming a key (Make This Device a Key), so it
    /// can change keys at once rather than after a relaunch.
    func watchKeys() {
        keyWatch?.cancel()
        entryDates = [:]
        entryDatesHead = nil
        unsent = nil
        unsentKeptOut = 0
        unsentUnread = false
        unsentLeft = false
        changesWait = false
        cutShort = nil
        guard let watched = session else { keyWatch = nil; return }
        cutShort = EndingAccess.read(endingAccessFile, library: watched.libraryID)
        keyWatch = Task { [weak self] in
            while !Task.isCancelled {
                // Looked for until there is one: the device's key may be made while the library is open.
                _ = await self?.thisDeviceKeyID()
                guard let self, let session = self.session, session === watched else { return }
                // A locked library answers nothing: its watch ends, and the next open starts a new one.
                guard session.phase != .locked else { return }
                await self.refreshDates(session)
                await self.adoptDeviceKey(session)
                await self.keepEverydayUse(session)
                self.reloadPendingKey()
                // Read before the look: a sync that ends meanwhile is looked at again. The look itself starts none.
                let synced = session.lastSynced
                await self.refreshUnsent(session)
                // Nothing is counted before a home said what it holds, and a later sync may bring what is left: neither
                // changes the devices or keys. What the person writes here changes nothing of it.
                // A device that always had one key has nothing to look for.
                let watchesSync = session.worker.configuration.earlierMembers?.isEmpty != true
                    && (self.unsentLeft || self.unsentUnread || session.lastSynced == nil)
                if watchesSync, session.lastSynced != synced { continue }
                self.tellCutShort(session)
                let tells = self.cutShort != nil
                // A new delay alone changes neither the keys nor the members.
                let followsSync = watchesSync || tells || self.changesWait || self.becomesKeyToEndAccess(in: session)
                await withCheckedContinuation { (resume: CheckedContinuation<Void, Never>) in
                    withObservationTracking {
                        _ = session.libraryKeys
                        _ = session.members
                        _ = session.notices
                        if followsSync { _ = session.lastSynced }
                        if tells { _ = self.isWorking; _ = self.state }
                    } onChange: { resume.resume() }
                }
            }
        }
    }

    private func refreshDates(_ session: ColophonSession) async {
        guard let head = try? await session.acceptedAuthorityHead().sequence, head != entryDatesHead else { return }
        let dates = await Self.entryDates(of: session), waits = await session.changeDelay() > 0
        guard self.session === session else { return }
        entryDatesHead = head
        if changesWait != waits { changesWait = waits }
        entryDates = dates
    }

    /// The key this device asked to be (Make This Device a Key) is now one of the library's keys: from now on the
    /// session signs changes with it, and the Keys page offers what a key can do.
    private func adoptDeviceKey(_ session: ColophonSession) async {
        guard let id = requestedDeviceKey, !deviceKeyAdopted,
              session.libraryKeys.contains(where: { $0.id == id && $0.roles.contains(.control) && !$0.provisional && !$0.suspended })
        else { return }
        deviceOwnerID = id
        deviceKeyAdopted = true
        await session.worker.useLibraryOwner(app.keychain.ownerKeys)
        notice = LibraryNotice(kind: .becameKey)
    }

    /// Whether ending someone's access makes this device a key of the library first: the person is told so before they say
    /// yes (`LibraryDevice.makesThisDeviceAKey`, `LibraryAccess.makesThisDeviceAKey`). Ending access first takes in what
    /// every home holds, and a home takes a passkey's signature only for reading the history. Not where the library's changes
    /// wait: there a passkey can't finish one, and nothing is started.
    private func becomesKeyToEndAccess(in session: ColophonSession) -> Bool {
        let passkeys = [signingPasskeyID, ownerPasskeyID].compactMap { $0 }
        guard !changesWait, session.hasConfiguredHomes, session.libraryKeys.contains(where: {
            passkeys.contains($0.id) && $0.form == .webauthn && $0.roles.contains(.control) && !$0.provisional && !$0.suspended
        }) else { return false }
        return ![deviceOwnerID, deviceKeyID].compactMap { $0 }.contains { own in
            ColophonDevice.hasControl(own, in: session) || isHeldBack(own, in: session) || session.notices.waiting.contains { $0.addsKeys.contains { $0.id == own } }
        }
    }
    /// Whether `own` is a key of the library that may not change it: one that was put aside, or given less, stays so.
    private func isHeldBack(_ own: String, in session: ColophonSession) -> Bool {
        session.libraryKeys.contains { $0.id == own && !$0.provisional && ($0.suspended || !$0.roles.contains(.control)) }
    }

    /// Whether a step made this device a key of the library, however the step went on and as often as it runs.
    @MainActor final class OwnKeyStep { var became = false }

    /// Whose access is being ended in `library` while this device's own key becomes a key of it: kept on the device from
    /// before the prompt, so that an app stopped in that step says at its next start what it did.
    struct EndingAccess: Codable, Equatable {
        var library: String
        var member: String
        var name: String

        func write(to file: URL) throws { try AtomicFile.write(JSONEncoder().encode(self), to: file) }
        /// What `file` says of `library`. One about another library, or that can't be read, says nothing and goes.
        static func read(_ file: URL, library: String?) -> EndingAccess? {
            guard FileManager.default.fileExists(atPath: file.path) else { return nil }
            if let bytes = try? AtomicFile.read(file, maximumBytes: 1 << 16),
               let kept = try? JSONDecoder().decode(EndingAccess.self, from: bytes), kept.library == library { return kept }
            try? FileManager.default.removeItem(at: file)
            return nil
        }
    }

    /// Says what a step did that ended with the app: this device is a key of the library, and whether the other one is
    /// still in. When a whole sync shows no such key, there is nothing to say. Not while something else runs, which
    /// clears the notice as it starts.
    private func tellCutShort(_ session: ColophonSession) {
        guard let step = cutShort, !isWorking, case .open = state else { return }
        if [deviceOwnerID, deviceKeyID].compactMap({ $0 }).contains(where: { ColophonDevice.hasControl($0, in: session) }) {
            let other: LibraryNotice? = notice?.kind == .becameKey ? nil : notice
            let still = session.members.contains { $0.id == step.member && $0.revokedAt == nil }
            notice = other == nil && !still ? LibraryNotice(kind: .becameKey)
                : LibraryNotice(kind: .becameKeyAnd(other?.kind ?? .couldNotFinish, stillIn: still ? step.name : nil), cause: other?.cause)
        } else if session.lastSynced == nil { return }
        forgetEndingAccess()
    }
    func forgetEndingAccess() {
        cutShort = nil
        try? FileManager.default.removeItem(at: endingAccessFile)
    }
    /// Why a sync the person waited for wasn't whole.
    private func whyNotWhole(_ session: ColophonSession) -> LibraryNotice {
        switch Self.syncStatus(of: session) {
        case .refused(let refusal, _): LibraryNotice(kind: .homeRefusedChanges(refusal))
        case .offline: LibraryNotice(kind: .couldNotFinish, cause: .homeUnreachable)
        default: LibraryNotice(kind: .couldNotFinish)
        }
    }

    /// Whether this device can end someone's access now. Where the passkey signs, this device's own key takes over, and
    /// becomes a key of the library for it if it isn't one, with the passkey's yes: only when the person was `told`, and
    /// once every home answered, so that nobody is asked for a change that can't go on. When that can't be done now, the
    /// notice says why. `id` and `name`: whose access ends.
    private func canEndAccess(_ session: ColophonSession, of id: String, name: String, told: Bool, step: OwnKeyStep) async throws -> Bool {
        guard session.hasConfiguredHomes, let signer = await session.worker.signingKeyID(),
              session.libraryKeys.contains(where: { $0.id == signer && $0.form == .webauthn }) else { return true }
        let owner = app.keychain.ownerKeys
        let own = try await KeyCustody.keyID(of: owner)
        if !ColophonDevice.hasControl(own, in: session) {
            guard await session.sync() == .synced else {
                notice = whyNotWhole(session)
                return false
            }
            if let waiting = session.notices.waiting.first(where: { $0.addsKeys.contains { $0.id == own } }) {
                notice = LibraryNotice(kind: .waitsForKeyChange(due: Self.date(waiting.dueMs)))
                return false
            }
        }
        if !ColophonDevice.hasControl(own, in: session) {
            guard !isHeldBack(own, in: session) else { throw SessionError.ownerRequired }
            // Where changes wait, a passkey can't finish one.
            let delay = await session.changeDelay()
            changesWait = delay > 0
            guard delay == 0 else {
                notice = LibraryNotice(kind: .changeNeedsProposal(until: settings.now().addingTimeInterval(delay)))
                return false
            }
            guard told else {
                // The next look at the row says it.
                signingPasskeyID = signer
                throw SessionError.staleRevision
            }
            let label = session.libraryKeys.first { $0.id == own }?.label
                ?? session.members.first { $0.id == session.memberID }?.label ?? app.deviceLabel
            deviceKeyID = own
            try EndingAccess(library: session.libraryID ?? "", member: id, name: name).write(to: endingAccessFile)
            defer { step.became = ColophonDevice.hasControl(own, in: session) }
            guard try await session.appointHomes([], adding: (owner, label, Self.ownerRoles), heldBy: session.memberID) == .done,
                  ColophonDevice.hasControl(own, in: session) else {
                let due = session.notices.waiting.first { $0.addsKeys.contains { $0.id == own } }.map { Self.date($0.dueMs) }
                notice = LibraryNotice(kind: .keyWaiting(name: label, until: due))
                return false
            }
            // The homes know the key before it signs for the rest, which syncs again itself.
            await session.sync()
        }
        deviceOwnerID = own
        await session.worker.useLibraryOwner(owner)
        return true
    }

    /// Runs `body`, which ends the access of member `id`. When this device became a key of the library for it, the person
    /// hears that whatever else there is to say, and whether `id` is still in when the rest failed.
    private func endAccess(_ id: String, _ body: @escaping @MainActor (ColophonSession, OwnKeyStep) async throws -> Void) async {
        let step = OwnKeyStep()
        await manage { [self] session in
            cutShort = nil
            // What became of this device's key is said by the end of this, or nothing did.
            defer { forgetEndingAccess() }
            do { try await body(session, step) } catch {
                guard step.became else { throw error }
                if case SessionError.leavesBehind = error {
                    notice = withOwnKey(notice, step, ending: nil)
                    throw error
                }
                await session.refresh()
                notice = failed(error)
            }
            notice = withOwnKey(notice, step, ending: leavingBehind == nil ? id : nil)
        }
    }
    /// `said`, and that this device became a key of the library where `step` made it one. `id`: whose access was to end.
    private func withOwnKey(_ said: LibraryNotice?, _ step: OwnKeyStep, ending id: String?) -> LibraryNotice? {
        guard step.became else { return said }
        if case .becameKeyAnd? = said?.kind { return said }
        let other: LibraryNotice? = said?.kind == .becameKey ? nil : said
        let still = id.flatMap { id in devices.first { $0.id == id }?.name ?? access.first { $0.id == id }?.name }
        if other == nil, still == nil { return LibraryNotice(kind: .becameKey) }
        return LibraryNotice(kind: .becameKeyAnd(other?.kind ?? .couldNotFinish, stillIn: still), cause: other?.cause)
    }

    // MARK: The key this device is still adding

    public var pendingKey: LibraryPendingKey? {
        guard let held = pendingKeyHeld, let session else { return nil }
        // Its own lock: one it shares with another key doesn't let it open the library alone.
        if session.libraryOwnerSlots.contains([held.id]), held.note.replacing == nil {
            return nil
        }
        let nowMs = Int64((settings.now().timeIntervalSince1970 * 1000).rounded())
        return LibraryPendingKey(name: held.note.label, kind: held.kind, until: session.notices.addsKeyDue([held.id]).map(Self.date),
                                 canFinish: session.notices.canFinishAdding(held.id, at: nowMs))
    }

    public var ownKeyIDs: Set<String> {
        var ids = Set([deviceOwnerID, pendingKeyHeld?.id, session?.memberID].compactMap { $0 })
        if let stored = ownerPasskeyID { ids.insert(stored) }
        return ids
    }

    private func reloadPendingKey() {
        let stored: Data? = try? app.keychain.selected()?.ownerPasskey
        ownerPasskeyID = stored.flatMap { try? KeyDescriptor(stored: $0) }.flatMap { try? accountKeyId(signing: $0.signing) }
        guard let note = try? app.keychain.selected()?.pendingLibraryKey,
              let descriptor = try? KeyDescriptor(stored: note.descriptor),
              let id = try? accountKeyId(signing: descriptor.signing) else {
            if pendingKeyHeld != nil { pendingKeyHeld = nil }
            return
        }
        let held = HeldKey(note: note, id: id, kind: descriptor.relyingParty == settings.relyingParty ? .passkey : .securityKey)
        // Finished elsewhere (another app on this device, or a sync that built its slot): nothing is left to do.
        if note.replacing == nil, let session, let account = session.libraryID,
           session.libraryOwnerSlots.contains([id]) {
            try? clearPendingKey(note, account: account)
            pendingKeyHeld = nil
            return
        }
        if pendingKeyHeld != held { pendingKeyHeld = held }
    }

    public func finishPendingKey() async {
        await manage { [self] session in
            guard let held = pendingKeyHeld else { return }
            switch held.kind {
            case .passkey:
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: held.note.label, to: session,
                                       replacing: held.note.replacing)
            case .securityKey:
                let rp = try KeyDescriptor(stored: held.note.descriptor).relyingParty
                try await addHostedKey(.securityKey, relyingParty: rp, named: held.note.label, to: session,
                                       replacing: held.note.replacing)
            }
        }
        reloadPendingKey()
    }

    public func addSecurityKey(named name: String) async {
        await manage { [self] session in
            guard home != nil else {
                notice = LibraryNotice(kind: .needsHomeFirst)
                return
            }
            guard let rp = securityKeyRP, ceremonies.supportsSecurityKeys, ceremonies.supportsPRF(kind: .securityKey) else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            try await addHostedKey(.securityKey, relyingParty: rp, named: name, to: session)
        }
    }

    private var securityKeyRP: String? {
        guard let rp = settings.securityKeyRelyingParty ?? settings.defaultHomeBase.host(),
              !rp.isEmpty, rp.caseInsensitiveCompare(settings.relyingParty) != .orderedSame else { return nil }
        return rp
    }

    func addHostedKey(_ kind: CredentialKind, relyingParty: String, named name: String,
                      to session: ColophonSession, homes: [HomeConfiguration] = [], replacing: String? = nil) async throws {
        guard let account = session.libraryID, let note = try app.keychain.selected(),
              note.account == account, note.home != nil else { throw SessionError.destinationChanged }
        let context = session.context
        if let replacing {
            try await session.worker.checkKeyReplacement(replacing)
            guard session.context == context else { throw SessionError.destinationChanged }
        }
        let pending: PendingLibraryKey
        let descriptor: KeyDescriptor
        var existing = note.pendingLibraryKey
        if let completed = existing, let removed = completed.replacing,
           !session.libraryKeys.contains(where: { $0.id == removed }) {
            try clearPendingKey(completed, account: account)
            existing = nil
        }
        if let existing {
            descriptor = try KeyDescriptor(stored: existing.descriptor)
            guard descriptor.relyingParty == relyingParty, existing.replacing == replacing else {
                notice = LibraryNotice(kind: .keyPending)
                return
            }
            pending = existing
        } else {
            guard (1...200).contains(name.utf8.count) else { throw SessionError.invalidCommand }
            do {
                descriptor = try await registerKey(kind, relyingParty: relyingParty, account: account, name: name)
            } catch KeyProviderError.unsupportedHere where kind == .securityKey {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            let id = try accountKeyId(signing: descriptor.signing)
            guard !session.libraryKeys.contains(where: { $0.id == id }), replacing != id,
                  session.context == context, session.hasUsableContent else { throw SessionError.invalidCommand }
            pending = PendingLibraryKey(descriptor: try descriptor.stored, label: name, replacing: replacing)
            try app.keychain.updateAccount(account) { note in
                guard note.pendingLibraryKey == nil else { throw SessionError.destinationChanged }
                note.pendingLibraryKey = pending
            }
        }
        let key = webAuthnProvider(descriptor)
        let newID = try accountKeyId(signing: descriptor.signing)
        reloadPendingKey()
        let outcome: HomesAppointment
        do {
            outcome = try await session.appointHomes(homes, adding: (key, pending.label, Self.ownerRoles))
        } catch {
            // A cancelled proof on a fresh registration precedes any signed change.
            let unsupportedSecurityKey = kind == .securityKey && (error as? KeyProviderError) == .unsupportedHere
            if existing == nil, Self.notice(for: error) == .passkeyCancelled || unsupportedSecurityKey {
                try clearPendingKey(pending, account: account)
            }
            if unsupportedSecurityKey {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            throw error
        }
        guard outcome == .done else {
            // Waiting the library's delay: say until when. The step is kept on this device, so Keys shows the
            // key as waiting, with its date, and offers to finish it after that, after a relaunch too.
            let due = session.notices.waiting.first { $0.addsKeys.contains { $0.id == newID } }.map { Self.date($0.dueMs) }
            notice = LibraryNotice(kind: .keyWaiting(name: pending.label, until: due))
            return
        }
        if let replacing {
            try await finishReplacement(replacing, with: key, descriptor: descriptor, in: session, account: account)
        }
        if await session.sync() != .synced { notice = LibraryNotice(kind: .notSyncing) }
        if let replacing, session.libraryKeys.contains(where: { $0.id == replacing }) {
            if notice == nil { notice = LibraryNotice(kind: .keyPending) }
        } else {
            try clearPendingKey(pending, account: account)
        }
    }

    func webAuthnProvider(_ descriptor: KeyDescriptor) -> any AsyncKeyProvider {
        if descriptor.relyingParty == settings.relyingParty {
            return PasskeyProvider(descriptor: descriptor, ceremonies: ceremonies)
        }
        return SecurityKeyProvider(descriptor: descriptor, ceremonies: ceremonies)
    }

    private func clearPendingKey(_ pending: PendingLibraryKey, account: String) throws {
        try app.keychain.updateAccount(account) { note in
            if note.pendingLibraryKey == pending { note.pendingLibraryKey = nil }
        }
        if pendingKeyHeld?.note == pending { pendingKeyHeld = nil }
    }

    public func replaceKey(_ id: String) async {
        await manage { [self] session in
            guard let old = keys.first(where: { $0.id == id }) else { throw SessionError.invalidCommand }
            guard old.kind == .passkey || old.kind == .securityKey else {
                notice = LibraryNotice(kind: .notAvailableYet)
                return
            }
            guard home != nil else {
                notice = LibraryNotice(kind: .needsHomeFirst)
                return
            }
            switch old.kind {
            case .passkey:
                try await addHostedKey(.passkey, relyingParty: settings.relyingParty, named: passkeyName(for: session.libraryID), to: session, replacing: id)
            case .securityKey:
                guard ceremonies.supportsSecurityKeys, let rp = session.libraryKeys.first(where: { $0.id == id })?.key.rp else {
                    notice = LibraryNotice(kind: .notAvailableYet)
                    return
                }
                try await addHostedKey(.securityKey, relyingParty: rp, named: old.name, to: session, replacing: id)
            default: break
            }
        }
    }

    /// Rotating the vault needs the credentials for every retained WebAuthn slot.
    private func retainedPasskeys(in session: ColophonSession, excluding ids: Set<String>) throws -> [any AsyncKeyProvider] {
        try session.libraryKeys.compactMap { controller in
            guard !ids.contains(controller.id), controller.form == .webauthn, controller.hasSlot else { return nil }
            return webAuthnProvider(try KeyDescriptor(view: controller.key))
        }
    }

    private func finishReplacement(_ id: String, with key: any AsyncKeyProvider, descriptor: KeyDescriptor,
                                   in session: ColophonSession, account: String) async throws {
        let replacementID = try accountKeyId(signing: descriptor.signing)
        guard session.libraryOwnerSlots.contains(Set([replacementID])) else { throw SessionError.notReady }
        guard session.libraryKeys.contains(where: { $0.id == id }) else { return }

        let keys = try retainedPasskeys(in: session, excluding: [id, replacementID])
        if let stored = try app.keychain.selected()?.ownerPasskey,
           try accountKeyId(signing: KeyDescriptor(stored: stored).signing) == id {
            // Registration and home approval can span a law change.
            let context = session.context
            try await session.worker.checkKeyReplacement(id)
            guard session.context == context, session.libraryID == account else { throw SessionError.destinationChanged }
            let replacement = try descriptor.stored
            try app.keychain.updateAccount(account) { note in
                guard note.ownerPasskey == stored else { throw SessionError.destinationChanged }
                note.ownerPasskey = replacement
            }
            await session.worker.useLibraryOwner(key)
        }
        try await session.removeLibraryKey(id, replacement: replacementID, keeping: [key] + keys)
    }

    public func removeKey(_ id: String) async {
        await manage { [self] session in
            guard let key = keys.first(where: { $0.id == id && !$0.isLastOwner && !$0.isWaiting }) else { throw SessionError.invalidCommand }
            try await removeLibraryKey(key, in: session)
        }
    }

    /// Removes one key and says when, if its removal already waits. Under rules that make changes wait, the
    /// computer proposes it.
    func removeLibraryKey(_ key: LibraryKey, in session: ColophonSession) async throws {
        let retained = try retainedPasskeys(in: session, excluding: [key.id])
        do {
            try await session.removeLibraryKey(key.id, keeping: retained)
        } catch let refused as SessionError where refused == .needsProposal {
            let delay = await session.changeDelay()
            notice = LibraryNotice(kind: .changeNeedsProposal(until: settings.now().addingTimeInterval(delay)))
            return
        }
        if session.hasConfiguredHomes { await session.syncNow() }
        if session.libraryKeys.contains(where: { $0.id == key.id }) {
            let removal = session.notices.waiting.first { $0.dropsKeys.contains(key.id) }
            let due = removal.map { Self.date($0.dueMs) }
            if let removal, let due, !removal.removesKeyOnly, removal.recorded, due <= settings.now() {
                notice = LibraryNotice(kind: .keyRemovedWithMore(name: key.name))
            } else {
                notice = LibraryNotice(kind: .keyRemovalWaiting(name: key.name, until: due))
            }
        }
    }

    // MARK: Changes that wait

    public var waitingChanges: [LibraryWaitingChange] {
        guard let session else { return [] }
        let rows = keys(in: session)
        // Only this device's own: a passkey in `ownKeyIDs` may have been used on another one.
        let own = Set([deviceOwnerID, deviceKeyID, session.memberID].compactMap { $0 })
        let names = session.keyNames
        let party: (String, String?) -> LibraryWaitingChange.Party = { id, label in
            let row = rows.first { $0.id == id }
            // Passkeys and security keys go by their kind, so the date tells one from another.
            let made = row?.kind == .passkey || row?.kind == .securityKey ? row?.made : nil
            return LibraryWaitingChange.Party(name: row?.name ?? (label?.isEmpty == false ? label : nil) ?? names[id], isThisDevice: own.contains(id), made: made)
        }
        let canChange = canChangeKeys
        // The session signs with this device's key once it is one of the library's, and with the passkey otherwise.
        let signer = [deviceOwnerID, deviceKeyID].compactMap { $0 }.first { id in ColophonDevice.hasControl(id, in: session) } ?? ownerPasskeyID
        return session.notices.waiting.map { change in
            let due = Self.date(change.dueMs)
            let finish: LibraryWaitingChange.Finish = !canChange || signer.map { change.dropsKeys.contains($0) } == true ? .elsewhere
                : change.recorded && due <= settings.now() ? .now : .later
            return LibraryWaitingChange(id: change.id, madeBy: party(change.by, nil), does: .init(change, party: party),
                                        isRecorded: change.recorded, due: due, finish: finish)
        }
    }

    public func finishChange(_ shown: LibraryWaitingChange) async {
        await manage { [self] session in
            // What the change does may have moved on with the library. Finishing it asks every home once more, and needs
            // them all.
            if session.hasConfiguredHomes { await session.syncNow() }
            guard self.session === session else { throw SessionError.destinationChanged }
            guard let change = waitingChanges.first(where: { $0.id == shown.id }),
                  let removed = session.notices.waiting.first(where: { $0.id == shown.id })?.dropsKeys else {
                notice = LibraryNotice(kind: .changeNoLongerWaits)
                return
            }
            guard change.does == shown.does else {
                notice = LibraryNotice(kind: .changeReadsDifferently)
                return
            }
            let signer = await session.worker.signingKeyID()
            guard change.finish != .elsewhere, let signer, !removed.contains(signer) else {
                notice = LibraryNotice(kind: .changeNotFinishedHere)
                return
            }
            guard change.finish == .now else {
                notice = LibraryNotice(kind: .changeWaiting(until: change.isRecorded ? change.due : nil))
                return
            }
            do {
                try await session.enactChange(shown.id, keeping: try retainedPasskeys(in: session, excluding: Set(removed)))
                if !(await session.homesHaveAll()) { notice = LibraryNotice(kind: .notSyncing) }
            } catch let refused as SessionError where refused == .wouldTakeBack {
                notice = LibraryNotice(kind: .changeStaysWaiting)
            } catch SessionError.invalidCommand {
                notice = LibraryNotice(kind: .changeNotFinishedHere)
            } catch SessionError.staleRevision, SessionError.changeRefused {
                notice = LibraryNotice(kind: .changeReadsDifferently)
            } catch SessionError.notReady, SessionError.syncRequired, HomeTransportError.offline {
                notice = LibraryNotice(kind: .couldNotFinish, cause: .homeUnreachable)
            }
        }
    }

    public func stopChanges(_ shown: [LibraryWaitingChange]) async {
        await manage { [self] session in
            // Read from what this device holds: a sync first could put one in force that is due.
            let now = waitingChanges
            guard !now.isEmpty else {
                notice = noneWaits
                return
            }
            guard LibraryWaitingChange.same(shown, now) else {
                notice = LibraryNotice(kind: .waitingChanged)
                return
            }
            try await stop(in: session) { try await session.cancelChanges(only: shown.map(\.id)) }
        }
        reloadPendingKey()
    }
    public func stopAllChanges() async {
        await manage { [self] session in
            try await stop(in: session) { try await session.cancelAllChanges() }
        }
        reloadPendingKey()
    }
    public var stopsBringIn: Bool { session?.notices.stopsBringIn ?? false }
    private var noneWaits: LibraryNotice { LibraryNotice(kind: stopsBringIn ? .onlyBringInWaits : .changeNoLongerWaits) }
    private func stop(in session: ColophonSession, _ cancel: @MainActor () async throws -> StoppedChanges) async throws {
        do {
            let stopped = try await cancel()
            if !stopped.isPlain { notice = LibraryNotice(kind: .changesStopped(stopped)) }
        } catch SessionError.waitingChanged {
            // `waitingChanges` has what waits now, for the person to read and stop.
            notice = waitingChanges.isEmpty ? noneWaits : LibraryNotice(kind: .waitingChanged)
            return
        }
        // A key this device was adding with one is not waiting any more.
        if let held = pendingKeyHeld, let account = session.libraryID, !session.libraryKeys.contains(where: { $0.id == held.id }),
           !session.notices.waiting.contains(where: { $0.addsKeys.contains { $0.id == held.id } }) {
            // The stop stands without this, and what was said of it stays: Keys shows the key as waiting until it is cleared.
            do { try clearPendingKey(held.note, account: account) } catch { Self.trace(error) }
        }
    }

    public func removeDevice(_ shown: LibraryDevice, alsoKey: Bool) async {
        await endAccess(shown.id) { [self] session, step in
            @MainActor func row() -> LibraryDevice? { devices.first { $0.id == shown.id && !$0.isThisDevice } }
            guard row() != nil else { throw SessionError.invalidCommand }
            guard try await canEndAccess(session, of: shown.id, name: shown.name, told: shown.makesThisDeviceAKey, step: step) else { return }
            // Another device removed it meanwhile.
            guard let device = row() else { return }
            // The person said yes to what becomes of its key too.
            guard device.keyID == shown.keyID, device.mayHoldKey == shown.mayHoldKey,
                  !alsoKey || (shown.offeredKey != nil && device.offeredKey?.id == shown.offeredKey?.id) else { throw SessionError.staleRevision }
            // Its key of the library goes with it, or a lost phone could still change the library's keys and homes.
            let keyIDs = [device.keyID, alsoKey ? device.offeredKey?.id : nil].compactMap { $0 }
            do {
                try await session.revoke(memberID: device.id, publish: true)
            } catch let refused as SessionError where refused == .needsProposal {
                let delay = await session.changeDelay()
                notice = LibraryNotice(kind: .changeNeedsProposal(until: settings.now().addingTimeInterval(delay)))
                return
            }
            // The device is out by now: a question about its key must not start from the device again.
            let stays: @MainActor (ColophonSession) -> LibraryNotice? = { [weak self] session in
                guard let key = self?.keys(in: session).first(where: { keyIDs.contains($0.id) && !$0.isBeingRemoved }) else { return nil }
                let stays = LibraryNotice(kind: .removedDeviceKeyStays(device: device.name, key: key.name, isLastOwner: key.isLastOwner,
                                                                        wasChosen: alsoKey && key.id == device.offeredKey?.id))
                return self?.withOwnKey(stays, step, ending: nil) ?? stays
            }
            try await finish(in: session, undone: stays) { [self] session in
                // Someone may have removed the key while the question was there, or it became the last one that changes keys.
                for id in keyIDs {
                    guard let key = keys(in: session).first(where: { $0.id == id }) else { continue }
                    if key.isLastOwner { notice = stays(session) } else { try await removeLibraryKey(key, in: session) }
                }
                if device.mayHoldKey, !alsoKey, notice == nil { notice = LibraryNotice(kind: .deviceMayHoldKey(name: device.name, key: device.mayHoldKeyName)) }
                // Said here too: after a question only this runs again.
                notice = withOwnKey(notice, step, ending: nil)
            }
        }
    }

    public func renewalReview(for access: LibraryAccess) async -> LibraryRenewal? {
        guard access.hasEnded || access.isAgent, let session, session.hasUsableContent,
              let review = try? await session.worker.renewalReview(member: access.id),
              self.session === session, session.libraryID == review.account, session.hasUsableContent,
              self.access.contains(access), review.account == access.account, review.since == access.grantSequence,
              review.name == access.name, review.member == access.id, Self.end(review.expires) == access.ends,
              !review.records.isEmpty || !review.services.isEmpty else { return nil }
        return review
    }

    /// Whether access that ends at `ms` ends when `end` says. The library's rules count in whole seconds.
    private static func sameEnd(_ ms: Int64?, _ end: Date) -> Bool {
        abs(date(ms ?? noEndMs).timeIntervalSince(end)) < 1
    }
    /// How far a renewal got. Shared, because the change can run a second time (`leavingBehind`).
    @MainActor private final class RenewalOutcome { var result = LibraryRenewal.Result.reviewAgain }

    public func giveAccessAgain(_ review: LibraryRenewal, until end: Date?) async -> LibraryRenewal.Result {
        let outcome = RenewalOutcome()
        await manage { [self] session in
            guard session.libraryID == review.account, session.memberID != review.member,
                  !review.records.isEmpty || !review.services.isEmpty else { throw SessionError.staleRevision }
            if session.hasConfiguredHomes {
                guard await session.syncNow() else { throw SessionError.notReady }
            }
            guard self.session === session, !Task.isCancelled, session.hasUsableContent else { throw SessionError.notReady }
            let newEnd = end ?? Self.date(Self.noEndMs)
            guard let checked = try? await session.worker.renewalReview(member: review.member),
                  checked == review, self.session === session else { throw SessionError.staleRevision }
            outcome.result = .unconfirmed
            try await session.renewAccess(memberID: review.member, until: newEnd, reviewed: review)
            if session.hasConfiguredHomes, await session.sync() != .synced {
                notice = LibraryNotice(kind: .notSyncing)
                return
            }
            if let change = session.notices.waiting.last(where: { $0.widens.contains(review.member) }) {
                notice = LibraryNotice(kind: .accessWaiting(name: review.name, until: Self.date(change.dueMs)))
                outcome.result = .waiting
                return
            }
            let result = try await session.worker.renewalReview(member: review.member)
            guard self.session === session, result.sameGrant(as: review), Self.sameEnd(result.expires, newEnd) else { throw SessionError.staleRevision }
            outcome.result = .confirmed
        }
        return outcome.result
    }

    public func changeAccess(_ id: String, reads: [String], suggests: [String], changes: [String], ends: Date?, reviewed: LibraryRenewal? = nil) async {
        await manage { [self] session in
            guard id != session.memberID,
                  let member = session.members.first(where: { $0.id == id && $0.revokedAt == nil && !$0.provisional && !$0.home })
            else { throw SessionError.invalidCommand }
            let writes = Set(member.grant?.writable ?? []), proposes = Set(member.grant?.proposalOnly ?? [])
            let readsNow = Set(member.grant?.readable ?? [])
            // Each part at the highest level asked for it, and only what it doesn't have yet: access only widens here.
            var records: [[String: String]] = []
            for part in Set(changes) where !writes.contains(part) { records.append(["namespace": part, "access": "write"]) }
            for part in Set(suggests) where !changes.contains(part) && !writes.contains(part) && !proposes.contains(part) {
                records.append(["namespace": part, "access": "propose"])
            }
            for part in Set(reads) where !changes.contains(part) && !suggests.contains(part)
                && !writes.contains(part) && !proposes.contains(part) && !readsNow.contains(part) {
                records.append(["namespace": part, "access": "read"])
            }
            records.sort { ($0["namespace"] ?? "") < ($1["namespace"] ?? "") }
            let had = Self.end(member.expiresMs)
            guard had.map({ $0 >= settings.now() }) ?? true else { throw SessionError.staleRevision }
            var grant: LibraryRenewal?
            if member.kind == .agent {
                guard let reviewed, reviewed.member == id, reviewed.account == session.libraryID,
                      ends == had || records.isEmpty,
                      reviewed == (try await session.worker.renewalReview(member: id)),
                      self.session === session, !Task.isCancelled else { throw SessionError.staleRevision }
                grant = reviewed
            }
            var terms: [[String: Any]] = records
            if let grant {
                for (index, record) in records.enumerated() where record["access"] != "read" {
                    let level: LibraryRenewal.Record.Level = record["access"] == "write" ? .write : .propose
                    guard let part = record["namespace"], let kinds = grant.operations(for: part, level: level),
                          !kinds.isEmpty else { throw SessionError.staleRevision }
                    terms[index]["kinds"] = kinds
                }
            }
            let renew = ends == had ? nil : ends ?? Self.date(Self.noEndMs)
            if let renew { guard let had, renew > had else { throw SessionError.invalidCommand } }
            guard renew != nil || !records.isEmpty else { return }
            let delay = await session.changeDelay()
            if records.isEmpty, let renew {
                try await session.renewAccess(memberID: id, until: renew, reviewed: grant, extendingActive: true)
            } else {
                // One change of law: where changes wait, a second one would be judged without the first.
                var change: [String: Any] = ["member": id, "records": terms]
                if let renew { change["expires"] = try accountFormatDate(ms: Int64((renew.timeIntervalSince1970 * 1000).rounded())) }
                try await session.editAccess(arguments: JSONSerialization.data(withJSONObject: change, options: [.sortedKeys]), reviewed: grant)
            }
            if delay > 0 {
                notice = LibraryNotice(kind: .accessWaiting(name: member.label, until: settings.now().addingTimeInterval(delay)))
            }
            if session.hasConfiguredHomes { await session.syncNow() }
        }
    }

    public func removeAccess(_ shown: LibraryAccess) async {
        await endAccess(shown.id) { [self] session, step in
            guard access.contains(where: { $0.id == shown.id }) else { throw SessionError.invalidCommand }
            guard try await canEndAccess(session, of: shown.id, name: shown.name, told: shown.makesThisDeviceAKey, step: step),
                  let row = access.first(where: { $0.id == shown.id }) else { return }
            guard row.mayHoldKey == shown.mayHoldKey else { throw SessionError.staleRevision }
            try await session.revoke(memberID: shown.id, publish: true)
            if row.mayHoldKey, notice == nil { notice = LibraryNotice(kind: .deviceMayHoldKey(name: row.name, key: row.mayHoldKeyName, isApp: true)) }
        }
    }

    /// When each authority entry was signed, by seq, from the verified history; empty when it can't be told for certain.
    static func entryDates(of session: ColophonSession) async -> [UInt64: Date] {
        guard let head = try? await session.acceptedAuthorityHead().sequence, let ledger = try? await session.ledger() else { return [:] }
        struct Line: Decodable { let at: String; let event: String }
        guard let lines = try? JSONDecoder().decode([Line].self, from: ledger) else { return [:] }
        // The history's own entries come in seq order; the other lines are about records.
        let entries = lines.filter { !["wrote", "held", "refused"].contains($0.event) }
        guard entries.count == Int(head) else { return [:] }
        var dates: [UInt64: Date] = [:]
        let precise = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        for (index, line) in entries.enumerated() {
            if let at = (try? Date(line.at, strategy: .iso8601)) ?? (try? precise.parse(line.at)) { dates[UInt64(index + 1)] = at }
        }
        return dates
    }

    // MARK: Keys for the library

    /// "Keys for <library>", for the open library: where its keys stand and the step to offer next. Its own screen,
    /// from Settings or after a bring-in; never part of bringing records in.
    public var keySetup: LibraryKeySetup? {
        // "Keys for <kept library>" during a bring-in reads the kept library, not the earlier one open here.
        if keysShowKept { return journey?.bringInKeys?.setup }
        guard allowsDeviceLibraryActions, let session, session.hasUsableContent else { return nil }
        return keySetup(in: session)
    }

    /// Whether the Keys step is for the kept library while the earlier one is open (a bring-in that read its keys).
    var keysShowKept: Bool {
        // Only during a bring-in that read the kept library's keys. After Not Now the open library is the earlier one,
        // and its keys are the ones listed (Wave 4d: the page named the kept library over the earlier one's keys).
        guard let pair = journey?.pair, journey?.bringInKeys != nil else { return false }
        return session?.libraryID != pair.kept
    }

    func keySetup(in session: ColophonSession) -> LibraryKeySetup {
        let slotted = Set(session.libraryKeys.filter {
            // Its own lock: one it shares with another key doesn't let it open the library alone.
            session.libraryOwnerSlots.contains([$0.id]) && !$0.provisional && !$0.suspended && $0.roles.contains(.control)
        }.map(\.id))
        let controllers = session.libraryKeys
        return LibraryKeySetup.from(keys(in: session), slotted: slotted, deviceName: thisDeviceRow) { key in
            controllers.first { $0.id == key.id }.map { computerName(of: $0, in: session) } ?? Self.deviceName("")
        }
    }

    /// What to call the computer that holds `key`, from the library's devices: the device the key names as its holder,
    /// else the device whose name the key carries, else the library's one other device. Otherwise "the computer that
    /// made your library". A key's label alone is never used: a tool may have given it the library's name.
    func computerName(of key: Controller, in session: ColophonSession) -> String {
        let named = holderDevice(of: key, in: session) ?? removedDevice(of: key, in: session) ?? maker(of: key, in: session)
        // A device a tool named after the library ("Reading library's device") is named by what it is instead.
        let libraries = Set(lastVerifiedNames.values).union(ownApp.keychain.libraryNames().values).filter { !$0.isEmpty }
        let name = named?.label ?? ""
        return Self.deviceName(libraries.contains { name.localizedCaseInsensitiveContains($0) } ? "" : name)
    }

    /// Another device with the app: its name among the library's devices, or "your other device" while this device
    /// doesn't know it yet. Never "the computer…": nothing says it is one.
    func otherDeviceName(of key: Controller, in session: ColophonSession) -> String {
        let name = computerName(of: key, in: session)
        return name == Self.deviceName("") ? Self.otherDeviceRow : name
    }
    static let otherDeviceRow = "your other device"

    /// This device's own row: "This iPhone", by what it is, never by its name ("This Mike's iPhone").
    var thisDeviceRow: String { "This \(settings.deviceKind ?? Self.platformDeviceKind)" }

    /// What this device is, as a person says it: "iPhone", "iPad", "Mac".
    static var platformDeviceKind: String {
        #if os(macOS)
        "Mac"
        #elseif os(visionOS)
        "Apple Vision Pro"
        #elseif canImport(UIKit)
        UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #else
        "device"
        #endif
    }

    /// The device of the library that holds `key`: the one the key names as its holder, else the one whose name the key
    /// carries (or whose name is the key's with "'s device", as `colophon create` names its own), else the library's one
    /// other device, unless the key is of a removed one. The key a library was made with is its first device's, and nobody
    /// else's once that one was removed.
    func holderDevice(of key: Controller, in session: ColophonSession) -> AccountMember? {
        let now = settings.now().timeIntervalSince1970 * 1000
        let devices = session.members.filter { member in
            member.kind == .device && member.id != session.memberID && member.revokedAt == nil && !member.provisional
                && member.grant?.import != true && (member.expiresMs.map { Double($0) >= now } ?? true)
        }
        let label = key.label.trimmingCharacters(in: .whitespacesAndNewlines)
        func trimmed(_ m: AccountMember) -> String { m.label.trimmingCharacters(in: .whitespacesAndNewlines) }
        let made = maker(of: key, in: session)
        // An app's or agent's key is no device's.
        if let made, made.revokedAt != nil || made.kind != .device { return nil }
        let id = key.holder ?? made?.id
        return devices.first { $0.id == id }
            ?? devices.first { trimmed($0) == label }
            ?? devices.first { Self.cliDeviceLabels(for: label).contains(trimmed($0)) }
            ?? (devices.count == 1 && removedDevice(of: key, in: session) == nil ? devices[0] : nil)
    }

    /// The labels `colophon create` gives the library's key when no `--label` is given.
    nonisolated static let cliKeyLabels: Set<String> = ["owner"]

    nonisolated static func cliDeviceLabels(for keyLabel: String) -> [String] { ["\(keyLabel)'s device", "\(keyLabel)’s device"] }

    /// Whether `key` is a computer's (the `colophon` tool's), where a person runs a command, rather than another device
    /// with the app, where the app shows what to approve. Only from what the tool writes: it names the device it makes
    /// "<key's label>'s device", and its key names no holder and keeps its default label ("Owner"). A key whose device
    /// this device doesn't know yet is another device's (Wave 4d: a freshly erased iPhone took the other phone's key
    /// for a computer's and showed Terminal steps).
    func isComputerKey(_ key: Controller, in session: ColophonSession) -> Bool {
        Self.isComputerKey(label: key.label, holder: key.holder, device: (holderDevice(of: key, in: session) ?? maker(of: key, in: session))?.label)
    }

    /// `isComputerKey` over what a key and its device say: the key's label and holder, and the name of the device
    /// that holds it, nil while this device doesn't know one.
    nonisolated static func isComputerKey(label: String, holder: String?, device: String?) -> Bool {
        let label = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let device else { return holder == nil && cliKeyLabels.contains(label.lowercased()) }
        let name = device.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return cliDeviceLabels(for: label).map { $0.lowercased() }.contains(name)
            || name.hasSuffix("'s device") || name.hasSuffix("’s device")
    }

    /// Asks the computer that holds the library's key to make this device a key: the card's command
    /// (`colophon keys add <request>`), once. Then `checkKeys()` after the computer ran it.
    public func makeThisDeviceAKey() async {
        if keysShowKept { return await makeThisDeviceAKeyForBringIn() }
        guard let setup = keySetup, setup.next == .makeThisDeviceAKey else { return }
        guard setup.computerCanApprove else {
            Self.log.error("make key refused: no computer holds a key")
            notice = LibraryNotice(kind: .keyFromDeviceNotYet(device: setup.keys.first { $0.kind == .device }?.name ?? Self.deviceName("")))
            return
        }
        guard let line = await keyRequest(named: app.deviceLabel) else { return }
        let computer = setup.keys.first { $0.kind == .computer }?.name ?? Self.deviceName("")
        keyApproval = LibraryKeyApproval(computer: computer, command: "colophon keys add \(line)")
    }

    /// Reads the library again after the computer approved: once this device's key is current with its own slot, the
    /// open library signs with it from now on.
    public func checkKeys() async {
        if keysShowKept { return await checkBringInKeys() }
        await manage { [self] session in
            _ = await session.syncNow()
            guard try app.keychain.hasOwnerKey() else { return }
            let owner = app.keychain.ownerKeys
            let id = try await KeyCustody.keyID(of: owner)
            guard ColophonDevice.hasControl(id, in: session) else { return }
            if deviceOwnerID != id {
                deviceOwnerID = id
                await session.worker.useLibraryOwner(owner)
            }
            keyApproval = nil
        }
    }

    /// Retires the computers' keys, once this device and a passkey are checked keys of the library (`keySetup`'s
    /// `retirable`): added first, checked, then retired, so the library never lacks a key that can change it. The
    /// computers keep writing as devices of the library.
    public func retireComputerKeys() async {
        guard let setup = keySetup, setup.next == .done, !setup.retirable.isEmpty else { return }
        await manage { [self] session in
            for row in setup.retirable {
                guard let key = keys.first(where: { $0.id == row.id && !$0.isLastOwner && !$0.isWaiting }) else { continue }
                // Says when, if the removal waits (the library's delay, or a law that makes the computer propose it).
                try await removeLibraryKey(key, in: session)
            }
        }
    }
}

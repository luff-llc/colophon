import ColophonKeys
import ColophonKit
import ColophonKitStorage
import Foundation

/// Adding one record to a collection the app doesn't open.
///
/// An app opens only the collections it shows, and keeps those open for everyday use. Now and then it has something for
/// another one: a book an episode or an article suggested. Opening that collection for good would make every launch
/// read it, so it is opened for the one change, in a folder of its own, and closed again. It has to be read first: the
/// device's key writes there from its other apps too, and a change is signed after the last one it made.
extension DeviceLibraryFlow {
    public enum AddOutcome: Sendable, Equatable {
        /// Made in this device's copy of the library; a library with a home sends it at once when it can, and otherwise
        /// after a later sync of the app's own library.
        case added
        /// This device may not change that collection. `canAllow`: it holds a key of the library that can let it at once, so
        /// the person can be asked here (`add(_:askingPerson:)` with `askingPerson: true`); also when they were asked and didn't
        /// agree, or no window could ask them. `false` after a yes too, when the device lost that right while the question
        /// was there. Nothing was changed.
        case needsAccess(canAllow: Bool)
        /// The library isn't open, is being brought together with another one, or doesn't keep that collection; or the app
        /// didn't name the collection (`DeviceApp.libraryNamespaces`), or it is one of the library's own (`library…`). Also
        /// when something went wrong before the person had to be asked, so it says nothing of what they want.
        case unavailable
        /// The person agreed, or didn't have to be asked, and the change still didn't go through. Nothing was added, but
        /// access they gave can stay: the next `add` there then doesn't ask.
        case failed
    }

    /// Adds `command`'s record. One at a time.
    ///
    /// `askingPerson`: where this device may not change the collection yet, ask the person. It is a request, never their answer:
    /// the SDK shows its own question, which names the collection and what is given, in the window passkeys are asked from
    /// (`View.webAuthnAmbientPresentation`), so the app shows none of its own. When they agree, a device that holds a key
    /// of the library signs the change of access. That access stays after this one record: the device's key may read and
    /// change the whole collection from then on, in every app here that uses the key, also when the outcome is then
    /// `.failed` or `.unavailable` and nothing was added. Without `askingPerson`, access is never widened.
    public func add(_ command: DomainCommand, askingPerson: Bool = false) async -> AddOutcome {
        let before = adding
        addsWaiting += 1
        let work = Task { () -> (outcome: AddOutcome, side: ColophonSession?, open: ColophonSession?) in
            await before?.value
            self.addsWaiting -= 1
            let open = self.session
            let (outcome, side) = await self.addNow(command, asking: askingPerson)
            return (outcome, side, open)
        }
        adding = Task {
            let made = await work.value
            guard let side = made.side else { return }
            // Not once the library was left or locked: what was made then goes out after a later sync. (A session starts to
            // sync by itself as it opens, so closing one can break off a pass that has begun.)
            if let open = made.open, self.session === open, open.hasUsableContent {
                _ = await self.send(from: side, in: command.namespace)
            } else {
                await self.close(side)
            }
        }
        return await work.value.outcome
    }

    /// Sends what `side`, opened for this one collection, holds, and closes it. True once every home took it all; until
    /// then the mark `addNow` left stays, and `sendAdded` tries again: the app's own session never sends records of a
    /// collection it doesn't open.
    private func send(from side: ColophonSession, in space: String) async -> Bool {
        var sent = false
        // A sync leaves out, without a word, what this device may no longer change: then nothing was sent.
        if side.hasConfiguredHomes, let library = side.libraryID, await side.sync() == .synced, Self.writes(space, in: side) {
            let mark = unsentMark(space, of: library)
            try? FileManager.default.removeItem(at: mark)
            addedRefusals[mark] = nil
            sent = true
        }
        await close(side)
        return sent
    }

    private func close(_ side: ColophonSession) async {
        side.stopSync()
        await side.lock()
        if addingSession === side { addingSession = nil }
    }

    /// Where this app keeps what it needs to add to the collections of `library` it doesn't open, each in its own folder.
    private func addingFolder(of library: String) -> URL {
        ownApp.privateContainer.appendingPathComponent("Adding", isDirectory: true).appendingPathComponent(library, isDirectory: true)
    }
    private func unsentMark(_ space: String, of library: String) -> URL {
        addingFolder(of: library).appendingPathComponent(space, isDirectory: true).appendingPathComponent("unsent")
    }
    /// The collections that hold something `add` made and no home is known to have taken, and that may be tried now.
    private func unsentAdditions(to library: String) -> [String] {
        let folders = (try? FileManager.default.contentsOfDirectory(atPath: addingFolder(of: library).path)) ?? []
        return folders.filter {
            // The app's own session sends what it opens. One the app names no more waits until it does again.
            guard !app.namespaces.contains($0), Self.canAdd(to: $0, declared: ownApp.libraryNamespaces) else { return false }
            let mark = unsentMark($0, of: library)
            return FileManager.default.fileExists(atPath: mark.path) && (addedRefusals[mark].map { $0.again <= .now } ?? true)
        }.sorted()
    }

    /// Sends what earlier calls of `add` left unsent. Called when the homes took a sync of the app's own library, so they
    /// answer; it waits its turn behind a record being added, and lets a new one go first. A collection a home still doesn't
    /// take is tried again more and more slowly (`ColophonSession.refusedRetry`), since each try opens and reads it, and
    /// holds up no other.
    func sendAdded() {
        guard !sendsAdded, let open = session, let library = open.libraryID, mayOpenBeside(open),
              !unsentAdditions(to: library).isEmpty else { return }
        sendsAdded = true
        let before = adding
        adding = Task {
            await before?.value
            defer { sendsAdded = false }
            for space in unsentAdditions(to: library) {
                guard addsWaiting == 0, session === open, mayOpenBeside(open) else { return }
                if await sendAgain(space, of: library, beside: open) { continue }
                // Not refused: the library was left, locked or taken over meanwhile.
                guard session === open, mayOpenBeside(open) else { return }
                let mark = unsentMark(space, of: library)
                let times = (addedRefusals[mark]?.times ?? 0) + 1
                addedRefusals[mark] = (times: times, again: ContinuousClock.now + ColophonSession.refusedRetry(times, jitter: 1))
            }
        }
    }

    /// Whether a second session may work on the library beside `open` now: not while its writes are held for a bring-in.
    private func mayOpenBeside(_ open: ColophonSession) -> Bool {
        allowsDeviceLibraryActions && !finishesAdding && !open.holdsWrites && open.hasUsableContent
    }

    private func sendAgain(_ space: String, of library: String, beside open: ColophonSession) async -> Bool {
        do {
            guard (try part(for: space, of: library).keychain.selected())?.account == library,
                  case .opened(let side) = try await ColophonDevice.open(part(for: space, of: library), owner: NoOwnerHere()) else { return false }
            addingSession = side
            // The library can have been left or locked while this one opened.
            guard side.libraryID == library, session === open, mayOpenBeside(open) else {
                await close(side)
                return false
            }
            return await send(from: side, in: space)
        } catch {
            Self.log.error("sending what was added to \(space, privacy: .public) failed: \(Self.kind(of: error), privacy: .public)")
            return false
        }
    }

    /// The app as it opens `space` alone.
    private func part(for space: String, of library: String) -> DeviceApp {
        var part = app
        // This part knows of no other collection, so nothing it does or signs can name one.
        part.namespaces = [space]
        part.libraryNamespaces = [space]
        part.privateContainer = addingFolder(of: library).appendingPathComponent(space, isDirectory: true)
        // The open session's background work is not this one's.
        part.scheduler = LibraryScheduler()
        return part
    }

    /// Waits until no record is being added, before the app stops writing to its library. A question still on screen goes
    /// away unanswered. The caller holds the writes in the same turn, so no later one starts in between.
    func finishAdding() async {
        finishesAdding = true
        defer { finishesAdding = false }
        while let last = adding {
            askingPerson?.cancel()
            await last.value
            if adding == last { return }
        }
    }

    /// Collections an app may add to: the ones it declares for its library, never the library's own records (devices,
    /// app settings, names, purchases).
    nonisolated static func canAdd(to space: String, declared: [String]) -> Bool {
        declared.contains(space) && !["library", "colophon"].contains { space == $0 || space.hasPrefix($0 + ".") }
    }

    private func addNow(_ command: DomainCommand, asking: Bool) async -> (AddOutcome, ColophonSession?) {
        let space = command.namespace
        guard allowsDeviceLibraryActions, let open = session, open.hasUsableContent, !open.holdsWrites,
              let library = open.libraryID, !app.namespaces.contains(space),
              Self.canAdd(to: space, declared: ownApp.libraryNamespaces), !command.kind.hasPrefix("colophon.") else { return (.unavailable, nil) }
        let part = part(for: space, of: library)
        // While the app stays on its earlier library, the device's key opens the kept one.
        guard (try? part.keychain.selected())?.account == library else { return (.unavailable, nil) }
        var opened: ColophonSession?
        // The person agreed, or needn't be asked: until then a failure is never `.failed`.
        var mayWrite = false
        do {
            // Opened without the library's key: it is there only after the person agreed.
            guard case .opened(let side) = try await ColophonDevice.open(part, owner: NoOwnerHere()) else { return (.unavailable, nil) }
            opened = side
            addingSession = side
            guard side.libraryID == library, session === open, open.hasUsableContent else { return (.unavailable, side) }
            mayWrite = Self.writes(space, in: side)
            if !mayWrite {
                guard try await side.declaredNamespaces().contains(space) else { return (.unavailable, side) }
                let canAllow = try await Self.canWiden(to: space, in: side, for: settings.appName, keychain: part.keychain)
                guard asking, canAllow else { return (.needsAccess(canAllow: canAllow), side) }
                guard await personAllows(space) else { return (.needsAccess(canAllow: true), side) }
                mayWrite = true
                // Right after opening, the app's entry may still be on its way, with the access the key had before this yes.
                // Written behind it, it would leave the new collection out.
                await keepEverydayUse(open)
                // The library can have changed while the question was there.
                guard session === open, open.hasUsableContent, !open.holdsWrites, side.libraryID == library,
                      (try? part.keychain.selected())?.account == library else { return (.unavailable, side) }
                // So can what this device may give itself: another key may have limited it, or made changes wait. Or another
                // app here was let in to the collection.
                if !Self.writes(space, in: side) {
                    guard try await Self.canWiden(to: space, in: side, for: settings.appName, keychain: part.keychain) else { return (.needsAccess(canAllow: false), side) }
                    try await Self.widen(to: space, in: side, for: settings.appName, with: part.keychain.ownerKeys)
                }
                guard Self.writes(space, in: side) else { return (.failed, side) }
            }
            // Before the change, so that no stop in between leaves one nobody sends. A mark with nothing to send goes with
            // the next sync.
            try AtomicFile.write(Data(), to: unsentMark(space, of: library))
            // Another app's change, or a sync, can land between the read and the write.
            for attempt in 1...3 {
                guard session === open, open.hasUsableContent, !open.holdsWrites else { return (.unavailable, side) }
                do {
                    try await side.perform(command, observed: side.observedRevision)
                    return (.added, side)
                } catch SessionError.staleRevision where attempt < 3 { continue }
            }
            return (.failed, side)
        } catch {
            Self.log.error("adding to \(space, privacy: .public) failed: \(Self.kind(of: error), privacy: .public)")
            return (mayWrite ? .failed : .unavailable, opened)
        }
    }

    /// Lets this device change `space`, signed with the library's key. The session holds that key only for this,
    /// also when it fails: what runs in it afterwards (sending, closing) has none.
    ///
    /// A key that runs apps may do what their entries in the library's rules say, and no more. So where `app` has its
    /// entry (its everyday use), that gets `space` too, with what the key was given since the entry was written: the app's
    /// next opening would add that anyway (`keepEverydayUse`).
    static func widen(to space: String, in session: ColophonSession, for app: String, with owner: any AsyncKeyProvider) async throws {
        await session.worker.useLibraryOwner(owner)
        do {
            // Another app's change, or a sync, can land in between. What is done already is not done again.
            for attempt in 1...3 {
                do {
                    try await widenOnce(to: space, in: session, for: app)
                    break
                } catch SessionError.staleRevision where attempt < 3 { continue }
            }
        } catch {
            await session.worker.useLibraryOwner(NoOwnerHere())
            throw error
        }
        await session.worker.useLibraryOwner(NoOwnerHere())
    }

    private static func widenOnce(to space: String, in session: ColophonSession, for app: String) async throws {
        // Already declared, so this only widens what this device may change, and `app`'s entry with it.
        try await session.ensureCatalog([CatalogNamespace(namespace: space, kindsJSON: "[]")], for: app)
        // The key can have it already, from another app or an earlier version of this one.
        if let entry = try await session.worker.lawApp(nonce: app.lowercased()), entry.scope[space] != "write" {
            let scope = entry.scope.merging([space: "write"]) { $1 }
            try await session.performAct("app.access", arguments: everydayAccessArguments(account: entry.account, scope: scope))
        }
    }

    /// The SDK's question, and the person's answer. No window, a cancelled question or a failure is a no.
    private func personAllows(_ space: String) async -> Bool {
        guard !finishesAdding else { return false }
        let question = Self.question(space, app: settings.appName, device: settings.deviceKind ?? Self.platformDeviceKind)
        let ask = asksPerson
        let asking = Task { try await ask(question) }
        askingPerson = asking
        defer { askingPerson = nil }
        return (try? await asking.value) == true
    }

    nonisolated static func question(_ space: String, app: String, device: String) -> PersonQuestion {
        // A collection without a name of its own here is named whole: its last word alone could be another one's name.
        let known = LibraryFlowWords.knownPart(space)
        let part = known ?? "collection “\(space)”"
        return PersonQuestion(title: "Let This \(device) Change Your \(known?.capitalized ?? "Collection “\(space)”")?",
                              message: "\(app) wants to add to your \(part). This \(device) will be able to read and change all of \(known == nil ? "it" : "them"), in every app here that uses your library, and that stays after this.",
                              yes: "Allow", no: "Don’t Allow")
    }

    private static func writes(_ space: String, in session: ColophonSession) -> Bool {
        grant(in: session)?.writable.contains(space) == true
    }

    private static func grant(in session: ColophonSession) -> AccountGrant? {
        session.members.first { $0.id == session.memberID && $0.revokedAt == nil && !$0.provisional }?.grant
    }

    /// Whether this device's own key can give it `space` at once: it is one of the library's keys, nobody set limits on
    /// this device's access, and the library's rules make no change wait. Where the key has `space` already, only what
    /// `app`'s entry still lacks of what the key was given since is left to do: a yes whose second change failed. What an
    /// owner left out of the entry on purpose isn't that.
    static func canWiden(to space: String, in session: ColophonSession, for app: String, keychain: DeviceKeychain) async throws -> Bool {
        guard try keychain.hasOwnerKey(), let grant = grant(in: session), !grant.limited, !grant.import, grant.writeBudget == nil else { return false }
        if grant.namespaces.contains(space) {
            guard try await session.worker.lawApp(nonce: app.lowercased())?.widen?[space] == "write" else { return false }
        }
        let id = try await KeyCustody.keyID(of: keychain.ownerKeys)
        guard session.libraryKeys.contains(where: { $0.id == id && $0.roles.contains(.control) && !$0.provisional && !$0.suspended }) else { return false }
        return try await session.worker.lawDelay() == 0
    }
}

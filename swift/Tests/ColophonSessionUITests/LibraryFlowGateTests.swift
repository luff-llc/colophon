import Foundation
import Testing
import ColophonSession
@testable import ColophonSessionUI

/// The shared library screens decide what to show from the flow's state alone (`LibraryFlowScreen`), and say it only in
/// the words the design allows. `PreviewLibraryFlow` walks the main journeys.
@MainActor struct LibraryFlowGateTests {
    private let words = LibraryFlowWords(appName: "Tawny", collection: "reading list", items: "books", device: "iPhone")
    private func screen(_ flow: any LibraryFlow) -> LibraryFlowScreen { LibraryFlowScreen.decide(flow.state, words: words) }
    private func message(_ state: LibraryState) throws -> LibraryFlowMessage {
        guard case .message(let message) = LibraryFlowScreen.decide(state, words: words) else { throw Failure.notAMessage(state) }
        return message
    }
    private enum Failure: Error { case notAMessage(LibraryState) }

    // MARK: Every state

    @Test func everyStateDecidesOneScreen() throws {
        #expect(LibraryFlowScreen.decide(.starting, words: words) == .welcome)
        #expect(LibraryFlowScreen.decide(.signingIn, words: words) == .welcome, "the welcome stays while a passkey is asked for")
        #expect(LibraryFlowScreen.decide(.open(.created), words: words) == .content(nil), "a new person sees no library screen at all")
        #expect(LibraryFlowScreen.decide(.open(.returning), words: words) == .content(nil))
        #expect(LibraryFlowScreen.decide(.open(.sharedWithOtherApps(otherApps: ["Sepia"], protection: .thisDeviceOnly)), words: words)
                == .content(.sharedWithOtherApps(otherApps: ["Sepia"], offersPasskey: true)))
        #expect(LibraryFlowScreen.decide(.open(.sharedWithOtherApps(otherApps: ["Sepia"], protection: .passkey)), words: words)
                == .content(.sharedWithOtherApps(otherApps: ["Sepia"], offersPasskey: false)), "no passkey offered when one exists")
        #expect(LibraryFlowScreen.decide(.open(.welcomedBack(itemsOnTheirWay: 743)), words: words) == .content(.welcomedBack(itemsOnTheirWay: 743)))
        let waiting = WaitingForDevice(code: "code", link: nil, approvers: ["Sam’s iPad"], canUsePasskey: false)
        #expect(LibraryFlowScreen.decide(.waiting(waiting), words: words) == .waiting(waiting))

        let found = try message(.foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 3)))
        #expect(found.title == "This is your library from another device")
        #expect(found.lines == ["Open Tawny on that device to let this iPhone in.",
                                "3 books written here have not been sent yet. Setting them aside keeps them on this iPhone."])
        #expect(found.primary?.action == .askAnotherDevice && found.secondary?.action == .setAside(unsent: 3) && found.alternative == nil)
        let foundPasskey = try message(.foundRecords(FoundLibrary(canUsePasskey: true, unsentItems: 1)))
        #expect(foundPasskey.primary?.action == .usePasskey && foundPasskey.alternative?.action == .askAnotherDevice)
        #expect(foundPasskey.secondary?.action == .setAside(unsent: 1), "starting fresh is always there")
        #expect(foundPasskey.lines.last == "1 book written here has not been sent yet. Setting them aside keeps them on this iPhone.")

        let unknown = try message(.foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 0, unsentItemsKnown: false)))
        #expect(unknown.lines.last == "Some books written here may not have been sent. Setting them aside keeps them on this iPhone.")
        #expect(unknown.secondary?.action == .setAside(unsent: nil), "no number when the count is not known")
        #expect(words.setAsideConfirmation(unsent: nil).title == "Set aside books that may not have been sent?")
        let otherUnknown = try message(.otherLibrary(OtherLibrary(unsentItems: 0, unsentItemsKnown: false)))
        #expect(otherUnknown.lines.first == "Some books here may never have been sent." && otherUnknown.primary?.action == .setAside(unsent: nil))

        let other = try message(.otherLibrary(OtherLibrary(unsentItems: 12)))
        #expect(other.title == "Tawny has books from another library")
        #expect(other.lines.first == "12 books here were never sent.", "the count comes before anything is set aside")
        #expect(other.primary?.action == .setAside(unsent: 12))

        let day = try #require(Calendar.current.date(from: DateComponents(year: 2025, month: 12, day: 3)))
        let removed = try message(.removed(RemovedDevice(since: day, canStillRead: true)))
        #expect(removed.title.hasPrefix("This iPhone was removed from the library on "))
        #expect(removed.primary?.action == .askAnotherDevice && removed.secondary?.action == .leave)

        let unreachable = try message(.unreachable)
        #expect(unreachable.title == "Can’t reach your library yet" && unreachable.primary?.action == .tryAgain)
    }

    /// Each full screen is a title, one or two sentences and a primary button: never an error with Retry.
    @Test func everyFullScreenIsAFewSentencesAndAButton() throws {
        let states: [LibraryState] = [.foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 0)),
                                      .foundRecords(FoundLibrary(canUsePasskey: true, unsentItems: 5)),
                                      .otherLibrary(OtherLibrary(unsentItems: 0)), .otherLibrary(OtherLibrary(unsentItems: 2)),
                                      .removed(RemovedDevice(since: nil, canStillRead: false)), .unreachable]
        for state in states {
            let screen = try message(state)
            #expect(!screen.title.isEmpty && (1...2).contains(screen.lines.count), "\(state)")
            #expect(screen.primary != nil, "\(state)")
            #expect(!screen.controls.contains { $0.title.localizedCaseInsensitiveContains("retry") }, "\(state)")
            #expect(Set(screen.controls.map(\.identifier)).count == screen.controls.count)
        }
    }

    // MARK: Journeys

    @Test func aNewPersonSeesOnlyTheApp() async {
        let flow = PreviewLibraryFlow(journey: .newPerson)
        #expect(screen(flow) == .welcome)
        await flow.start()
        #expect(screen(flow) == .content(nil))
        #expect(flow.protection == .thisDeviceOnly && flow.home == nil)
    }

    @Test func aSecondAppExplainsOnceThenAddsThePasskey() async {
        let flow = PreviewLibraryFlow(journey: .secondApp(otherApps: ["Tawny"]))
        await flow.start()
        #expect(screen(flow) == .content(.sharedWithOtherApps(otherApps: ["Tawny"], offersPasskey: true)))
        flow.cancelsNextPasskey = true
        await flow.addPasskey()
        #expect(flow.notice?.kind == .passkeyCancelled && flow.protection == .thisDeviceOnly, "a cancelled sheet changes nothing")
        flow.dismissNotice()
        await flow.addPasskey()
        #expect(flow.protection == .passkey && flow.home?.name == "LUFF" && flow.keys.contains { $0.kind == .passkey })
        flow.acknowledgeArrival()
        #expect(screen(flow) == .content(nil), "the sheet is shown once")
    }

    @Test func aNewDeviceWithAPasskeyIsWelcomedBack() async {
        let flow = PreviewLibraryFlow(journey: .newDeviceWithPasskey(itemsOnTheirWay: 743))
        await flow.start()
        #expect(screen(flow) == .content(.welcomedBack(itemsOnTheirWay: 743)))
        #expect(words.welcomeBack(itemsOnTheirWay: 743).line == "This iPhone now opens your library. No new account. 743 books are on their way.")
        flow.acknowledgeArrival()
        #expect(screen(flow) == .content(nil))
    }

    @Test func aNewDeviceWithoutAPasskeyWaitsUntilAnotherDeviceLetsItIn() async throws {
        let flow = PreviewLibraryFlow(journey: .newDeviceWaiting(approvers: ["Sam’s iPad"]))
        await flow.start()
        await flow.signInWithPasskey()
        #expect(flow.notice?.kind == .passkeyNotHere && screen(flow) == .content(nil), "no passkey here: a notice, never a dead end")
        flow.dismissNotice()
        await flow.askAnotherDevice()
        guard case .waiting(let waiting) = screen(flow) else { Issue.record("not waiting: \(flow.state)"); return }
        #expect(waiting.approvers == ["Sam’s iPad"] && waiting.link != nil)
        #expect(words.waiting(waiting).lines == ["Open Tawny on Sam’s iPad, choose Let a Device In in Library, and point it at this code."])
        await flow.checkAgain()
        #expect(screen(flow) == .waiting(waiting), "still waiting until the other device allows")
        flow.approveFromOtherDevice()
        await flow.checkAgain()
        #expect(screen(flow) == .content(.welcomedBack(itemsOnTheirWay: 743)))
        #expect(flow.checks == 2)
    }

    @Test func foundRecordsAreSetAsideNeverDeleted() async throws {
        let flow = PreviewLibraryFlow(journey: .foundRecords(unsentItems: 3))
        await flow.start()
        let found = try message(flow.state)
        let setAside = try #require(found.secondary)
        await setAside.action.perform(on: flow)
        #expect(screen(flow) == .content(nil) && flow.itemsSetAside == 3)
        #expect(words.setAsideConfirmation(unsent: 3).title == "Set aside 3 books?")
        #expect(words.setAsideConfirmation(unsent: 3).message == "They stay on this iPhone, apart from your library. Nothing is deleted.")
    }

    @Test func theLastKeyCannotBeRemovedAndADeviceIsLetInByItsCode() async throws {
        let flow = PreviewLibraryFlow(state: .open(.returning), protection: .thisDeviceOnly)
        let only = try #require(flow.keys.first)
        #expect(only.isLastOwner)
        await flow.removeKey(only.id)
        #expect(flow.keys.count == 1 && flow.notice?.kind == .couldNotFinish)
        #expect(await flow.read(code: "something else") == nil)
        let asking = try #require(await flow.read(code: "https://id.example/join#preview-request-1"))
        #expect(words.letIn(asking).title == "Let “Sam’s iPad” in?")
        #expect(words.letIn(asking).lines == ["It calls itself “Sam’s iPad”.", "It will read books and notes.", "It will change books."])
        await flow.allow(asking)
        #expect(flow.devices.contains { $0.name == "Sam’s iPad" && !$0.isThisDevice })
    }

    // MARK: Words

    @Test func noticesSayWhenAndDeviceNounsFollowThePlatform() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(words.notice(.homeBusy(retryAt: nil), now: now) == "Your home is busy. Tawny will try again in a moment.")
        #expect(words.notice(.homeBusy(retryAt: now.addingTimeInterval(600)), now: now).hasPrefix("Your home is busy. Tawny will try again at "))
        #expect(words.notice(.passkeyNotHere) == "No passkey for a library is on this iPhone.")
        let mac = LibraryFlowWords(appName: "Sepia", collection: "notes", items: "notes", device: "Mac")
        #expect(mac.nudgeTitle == "Your library lives on this Mac only")
        #expect(mac.rowStatus(protection: .thisDeviceOnly, home: nil, offline: false) == "On this Mac only")
        #expect(mac.removeDeviceConfirmation("Sam’s iPhone").message
                == "It will stop syncing straight away and cannot open your library again. What it already downloaded stays on it until it is erased.")
    }

    /// No user-facing string of the new screens uses a word the design keeps out: neither a string literal in their
    /// source nor a sentence the words make at run time. "Account" appears only as "No new account"; "Sign in" only on
    /// the quiet welcome control.
    @Test func forbiddenWordsAppearNowhere() throws {
        let forbidden = ["account", "accounts", "member", "members", "controller", "controllers", "grant", "grants", "namespace", "namespaces",
                         "invite", "invites", "pair", "pairing", "token", "tokens", "recovery phrase", "encryption", "encrypted", "register",
                         "log in", "credential", "credentials", "threshold", "enroll", "seed", "end-to-end", "decentralised", "self-custody",
                         "2FA", "sign up"]
        func offending(_ text: String) -> [String] {
            let cleared = text.replacingOccurrences(of: "No new account", with: "")
            return forbidden.filter { word in
                cleared.range(of: "\\b\(NSRegularExpression.escapedPattern(for: word))\\b", options: [.regularExpression, .caseInsensitive]) != nil
            }
        }
        // Every string literal in the new screens' source.
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ColophonSessionUI")
        let securityNotices: Set = ["GateModel.swift", "NoticesView.swift", "LibrarySessionSource.swift", "LibraryActionModel.swift"]
        let files = try FileManager.default.contentsOfDirectory(at: sources, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" && !securityNotices.contains($0.lastPathComponent) }
        #expect(files.count >= 10)
        let literal = try NSRegularExpression(pattern: #""(?:[^"\\\n]|\\.)*""#)
        var signIn = 0
        for file in files {
            let code = try String(contentsOf: file, encoding: .utf8).split(separator: "\n")
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.joined(separator: "\n")
            for match in literal.matches(in: code, range: NSRange(code.startIndex..., in: code)) {
                let text = String(code[Range(match.range, in: code)!])
                #expect(offending(text).isEmpty, "\(file.lastPathComponent): \(text)")
                if text.range(of: "\\bsign in\\b", options: [.regularExpression, .caseInsensitive]) != nil { signIn += 1 }
            }
        }
        #expect(signIn == 1, "\"Sign in\" is used once, on the quiet welcome control")
        // And every sentence the words build at run time.
        let key = LibraryKey(id: "k", kind: .passkey, name: "Passkey", made: Date(), lastUsed: Date(), changesKeys: true, isLastOwner: false)
        let access = LibraryAccess(id: "a", name: "Agent", reads: ["books"], changes: ["notes"], ends: Date(timeIntervalSinceNow: 86_400))
        let device = LibraryDevice(id: "d", name: "Mac", isThisDevice: false, added: Date(), lastSeen: Date())
        let waiting = WaitingForDevice(code: "c", link: nil, approvers: ["iPad"], canUsePasskey: true)
        let asking = DeviceAsking(id: "x", name: "iPad", reads: ["books"], changes: [])
        var sentences = words.arrivalLines(otherApps: ["Sepia"]) + words.arrivalLines(otherApps: []) + words.arrivalLines(otherApps: ["A", "B"])
        sentences += [words.welcomeBack(itemsOnTheirWay: 2).title, words.welcomeBack(itemsOnTheirWay: 2).line, words.nudgeTitle, words.nudgeLine,
                      words.noPasskeyHere, words.codeLabel, words.waitingFor([]), words.waitingFor(["iPad"]), words.stopped, words.homeNone,
                      words.keyLine(key), words.deviceLine(device), words.letInDone("iPad"),
                      words.rowStatus(protection: .passkey, home: LibraryHome(name: "LUFF", address: URL(string: "https://home.example")!, isDefault: true), offline: false)]
        for found in [FoundLibrary(canUsePasskey: true, unsentItems: 2), FoundLibrary(canUsePasskey: false, unsentItems: 0)] {
            sentences += [words.foundRecords(found).title] + words.foundRecords(found).lines
        }
        sentences += [words.otherLibrary(OtherLibrary(unsentItems: 4)).title] + words.otherLibrary(OtherLibrary(unsentItems: 4)).lines
        sentences += [words.removed(RemovedDevice(since: Date(), canStillRead: true)).title] + words.removed(RemovedDevice(since: nil, canStillRead: false)).lines
        sentences += [words.unreachable.title] + words.unreachable.lines + [words.waiting(waiting).title] + words.waiting(waiting).lines
        sentences += words.accessLines(access) + [words.letIn(asking).title] + words.letIn(asking).lines
        sentences += words.howItWorks.flatMap { [$0.title, $0.line] }
        sentences += [words.setAsideConfirmation(unsent: 2).title, words.setAsideConfirmation(unsent: 2).message,
                      words.leaveConfirmation.title, words.leaveConfirmation.message,
                      words.removeKeyConfirmation("Passkey").message, words.removeAccessConfirmation("Agent").message]
        for kind: LibraryNotice.Kind in [.notSyncing, .passkeyNotHere, .passkeyCancelled, .homeBusy(retryAt: nil), .couldNotFinish] {
            sentences.append(words.notice(kind))
        }
        for sentence in sentences { #expect(offending(sentence).isEmpty, "\(sentence)") }
    }
}

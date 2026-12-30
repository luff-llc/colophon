import Foundation
import Testing
@testable import ColophonSession

/// The shared library screens decide what to show from the flow's state alone (`LibraryFlowScreen`), and say it only in
/// the words the design allows. `PreviewLibraryFlow` walks the main journeys.
@MainActor struct LibraryFlowScreenTests {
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
        // Another library's records are the journey's: no full screen of controls of its own.
        #expect(LibraryFlowScreen.decide(.otherLibrary(OtherLibrary(unsentItems: 12)), words: words) == .journey)

        let day = try #require(Calendar.current.date(from: DateComponents(year: 2025, month: 12, day: 3)))
        var away = RemovedDevice(since: day, canStillRead: true)
        #expect(try message(.removed(away)).controls.map(\.action) == [.leave], "a library without a home can’t be asked")
        away.canAskAgain = true
        let removed = try message(.removed(away))
        #expect(removed.title.hasPrefix("This iPhone was removed from your library on "))
        #expect(removed.primary?.action == .askToBeLetInAgain && removed.secondary?.action == .leave)
        #expect(removed.secondary?.title == "Start a New Library Here", "leaving opens a new, empty library: the button says so")
        // A library with a passkey lets the removed device come back with a fresh key of its own.
        let comeBack = try message(.removed(RemovedDevice(since: day, canStillRead: true, canUsePasskey: true)))
        #expect(comeBack.primary?.action == .usePasskey && comeBack.primary?.title == "Use Passkey to Come Back")
        #expect(comeBack.secondary?.action == .leave && comeBack.lines.count == 2)

        let unreachable = try message(.unreachable)
        #expect(unreachable.title == "Can’t reach your library yet" && unreachable.primary?.action == .tryAgain)

        // A library that can't open for another reason says why, and offers a way out where waiting won't help.
        let gone = try message(.cannotOpen(.homeGone))
        #expect(gone.primary?.action == .leave && gone.secondary?.action == .tryAgain)
        // A damaged copy: a fresh one where the home has the library, and only then no way to leave.
        let fresh = try message(.cannotOpen(.copyDamaged(homeHasIt: true)))
        #expect(fresh.primary?.action == .getFreshCopy && fresh.primary?.title == "Get a Fresh Copy")
        #expect(!fresh.controls.contains { $0.action == .leave })
        let alone = try message(.cannotOpen(.copyDamaged(homeHasIt: false)))
        #expect(alone.primary?.action == .leave && !alone.controls.contains { $0.action == .getFreshCopy })
        #expect(alone.lines.joined().contains("can’t be opened again"))
        let update = try message(.cannotOpen(.updateRequired))
        #expect(update.primary?.action == .update && !update.controls.contains { $0.action == .leave })
    }

    /// Each full screen is a title, one or two sentences and a primary button: never an error with Retry.
    @Test func everyFullScreenIsAFewSentencesAndAButton() throws {
        let unread = PreviewLibraryFlow.unreadChoice
        // A copy that can't be read has a way on that changes nothing, and never offers to leave.
        let stopped = try message(.cannotOpen(.choiceUnread(unread)))
        #expect(stopped.primary?.action == .tryAgain && stopped.secondary?.action == .openWithoutUnread)
        #expect(!stopped.controls.contains { $0.action == .leave })
        let states: [LibraryState] = [.foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 0)),
                                      .foundRecords(FoundLibrary(canUsePasskey: true, unsentItems: 5)),
                                      .removed(RemovedDevice(since: nil, canStillRead: false)), .unreachable,
                                      .cannotOpen(.updateRequired), .cannotOpen(.keysUnavailable), .cannotOpen(.deviceFull),
                                      .cannotOpen(.homeGone), .cannotOpen(.testLibraryEnded(nil)), .cannotOpen(.other),
                                      .cannotOpen(.copyDamaged(homeHasIt: true)), .cannotOpen(.copyDamaged(homeHasIt: false)),
                                      .cannotOpen(.homeShowsLess), .cannotOpen(.choiceUnread(unread))]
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
        #expect(words.welcomeBack(itemsOnTheirWay: 743).line == "This iPhone now opens your library. 743 books are on their way.")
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
        #expect(words.waiting(waiting).lines == ["Open Tawny on Sam’s iPad, choose Let a Device In in Library, and point it at this code.",
                                                 "Your other device should show K7QF 9M2T XC4D before it lets this iPhone in. Choose They Match here when it does, and They Don’t Match when it shows anything else."])
        await flow.checkAgain()
        #expect(screen(flow) == .waiting(waiting), "still waiting until the other device allows")
        flow.approveFromOtherDevice()
        await flow.checkAgain()
        guard case .waiting(let letIn) = screen(flow) else { Issue.record("not waiting: \(flow.state)"); return }
        #expect(letIn.wasLetIn && words.waiting(letIn).title == LibraryFlowWords.Check.title)
        #expect(words.waiting(letIn).lines == ["K7QF 9M2T XC4D", "A library answered and says it let this iPhone in. It opens here once you say that your other device shows the same.",
                                              "If your other device shows anything else, or shows nothing like this, choose They Don’t Match."])
        await flow.joiningCheckMatches(letIn)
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
        #expect(await flow.read(code: "something else", from: .camera) == nil)
        let read = try #require(await flow.read(code: "https://id.example/join#preview-request-1", from: .relayed))
        #expect(words.letIn(read).title == "Let this device in?")
        #expect(words.letIn(read).lines == ["The device that is asking must show K7QF 9M2T XC4D. Look at it there, and let it in only if it shows the same.",
                                            "It calls itself “Sam’s iPad”.", "It will read books and notes.", "It will change books."])
        await flow.allow(read)
        #expect(!flow.devices.contains { $0.name == "Sam’s iPad" } && flow.notice?.kind == .checkNotCompared(name: "Sam’s iPad"))
        let asking = try #require(await flow.confirmCheck(of: read))
        #expect(words.letIn(asking).lines.last == "It will change books.")
        await flow.allow(asking)
        #expect(flow.devices.contains { $0.name == "Sam’s iPad" && !$0.isThisDevice })
    }

    /// A waiting change is finished only as the person read it, and only here once its wait is over.
    @Test func aWaitingChangeIsFinishedAsItWasRead() async throws {
        let flow = PreviewLibraryFlow()
        let change = PreviewLibraryFlow.sampleWaitingChange()
        var later = change
        later.finish = .later
        flow.waitingChanges = [later]
        await flow.finishChange(later)
        #expect(flow.notice?.kind == .changeWaiting(until: later.due) && flow.waitingChanges == [later])
        flow.waitingChanges = [change]
        var other = change
        other.does.putsOut = [.init(name: "Sam’s iPod")]
        await flow.finishChange(other)
        #expect(flow.notice?.kind == .changeReadsDifferently && flow.waitingChanges == [change])
        flow.dismissNotice()
        await flow.finishChange(change)
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil)
        await flow.finishChange(change)
        #expect(flow.notice?.kind == .changeNoLongerWaits)
        flow.waitingChanges = [later]
        await flow.stopChanges([other])
        #expect(flow.notice?.kind == .waitingChanged && flow.waitingChanges == [later])
        flow.dismissNotice()
        await flow.stopChanges([later])
        #expect(flow.waitingChanges.isEmpty && flow.notice == nil)
        var gone = later
        gone.id = "gone"
        flow.waitingChanges = [later]
        await flow.stopChanges([later, gone])
        #expect(flow.waitingChanges.isEmpty && flow.notice?.kind == .changesStopped(StoppedChanges(gone: ["gone"])))
        flow.waitingChanges = [later]
        await flow.stopAllChanges()
        #expect(flow.waitingChanges.isEmpty)
    }

    /// A yes to a record of `library` that the row can't tell of is not offered.
    @Test(arguments: ["app", "default", "connection", "aLaterKind"]) func aRecordOfTheLibraryItselfIsShownBeforeAYes(kind: String) {
        #expect(!LibrarySuggestion(id: "s", namespace: "library", from: "Helper", kind: kind, line: "A title").canAccept)
        #expect(LibrarySuggestion(id: "s", namespace: "notes", from: "Helper", kind: kind, line: "A title").canAccept)
        var named = LibrarySuggestion(id: "s", namespace: "library", from: "Helper", kind: kind, line: "A title")
        named.destination = LibraryApp(id: "helper", name: "Helper", publisher: "Someone", link: "helper://open")
        #expect(named.canAccept == ["app", "default"].contains(kind))
    }

    /// A yes to stop what waits covers what the person read.
    @Test func whatWaitsWasReadOrNot() {
        let one = PreviewLibraryFlow.sampleWaitingChange()
        var two = one, reads = one, ripe = one
        two = LibraryWaitingChange(id: "another", madeBy: one.madeBy, does: one.does, isRecorded: one.isRecorded, due: one.due, finish: one.finish)
        reads.does.putsOut = [.init(name: "Sam’s iPod")]
        ripe.finish = .later
        #expect(LibraryWaitingChange.same([one, two], [two, one]))
        #expect(LibraryWaitingChange.same([one], [ripe]), "only its wait is different")
        #expect(LibraryWaitingChange.same([one, two], [one]), "one of them waits no more")
        #expect(!LibraryWaitingChange.same([one], [one, two]))
        #expect(!LibraryWaitingChange.same([one], [reads]))
    }

    // MARK: Words

    /// A change that does everything a change can.
    private static var everything: LibraryWaitingChange {
        var does = LibraryWaitingChange.Effects()
        does.addsKeys = [.init(key: .init(name: "Tablet"), changesRules: true), .init(key: .init(name: "Desk"), changesRules: false, hasLimits: true)]
        does.removesKeys = [.init(name: "Laptop")]
        does.letsIn = [.init(name: "Phone")]
        does.putsOut = [.init(name: "Old phone"), .init(name: nil)]
        does.takesWriting = true
        does.givesMore = [.init(name: "Agent")]
        does.changesHomes = true
        does.newHomes = ["home.example"]
        return LibraryWaitingChange(id: "c", madeBy: .init(name: "Laptop"), does: does, isRecorded: true, due: Date(timeIntervalSince1970: 1), finish: .now)
    }

    /// Everything a change does is said, by name where there is one, and what can't be told is said too.
    @Test func aWaitingChangeIsSaidWhole() {
        #expect(words.effects(Self.everything.does) == [
            "Adds “Tablet” as a key that can change your library’s keys and rules.",
            "Adds “Desk” as a key.",
            "“Desk” can only let others in, within limits.",
            "Removes “Laptop” as a key.",
            "Lets in “Phone”.",
            "Ends access for “Old phone” and a device, app or agent without a name.",
            "Gives more access to “Agent”.",
            "Changes the homes that keep your library.",
            "Adds a home at home.example.",
            "It may change other rules of your library too, such as who may read or change each part and how long changes wait. That can’t be shown here."])
        var only = Self.everything
        only.does = .init()
        only.does.removesKeys = [.init(name: "Tablet")]
        only.does.mayDoMore = false
        #expect(words.waitingChange(only).lines == ["Removes “Tablet” as a key.", "Made by “Laptop”.", "Its wait is over."])
        only.madeBy.isThisDevice = true
        #expect(words.waitingChange(only).lines.contains("You made this change on this iPhone."))
        only.isRecorded = false
        #expect(words.waitingChange(only).lines.last?.hasPrefix("Your library’s home hasn’t recorded it yet") == true)
        var key = LibraryKey(id: "k", kind: .otherDevice, name: "Tablet", made: nil, lastUsed: nil, changesKeys: true, isLastOwner: false)
        key.isBeingRemoved = true
        key.isRemovedWithMore = true
        key.removingAt = Date(timeIntervalSince1970: 1)
        #expect(words.keyLine(key) == "Being removed with other changes: finish them in Waiting Changes")
        key.isOfRemovedDevice = true
        #expect(words.keyLine(key) == "Being removed with other changes: finish them in Waiting Changes")
        key.isBeingRemoved = false
        #expect(words.keyLine(key) == "Its device was removed")
    }

    @Test func noticesSayWhenAndDeviceNounsFollowThePlatform() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(words.notice(.homeBusy(retryAt: nil), now: now) == "Your home is busy. Try again in a few minutes.")
        #expect(words.notice(.homeBusy(retryAt: now.addingTimeInterval(600)), now: now).hasPrefix("Your home is busy. Tawny will try again at "))
        #expect(words.notice(.passkeyNotHere) == "No passkey for a library is on this iPhone.")
        let mac = LibraryFlowWords(appName: "Sepia", collection: "notes", items: "notes", device: "Mac")
        #expect(mac.nudgeTitle == "Your library lives on this Mac only")
        #expect(mac.rowStatus(.deviceOnly, home: nil) == "On this Mac only")
        #expect(mac.removeDeviceConfirmation(LibraryDevice(id: "a", name: "Sam’s iPhone", isThisDevice: false, added: nil, lastSeen: nil), unsent: nil).message
                == "Once removal syncs, it can’t receive updates or change your library. Files it already downloaded stay on it.")
    }

    /// The copy generated at runtime uses the library’s vocabulary.
    @Test func generatedCopyAvoidsForbiddenWords() {
        let forbidden = ["account", "accounts", "member", "members", "controller", "controllers", "grant", "grants", "namespace", "namespaces",
                         "invite", "invites", "pair", "pairing", "token", "tokens", "recovery phrase", "encryption", "encrypted", "register",
                         "log in", "credential", "credentials", "threshold", "enroll", "seed", "end-to-end", "decentralised", "self-custody",
                         "2FA", "sign up"]
        func offending(_ text: String) -> [String] {
            return forbidden.filter { word in
                text.range(of: "\\b\(NSRegularExpression.escapedPattern(for: word))\\b", options: [.regularExpression, .caseInsensitive]) != nil
            }
        }
        let key = LibraryKey(id: "k", kind: .passkey, name: "Passkey", made: Date(), lastUsed: Date(), changesKeys: true, isLastOwner: false)
        var access = LibraryAccess(id: "a", name: "Agent", reads: ["books"], changes: ["notes"], ends: Date(timeIntervalSinceNow: 86_400))
        access.services = nil
        var device = LibraryDevice(id: "d", name: "Mac", isThisDevice: false, added: Date(), lastSeen: Date())
        device.services = nil
        var waiting = WaitingForDevice(code: "c", link: nil, approvers: ["iPad"], canUsePasskey: true)
        waiting.check = PreviewLibraryFlow.sampleCheck
        var asking = DeviceAsking(id: "x", name: "iPad", kind: .agent, reads: ["books"], changes: [],
                                  services: [ServiceTerms(audience: "urn:a", purposes: ["x", "y"])])
        asking.allowedServices = [ServiceTerms(audience: "urn:a", purposes: ["x"])]
        asking.asksForMore = true
        asking.check = PreviewLibraryFlow.sampleCheck
        asking.comparesCheck = true
        var sentences = words.arrivalLines(otherApps: ["Sepia"]) + words.arrivalLines(otherApps: []) + words.arrivalLines(otherApps: ["A", "B"])
        sentences += [words.welcomeBack(itemsOnTheirWay: 2).title, words.welcomeBack(itemsOnTheirWay: 2).line, words.nudgeTitle, words.nudgeLine,
                      words.noPasskeyHere, words.codeLabel, words.waitingFor([]), words.waitingFor(["iPad"]), words.stopped, words.homeNone,
                      words.keyLine(key), words.deviceLine(device), words.letInDone("iPad"), words.letInDone(DeviceAsking(id: "x", name: "iPad", reads: [], changes: [])),
                      words.rowStatus(.synced(at: nil), home: LibraryHome(name: "LUFF", address: URL(string: "https://home.example")!, isDefault: true))]
        for found in [FoundLibrary(canUsePasskey: true, unsentItems: 2), FoundLibrary(canUsePasskey: false, unsentItems: 0)] {
            sentences += [words.foundRecords(found).title] + words.foundRecords(found).lines
        }
        sentences += [words.removed(RemovedDevice(since: Date(), canStillRead: true)).title] + words.removed(RemovedDevice(since: nil, canStillRead: false)).lines
        sentences += [words.unreachable.title] + words.unreachable.lines + [words.waiting(waiting).title] + words.waiting(waiting).lines
        sentences += [LetInProblem.comparingAnother, .tooManyTries, .notPlain].map { words.letInProblem($0) }
        sentences += words.accessLines(access) + [words.letIn(asking).title] + words.letIn(asking).lines
        sentences += words.howItWorks.flatMap { [$0.title, $0.line] }
        let unsent = words.unsent(LibraryUnsent(waiting: [LibraryUnsent.Waiting(id: "a", name: "iPad", count: 1), LibraryUnsent.Waiting(id: "b", name: "", count: 2, canRemoveHere: false)], count: 1, hidden: 2, unsettled: 1))
        #expect(unsent.lines.count == 5)
        sentences += [unsent.title] + unsent.lines
        sentences += [words.setAsideConfirmation(unsent: 2).title, words.setAsideConfirmation(unsent: 2).message,
                      words.leaveConfirmation.title, words.leaveConfirmation.message, words.leaveConfirmation(unsent: 2).message,
                      words.removeKeyConfirmation("Passkey").message, words.removeAccessConfirmation(access).message]
        access.makesThisDeviceAKey = true
        device.makesThisDeviceAKey = true
        sentences += [words.removeAccessConfirmation(access).message, words.removeDeviceConfirmation(device, unsent: nil).message]
        for kind: LibraryNotice.Kind in [.notSyncing, .passkeyNotHere, .passkeyCancelled, .homeBusy(retryAt: nil), .couldNotFinish, .deviceFull,
                                         .needsHomeFirst, .notAvailableYet, .keyPending, .passkeyCancelledMadeLibrary,
                                         .passkeyLibraryNotReached, .homeRefusedChanges(.homeFull),
                                         .homeRefusedChanges(.notPaidFor), .homeRefusedChanges(.accessEnded),
                                         .homeRefusedChanges(.other), .homeNeedsAccess, .homeAccessEnded, .purchaseUsedElsewhere,
                                         .homeFull, .notALibraryAddress,
                                         .joinFailed(.offline, restored: true), .joinFailed(.homeUnreachable, restored: false),
                                         .joinStopped(restored: true), .joinStopped(restored: false),
                                         .joiningCheckDiffered(restored: true), .joiningCheckDiffered(restored: false),
                                         .checkNotCompared(name: "iPad"), .checkTooLate(name: "iPad"), .checkDiffered(name: "iPad", kind: .device), .checkDiffered(name: "Sepia", kind: .agent),
                                         .letInNotSent(name: "iPad"), .letInWithLess(name: "iPad", sent: false), .letInWaits(name: "iPad", due: .now), .noServiceAllowed(name: "iPad"), .cannotLetIn, .hostedLookup(.unreachable),
                                         .hostedLookup(.noPurchase), .hostedLookup(.codeUsed), .hostedLookup(.notFound),
                                         .keyWaiting(name: "Passkey", until: Date().addingTimeInterval(3 * 86_400)),
                                         .keyWaiting(name: "Passkey", until: nil), .keyRemovalWaiting(name: "Yubi", until: nil),
                                         .changeNeedsProposal(until: nil), .waitsToBeLetIn(until: nil, again: true), .waitsToBeLetIn(until: Date().addingTimeInterval(86_400), again: false),
                                         .opensWithAnotherDevice(exists: true), .opensWithAnotherDevice(exists: false),
                                         .accessWaiting(name: "Agent", until: nil), .becameKey, .becameKeyAnd(.couldNotFinish, stillIn: "Sam’s iPhone"), .becameKeyAnd(.deviceMayHoldKey(name: "Mac"), stillIn: nil),
                                         .keyRemovedWithMore(name: "Yubi"), .deviceMayHoldKey(name: "Sam’s iPhone"), .deviceMayHoldKey(name: "Notes", key: "Owner", isApp: true),
                                         .removedDeviceKeyStays(device: "Sam’s iPhone", key: "Sam’s iPhone", isLastOwner: false),
                                         .removedDeviceKeyStays(device: "Sam’s iPhone", key: "Sam’s iPhone", isLastOwner: false, wasChosen: true),
                                         .removedDeviceKeyStays(device: "Sam’s iPhone", key: "Sam’s iPhone", isLastOwner: true), .changeWaiting(until: nil), .changeStaysWaiting,
                                         .changeReadsDifferently, .waitingChanged, .changesStopped(StoppedChanges(gone: ["a"], isAtHome: false, moreWaits: true)),
                                         .changesStopped(StoppedChanges(isAtHome: false)), .onlyBringInWaits, .changeNoLongerWaits, .changeNotFinishedHere,
                                         .homeNeedsUpdate(name: "LUFF"), .homeNeedsUpdate(name: "")] {
            sentences.append(words.notice(kind))
        }
        for finish: LibraryWaitingChange.Finish in [.now, .later, .elsewhere] {
            var change = Self.everything
            change.finish = finish
            sentences += [words.waitingChange(change).title] + words.waitingChange(change).lines + words.finishConfirmation(change).lines
        }
        for problem: LibraryProblem in [.updateRequired, .keysUnavailable, .deviceFull, .homeGone, .homeShowsLess, .testLibraryEnded(Date()), .other,
                                        .choiceUnread(UnreadChoice(pair: LibraryPair(source: "a", kept: "b"), unread: .kept, unreadName: "your library",
                                                                   otherName: "Reader’s library", needsUpdate: true, choiceKnown: true))] {
            sentences += [words.cannotOpen(problem).title] + words.cannotOpen(problem).lines
        }
        for phase: SessionPhase in [.updateRequired, .failed(error: .keysUnavailable(detail: "x")), .unavailable(reason: "namespace x"),
                                    .retry, .denied, .stopped(seq: 1, layout: nil)] {
            sentences += [words.phaseLine(phase)].compactMap { $0 }
        }
        let status: [LibrarySyncStatus] = [.synced(at: Date()), .offline(lastSynced: Date()), .refused(.homeFull, lastSynced: nil),
                                           .notAccepted(lastSynced: Date()), .updateNeeded(lastSynced: Date()), .removed(lastSynced: Date())]
        sentences += status.compactMap { words.syncLine($0) } + [words.testLibraryEnds(Date()), words.waitingChecked(Date()) ?? ""]
        sentences += [LibraryFlowWords.homeNeedsUpdate(LibraryHome(name: "LUFF", address: URL(string: "https://home.example")!, isDefault: true)),
                      LibraryFlowWords.homeUnreachable(lastSynced: Date())]
        let left = words.leavingBehind(LibraryLeavingBehind(who: [LibraryLeftBehind(id: "a", name: "iPad", app: "Sepia", version: "1.0", lastSeen: Date())]))
        let following = [LibraryFollowing.stopped(since: Date()), .needsUpdate(since: nil)].compactMap { words.followingLine($0, app: "Sepia") }
        sentences += [left.title, left.message, words.cannotFollow(since: Date()).title, NoticeWords.leavesBehind] + following
        for age in [LibraryAppAge.tooOld, .unknown] {
            var aged = asking
            aged.appAge = age
            sentences.append(words.appAge(aged) ?? "")
        }
        for canGiveBack in [true, false] {
            let ended = words.ownAccessEnded(LibraryOwnAccessEnded(removed: canGiveBack, since: Date(), canGiveBack: canGiveBack))
            sentences += [ended.title, ended.message] + [ended.action].compactMap { $0 }
        }
        for sentence in sentences { #expect(offending(sentence).isEmpty, "\(sentence)") }
    }
}

import Foundation

/// What a full-screen control asks the library flow to do.
public enum LibraryFlowAction: Hashable, Sendable {
    case usePasskey
    case askAnotherDevice
    /// Set this app's records aside and continue. `unsent` items are counted on the screen and in the confirmation; nil
    /// when the records do not say which items reached a home (the screens then say some may not have been sent).
    case setAside(unsent: Int?)
    case tryAgain
    /// Open the library that can be read, without the one that holds the person's decision. Records nothing.
    case openWithoutUnread
    /// Set the damaged copy here aside and get the library from its home again. Ask `LibraryFlowWords.freshCopyConfirmation` first.
    case getFreshCopy
    case leave
    /// A removed device asks its library to let it in again.
    case askToBeLetInAgain
    case stopWaiting
    /// Open the app's page in the App Store (or TestFlight). The screen does this; the flow has nothing to do.
    case update
}

/// One control: its words, its accessibility identifier, what it does.
public struct LibraryFlowControl: Hashable, Sendable, Identifiable {
    public let action: LibraryFlowAction
    public let title: String
    public let identifier: String
    public var id: String { identifier }
    init(_ action: LibraryFlowAction, _ title: String, _ identifier: String) {
        self.action = action; self.title = title; self.identifier = identifier
    }
}

/// A full screen for a state that is not open: a title, one or two sentences, a primary button, a quiet secondary one and,
/// at most, one more quiet way. Never an error, never a text field.
public struct LibraryFlowMessage: Hashable, Sendable {
    public let identifier: String
    public let symbol: String
    public let title: String
    public let lines: [String]
    public let primary: LibraryFlowControl?
    public let secondary: LibraryFlowControl?
    public let alternative: LibraryFlowControl?
    public var controls: [LibraryFlowControl] { [primary, alternative, secondary].compactMap { $0 } }
}

/// The one moment an open library earns on arrival, shown over the content once.
public enum LibraryFlowMoment: Hashable, Sendable {
    /// M2: the sheet that explains the apps share one library, and offers the passkey when there is none.
    case sharedWithOtherApps(otherApps: [String], offersPasskey: Bool)
    /// M3: a brief "Welcome back" line.
    case welcomedBack(itemsOnTheirWay: Int?)
}

/// What the gate shows, as a pure function of the flow's state.
public enum LibraryFlowScreen: Equatable, Sendable {
    /// The app's own welcome, while the device is read or a passkey is asked for. No spinner wall.
    case welcome
    /// The app's content, with at most one moment over it.
    case content(LibraryFlowMoment?)
    case message(LibraryFlowMessage)
    case waiting(WaitingForDevice)
    /// Another library's records are on this device: the app's journey screens, from Found (`LibraryFlow.journey`).
    case journey

    /// `canChangeKeys`: whether this device can add a passkey (`LibraryFlow.canChangeKeys`). Add Passkey is offered on
    /// arrival only where it can work.
    public static func decide(_ state: LibraryState, words: LibraryFlowWords, canAskAnotherDevice: Bool = true,
                              canChangeKeys: Bool = true) -> LibraryFlowScreen {
        typealias C = LibraryFlowWords.Controls
        switch state {
        case .starting, .signingIn: return .welcome
        case .open(.created), .open(.returning): return .content(nil)
        case .open(.sharedWithOtherApps(let apps, let protection)):
            return .content(.sharedWithOtherApps(otherApps: apps, offersPasskey: protection == .thisDeviceOnly && canChangeKeys))
        case .open(.welcomedBack(let count)): return .content(.welcomedBack(itemsOnTheirWay: count))
        case .waiting(let waiting): return .waiting(waiting)
        case .foundRecords(let found):
            let text = words.foundRecords(found, canAskAnotherDevice: canAskAnotherDevice)
            let setAside = LibraryFlowControl(.setAside(unsent: found.unsentItemsKnown ? found.unsentItems : nil), C.setAside, "library.found.setAside")
            if found.canUsePasskey {
                return .message(LibraryFlowMessage(identifier: "library.found", symbol: "books.vertical", title: text.title, lines: text.lines,
                    primary: LibraryFlowControl(.usePasskey, C.usePasskey, "library.found.passkey"), secondary: setAside,
                    alternative: canAskAnotherDevice ? LibraryFlowControl(.askAnotherDevice, C.showCodeInstead, "library.found.code") : nil))
            }
            return .message(LibraryFlowMessage(identifier: "library.found", symbol: "books.vertical", title: text.title, lines: text.lines,
                primary: canAskAnotherDevice ? LibraryFlowControl(.askAnotherDevice, C.showCode, "library.found.code") : setAside,
                secondary: canAskAnotherDevice ? setAside : nil, alternative: nil))
        case .otherLibrary: return .journey
        case .removed(let removed):
            let text = words.removed(removed)
            // Leaving opens a new, empty library here: the button says so.
            let leave = LibraryFlowControl(.leave, C.startNewHere, "library.removed.leave")
            let comeBack = removed.canUsePasskey ? LibraryFlowControl(.usePasskey, C.comeBackWithPasskey, "library.removed.passkey") : nil
            let ask = removed.canAskAgain ? LibraryFlowControl(.askToBeLetInAgain, C.askToRejoin, "library.removed.rejoin") : nil
            return .message(LibraryFlowMessage(identifier: "library.removed", symbol: "rectangle.portrait.slash", title: text.title, lines: text.lines,
                primary: comeBack ?? ask ?? leave, secondary: comeBack == nil && ask == nil ? nil : leave,
                alternative: comeBack == nil ? nil : ask))
        case .unreachable:
            let text = words.unreachable
            return .message(LibraryFlowMessage(identifier: "library.unreachable", symbol: "wifi.slash", title: text.title, lines: text.lines,
                primary: LibraryFlowControl(.tryAgain, C.tryAgain, "library.unreachable.tryAgain"), secondary: nil, alternative: nil))
        case .cannotOpen(let problem):
            let text = words.cannotOpen(problem)
            let tryAgain = LibraryFlowControl(.tryAgain, C.tryAgain, "library.problem.tryAgain")
            let leave = problem.canLeave ? LibraryFlowControl(.leave, C.leaveLibrary, "library.problem.leave") : nil
            let (identifier, symbol): (String, String) = switch problem {
            case .updateRequired: ("library.problem.update", "arrow.down.app")
            case .keysUnavailable: ("library.problem.keys", "lock")
            case .deviceFull: ("library.problem.full", "externaldrive.badge.xmark")
            case .homeGone: ("library.problem.homeGone", "house.slash")
            case .homeShowsLess: ("library.problem.homeShowsLess", "clock.arrow.circlepath")
            case .testLibraryEnded: ("library.problem.testEnded", "calendar.badge.clock")
            case .copyDamaged: ("library.problem.damaged", "exclamationmark.triangle")
            case .choiceUnread: ("library.problem.choiceUnread", "books.vertical")
            case .other: ("library.problem", "books.vertical")
            }
            switch problem {
            case .updateRequired:
                return .message(LibraryFlowMessage(identifier: identifier, symbol: symbol, title: text.title, lines: text.lines,
                    primary: LibraryFlowControl(.update, C.update(words.appName), "library.problem.update.open"),
                    secondary: tryAgain, alternative: nil))
            case .copyDamaged(homeHasIt: true):
                return .message(LibraryFlowMessage(identifier: identifier, symbol: symbol, title: text.title, lines: text.lines,
                    primary: LibraryFlowControl(.getFreshCopy, C.freshCopy, "library.problem.freshCopy"), secondary: tryAgain, alternative: nil))
            case .homeGone, .testLibraryEnded, .copyDamaged:
                // Waiting won't bring the home back: leaving is the way on, and the library stays readable aside.
                return .message(LibraryFlowMessage(identifier: identifier, symbol: symbol, title: text.title, lines: text.lines,
                    primary: leave, secondary: tryAgain, alternative: nil))
            case .choiceUnread:
                return .message(LibraryFlowMessage(identifier: identifier, symbol: symbol, title: text.title, lines: text.lines,
                    primary: tryAgain,
                    secondary: LibraryFlowControl(.openWithoutUnread, C.openWithoutUnread, "library.problem.openWithout"),
                    alternative: nil))
            case .keysUnavailable, .deviceFull, .homeShowsLess, .other:
                return .message(LibraryFlowMessage(identifier: identifier, symbol: symbol, title: text.title, lines: text.lines,
                    primary: tryAgain, secondary: leave, alternative: nil))
            }
        }
    }
}

extension LibraryFlowAction {
    /// What the control calls on the flow. The set-aside confirmation is asked by the view before this runs.
    @MainActor public func perform(on flow: any LibraryFlow) async {
        switch self {
        case .usePasskey: await flow.signInWithPasskey()
        case .askAnotherDevice: await flow.askAnotherDevice()
        case .setAside: await flow.setAsideAndContinue()
        case .tryAgain: await flow.start()
        case .openWithoutUnread: await flow.openWithoutUnread()
        case .getFreshCopy: await flow.getFreshCopy()
        case .leave: await flow.leave()
        case .askToBeLetInAgain: await flow.askToBeLetInAgain(withPasskey: false)
        case .stopWaiting: await flow.stopWaiting()
        case .update: return
        }
    }
}

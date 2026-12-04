import ColophonSession
import Foundation

/// What a full-screen control does. `LibraryFlowGate` calls the flow with it; nothing else is wired in the view.
public enum LibraryFlowAction: Hashable, Sendable {
    case usePasskey
    case confirmNoHome
    case cancelNoHome
    case askAnotherDevice
    /// Set this app's records aside and continue. `unsent` items are counted on the screen and in the confirmation; nil
    /// when the records do not say which items reached a home (the screens then say some may not have been sent).
    case setAside(unsent: Int?)
    case tryAgain
    case leave
    case stopWaiting
}

/// One control: its words, its accessibility identifier, what it does.
public struct LibraryFlowControl: Hashable, Sendable, Identifiable {
    public var action: LibraryFlowAction
    public var title: String
    public var identifier: String
    public var id: String { identifier }
    public init(_ action: LibraryFlowAction, _ title: String, _ identifier: String) {
        self.action = action; self.title = title; self.identifier = identifier
    }
}

/// A full screen for a state that is not open: a title, one or two sentences, a primary button, a quiet secondary one and,
/// at most, one more quiet way. Never an error, never a text field.
public struct LibraryFlowMessage: Hashable, Sendable {
    public var identifier: String
    public var symbol: String
    public var title: String
    public var lines: [String]
    public var primary: LibraryFlowControl?
    public var secondary: LibraryFlowControl?
    public var alternative: LibraryFlowControl?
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

    public static func decide(_ state: LibraryState, words: LibraryFlowWords, canAskAnotherDevice: Bool = true) -> LibraryFlowScreen {
        typealias C = LibraryFlowWords.Controls
        switch state {
        case .starting, .signingIn: return .welcome
        case .foundSharedLibrary:
            return .message(LibraryFlowMessage(identifier: "library.shared", symbol: "books.vertical",
                title: LibraryFlowWords.sharedLibraryTitle, lines: [LibraryFlowWords.sharedLibraryLine],
                primary: LibraryFlowControl(.usePasskey, C.usePasskey, "library.shared.passkey"),
                secondary: LibraryFlowControl(.setAside(unsent: 0), C.startFresh, "library.shared.startFresh"),
                alternative: nil))
        case .confirmNoHome:
            return .message(LibraryFlowMessage(identifier: "library.noHome", symbol: "exclamationmark.shield",
                title: LibraryFlowWords.noHomeJoinTitle, lines: [LibraryFlowWords.noHomeJoinWarning],
                primary: LibraryFlowControl(.confirmNoHome, C.unlock, "library.noHome.open"),
                secondary: LibraryFlowControl(.cancelNoHome, C.cancel, "library.noHome.cancel"),
                alternative: nil))
        case .open(.created), .open(.returning): return .content(nil)
        case .open(.sharedWithOtherApps(let apps, let protection)):
            return .content(.sharedWithOtherApps(otherApps: apps, offersPasskey: protection == .thisDeviceOnly))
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
        case .otherLibrary(let other):
            let text = words.otherLibrary(other)
            return .message(LibraryFlowMessage(identifier: "library.other", symbol: "tray.2", title: text.title, lines: text.lines,
                primary: LibraryFlowControl(.setAside(unsent: other.unsentItemsKnown ? other.unsentItems : nil), C.keepAside, "library.other.keepAside"),
                secondary: nil, alternative: nil))
        case .removed(let removed):
            let text = words.removed(removed, canAskAnotherDevice: canAskAnotherDevice)
            let leave = LibraryFlowControl(.leave, C.leave, "library.removed.leave")
            return .message(LibraryFlowMessage(identifier: "library.removed", symbol: "rectangle.portrait.slash", title: text.title, lines: text.lines,
                primary: canAskAnotherDevice ? LibraryFlowControl(.askAnotherDevice, C.askToRejoin, "library.removed.rejoin") : leave,
                secondary: canAskAnotherDevice ? leave : nil, alternative: nil))
        case .unreachable:
            let text = words.unreachable
            return .message(LibraryFlowMessage(identifier: "library.unreachable", symbol: "wifi.slash", title: text.title, lines: text.lines,
                primary: LibraryFlowControl(.tryAgain, C.tryAgain, "library.unreachable.tryAgain"), secondary: nil, alternative: nil))
        }
    }
}

extension LibraryFlowAction {
    /// What the control calls on the flow. The set-aside confirmation is asked by the view before this runs.
    @MainActor func perform(on flow: any LibraryFlow) async {
        switch self {
        case .usePasskey: await flow.signInWithPasskey()
        case .confirmNoHome: await flow.confirmNoHomeJoin()
        case .cancelNoHome: flow.cancelNoHomeJoin()
        case .askAnotherDevice: await flow.askAnotherDevice()
        case .setAside: await flow.setAsideAndContinue()
        case .tryAgain: await flow.start()
        case .leave: await flow.leave()
        case .stopWaiting: await flow.stopWaiting()
        }
    }
}

import ColophonHosts
import ColophonKeys
import ColophonSession
import SwiftUI
import Typecase

/// The one entry an app needs for the person's library. It starts the flow, shows the app's own welcome while the device is
/// read or a passkey is asked for, the app's content once the library is open, and one screen for each other state. The
/// SDK decides the state (`LibraryFlow`); this view only renders it and calls the flow's methods.
///
///     LibraryFlowGate(flow: flow, presentation: presentation) { MyWelcome() } content: { MyContent() }
public struct LibraryFlowGate<Welcome: View, Content: View>: View {
    private let flow: any LibraryFlow
    private let presentation: LibraryFlowPresentation
    private let backgroundLock: BackgroundLock
    private let welcome: () -> Welcome
    private let content: () -> Content
    @State private var started = false
    @State private var streams: SessionStreams?
    /// The window passkey sheets are asked from.
    @State private var passkeyWindow = WebAuthnPresentationContext()
    /// The set-aside waiting for confirmation, with its count when known.
    @State private var confirmingSetAside: PendingSetAside?
    @State private var confirmingLeave = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// `backgroundLock` is when the open session is locked after the scene leaves the front: at once by default, after a
    /// delay, or `.never`. Coming back opens it again (silent for a key in the Secure Enclave).
    public init(flow: any LibraryFlow, presentation: LibraryFlowPresentation, backgroundLock: BackgroundLock = .immediately,
                @ViewBuilder welcome: @escaping () -> Welcome, @ViewBuilder content: @escaping () -> Content) {
        self.flow = flow; self.presentation = presentation; self.backgroundLock = backgroundLock
        self.welcome = welcome; self.content = content
    }

    private var words: LibraryFlowWords { presentation.words }
    private var openSession: ColophonSession? {
        guard case .open = flow.state else { return nil }
        return flow.session
    }
    private var screen: LibraryFlowScreen {
        LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice)
    }

    public var body: some View {
        let screen = self.screen
        ZStack {
            switch screen {
            case .welcome:
                welcome().transition(.opacity)
            case .content(let moment):
                LibraryOpenContent(flow: flow, presentation: presentation, moment: moment, welcome: welcome, content: content)
                    .transition(.opacity)
            case .message(let message):
                LibraryMessageScreen(message: message, presentation: presentation, working: flow.isWorking, perform: perform)
                    .transition(.opacity)
            case .waiting(let waiting):
                LibraryWaitingView(flow: flow, waiting: waiting, presentation: presentation)
                    .transition(.opacity)
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.3), value: screen.kind)
        .safeAreaInset(edge: .top, spacing: 0) {
            if let notice = flow.notice {
                LibraryNoticeBanner(notice: notice, words: words, flow: flow)
                    .padding(.horizontal, 12).padding(.top, 4)
                    .transition(reduceMotion ? .opacity : .move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(reduceMotion ? nil : .spring(duration: 0.35), value: flow.notice)
        .actionAccent(presentation.accent)
        .task {
            guard !started else { return }
            started = true
            // The quiet passkey attempt needs this view's window; without it a returning person would be given a new
            // library instead of their own.
            for _ in 0..<100 where !passkeyWindow.isReady { try? await Task.sleep(for: .milliseconds(20)) }
            await flow.start()
        }
        .webAuthnAmbientPresentation(passkeyWindow)
        .onChange(of: openSession.map { ObjectIdentifier($0) }) {
            streams?.stop()
            streams = openSession.map { SessionStreams(session: $0) }
        }
        .onDisappear {
            streams?.stop()
            streams = nil
        }
        .onAppear {
            if streams == nil, let openSession { streams = SessionStreams(session: openSession) }
        }
        .task(id: scenePhase) { await sceneChanged() }
        .confirmationDialog(confirmingSetAside.map { words.setAsideConfirmation(unsent: $0.unsent).title } ?? "",
                            isPresented: Binding(get: { confirmingSetAside != nil }, set: { if !$0 { confirmingSetAside = nil } }),
                            titleVisibility: .visible) {
            Button(LibraryFlowWords.Controls.setAside) { Task { await flow.setAsideAndContinue() } }
                .accessibilityIdentifier("library.setAside.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: {
            Text(confirmingSetAside.map { words.setAsideConfirmation(unsent: $0.unsent).message } ?? "")
        }
        .confirmationDialog(words.leaveConfirmation.title, isPresented: $confirmingLeave, titleVisibility: .visible) {
            Button(words.leaveConfirmation.button, role: .destructive) { Task { await flow.leave() } }
                .accessibilityIdentifier("library.leave.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { Text(words.leaveConfirmation(unsent: flow.unsentItemsIfLeft).message) }
    }

    private func perform(_ action: LibraryFlowAction) {
        switch action {
        case .setAside(let unsent) where unsent ?? 1 > 0: confirmingSetAside = PendingSetAside(unsent: unsent)
        case .leave: confirmingLeave = true
        default: Task { await action.perform(on: flow) }
        }
    }

    private func sceneChanged() async {
        let scene: GateScene = switch scenePhase { case .active: .active; case .background: .background; default: .inactive }
        if scene == .active, flow.state == .unreachable, started { await flow.start(); return }
        guard case .open = flow.state, let session = flow.session else { return }
        if scene == .active { streams?.foreground() }
        switch GateModel.sceneStep(scene, phase: session.phase, policy: backgroundLock) {
        case .lock(let delay):
            if delay > .zero { try? await Task.sleep(for: delay) }
            guard !Task.isCancelled else { return }
            await session.lock()
        case .unlock: await session.unlock()
        case .refresh: await session.refresh()
        case .nothing: break
        }
    }
}

private struct PendingSetAside { let unsent: Int? }

extension LibraryFlowScreen {
    /// One value per kind of screen, for the cross-fade between them (the moment and the waiting code change in place).
    var kind: Int {
        switch self { case .welcome: 0; case .content: 1; case .message: 2; case .waiting: 3 }
    }
}

/// The content of an open library, with what an open library may show over it: the arrival moment, the quiet status
/// line, the security notices of the session, and a cover while the session is locked.
struct LibraryOpenContent<Welcome: View, Content: View>: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    let moment: LibraryFlowMoment?
    let welcome: () -> Welcome
    let content: () -> Content
    @State private var arrivalPresented = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var words: LibraryFlowWords { presentation.words }
    private var locked: Bool { flow.session?.phase == .locked }

    var body: some View {
        VStack(spacing: 0) {
            // Above the content, not over it: an app's own navigation bar starts below these.
            VStack(spacing: 8) {
                if case .welcomedBack(let count) = moment {
                    LibraryWelcomeBackBanner(words: words, itemsOnTheirWay: count) { flow.acknowledgeArrival() }
                        .transition(reduceMotion ? .opacity : .move(edge: .top).combined(with: .opacity))
                }
                if flow.isOffline, flow.notice?.kind != .notSyncing {
                    LibraryStatusPill(text: LibraryFlowWords.notSyncing, symbol: "icloud.slash")
                }
                if case .stopped = flow.session?.phase {
                    LibraryStatusPill(text: words.stopped, symbol: "arrow.down.app")
                }
                if let session = flow.session { NoticesView(session: session) }
            }
            .padding(.horizontal, 12)
            .animation(reduceMotion ? nil : .spring(duration: 0.35), value: moment)
            content()
                .accessibilityHidden(locked)
        }
            .overlay {
                if locked {
                    ZStack(alignment: .bottom) {
                        welcome()
                        PrimaryActionButton(title: LibraryFlowWords.Controls.unlock, identifier: "library.unlock") {
                            Task { await flow.session?.unlock() }
                        }
                        .padding(28)
                    }
                    .background(.background)
                }
            }
            .onAppear { arrivalPresented = isArrivalSheet }
            .onChange(of: moment) { arrivalPresented = isArrivalSheet }
            .sheet(isPresented: $arrivalPresented, onDismiss: { if isArrivalSheet { flow.acknowledgeArrival() } }) {
                if case .sharedWithOtherApps(let apps, let offers) = moment {
                    LibraryArrivalSheet(flow: flow, presentation: presentation, otherApps: apps, offersPasskey: offers) {
                        arrivalPresented = false
                    }
                }
            }
    }

    private var isArrivalSheet: Bool {
        if case .sharedWithOtherApps = moment { true } else { false }
    }
}

/// A full screen for a state that is not open, rendered from its value.
struct LibraryMessageScreen: View {
    let message: LibraryFlowMessage
    let presentation: LibraryFlowPresentation
    let working: Bool
    let perform: (LibraryFlowAction) -> Void

    var body: some View {
        CenteredScreen(artwork: presentation.artwork, symbol: message.symbol, title: message.title, lines: message.lines,
                            identifier: message.identifier) {
            EmptyView()
        } actions: {
            if let primary = message.primary {
                PrimaryActionButton(title: primary.title, identifier: primary.identifier, working: working) { perform(primary.action) }
            }
            if let alternative = message.alternative {
                QuietActionButton(title: alternative.title, identifier: alternative.identifier) { perform(alternative.action) }
            }
            if let secondary = message.secondary {
                QuietActionButton(title: secondary.title, identifier: secondary.identifier, secondaryStyle: true) { perform(secondary.action) }
            }
        }
        .disabled(working)
    }
}

/// A notice: one sentence, at most one next step, and a way to dismiss it.
struct LibraryNoticeBanner: View {
    let notice: LibraryNotice
    let words: LibraryFlowWords
    let flow: any LibraryFlow

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(.secondary).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(words.notice(notice.kind)).font(.subheadline).fixedSize(horizontal: false, vertical: true)
                if notice.kind == .passkeyNotHere, flow.canAskAnotherDevice {
                    Button(LibraryFlowWords.SignIn.askAnother) {
                        flow.dismissNotice()
                        Task { await flow.askAnotherDevice() }
                    }
                    .font(.subheadline.weight(.semibold))
                    .buttonStyle(.plain).foregroundStyle(.tint)
                    .accessibilityIdentifier("library.notice.askAnother")
                }
            }
            Spacer(minLength: 0)
            Button { flow.dismissNotice() } label: {
                Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                    .frame(width: 28, height: 28).contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(LibraryFlowWords.noticeDismiss)
            .accessibilityIdentifier("library.notice.dismiss")
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(.regularMaterial, in: .rect(cornerRadius: 16, style: .continuous))
        .shadow(color: .black.opacity(0.08), radius: 8, y: 2)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("library.notice")
    }

    private var symbol: String {
        switch notice.kind {
        case .notSyncing: "icloud.slash"
        case .passkeyNotHere, .passkeyNotForLibrary, .passkeyForAnotherLibrary: "person.badge.key"
        case .passkeyCancelled: "info.circle"
        case .homeBusy: "clock"
        case .homeNeedsSecondKey: "person.badge.key"
        case .homeAddressInvalid, .homeRefused, .homeCannotRemove: "exclamationmark.circle"
        case .couldNotFinish, .needsHomeFirst, .notAvailableYet, .keyPending: "info.circle"
        }
    }
}

/// "Welcome back" after this device was let in: the count on its way, gone by itself after a few seconds.
struct LibraryWelcomeBackBanner: View {
    let words: LibraryFlowWords
    let itemsOnTheirWay: Int?
    let done: () -> Void
    @Environment(\.accessibilityVoiceOverEnabled) private var voiceOver

    var body: some View {
        let text = words.welcomeBack(itemsOnTheirWay: itemsOnTheirWay)
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "checkmark.circle.fill").font(.title2).foregroundStyle(.tint).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(text.title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(text.line).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button(action: done) {
                Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                    .frame(width: 28, height: 28).contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(LibraryFlowWords.noticeDismiss)
        }
        .surfaceCard()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("library.welcomeBack")
        .task {
            // Long enough to read; VoiceOver users dismiss it themselves.
            guard !voiceOver else { return }
            try? await Task.sleep(for: .seconds(8))
            guard !Task.isCancelled else { return }
            done()
        }
    }
}

/// A quiet line at the top of the content: "Not syncing", or that the app needs an update.
struct LibraryStatusPill: View {
    let text: String
    let symbol: String
    var body: some View {
        Label(text, systemImage: symbol)
            .font(.footnote.weight(.medium))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12).padding(.vertical, 6)
            .background(.regularMaterial, in: .capsule)
            .accessibilityIdentifier("library.status")
    }
}

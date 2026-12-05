import ColophonSession
import SwiftUI
import Typecase

/// For the app's own welcome: one quiet line, "Already have a library? Sign in". It asks for a passkey; when none is on
/// this device it offers to let this device in from another one instead. Place it under the welcome's main button.
public struct LibrarySignInControl: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var noPasskey = false
    @State private var confirming = false

    public init(flow: any LibraryFlow, presentation: LibraryFlowPresentation) {
        self.flow = flow; self.presentation = presentation
    }

    /// Offered where there is nothing to lose by it: no library yet, or one that lives on this device alone.
    private var offered: Bool { flow.session == nil || (flow.home == nil && flow.protection == .thisDeviceOnly) }

    private func signIn() {
        Task {
            noPasskey = false
            await flow.signInWithPasskey()
            if flow.notice?.kind == .passkeyNotHere {
                flow.dismissNotice()
                noPasskey = true
            }
        }
    }

    public var body: some View {
        if offered { control }
    }

    private var control: some View {
        VStack(spacing: 6) {
            if noPasskey {
                Text(presentation.words.noPasskeyHere)
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    .accessibilityIdentifier("library.signIn.noPasskey")
            }
            if noPasskey, flow.canAskAnotherDevice {
                Button(LibraryFlowWords.SignIn.askAnother) {
                    noPasskey = false
                    Task { await flow.askAnotherDevice() }
                }
                .font(.callout.weight(.semibold))
                .buttonStyle(.plain).foregroundStyle(.tint)
                .frame(minHeight: 44)
                .accessibilityIdentifier("library.signIn.askAnother")
            } else {
                Button {
                    // What is already on this device is not carried into the other library: say so first.
                    if flow.session != nil, flow.unsentItemsIfLeft ?? 1 > 0 { confirming = true } else { signIn() }
                } label: {
                    if flow.state == .signingIn {
                        ProgressView().frame(minHeight: 44)
                    } else {
                        Text("\(Text(LibraryFlowWords.SignIn.prompt).foregroundStyle(.secondary)) \(Text(LibraryFlowWords.SignIn.action).fontWeight(.semibold).foregroundStyle(presentation.accent))")
                            .font(.callout)
                            .multilineTextAlignment(.center)
                            .frame(minHeight: 44)
                            .contentShape(.rect)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(LibraryFlowWords.SignIn.prompt + " " + LibraryFlowWords.SignIn.action)
                .accessibilityIdentifier("library.signIn")
            }
        }
        .disabled(flow.isWorking)
        .actionAccent(presentation.accent)
        .confirmationDialog(presentation.words.signInConfirmation.title, isPresented: $confirming, titleVisibility: .visible) {
            Button(presentation.words.signInConfirmation.button) { signIn() }
                .accessibilityIdentifier("library.signIn.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { Text(presentation.words.signInConfirmation(unsent: flow.unsentItemsIfLeft).message) }
    }
}

/// M5: "Your library lives on this iPhone only". A card for the app's own list, shown when the flow says the nudge is due
/// and the library has one key; dismissible. It tells the flow it was shown, so it comes back at most as often as the SDK
/// allows. Place it at the top of the app's main list (in a `List`, as its own row with a clear background and no separator).
public struct LibraryPasskeyNudge: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var showing = false
    @State private var addingPasskey = false
    @State private var howItWorks = false

    public init(flow: any LibraryFlow, presentation: LibraryFlowPresentation) {
        self.flow = flow; self.presentation = presentation
    }

    private var due: Bool { flow.passkeyNudgeDue && flow.protection == .thisDeviceOnly }

    public var body: some View {
        // A zero-height placeholder while hidden, so the card can learn that it is on screen.
        Group {
            if showing && flow.protection == .thisDeviceOnly {
                card
            } else {
                Color.clear.frame(height: 0).accessibilityHidden(true)
            }
        }
        .onAppear { reveal() }
        .onChange(of: due) { reveal() }
        .sheet(isPresented: $addingPasskey, onDismiss: { if flow.protection != .thisDeviceOnly { showing = false } }) {
            LibraryAddPasskeySheet(flow: flow, presentation: presentation)
        }
        .sheet(isPresented: $howItWorks) {
            NavigationStack { LibraryHowItWorksView(words: presentation.words) }
                .actionAccent(presentation.accent)
                #if os(macOS)
                .frame(minWidth: 420, minHeight: 420)
                #endif
        }
    }

    private func reveal() {
        guard due, !showing else { return }
        showing = true
        flow.passkeyNudgeShown()
    }

    private var card: some View {
        let words = presentation.words
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Label {
                    Text(words.nudgeTitle).font(.headline).fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "iphone.gen3").foregroundStyle(.orange)
                }
                .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                Button { showing = false } label: {
                    Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                        .frame(width: 28, height: 28).contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(LibraryFlowWords.nudgeDismiss)
                .accessibilityIdentifier("library.nudge.dismiss")
            }
            Text(words.nudgeLine).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 16) { addButton; howButton }
                VStack(alignment: .leading, spacing: 4) { addButton; howButton }
            }
            .padding(.top, 2)
        }
        .surfaceCard()
        .actionAccent(presentation.accent)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("library.nudge")
    }

    private var addButton: some View {
        Button(LibraryFlowWords.nudgePrimary) { addingPasskey = true }
            .buttonStyle(.borderedProminent).buttonBorderShape(.capsule)
            .accessibilityIdentifier("library.nudge.addPasskey")
    }

    private var howButton: some View {
        Button(LibraryFlowWords.Arrival.howItWorks) { howItWorks = true }
            .buttonStyle(.plain).foregroundStyle(.tint).font(.callout.weight(.medium)).frame(minHeight: 44)
            .accessibilityIdentifier("library.nudge.howItWorks")
    }
}

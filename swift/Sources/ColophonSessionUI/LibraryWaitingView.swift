import ColophonSession
import SwiftUI
import Typecase

/// This device asked to be let in. The code is a large QR on a white card, with the screen at full brightness; a device
/// that has the library scans it and allows. The screen checks by itself while it is visible and when the app comes back
/// to the front: there is no "Check Again".
struct LibraryWaitingView: View {
    let flow: any LibraryFlow
    let waiting: WaitingForDevice
    let presentation: LibraryFlowPresentation
    /// How often to ask whether this device was let in while the screen is in front.
    var interval: Duration = .seconds(4)
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var typeSize

    private var words: LibraryFlowWords { presentation.words }

    var body: some View {
        let text = words.waiting(waiting)
        CenteredScreen(artwork: nil, symbol: "", title: text.title, lines: text.lines, identifier: "library.waiting") {
            VStack(spacing: 14) {
                // The code carries its own white quiet zone; the card is only its rounded edge and a soft shadow.
                LibraryQRCode(text: waiting.code, label: words.codeLabel)
                    .clipShape(.rect(cornerRadius: 22, style: .continuous))
                    .shadow(color: .black.opacity(0.14), radius: 18, y: 6)
                    .frame(maxWidth: typeSize.isAccessibilitySize ? 360 : 300)
                    .libraryFullBrightness()
                    .accessibilityIdentifier("library.waiting.code")
                LibraryWaitingLine(text: words.waitingFor(waiting.approvers), animate: !reduceMotion && scenePhase == .active)
            }
            .padding(.vertical, 6)
        } actions: {
            if waiting.canUsePasskey {
                PrimaryActionButton(title: LibraryFlowWords.Controls.usePasskey, identifier: "library.waiting.passkey",
                                     working: flow.isWorking) {
                    Task { await flow.signInWithPasskey() }
                }
            }
            if let link = waiting.link {
                ShareLink(item: link) {
                    Label(LibraryFlowWords.Controls.shareLink, systemImage: "square.and.arrow.up")
                        .font(.callout.weight(.medium)).frame(minHeight: 44)
                }
                .buttonStyle(.plain).foregroundStyle(.tint)
                .accessibilityIdentifier("library.waiting.share")
            }
            QuietActionButton(title: LibraryFlowWords.Controls.cancel, identifier: "library.waiting.cancel", secondaryStyle: true) {
                Task { await flow.stopWaiting() }
            }
        }
        .task(id: scenePhase == .active) {
            guard scenePhase == .active else { return }
            await flow.checkAgain()
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled, scenePhase == .active else { return }
                if !flow.isWorking { await flow.checkAgain() }
            }
        }
    }
}

/// "Waiting for Sam's iPad", with a quiet pulse while the app is in front.
private struct LibraryWaitingLine: View {
    let text: String
    let animate: Bool
    @State private var pulse = false
    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(.tint).frame(width: 8, height: 8)
                .opacity(animate && pulse ? 0.25 : 1)
                .animation(animate ? .easeInOut(duration: 0.9).repeatForever(autoreverses: true) : nil, value: pulse)
                .accessibilityHidden(true)
            Text(text).font(.subheadline).foregroundStyle(.secondary)
        }
        .onAppear { pulse = true }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("library.waiting.approvers")
    }
}

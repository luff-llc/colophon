import ColophonSession
import SwiftUI
import Typecase

/// M2: the first launch of a second app on a device whose other app already made the library. One sheet over the app's
/// first screen: there is no new account, and one line on what is different. Then the passkey, or "Not now".
struct LibraryArrivalSheet: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    let otherApps: [String]
    let offersPasskey: Bool
    let close: () -> Void
    @State private var addingPasskey = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var words: LibraryFlowWords { presentation.words }

    var body: some View {
        NavigationStack {
            Group {
                if addingPasskey {
                    LibraryAddPasskeySteps(flow: flow, presentation: presentation, cancel: { addingPasskey = false }, finish: finish)
                        .transition(reduceMotion ? .opacity : .push(from: .trailing))
                } else {
                    intro.transition(reduceMotion ? .opacity : .push(from: .leading))
                }
            }
            .animation(reduceMotion ? nil : .spring(duration: 0.4), value: addingPasskey)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .actionAccent(presentation.accent)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
        .interactiveDismissDisabled(flow.isWorking)
        #if os(macOS)
        .frame(minWidth: 440, idealWidth: 480, minHeight: 520)
        #endif
    }

    private var intro: some View {
        CenteredScreen(artwork: nil, symbol: "books.vertical.fill", title: LibraryFlowWords.Arrival.title,
                            lines: words.arrivalLines(otherApps: otherApps), identifier: "library.arrival") {
            EmptyView()
        } actions: {
            if offersPasskey {
                PrimaryActionButton(title: LibraryFlowWords.Arrival.primary, identifier: "library.arrival.addPasskey") {
                    addingPasskey = true
                }
            } else {
                PrimaryActionButton(title: LibraryFlowWords.Arrival.primaryHasPasskey, identifier: "library.arrival.continue", action: finish)
            }
            // "Not now · How this works" on one line when it fits.
            if offersPasskey {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 10) {
                        notNow
                        Text(verbatim: "·").foregroundStyle(.tertiary).accessibilityHidden(true)
                        howItWorks
                    }
                    VStack(spacing: 0) { notNow; howItWorks }
                }
            } else {
                howItWorks
            }
        }
    }

    @ViewBuilder private var notNow: some View {
        if offersPasskey {
            QuietActionButton(title: LibraryFlowWords.Arrival.notNow, identifier: "library.arrival.notNow", secondaryStyle: true, action: finish)
        }
    }

    private var howItWorks: some View {
        NavigationLink {
            LibraryHowItWorksView(words: words)
        } label: {
            Text(LibraryFlowWords.Arrival.howItWorks).font(.callout.weight(.medium)).frame(minHeight: 44)
        }
        .buttonStyle(.plain).foregroundStyle(.tint)
        .accessibilityIdentifier("library.arrival.howItWorks")
    }

    private func finish() {
        flow.acknowledgeArrival()
        close()
    }
}

/// Adding the first passkey: one line before the system sheet, because it is the first time anything leaves the device;
/// then the system sheet (one Face ID); then the short confirmation. Used by the arrival sheet, the nudge and Keys.
struct LibraryAddPasskeySteps: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    let cancel: () -> Void
    let finish: () -> Void
    @State private var done = false
    @State private var tried = false

    var body: some View {
        if done {
            CenteredScreen(artwork: nil, symbol: "checkmark.circle.fill", title: LibraryFlowWords.AddPasskey.doneTitle,
                                lines: [LibraryFlowWords.AddPasskey.doneLine], identifier: "library.addPasskey.done") {
                EmptyView()
            } actions: {
                PrimaryActionButton(title: LibraryFlowWords.AddPasskey.doneButton, identifier: "library.addPasskey.finish", action: finish)
            }
        } else {
            CenteredScreen(artwork: nil, symbol: "person.badge.key.fill", title: LibraryFlowWords.AddPasskey.title,
                                lines: [LibraryFlowWords.AddPasskey.line], identifier: "library.addPasskey") {
                if tried, let notice = flow.notice {
                    Text(presentation.words.notice(notice.kind)).font(.footnote).foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .accessibilityIdentifier("library.addPasskey.notice")
                }
            } actions: {
                PrimaryActionButton(title: LibraryFlowWords.AddPasskey.primary, identifier: "library.addPasskey.continue",
                                     working: flow.isWorking) {
                    Task {
                        tried = true
                        await flow.addPasskey()
                        if flow.protection != .thisDeviceOnly { flow.dismissNotice(); done = true }
                    }
                }
                QuietActionButton(title: LibraryFlowWords.AddPasskey.cancel, identifier: "library.addPasskey.cancel",
                                   secondaryStyle: true, action: cancel)
            }
            .disabled(flow.isWorking)
        }
    }
}

/// The passkey steps on their own, as a sheet: from the nudge card and from Keys.
struct LibraryAddPasskeySheet: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            LibraryAddPasskeySteps(flow: flow, presentation: presentation, cancel: { dismiss() }, finish: { dismiss() })
        }
        .actionAccent(presentation.accent)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
        .interactiveDismissDisabled(flow.isWorking)
        #if os(macOS)
        .frame(minWidth: 440, idealWidth: 480, minHeight: 480)
        #endif
    }
}

/// "How this works": four rows, a bold line and one sentence each. Under Library, and linked from the arrival sheet.
public struct LibraryHowItWorksView: View {
    let words: LibraryFlowWords
    public init(words: LibraryFlowWords) { self.words = words }
    public var body: some View {
        List {
            Section {
                ForEach(words.howItWorks, id: \.title) { row in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(row.title).font(.headline)
                        Text(row.line).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, 6)
                    .accessibilityElement(children: .combine)
                }
            } footer: {
                Text(LibraryFlowWords.howItWorksFooter)
            }
        }
        .navigationTitle(LibraryFlowWords.Page.howItWorks)
        .accessibilityIdentifier("library.howItWorks")
    }
}

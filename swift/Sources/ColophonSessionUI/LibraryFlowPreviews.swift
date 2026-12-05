#if DEBUG
import ColophonSession
import SwiftUI
import Typecase

/// Every screen of the shared library flow, by name, over `PreviewLibraryFlow`. The previews below show them; a preview
/// host can render the same list to images.
@MainActor enum LibraryPreviewCatalog {
    static let presentation = LibraryFlowPresentation(appName: "Tawny", collection: "reading list", items: "books",
                                                      accent: Color(red: 0.62, green: 0.38, blue: 0.20), device: "iPhone")

    static let names = ["launch", "content", "arrival", "arrival.addPasskey", "welcomeBack", "signingIn", "nudge",
                        "found", "found.passkey", "other", "waiting", "removed", "unreachable", "notice.homeBusy",
                        "page", "keys", "keys.onlyKey", "devices", "access", "letIn.asking", "howItWorks"]

    static func flow(_ name: String) -> PreviewLibraryFlow {
        switch name {
        case "launch", "signingIn": return PreviewLibraryFlow(state: name == "launch" ? .starting : .signingIn, protection: .thisDeviceOnly)
        case "content": return PreviewLibraryFlow(state: .open(.returning))
        case "arrival", "arrival.addPasskey":
            return PreviewLibraryFlow(state: .open(.sharedWithOtherApps(otherApps: ["Sepia"], protection: .thisDeviceOnly)), protection: .thisDeviceOnly)
        case "welcomeBack": return PreviewLibraryFlow(state: .open(.welcomedBack(itemsOnTheirWay: 743)))
        case "nudge", "keys.onlyKey":
            let flow = PreviewLibraryFlow(state: .open(.returning), protection: .thisDeviceOnly)
            flow.passkeyNudgeDue = name == "nudge"
            return flow
        case "found": return PreviewLibraryFlow(state: .foundRecords(FoundLibrary(canUsePasskey: false, unsentItems: 3)), protection: .thisDeviceOnly)
        case "found.passkey": return PreviewLibraryFlow(state: .foundRecords(FoundLibrary(canUsePasskey: true, unsentItems: 0)), protection: .thisDeviceOnly)
        case "other": return PreviewLibraryFlow(state: .otherLibrary(OtherLibrary(unsentItems: 12)))
        case "waiting":
            return PreviewLibraryFlow(state: .waiting(WaitingForDevice(code: "https://id.example/join#preview-request-" + String(repeating: "7f3a9c", count: 40),
                link: URL(string: "https://id.example/join#preview"), approvers: ["Sam’s iPad", "Sam’s Mac"], canUsePasskey: true)), protection: .thisDeviceOnly)
        case "removed": return PreviewLibraryFlow(state: .removed(RemovedDevice(since: Date(timeIntervalSinceNow: -2 * 86_400), canStillRead: true)))
        case "unreachable": return PreviewLibraryFlow(state: .unreachable, protection: .thisDeviceOnly)
        case "notice.homeBusy":
            let flow = PreviewLibraryFlow(state: .open(.returning))
            flow.show(.homeBusy(retryAt: Date(timeIntervalSinceNow: 600)))
            flow.isOffline = true
            return flow
        default: return PreviewLibraryFlow()
        }
    }

    @ViewBuilder static func view(_ name: String) -> some View {
        let flow = flow(name)
        switch name {
        case "arrival", "arrival.addPasskey":
            // The sheet itself, as it shows over the content.
            LibraryArrivalSheetPreview(flow: flow, startsAtPasskey: name == "arrival.addPasskey")
        case "page":
            NavigationStack { LibraryDetailView(flow: flow, presentation: presentation) }.actionAccent(presentation.accent)
        case "keys", "keys.onlyKey":
            NavigationStack { LibraryKeysView(flow: flow, presentation: presentation) }.actionAccent(presentation.accent)
        case "devices":
            NavigationStack { LibraryDevicesView(flow: flow, presentation: presentation) }.actionAccent(presentation.accent)
        case "access":
            NavigationStack { LibraryAccessView(flow: flow, presentation: presentation) }.actionAccent(presentation.accent)
        case "letIn.asking":
            NavigationStack {
                LibraryAskingCard(asking: DeviceAsking(id: "ipad", name: "Sam’s iPad", reads: ["books", "notes"], changes: ["books"]),
                                  words: presentation.words, working: false, allow: { _ in }, refuse: {})
            }
            .actionAccent(presentation.accent)
        case "letIn.agent":
            NavigationStack {
                LibraryAskingCard(asking: DeviceAsking(id: "agent", name: "Claude Code on Studio Mac", kind: .agent,
                                                       reads: ["reading.saved", "notes"], changes: [], suggests: ["notes"]),
                                  words: presentation.words, working: false, allow: { _ in }, refuse: {})
            }
            .actionAccent(presentation.accent)
        case "howItWorks":
            NavigationStack { LibraryHowItWorksView(words: presentation.words) }
        default:
            gate(flow)
        }
    }

    static func gate(_ flow: PreviewLibraryFlow) -> some View {
        LibraryFlowGate(flow: flow, presentation: presentation, backgroundLock: .never) {
            PreviewWelcome(flow: flow)
        } content: {
            PreviewContent(flow: flow)
        }
    }
}

/// The arrival sheet on its own, at the step asked for.
private struct LibraryArrivalSheetPreview: View {
    let flow: PreviewLibraryFlow
    let startsAtPasskey: Bool
    var body: some View {
        if startsAtPasskey {
            NavigationStack {
                LibraryAddPasskeySteps(flow: flow, presentation: LibraryPreviewCatalog.presentation, cancel: {}, finish: {})
            }
            .actionAccent(LibraryPreviewCatalog.presentation.accent)
        } else {
            LibraryArrivalSheet(flow: flow, presentation: LibraryPreviewCatalog.presentation, otherApps: ["Sepia"], offersPasskey: true) {}
        }
    }
}

/// An app's own welcome, with the quiet sign-in control under its main button.
struct PreviewWelcome: View {
    let flow: PreviewLibraryFlow
    var body: some View {
        VStack(spacing: 18) {
            Spacer()
            Image(systemName: "books.vertical.fill").font(.system(size: 72)).foregroundStyle(.tint).accessibilityHidden(true)
            Text("Welcome to Tawny").font(.largeTitle.bold())
            Text("Every book you read, and what you thought of it.").font(.title3).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Spacer()
            Button {} label: { Text("Get Started").font(.headline).frame(maxWidth: 360, minHeight: 34) }
                .buttonStyle(.borderedProminent).buttonBorderShape(.capsule).controlSize(.large)
            LibrarySignInControl(flow: flow, presentation: LibraryPreviewCatalog.presentation)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .actionAccent(LibraryPreviewCatalog.presentation.accent)
    }
}

/// An app's content: its list with the nudge card on top, and Settings with the Library row.
struct PreviewContent: View {
    let flow: PreviewLibraryFlow
    var body: some View {
        NavigationStack {
            List {
                LibraryPasskeyNudge(flow: flow, presentation: LibraryPreviewCatalog.presentation)
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                Section("Reading") {
                    ForEach(["The Left Hand of Darkness", "Piranesi", "A Wizard of Earthsea"], id: \.self) { Text($0) }
                }
                Section("Settings") {
                    LibraryPage(flow: flow, presentation: LibraryPreviewCatalog.presentation)
                }
            }
            .navigationTitle("Reading List")
        }
    }
}

#Preview("Launch") { LibraryPreviewCatalog.view("launch") }
#Preview("Content") { LibraryPreviewCatalog.view("content") }
#Preview("Arrival · light") { LibraryPreviewCatalog.view("arrival").preferredColorScheme(.light) }
#Preview("Arrival · dark") { LibraryPreviewCatalog.view("arrival").preferredColorScheme(.dark) }
#Preview("Arrival · passkey step") { LibraryPreviewCatalog.view("arrival.addPasskey") }
#Preview("Welcome back · light") { LibraryPreviewCatalog.view("welcomeBack").preferredColorScheme(.light) }
#Preview("Welcome back · dark") { LibraryPreviewCatalog.view("welcomeBack").preferredColorScheme(.dark) }
#Preview("Signing in") { LibraryPreviewCatalog.view("signingIn") }
#Preview("Nudge · light") { LibraryPreviewCatalog.view("nudge").preferredColorScheme(.light) }
#Preview("Nudge · dark") { LibraryPreviewCatalog.view("nudge").preferredColorScheme(.dark) }
#Preview("Found records · light") { LibraryPreviewCatalog.view("found").preferredColorScheme(.light) }
#Preview("Found records · dark") { LibraryPreviewCatalog.view("found").preferredColorScheme(.dark) }
#Preview("Found records · large text") {
    LibraryPreviewCatalog.view("found").environment(\.dynamicTypeSize, .accessibility3)
}
#Preview("Found records, passkey") { LibraryPreviewCatalog.view("found.passkey") }
#Preview("Other library · light") { LibraryPreviewCatalog.view("other").preferredColorScheme(.light) }
#Preview("Other library · dark") { LibraryPreviewCatalog.view("other").preferredColorScheme(.dark) }
#Preview("Waiting · light") { LibraryPreviewCatalog.view("waiting").preferredColorScheme(.light) }
#Preview("Waiting · dark") { LibraryPreviewCatalog.view("waiting").preferredColorScheme(.dark) }
#Preview("Waiting · large text") {
    LibraryPreviewCatalog.view("waiting").environment(\.dynamicTypeSize, .accessibility3)
}
#Preview("Removed · light") { LibraryPreviewCatalog.view("removed").preferredColorScheme(.light) }
#Preview("Removed · dark") { LibraryPreviewCatalog.view("removed").preferredColorScheme(.dark) }
#Preview("Unreachable · light") { LibraryPreviewCatalog.view("unreachable").preferredColorScheme(.light) }
#Preview("Unreachable · dark") { LibraryPreviewCatalog.view("unreachable").preferredColorScheme(.dark) }
#Preview("Notice") { LibraryPreviewCatalog.view("notice.homeBusy") }
#Preview("Library page · light") { LibraryPreviewCatalog.view("page").preferredColorScheme(.light) }
#Preview("Library page · dark") { LibraryPreviewCatalog.view("page").preferredColorScheme(.dark) }
#Preview("Keys") { LibraryPreviewCatalog.view("keys") }
#Preview("Keys, only key") { LibraryPreviewCatalog.view("keys.onlyKey") }
#Preview("Devices") { LibraryPreviewCatalog.view("devices") }
#Preview("Apps & agents") { LibraryPreviewCatalog.view("access") }
#Preview("Let a device in") { LibraryPreviewCatalog.view("letIn.asking") }
#Preview("How this works") { LibraryPreviewCatalog.view("howItWorks") }
#endif

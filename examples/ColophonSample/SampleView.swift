import SwiftUI
import ColophonSession
import ColophonSavedKit

struct SampleView: View {
    let flow: DeviceLibraryFlow
    @State private var pendingAction: LibraryFlowAction?
    #if os(macOS)
    private let device = "Mac"
    #else
    private let device = "iPhone"
    #endif

    private var words: LibraryFlowWords {
        LibraryFlowWords(appName: "Colophon Sample", collection: "saved links", items: "links", device: device)
    }

    var body: some View {
        Group {
            switch LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice) {
            case .welcome:
                VStack {
                    Text("Colophon Sample").font(.largeTitle.bold())
                    Button("Sign in") { Task { await flow.signInWithPasskey() } }
                        .disabled(flow.isWorking)
                }
            case .content:
                if let session = flow.session {
                    SampleLinksView(session: session, flow: flow).id(ObjectIdentifier(session))
                }
            case .waiting(let request):
                VStack {
                    Text(words.waiting(request).title).font(.headline)
                    Text(request.code).textSelection(.enabled)
                    Button("Check Again") { Task { await flow.checkAgain() } }
                    Button("Stop Waiting") { Task { await flow.stopWaiting() } }
                }
            case .message(let message):
                VStack {
                    Text(message.title).font(.headline)
                    ForEach(message.lines, id: \.self) { Text($0) }
                    ForEach(message.controls) { control in
                        Button(control.title) { choose(control.action) }
                            .disabled(flow.isWorking)
                            .accessibilityIdentifier(control.identifier)
                    }
                }
                .padding()
            }
        }
        .frame(minWidth: 320, minHeight: 480)
        .task { await flow.start() }
        .confirmationDialog(confirmation?.title ?? "", isPresented: Binding(
            get: { pendingAction != nil },
            set: { if !$0 { pendingAction = nil } }
        ), titleVisibility: .visible) {
            if let action = pendingAction {
                Button(confirmation?.button ?? "Continue", role: .destructive) {
                    Task { await action.perform(on: flow) }
                }
            }
        } message: {
            Text(confirmation?.message ?? "")
        }
    }

    private var confirmation: (title: String, message: String, button: String)? {
        switch pendingAction {
        case .setAside(let unsent):
            let words = words.setAsideConfirmation(unsent: unsent)
            return (words.title, words.message, LibraryFlowWords.Controls.setAside)
        case .leave:
            return words.leaveConfirmation(unsent: flow.unsentItemsIfLeft)
        default:
            return nil
        }
    }

    private func choose(_ action: LibraryFlowAction) {
        switch action {
        case .setAside, .leave:
            pendingAction = action
        default:
            Task { await action.perform(on: flow) }
        }
    }
}

private struct SampleLinksView: View {
    let session: ColophonSession
    let flow: DeviceLibraryFlow
    @State private var links: NamespaceStore<SavedLinksQuery, [SavedLink]>
    @State private var address = "https://example.com"
    @State private var title = "Example"
    @State private var error: String?
    private let query = SavedLinksQuery()
    init(session: ColophonSession, flow: DeviceLibraryFlow) {
        self.session = session
        self.flow = flow
        _links = State(initialValue: NamespaceStore(savedLinksIn: session))
    }
    var body: some View {
        NavigationStack {
            libraryView
                .navigationTitle("Colophon")
                .task(id: session.namespaceRevisions["reading.saved"]) { await warmLinks() }
                .alert("Couldn’t finish", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                    Button("OK") { error = nil }
                } message: { Text(error ?? "") }
        }
    }
    private var libraryView: some View {
        List {
            Section("Save a link") {
                TextField("URL", text: $address)
                    .accessibilityIdentifier("linkURL")
                TextField("Title", text: $title)
                Button("Save link", systemImage: "plus") {
                    let observed = session.observedRevision
                    Task {
                        do {
                            guard let url = URL(string: address) else { throw SessionError.invalidCommand }
                            let receipt = try await session.perform(.saveLink(url: url, title: title), observed: observed)
                            if receipt == .queued { error = "Queued for retry. The link is not saved yet." }
                        } catch { self.error = error.localizedDescription }
                    }
                }
            }
            Section("Saved links") {
                if links.state == .warming { ProgressView() }
                ForEach(links.cached(query) ?? []) { link in SavedLinkRow(link: link) }
            }
            Section("Settings") {
                if flow.protection == .thisDeviceOnly {
                    Button("Add Passkey") { Task { await flow.addPasskey() } }
                        .disabled(flow.isWorking)
                }
            }
        }
    }
    private func warmLinks() async {
        guard session.phase == .ready else { return }
        do { try await links.load(query) } catch { self.error = error.localizedDescription }
    }
}

private struct SavedLinkRow: View {
    let link: SavedLink
    var body: some View { VStack(alignment: .leading) { Text(link.title ?? link.url); Text(link.url).font(.caption).foregroundStyle(.secondary) } }
}

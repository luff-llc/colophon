import SwiftUI
import ColophonSession
import ColophonSessionUI

struct SampleView: View {
    let flow: DeviceLibraryFlow
    private let presentation = LibraryFlowPresentation(appName: "Colophon Sample", collection: "saved links", items: "links")

    var body: some View {
        LibraryFlowGate(flow: flow, presentation: presentation) {
            SampleWelcome(flow: flow, presentation: presentation)
        } content: {
            if let session = flow.session {
                SampleLinksView(session: session, flow: flow, presentation: presentation).id(ObjectIdentifier(session))
            }
        }
        .frame(minWidth: 320, minHeight: 480)
    }
}

/// The app's own welcome: shown while the library is read, and kept while a passkey is asked for.
private struct SampleWelcome: View {
    let flow: DeviceLibraryFlow
    let presentation: LibraryFlowPresentation
    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "books.vertical.fill").font(.system(size: 64)).foregroundStyle(.tint)
            Text("Colophon Sample").font(.largeTitle.bold())
            LibrarySignInControl(flow: flow, presentation: presentation)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct SampleLinksView: View {
    let session: ColophonSession
    let flow: DeviceLibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var links: NamespaceStore<SavedLinksQuery, [SavedLink]>
    @State private var address = "https://example.com"
    @State private var title = "Example"
    @State private var error: String?
    private let query = SavedLinksQuery()
    init(session: ColophonSession, flow: DeviceLibraryFlow, presentation: LibraryFlowPresentation) {
        self.session = session; self.flow = flow; self.presentation = presentation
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
            LibraryPasskeyNudge(flow: flow, presentation: presentation)
                .listRowBackground(Color.clear).listRowSeparator(.hidden)
            Section("Saved links") {
                if links.state == .warming { ProgressView() }
                ForEach(links.cached(query) ?? []) { link in SavedLinkRow(link: link) }
            }
            Section("Settings") {
                LibraryPage(flow: flow, presentation: presentation).accessibilityIdentifier("sample.librarySettings")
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

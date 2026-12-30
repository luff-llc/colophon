import SwiftUI
import UserNotifications
import ColophonSession
import ColophonHosts
import ColophonSavedKit

struct SampleView: View {
    let library: Library
    private var flow: DeviceLibraryFlow { library.flow }
    @State private var pendingAction: LibraryFlowAction?
    #if os(macOS)
    private let device = "Mac"
    #else
    private let device = "iPhone"
    #endif

    private var words: LibraryFlowWords {
        LibraryFlowWords(appName: "Colophon Sample", collection: "saved items", items: "items", device: device)
    }

    var body: some View {
        VStack {
            if let notice = flow.notice {
                Text(words.notice(notice.kind))
                Button("Dismiss") { flow.dismissNotice() }
            }
            switch LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice) {
            case .welcome:
                ProgressView("Opening your library…")
            case .content:
                if let session = flow.session {
                    SampleLinksView(session: session, flow: flow).id(ObjectIdentifier(session))
                }
            case .journey:
                if let journey = flow.journey {
                    VStack {
                        Text("Keep these libraries separate").font(.headline)
                        Text("Choose which library to use here. Nothing will be copied or deleted.")
                        Button("Use the earlier library · \(journey.earlierName)") {
                            Task {
                                guard flow.journey?.pair == journey.pair, case .otherLibrary = flow.state else { return }
                                await flow.keepSeparate(using: .earlier)
                            }
                        }
                        Button("Use the other library · \(journey.keptName)") {
                            Task {
                                guard flow.journey?.pair == journey.pair, case .otherLibrary = flow.state else { return }
                                await flow.keepSeparate(using: .kept)
                            }
                        }
                    }
                    .disabled(flow.isWorking)
                    .padding()
                } else {
                    ProgressView("Checking libraries…")
                }
            case .waiting(let request):
                VStack {
                    Text(words.waiting(request).title).font(.headline)
                    Text("Send this device’s request to the library owner. Check again after they approve it.")
                    if let check = request.check {
                        Text(check).font(.title3.monospaced()).textSelection(.enabled)
                        Text("If the owner’s device shows a check for this request, it must be this one.")
                    }
                    if request.comparesCheck {
                        Text(LibraryFlowWords.Check.title)
                        Button(LibraryFlowWords.Check.match) { Task { await flow.joiningCheckMatches(request) } }
                        Button(LibraryFlowWords.Check.differ) { Task { await flow.joiningCheckDiffers(request) } }
                    }
                    ShareLink("Share Request", item: request.code)
                    ScrollView { Text(request.code).font(.caption.monospaced()).textSelection(.enabled) }
                    Button("Check Again") { Task { await flow.checkAgain() } }
                    Button("Stop Waiting") { Task { await flow.stopWaiting() } }
                }
                .padding()
                .disabled(flow.isWorking)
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
        .task { _ = try? await library.ready(.screen) }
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
        case .getFreshCopy:
            return words.freshCopyConfirmation
        case .leave where flow.state == .cannotOpen(.copyDamaged(homeHasIt: false)):
            return words.leaveDamagedConfirmation
        case .leave:
            return words.leaveConfirmation(unsent: flow.unsentItemsIfLeft)
        default:
            return nil
        }
    }

    private func choose(_ action: LibraryFlowAction) {
        switch action {
        case .setAside, .leave, .getFreshCopy:
            pendingAction = action
        default:
            Task { await action.perform(on: flow) }
        }
    }
}

private struct SampleLinksView: View {
    let session: ColophonSession
    let flow: DeviceLibraryFlow
    @State private var links: SavedStore
    @State private var libraryAddress = ""
    @State private var address = ""
    @State private var title = ""
    @State private var saving = false
    @State private var error: String?
    @State private var mayAskToNotify = false
    private let query = ItemsQuery(limit: 100)
    init(session: ColophonSession, flow: DeviceLibraryFlow) {
        self.session = session
        self.flow = flow
        _links = State(initialValue: SavedStore(session: session))
    }
    var body: some View {
        NavigationStack {
            libraryView
                .navigationTitle("Colophon")
                .task { mayAskToNotify = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .notDetermined }
                .task(id: session.hasUsableContent ? session.namespaceRevisions["reading.saved", default: 0] : nil) {
                    await warmLinks()
                }
                .alert("Couldn’t finish", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                    Button("OK") { error = nil }
                } message: { Text(error ?? "") }
        }
    }
    private var libraryView: some View {
        List {
            if mayAskToNotify {
                Section {
                    Button("Notify Me About Waiting Changes") {
                        Task {
                            _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
                            mayAskToNotify = false
                        }
                    }
                }
            }
            Section("Library") {
                if let current = flow.libraryAddress {
                    Text(current).font(.caption.monospaced()).textSelection(.enabled)
                    ShareLink("Share Library Address", item: current)
                    Button("Sync Now") { Task { await sync() } }
                } else if flow.canUseAnotherLibrary, links.cached(query)?.value?.total == 0 {
                    Text("Paste the library address from the owner. Joining sets aside this empty local library.")
                    TextField("Library ID and HTTPS home", text: $libraryAddress, axis: .vertical)
                    Button("Request Access") {
                        let address = libraryAddress
                        Task { await flow.useLibrary(address: address) }
                    }
                    .disabled(libraryAddress.isEmpty || saving)
                } else {
                    Text("This device’s library is local. Joining another library requires an empty library.")
                }
            }
            .disabled(flow.isWorking)
            Section("Save a link") {
                TextField("URL", text: $address)
                    .accessibilityIdentifier("linkURL")
                TextField("Title", text: $title)
                Button("Save link", systemImage: "plus") {
                    let observed = session.observedRevision
                    saving = true
                    Task {
                        defer { saving = false }
                        do {
                            guard let url = URL(string: address) else { throw SessionError.invalidCommand }
                            let receipt = try await session.perform(.saveLink(url: url, title: title), observed: observed)
                            guard receipt != .queued else {
                                error = "Queued for retry. The link is not saved yet."
                                return
                            }
                            address = ""
                            title = ""
                            await sync()
                        } catch { self.error = error.localizedDescription }
                    }
                }
                .disabled(address.isEmpty || title.isEmpty)
            }
            .disabled(saving || flow.isWorking || flow.libraryAddress == nil)
            Section("Saved items") {
                if links.state == .warming { ProgressView() }
                ForEach(links.cached(query)?.value?.rows ?? []) { link in SavedItemRow(link: link) }
            }
        }
    }

    private func sync() async {
        if !(await session.syncNow()) { error = "Sync did not finish. Check your home connection and try Sync Now again." }
        await warmLinks()
    }

    private func warmLinks() async {
        guard session.hasUsableContent else { return }
        do { _ = try await links.load(query).get() }
        catch SessionError.staleRevision { return } // The new revision starts its own load.
        catch { if !Task.isCancelled { self.error = error.localizedDescription } }
    }
}

private struct SavedItemRow: View {
    let link: ItemRow
    var body: some View {
        let title = link.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let label = title.isEmpty ? (link.url ?? "Untitled item") : title
        VStack(alignment: .leading) {
            Text(label)
            if let url = link.url, url != label {
                Text(url).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

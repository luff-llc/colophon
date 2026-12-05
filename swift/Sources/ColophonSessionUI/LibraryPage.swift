import ColophonSession
import SwiftUI
import Typecase

/// The app's Settings row "Library", with where the library is kept beneath it (an orange dot while it has one key). It
/// opens the library's page: Keys, Devices, Apps & agents, Let a Device In, Home under Advanced, and "How this works".
/// Place it in the app's Settings `Form` or `List`, inside a `NavigationStack`.
public struct LibraryPage: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation

    public init(flow: any LibraryFlow, presentation: LibraryFlowPresentation) {
        self.flow = flow; self.presentation = presentation
    }

    public var body: some View {
        NavigationLink {
            LibraryDetailView(flow: flow, presentation: presentation)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "books.vertical.fill")
                    .foregroundStyle(.white)
                    .frame(width: 30, height: 30)
                    .background(presentation.accent, in: .rect(cornerRadius: 7, style: .continuous))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(LibraryFlowWords.Page.row)
                    Text(presentation.words.rowStatus(protection: flow.protection, home: flow.home, offline: flow.isOffline))
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if flow.protection == .thisDeviceOnly {
                    Circle().fill(.orange).frame(width: 9, height: 9).accessibilityHidden(true)
                }
            }
        }
        .accessibilityIdentifier("library.page")
    }
}

/// The library's page.
struct LibraryDetailView: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var lettingIn = false
    @State private var addingPasskey = false
    @State private var confirmingLeave = false

    private var words: LibraryFlowWords { presentation.words }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    Image(systemName: flow.protection == .thisDeviceOnly ? "iphone.gen3" : "person.badge.key.fill")
                        .font(.title).foregroundStyle(flow.protection == .thisDeviceOnly ? AnyShapeStyle(.orange) : AnyShapeStyle(.tint))
                        .frame(width: 44).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(words.rowStatus(protection: flow.protection, home: flow.home, offline: flow.isOffline)).font(.headline)
                        Text(words.pageLine(protection: flow.protection))
                            .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.vertical, 4)
                if flow.protection == .thisDeviceOnly {
                    Button(LibraryFlowWords.nudgePrimary) { addingPasskey = true }
                        .accessibilityIdentifier("library.page.addPasskey")
                }
            }
            Section {
                NavigationLink { LibraryKeysView(flow: flow, presentation: presentation) } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.keys, symbol: "key.fill", value: "\(flow.keys.count)")
                }
                .accessibilityIdentifier("library.page.keys")
                NavigationLink { LibraryDevicesView(flow: flow, presentation: presentation) } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.devices, symbol: "laptopcomputer.and.iphone", value: "\(flow.devices.count)")
                }
                .accessibilityIdentifier("library.page.devices")
                NavigationLink { LibraryAccessView(flow: flow, presentation: presentation) } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.access, symbol: "square.grid.2x2.fill", value: "\(flow.access.count)")
                }
                .accessibilityIdentifier("library.page.access")
            }
            Section {
                Button { lettingIn = true } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.letIn, symbol: "qrcode.viewfinder", value: nil)
                }
                .accessibilityIdentifier("library.page.letIn")
            }
            Section(LibraryFlowWords.Page.advanced) {
                NavigationLink { LibraryHomeView(flow: flow, words: words) } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.home, symbol: "house.fill", value: flow.home?.name)
                }
                .accessibilityIdentifier("library.page.home")
                NavigationLink { LibraryHowItWorksView(words: words) } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.howItWorks, symbol: "questionmark.circle.fill", value: nil)
                }
                .accessibilityIdentifier("library.page.howItWorks")
            }
            Section {
                Button(LibraryFlowWords.Page.leave, role: .destructive) { confirmingLeave = true }
                    .accessibilityIdentifier("library.page.leave")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(LibraryFlowWords.Page.row)
        .actionAccent(presentation.accent)
        .accessibilityIdentifier("library.detail")
        .sheet(isPresented: $lettingIn) { LibraryLetDeviceInSheet(flow: flow, presentation: presentation) }
        .sheet(isPresented: $addingPasskey) { LibraryAddPasskeySheet(flow: flow, presentation: presentation) }
        .confirmationDialog(words.leaveConfirmation.title, isPresented: $confirmingLeave, titleVisibility: .visible) {
            Button(words.leaveConfirmation.button, role: .destructive) { Task { await flow.leave() } }
                .accessibilityIdentifier("library.page.leave.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { Text(words.leaveConfirmation(unsent: flow.unsentItemsIfLeft).message) }
    }
}

/// A row in the library's page: a tinted symbol, a title and, on the trailing edge, a quiet value.
struct LibraryRowLabel: View {
    let title: String
    let symbol: String
    let value: String?
    var body: some View {
        HStack {
            Label { Text(title).foregroundStyle(.primary) } icon: { Image(systemName: symbol).foregroundStyle(.tint) }
            Spacer()
            if let value { Text(value).foregroundStyle(.secondary) }
        }
    }
}

// MARK: Keys

/// Keys: each with a name a person understands, when it was made and last used. "Add a Key" offers a passkey or a security
/// key. A key that is the last one able to change the library's keys says so and offers no Remove.
struct LibraryKeysView: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var addingPasskey = false
    @State private var namingSecurityKey = false

    var body: some View {
        Form {
            Section {
                ForEach(flow.keys) { key in
                    NavigationLink { LibraryKeyDetailView(flow: flow, presentation: presentation, key: key) } label: {
                        LibraryItemRow(symbol: Self.symbol(key.kind), title: key.name, lines: [presentation.words.keyLine(key)])
                    }
                    .accessibilityIdentifier("library.key.\(key.id)")
                }
            } footer: {
                Text(LibraryFlowWords.keysFooter)
            }
            Section {
                Menu {
                    Button(LibraryFlowWords.anotherPasskey, systemImage: "person.badge.key") { addingPasskey = true }
                        .accessibilityIdentifier("library.keys.add.passkey")
                    Button(LibraryFlowWords.securityKey, systemImage: "key.horizontal") { namingSecurityKey = true }
                        .accessibilityIdentifier("library.keys.add.securityKey")
                } label: {
                    Label(LibraryFlowWords.addKey, systemImage: "plus.circle.fill")
                }
                .accessibilityIdentifier("library.keys.add")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(LibraryFlowWords.Page.keys)
        .sheet(isPresented: $addingPasskey) {
            if flow.protection == .thisDeviceOnly {
                LibraryAddPasskeySheet(flow: flow, presentation: presentation)
            } else {
                LibraryAddAnotherPasskeySheet(flow: flow, presentation: presentation)
            }
        }
        .sheet(isPresented: $namingSecurityKey) { LibrarySecurityKeySheet(flow: flow, presentation: presentation) }
    }

    static func symbol(_ kind: LibraryKey.Kind) -> String {
        switch kind {
        case .thisDevice, .otherDevice: "iphone.gen3"
        case .passkey: "person.badge.key.fill"
        case .securityKey: "key.horizontal.fill"
        case .printed: "doc.text.fill"
        }
    }
}

/// One key: its dates and, unless it is the last one that can change the library's keys, Remove.
struct LibraryKeyDetailView: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    let key: LibraryKey
    @State private var confirming = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let words = presentation.words
        let key = flow.keys.first(where: { $0.id == self.key.id }) ?? self.key
        Form {
            Section {
                LibraryItemRow(symbol: LibraryKeysView.symbol(key.kind), title: key.name, lines: [words.keyLine(key)])
            }
            Section {
                if key.kind == .passkey || key.kind == .securityKey {
                    Button(LibraryFlowWords.replaceKey) { Task { await flow.replaceKey(key.id) } }
                        .accessibilityIdentifier("library.key.replace")
                }
                if key.isLastOwner {
                    Label(LibraryFlowWords.lastKey, systemImage: "lock.fill")
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("library.key.lastKey")
                } else {
                    Button(LibraryFlowWords.removeKey, role: .destructive) { confirming = true }
                        .accessibilityIdentifier("library.key.remove")
                }
            }
            if let notice = flow.notice {
                Section { Text(words.notice(notice.kind)).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(key.name)
        .disabled(flow.isWorking)
        .onChange(of: flow.keys.contains { $0.id == key.id }) { _, present in
            if !present, !flow.keys.isEmpty { dismiss() }
        }
        .confirmationDialog(words.removeKeyConfirmation(key.name).title, isPresented: $confirming, titleVisibility: .visible) {
            Button(LibraryFlowWords.removeKey, role: .destructive) {
                Task { await flow.removeKey(key.id); if !flow.keys.contains(where: { $0.id == key.id }) { dismiss() } }
            }
            .accessibilityIdentifier("library.key.remove.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { Text(words.removeKeyConfirmation(key.name).message) }
    }
}

/// Another passkey, once the library already has one: straight to the system sheet.
struct LibraryAddAnotherPasskeySheet: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var before = 0
    @State private var tried = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            CenteredScreen(artwork: nil, symbol: "person.badge.key.fill", title: LibraryFlowWords.anotherPasskey,
                                lines: [LibraryFlowWords.keysFooter], identifier: "library.anotherPasskey") {
                if tried, let notice = flow.notice {
                    Text(presentation.words.notice(notice.kind)).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
            } actions: {
                PrimaryActionButton(title: LibraryFlowWords.AddPasskey.primary, identifier: "library.anotherPasskey.continue",
                                     working: flow.isWorking) {
                    Task {
                        before = flow.keys.count; tried = true
                        await flow.addPasskey()
                        if flow.notice == nil || (flow.keys.count > before && flow.notice?.kind == .notSyncing) { dismiss() }
                    }
                }
                QuietActionButton(title: LibraryFlowWords.Controls.cancel, identifier: "library.anotherPasskey.cancel",
                                   secondaryStyle: true) { dismiss() }
            }
            .disabled(flow.isWorking)
        }
        .actionAccent(presentation.accent)
        .presentationDetents([.medium, .large])
    }
}

/// A security key: its name first (pre-filled), then the system prompt to insert or tap it.
struct LibrarySecurityKeySheet: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var name = LibraryFlowWords.SecurityKeyName.suggestion
    @State private var tried = false
    @Environment(\.dismiss) private var dismiss
    typealias W = LibraryFlowWords.SecurityKeyName

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(W.field, text: $name)
                        .accessibilityIdentifier("library.securityKey.name")
                } header: {
                    Text(W.title)
                } footer: {
                    Text(W.line)
                }
                if flow.isWorking {
                    Section { Label(W.working, systemImage: "key.horizontal").accessibilityIdentifier("library.securityKey.working") }
                } else if tried, let notice = flow.notice {
                    Section { Text(presentation.words.notice(notice.kind)).foregroundStyle(.secondary) }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(LibraryFlowWords.securityKey)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(LibraryFlowWords.Controls.cancel) { dismiss() }.accessibilityIdentifier("library.securityKey.cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(W.primary) {
                        let before = flow.keys.count
                        tried = true
                        Task {
                            await flow.addSecurityKey(named: name.trimmingCharacters(in: .whitespacesAndNewlines))
                            if flow.notice == nil || (flow.keys.count > before && flow.notice?.kind == .notSyncing) { dismiss() }
                        }
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || flow.isWorking)
                    .accessibilityIdentifier("library.securityKey.continue")
                }
            }
        }
        .actionAccent(presentation.accent)
        .presentationDetents([.medium])
        .interactiveDismissDisabled(flow.isWorking)
    }
}

// MARK: Devices

/// Devices: this device marked; any other can be removed, with the exact words of what removal does and does not do.
struct LibraryDevicesView: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var removing: LibraryDevice?
    @State private var lettingIn = false

    var body: some View {
        let words = presentation.words
        Form {
            Section {
                ForEach(flow.devices) { device in
                    HStack {
                        LibraryItemRow(symbol: device.isThisDevice ? "checkmark.circle.fill" : "laptopcomputer.and.iphone",
                                       title: device.name, lines: [words.deviceLine(device)])
                        Spacer(minLength: 0)
                        if !device.isThisDevice {
                            Button(LibraryFlowWords.removeDevice, role: .destructive) { removing = device }
                                .buttonStyle(.borderless)
                                .accessibilityIdentifier("library.device.\(device.id).remove")
                        }
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("library.device.\(device.id)")
                }
            }
            Section {
                Button { lettingIn = true } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.letIn, symbol: "qrcode.viewfinder", value: nil)
                }
                .accessibilityIdentifier("library.devices.letIn")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(LibraryFlowWords.Page.devices)
        .disabled(flow.isWorking)
        .sheet(isPresented: $lettingIn) { LibraryLetDeviceInSheet(flow: flow, presentation: presentation) }
        .confirmationDialog(removing.map { words.removeDeviceConfirmation($0.name).title } ?? "",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { device in
            Button(LibraryFlowWords.removeDevice, role: .destructive) { Task { await flow.removeDevice(device.id) } }
                .accessibilityIdentifier("library.device.remove.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { device in
            Text(words.removeDeviceConfirmation(device.name).message)
        }
    }
}

// MARK: Apps & agents

/// Apps & agents: what each can read and change, when its access ends, and Remove.
struct LibraryAccessView: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    @State private var removing: LibraryAccess?
    @State private var lettingIn = false
    @State private var suggestions: [LibrarySuggestion] = []

    var body: some View {
        let words = presentation.words
        Form {
            if !suggestions.isEmpty {
                Section {
                    ForEach(suggestions) { suggestion in
                        LibrarySuggestionRow(suggestion: suggestion) {
                            Task { await flow.accept(suggestion); suggestions = await flow.suggestions() }
                        } decline: {
                            Task { await flow.decline(suggestion); suggestions = await flow.suggestions() }
                        }
                    }
                } header: {
                    Text(LibraryFlowWords.Suggestions.title)
                } footer: {
                    Text(LibraryFlowWords.Suggestions.footer)
                }
            }
            Section {
                if flow.access.isEmpty {
                    Text(LibraryFlowWords.noAccess).foregroundStyle(.secondary).accessibilityIdentifier("library.access.none")
                }
                ForEach(flow.access) { access in
                    HStack(alignment: .top) {
                        LibraryItemRow(symbol: "square.grid.2x2.fill", title: access.name, lines: words.accessLines(access))
                        Spacer(minLength: 0)
                        Button(LibraryFlowWords.removeAccess, role: .destructive) { removing = access }
                            .buttonStyle(.borderless)
                            .accessibilityIdentifier("library.access.\(access.id).remove")
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("library.access.\(access.id)")
                }
            }
            Section {
                Button { lettingIn = true } label: {
                    LibraryRowLabel(title: LibraryFlowWords.Page.letAgentIn, symbol: "qrcode.viewfinder", value: nil)
                }
                .accessibilityIdentifier("library.access.letIn")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(LibraryFlowWords.Page.access)
        .disabled(flow.isWorking)
        .sheet(isPresented: $lettingIn) { LibraryLetDeviceInSheet(flow: flow, presentation: presentation, forAgents: true) }
        .task(id: flow.session?.revision) { suggestions = await flow.suggestions() }
        .confirmationDialog(removing.map { words.removeAccessConfirmation($0.name).title } ?? "",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { access in
            Button(LibraryFlowWords.removeAccess, role: .destructive) { Task { await flow.removeAccess(access.id) } }
                .accessibilityIdentifier("library.access.remove.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { access in
            Text(words.removeAccessConfirmation(access.name).message)
        }
    }
}

/// One suggestion waiting for the person: who suggested it, which part, what it says, Accept and Don't Accept.
struct LibrarySuggestionRow: View {
    let suggestion: LibrarySuggestion
    let accept: () -> Void
    let decline: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            LibraryItemRow(symbol: "text.bubble", title: suggestion.line ?? suggestion.kind,
                           lines: [LibraryFlowWords.Suggestions.from(suggestion.from, part: LibraryFlowWords.part(suggestion.namespace))])
            HStack {
                Button(LibraryFlowWords.Suggestions.accept, action: accept)
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("library.suggestion.\(suggestion.id).accept")
                Spacer(minLength: 16)
                Button(LibraryFlowWords.Suggestions.decline, role: .destructive, action: decline)
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("library.suggestion.\(suggestion.id).decline")
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("library.suggestion.\(suggestion.id)")
    }
}

// MARK: Home

/// Advanced, Home: where the library is kept, or that it is on this device only.
struct LibraryHomeView: View {
    let flow: any LibraryFlow
    let words: LibraryFlowWords

    var body: some View {
        Form {
            Section {
                if let home = flow.home {
                    LabeledContent(LibraryFlowWords.Page.home, value: home.name)
                    Text(verbatim: home.address.host() ?? home.address.absoluteString)
                        .font(.footnote.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                } else {
                    Text(words.homeNone).foregroundStyle(.secondary)
                }
            } footer: {
                Text(LibraryFlowWords.homeLine)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(LibraryFlowWords.Page.home)
        .accessibilityIdentifier("library.home")
    }
}

/// A row: a symbol, a name, and one or more quiet lines.
struct LibraryItemRow: View {
    let symbol: String
    let title: String
    let lines: [String]
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol).foregroundStyle(.tint).frame(width: 24).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                ForEach(lines.filter { !$0.isEmpty }, id: \.self) { line in
                    Text(line).font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }
}

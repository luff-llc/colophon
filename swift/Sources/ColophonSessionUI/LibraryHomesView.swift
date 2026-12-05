import ColophonSession
import SwiftUI

/// Advanced, Homes: every home that keeps the library, the main one first, with "Add a Home", and per home "Make Main
/// Home" and "Remove". With no home it says the library is on this device only.
struct LibraryHomesView: View {
    let flow: any LibraryFlow
    let words: LibraryFlowWords
    @State private var adding = false
    @State private var removing: LibraryHome?

    var body: some View {
        Form {
            Section {
                if flow.homes.isEmpty {
                    Text(words.homeNone).foregroundStyle(.secondary)
                }
                ForEach(flow.homes) { home in
                    LibraryHomeRow(home: home)
                        .swipeActions {
                            if !home.isMain, flow.homes.count > 1 {
                                Button(LibraryFlowWords.homeRemove, role: .destructive) { removing = home }
                            }
                        }
                        .contextMenu {
                            if !home.isMain {
                                Button(LibraryFlowWords.homeMakeMain) { Task { await flow.makeMainHome(home.id) } }
                                    .accessibilityIdentifier("library.homes.makeMain")
                            }
                            if !home.isMain, flow.homes.count > 1 {
                                Button(LibraryFlowWords.homeRemove, role: .destructive) { removing = home }
                                    .accessibilityIdentifier("library.homes.remove")
                            }
                        }
                        .accessibilityIdentifier("library.homes.row")
                }
            } footer: {
                Text(flow.homes.count > 1 ? LibraryFlowWords.homesLine : LibraryFlowWords.homeLine)
            }
            if !flow.homes.isEmpty {
                Section {
                    Button(LibraryFlowWords.homeAdd) { adding = true }
                        .disabled(flow.isWorking)
                        .accessibilityIdentifier("library.homes.add")
                }
            }
            if let notice = flow.notice {
                Section {
                    Text(words.notice(notice.kind)).foregroundStyle(.secondary)
                        .accessibilityIdentifier("library.homes.notice")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(flow.homes.count > 1 ? LibraryFlowWords.Page.homes : LibraryFlowWords.Page.home)
        .accessibilityIdentifier("library.homes")
        .sheet(isPresented: $adding) { LibraryAddHomeSheet(flow: flow) }
        .confirmationDialog(removing.map { LibraryFlowWords.homeRemoveConfirmation($0.name).title } ?? "",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { home in
            Button(LibraryFlowWords.homeRemoveConfirmation(home.name).button, role: .destructive) {
                Task { await flow.removeHome(home.id) }
            }
            .accessibilityIdentifier("library.homes.remove.confirm")
            Button(LibraryFlowWords.Controls.cancel, role: .cancel) {}
        } message: { home in
            Text(LibraryFlowWords.homeRemoveConfirmation(home.name).message)
        }
    }
}

/// One home: its name, its host, and whether it is the main home or was not reached.
struct LibraryHomeRow: View {
    let home: LibraryHome
    var body: some View {
        LibraryItemRow(symbol: home.isMain ? "house.fill" : "house",
                       title: home.name,
                       lines: [home.address.host() ?? home.address.absoluteString,
                               home.isMain ? LibraryFlowWords.homeMain : "",
                               home.unreachable ? LibraryFlowWords.homeUnreachable : ""])
    }
}

/// The address of a home the person runs or rents, and its setup code if its door asks for one.
struct LibraryAddHomeSheet: View {
    let flow: any LibraryFlow
    @Environment(\.dismiss) private var dismiss
    @State private var address = ""
    @State private var code = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(LibraryFlowWords.homeAddAddress, text: $address, prompt: Text(LibraryFlowWords.homeAddAddressPrompt))
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        #endif
                        .accessibilityIdentifier("library.homes.add.address")
                    SecureField(LibraryFlowWords.homeAddCode, text: $code, prompt: Text(LibraryFlowWords.homeAddCodePrompt))
                        .accessibilityIdentifier("library.homes.add.code")
                } footer: {
                    Text(LibraryFlowWords.homeAddLine)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(LibraryFlowWords.homeAddTitle)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(LibraryFlowWords.Controls.cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(LibraryFlowWords.homeAddButton) {
                        let typed = address.trimmingCharacters(in: .whitespacesAndNewlines)
                        let setup = code.trimmingCharacters(in: .whitespacesAndNewlines)
                        Task {
                            if let url = URL(string: typed) { await flow.addHome(address: url, setupCode: setup.isEmpty ? nil : setup) }
                            else { await flow.addHome(address: URL(fileURLWithPath: "/"), setupCode: nil) }
                            dismiss()
                        }
                    }
                    .disabled(address.isEmpty || flow.isWorking)
                    .accessibilityIdentifier("library.homes.add.confirm")
                }
            }
        }
    }
}

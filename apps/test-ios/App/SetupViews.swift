import ColophonSession
import SwiftUI

/// First run: the home, then create an account or join one.
struct SetupView: View {
    @Environment(AppModel.self) private var model
    @State private var prefix = ""
    @State private var reach = ""
    @State private var provisioner = ""
    @State private var token = ""
    @State private var invite = ""
    @State private var scanning = false
    @State private var confirmReset = false

    private var softwareOwnerAvailable: Bool {
        #if DEBUG || targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }

    var body: some View {
        Form {
            Section {
                LabeledContent("Home URL prefix") {
                    TextField("https://…/", text: $prefix).accessibilityIdentifier("homePrefix")
                }
                LabeledContent("Reach over") {
                    TextField("empty: as named", text: $reach).accessibilityIdentifier("reachPrefix")
                }
                LabeledContent("Home service") {
                    TextField("provisions a new account's home", text: $provisioner).accessibilityIdentifier("provisioner")
                }
                LabeledContent("Home service token") {
                    SecureField("printed by the home service at start-up", text: $token).accessibilityIdentifier("provisionerToken")
                }
                HStack {
                    // A build whose own home is the staging one, or that names the same place, has nothing to choose.
                    if BuildDefaults.current.stagingPrefix != BuildDefaults.current.homePrefix { Button("Use staging") {
                        prefix = BuildDefaults.current.stagingPrefix; reach = ""; provisioner = BuildDefaults.current.stagingProvisioner; token = ""
                    }.buttonStyle(.borderless).accessibilityIdentifier("useStaging") }
                    Spacer()
                    Button("Use this build\u{2019}s home") {
                        let d = Settings(); prefix = d.homePrefix; reach = d.reachPrefix; provisioner = d.provisioner; token = ""
                    }.buttonStyle(.borderless)
                }
                Text("A new account gets the slot \u{201C}t…\u{201D} under the prefix. \u{201C}Reach over\u{201D} sends the home's requests to this URL instead (a relay on this Mac); leave it empty for a real https home.")
                    .font(.footnote).foregroundStyle(.secondary)
            } header: { Text("Home") }
            Section {
                if softwareOwnerAvailable {
                    Button("Create with a software owner key (test only)") { save(); Task { await model.create(owner: .software) } }
                        .accessibilityIdentifier("createSoftware")
                }
            } header: { Text("New account") }
            Section {
                TextField("Paste an invite (CTJ1.…)", text: $invite, axis: .vertical).lineLimit(3...6)
                    .font(.system(.footnote, design: .monospaced)).accessibilityIdentifier("invite")
                HStack {
                    Button("Join") { Task { await model.prepareJoin(invite) } }.disabled(invite.isEmpty).accessibilityIdentifier("join")
                    Spacer()
                    if ScannerView.isAvailable { Button("Scan") { scanning = true } }
                }
            } header: { Text("Join an account") } footer: {
                Text("On a device of the account: Devices, Add a device. Scan its code, or paste its invite.")
            }
            Section {
                NavigationLink("Log") { LogView() }
                // The way out when an earlier build left records here that its keys can no longer open.
                Button("Reset this device", role: .destructive) { confirmReset = true }.accessibilityIdentifier("resetSetup")
                    .confirmationDialog("Reset this device?", isPresented: $confirmReset) {
                        Button("Reset", role: .destructive) { Task { await model.resetDevice(); show(model.settings); invite = "" } }
                    } message: { Text("Its records, keys and settings are deleted. If this device created a library, that includes its owner key, possibly the only one.") }
            }
        }
        .navigationTitle("Colophon test")
        .disabled(model.busy != nil)
        .onAppear { show(model.settings) }
        // Settings can change under the form (a reset, a test hand-off): show what is stored.
        .onChange(of: model.settings) { _, s in show(s) }
        .onChange(of: form) { _, form in model.form = form }
        .sheet(isPresented: $scanning) {
            ScannerView { text in scanning = false; invite = text; Task { await model.prepareJoin(text) } }
        }
    }

    private func show(_ s: Settings) {
        prefix = s.homePrefix; reach = s.reachPrefix; provisioner = s.provisioner; token = s.provisionerToken
    }
    private var form: Settings {
        var form = model.settings
        form.setHome(prefix: prefix, reach: reach, provisioner: provisioner, token: token)
        return form
    }
    private func save() { model.updateHome(prefix: prefix, reach: reach, provisioner: provisioner, token: token) }
}

/// A joining device that is not approved yet: its request as a QR code, for the owner device to scan.
struct WaitingView: View {
    @Environment(AppModel.self) private var model
    @State private var payload: String?

    var body: some View {
        List {
            Section("Waiting for approval") {
                Text("On the owner device: Devices, then scan this device's request below with its camera.")
                    .font(.footnote).accessibilityIdentifier("waitingForApproval")
                Text(TrustWords.waiting).font(.footnote).foregroundStyle(.secondary)
            }
            if let payload, let request = try? PairingPayload.decodeRequest(payload), let check = try? accountRequestCheck(request: request) {
                Section("This device shows") {
                    CheckText(check: check)
                    Text("The owner device must show the same before it approves this one.").font(.footnote)
                }
            }
            if let payload {
                Section("This device's request") {
                    QRCodeView(text: payload)
                    PayloadText(text: payload)
                }
            }
            Section {
                Button("Check for approval") { Task { await model.sync() } }.accessibilityIdentifier("checkApproval")
                if let sync = model.lastSync { SyncOutcomeView(outcome: sync) }
                NavigationLink("Status") { StatusView() }
            }
        }
        .navigationTitle("Join")
        .task { payload = try? await model.requestPayload() }
        .refreshable { await model.sync() }
    }
}

/// The check of a request, which both devices show.
struct CheckText: View {
    let check: String
    var body: some View {
        Text(check).font(.system(.title3, design: .monospaced)).textSelection(.enabled)
            .accessibilityIdentifier("requestCheck").accessibilityValue(check)
    }
}

/// A payload as selectable text with a Copy button.
struct PayloadText: View {
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(text).font(.system(.caption2, design: .monospaced)).lineLimit(4).textSelection(.enabled)
                .accessibilityIdentifier("payload").accessibilityValue(text)
            Button("Copy") { UIPasteboard.general.string = text }.accessibilityIdentifier("copyPayload")
        }
    }
}

/// What the pairing does and does not prove, the same words on iPhone and Android. Until a signed invite and the §7.3
/// ceremony land in the SDKs, an invite is not authenticated.
enum TrustWords {
    static let invite = "Join only with an invite you got in person or over a channel you trust. The invite is not signed: it does not prove who made it, or that the home and the account are theirs."
    static let waiting = "The owner device scans this request from this screen, or compares what both devices show, so it approves this device's own key and no other. It does not prove that the invite came from the person you think."
    static let compare = "This request was pasted or came as a link. Look at the new device: it must show the same letters and digits. Only then is this its own request."
    static let differs = "The two devices don't show the same. This request was turned away. Take the request from the new device's own screen and read it again."
    static let approve = "This request was read from the new device's screen or compared with it, so approving it admits that device's key and no other. It does not prove who holds the device. Reject it if you did not mean to add this device."
}

/// A link, a scan or a paste only fills this screen: nothing is stored and nothing is sent until the person confirms.
struct JoinConfirmView: View {
    @Environment(AppModel.self) private var model
    let pending: AppModel.PendingInvite

    var body: some View {
        NavigationStack {
            List {
                Section("Ask to join this account?") {
                    LabeledContent("Home", value: pending.host).accessibilityIdentifier("confirmHost")
                    LabeledContent("Account", value: pending.accountShort).accessibilityIdentifier("confirmAccount")
                    Text("This device will store the account's history, then ask the account's owner device to approve it.").font(.footnote)
                }
                Section { Text(TrustWords.invite).font(.footnote).foregroundStyle(.orange) }
                if let error = model.actionError { Section { Text(error).font(.footnote).foregroundStyle(.red).accessibilityIdentifier("confirmError") } }
                Section {
                    Button("Ask to join") { Task { await model.confirmJoin() } }.accessibilityIdentifier("confirmJoin")
                    Button("Cancel", role: .cancel) { model.cancelJoin() }.accessibilityIdentifier("cancelJoin")
                }
            }
            .navigationTitle("Join")
            .disabled(model.busy != nil)
        }
        .interactiveDismissDisabled()
    }
}

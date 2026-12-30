import ColophonSession
import CoreImage.CIFilterBuiltins
import SwiftUI
import VisionKit

/// Adding devices (owner) and the member list.
struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var invite: String?
    @State private var scanning = false
    @State private var pasted = ""

    var body: some View {
        List {
            if model.isOwner {
                Section {
                    if let invite {
                        QRCodeView(text: invite)
                        PayloadText(text: invite)
                    } else {
                        Button("Add a device: show the invite") { Task { invite = try? await model.invitePayload() } }
                            .accessibilityIdentifier("showInvite")
                    }
                } header: { Text("1. The new device scans or pastes this") }
                Section {
                    if ScannerView.isAvailable {
                        Button("Scan its request") { scanning = true }.accessibilityIdentifier("scanRequest")
                    } else {
                        Text("This device has no camera: paste the request instead.").font(.footnote)
                    }
                    Text("Point the camera at the new device's screen. A pasted request can be approved once you have compared what both devices show.").font(.footnote)
                    TextField("Paste a request (CTR1.…)", text: $pasted, axis: .vertical).lineLimit(2...4).accessibilityIdentifier("requestField")
                    Button("Read the pasted request") { let text = pasted; pasted = ""; Task { await model.readRequest(text) } }
                        .disabled(pasted.isEmpty).accessibilityIdentifier("readRequest")
                } header: { Text("2. Then scan its request") }
                if let scanned = model.scanned {
                    Section {
                        Text(scanned.comparesCheck ? TrustWords.compare : TrustWords.approve).font(.footnote).foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 6) {
                            CheckText(check: scanned.check)
                            Text(accountShownName(name: scanned.request.label)).font(.headline).accessibilityIdentifier("scannedRequest")
                            Text("\(scanned.request.kind) · \(scanned.request.id)").font(.caption)
                            ForEach(scanned.grants, id: \.self) { Text($0).font(.footnote) }
                            HStack {
                                if scanned.comparesCheck {
                                    Button(LibraryFlowWords.Check.match) { Task { await model.confirmCheck(of: scanned.id) } }.accessibilityIdentifier("checkMatches")
                                    Spacer()
                                    Button(LibraryFlowWords.Check.differ, role: .destructive) { Task { await model.checkDoesNotMatch(of: scanned.id) } }
                                        .accessibilityIdentifier("checkDiffers")
                                } else {
                                    Button("Approve") { Task { await model.approveScanned() } }.accessibilityIdentifier("approve")
                                    Spacer()
                                    Button("Reject", role: .destructive) { Task { await model.rejectScanned() } }.accessibilityIdentifier("reject")
                                }
                            }.buttonStyle(.borderless)
                        }
                    } header: { Text("3. Approve the new device") }
                }
            } else {
                Section { Text("This device joined the account with a member key only: it cannot add, approve or revoke devices.").font(.footnote) }
            }
            if let session = model.session {
                Section("Members") {
                    ForEach(session.members, id: \.id) { member in
                        VStack(alignment: .leading) {
                            Text("\(member.label)\(member.id == session.memberID ? " (this device)" : "")")
                            Text("\(member.kind) · \(member.id)").font(.caption)
                            if member.revokedAt != nil { Text("revoked").font(.caption).foregroundStyle(.red) }
                            if model.isOwner, member.revokedAt == nil, member.id != session.memberID, !member.home {
                                Button("Revoke", role: .destructive) { Task { await model.revoke(member) } }
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("Devices")
        .sheet(isPresented: $scanning) {
            ScannerView { text in scanning = false; Task { await model.scanRequest(text) } }
        }
    }
}

/// The truth: every field the session publishes that a tester needs, the log, and the destructive buttons.
struct StatusView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmReset = false
    @State private var confirmSignOut = false
    @State private var asksStopAll = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 2)) { _ in
            List {
                if let session = model.session { sessionSections(session) }
                Section("Home") {
                    row("URL", model.settings.homeBase ?? "-")
                    row("Reached over", model.settings.reachPrefix.isEmpty ? "as named" : model.settings.reachPrefix)
                    let sighting = model.observer.snapshot()
                    if let head = sighting.head {
                        row("Last head", "seq \(head.seq), issued \(head.issued), fetched \(head.at.formatted(date: .omitted, time: .standard))")
                            .accessibilityIdentifier("lastHead")
                    } else { row("Last head", "none fetched yet") }
                    if let last = sighting.last { row("Last answer", "\(last.status): \(last.method) \(last.path)") }
                    if let refusal = sighting.lastRefusal {
                        row("Last refusal", "\(refusal.status) at \(refusal.at.formatted(date: .omitted, time: .standard)): \(refusal.method) \(refusal.path) \(refusal.detail)")
                    }
                    if let error = sighting.transportError { row("Transport error", error) }
                    row("Requests sent", "\(sighting.requests)")
                }
                Section("Last sync") {
                    if let sync = model.lastSync { SyncOutcomeView(outcome: sync) } else { Text("Not run from this screen yet") }
                    Button("Sync now") { Task { await model.sync() } }.accessibilityIdentifier("syncNow")
                }
                Section("This device") {
                    Button(model.writingWhileLocked ? "Lock the phone now" : "Write a note while the phone is locked") { Task { await model.writeWhileLocked() } }
                        .disabled(model.writingWhileLocked || model.session?.hasUsableContent != true).accessibilityIdentifier("writeWhileLocked")
                    #if DEBUG
                    Button("Damage the copy on this phone") { Task { await model.damageCopy() } }
                        .disabled(model.busy != nil || model.session?.hasUsableContent != true).accessibilityIdentifier("damageCopy")
                    #endif
                    Button("Lock") { Task { await model.lock() } }.accessibilityIdentifier("lock")
                    Button("Unlock") { Task { await model.unlock() } }
                    Button("Sign out (wipe local state)", role: .destructive) { confirmSignOut = true }.accessibilityIdentifier("signOut")
                    Button("Reset this device", role: .destructive) { confirmReset = true }.accessibilityIdentifier("reset")
                }
                Section { NavigationLink("Log (last 200 events)") { LogView() } }
            }
        }
        .navigationTitle("Status")
        .confirmationDialog("Wipe this device's account state? The account and other devices are unchanged.", isPresented: $confirmSignOut, titleVisibility: .visible) {
            Button("Sign out", role: .destructive) { Task { await model.signOut() } }.accessibilityIdentifier("confirmSignOut")
        }
        .confirmationDialog("Reset this device to the build's defaults?", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("Reset", role: .destructive) { Task { await model.resetDevice() } }
        }
    }

    @ViewBuilder private func sessionSections(_ session: ColophonSession) -> some View {
        Section("Session") {
            row("Phase", String(describing: session.phase)).accessibilityIdentifier("phase")
            if session.phase.isStopped {
                Text(AppModel.Words.stopped).foregroundStyle(.orange).accessibilityIdentifier("stoppedNotice")
            }
            if session.phase == .waitingForApproval {
                Text(AppModel.Words.waitingForApproval).accessibilityIdentifier("waitingNotice")
            }
            row("Account", session.libraryID ?? "-")
            row("This device's key", session.memberID ?? "-")
            row("Owner", model.settings.owner?.rawValue ?? "-")
            row("Sync state", String(describing: session.syncState))
            row("Last synced", session.lastSynced?.formatted(date: .abbreviated, time: .standard) ?? "never")
            row("Session error", session.lastError ?? "none")
            row("Home faults", session.homeFaults.map(AppModel.describe).joined(separator: "\n").ifEmpty("none"))
            row("Home issues", session.homeIssues.map { "\($0.home.prefix(8)): \(AppModel.describe($0.problem))" }.joined(separator: "\n").ifEmpty("none"))
            row("Held / refused notes", "\(model.heldAndRefused.held) / \(model.heldAndRefused.refused)")
            if session.notices.noHome { Text("This account has no home.").foregroundStyle(.red) }
            if let second = session.notices.cameSecond {
                Text("Changes made here that came second: \(second.changes.count(where: { !$0.tooLate })). Too late for the home: \(second.changes.count(where: \.tooLate)). Records waiting: \(second.held + second.waiting).").foregroundStyle(.red)
            }
            if session.duties.soleDevice { Text("This account has one control key: no other key could cancel a stolen device’s change.").font(.caption) }
        }
        Section("Pending changes") {
            if session.notices.waiting.isEmpty { Text("None") }
            ForEach(session.notices.waiting, id: \.id) { change in
                VStack(alignment: .leading) {
                    Text("\(AppModel.describe(change)) by \(session.keyNames[change.by] ?? String(change.by.prefix(8)))")
                    Text("due: \(Date(timeIntervalSince1970: Double(change.dueMs) / 1000).formatted())").font(.caption)
                    Text(change.id).font(.caption2)
                }
            }
            if session.notices.mayCancelWaiting, !session.notices.waiting.isEmpty {
                let shown = session.notices.waiting.map(\.id)
                Button("Cancel waiting changes", role: .destructive) { Task { await model.cancelChanges(only: shown) } }
                if session.notices.stopsBringIn { Text(LibraryFlowWords.StopChange.message(bringIn: true)).font(.caption) }
                if model.offersStopAll {
                    Button(LibraryFlowWords.StopAllChanges.button, role: .destructive) { asksStopAll = true }
                        .confirmationDialog(LibraryFlowWords.StopAllChanges.title, isPresented: $asksStopAll, titleVisibility: .visible) {
                            Button(LibraryFlowWords.StopAllChanges.button, role: .destructive) { Task { await model.cancelAllChanges() } }
                        } message: { Text(LibraryFlowWords.StopAllChanges.message(bringIn: session.notices.stopsBringIn)) }
                }
            }
        }
        Section("Homes the account names") {
            ForEach(session.homes, id: \.id) { home in
                row(home.label, "\(home.status) · \(home.endpoints.joined(separator: " ")) · \(home.id)")
            }
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.footnote).textSelection(.enabled).accessibilityValue(value)
        }
    }
}

/// The copy of the library here is damaged: the SDK's words and ways on, as an app of its own would show them.
struct DamagedCopyView: View {
    @Environment(AppModel.self) private var model
    let flow: DeviceLibraryFlow
    @State private var asking: LibraryFlowAction?

    var body: some View {
        List {
            if case .message(let message) = LibraryFlowScreen.decide(flow.state, words: AppModel.words, canAskAnotherDevice: false) {
                Section {
                    Label(message.title, systemImage: message.symbol).font(.headline)
                    ForEach(message.lines, id: \.self) { Text($0) }
                }
                Section {
                    ForEach(message.controls) { control in
                        Button(control.title) {
                            if control.action == .getFreshCopy || control.action == .leave { asking = control.action }
                            else { Task { await model.perform(control.action) } }
                        }
                        .accessibilityIdentifier(control.identifier)
                    }
                }
            } else {
                ProgressView()
            }
            Section { NavigationLink("Log") { LogView() } }
        }
        .navigationTitle("Colophon test")
        .disabled(model.busy != nil)
        .confirmationDialog(ask?.title ?? "", isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }), titleVisibility: .visible) {
            if let action = asking {
                Button(ask?.button ?? "Continue") { Task { await model.perform(action) } }.accessibilityIdentifier("confirmWayBack")
            }
        } message: { Text(ask?.message ?? "") }
    }

    private var ask: (title: String, message: String, button: String)? {
        switch asking {
        case .getFreshCopy: AppModel.words.freshCopyConfirmation
        case .leave: AppModel.words.leaveDamagedConfirmation
        default: nil
        }
    }
}

struct LogView: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        List(model.log.reversed()) { entry in
            VStack(alignment: .leading) {
                Text(entry.at.formatted(date: .omitted, time: .standard)).font(.caption2).foregroundStyle(.secondary)
                Text(entry.text).font(.footnote).textSelection(.enabled)
            }
        }
        .navigationTitle("Log")
    }
}

/// A QR code of `text` (CoreImage). A payload over one code's capacity says so: use Copy.
struct QRCodeView: View {
    let text: String
    var body: some View {
        if let image = Self.image(text) {
            Image(uiImage: image).interpolation(.none).resizable().scaledToFit().frame(maxWidth: 320).accessibilityIdentifier("qr")
        } else {
            Text("Too large for one QR code (\(text.utf8.count) characters): copy and paste it instead.").font(.footnote).foregroundStyle(.orange)
        }
    }
    static func image(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "L"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let cg = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// The camera (VisionKit). Not available in the Simulator: paste instead.
struct ScannerView: UIViewControllerRepresentable {
    let found: (String) -> Void
    static var isAvailable: Bool { DataScannerViewController.isSupported && DataScannerViewController.isAvailable }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .balanced,
                                                   isHighlightingEnabled: true)
        controller.delegate = context.coordinator
        try? controller.startScanning()
        return controller
    }
    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(found: found) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let found: (String) -> Void
        private var done = false
        init(found: @escaping (String) -> Void) { self.found = found }
        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for item in items {
                if case .barcode(let code) = item, let text = code.payloadStringValue, PairingPayload.kind(text) != nil, !done {
                    done = true; scanner.stopScanning(); found(text)
                }
            }
        }
    }
}

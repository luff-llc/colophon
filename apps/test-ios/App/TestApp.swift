import ColophonSession
import SwiftUI

@main struct ColophonTestApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .onOpenURL { url in Task { await model.open(url) } }
                .onChange(of: scenePhase) { _, phase in
                    // Lock in the background (no secret held while away), unlock on return. A write asked for while the phone is
                    // locked keeps the session open until it is made.
                    switch phase {
                    case .background: if model.session?.phase == .ready, !model.writingWhileLocked { Task { await model.lock() } }
                    case .active: if model.session?.phase == .locked { Task { await model.unlock() } }
                    default: break
                    }
                }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            if model.opening {
                ProgressView("Opening")
            } else if let flow = model.damaged {
                NavigationStack { DamagedCopyView(flow: flow) }
            } else if model.waiting != nil {
                NavigationStack { WaitingView() }
            } else if let session = model.session {
                switch session.phase {
                case .waitingForApproval: NavigationStack { WaitingView() }
                default: MainTabs()
                }
            } else {
                NavigationStack { SetupView() }
            }
        }
        .overlay(alignment: .bottom) {
            if let busy = model.busy {
                Text(busy + "…").padding(8).background(.thinMaterial, in: Capsule()).padding().accessibilityIdentifier("busy")
            }
        }
        .sheet(item: Binding(get: { model.pendingInvite.map(PendingSheet.init) }, set: { if $0 == nil { model.cancelJoin() } })) { sheet in
            JoinConfirmView(pending: sheet.pending).environment(model)
        }
        .alert("Error", isPresented: Binding(get: { model.actionError != nil }, set: { if !$0 { model.actionError = nil } })) {
            Button("OK") { model.actionError = nil }
        } message: {
            Text(model.actionError ?? "")
        }
    }
}

struct MainTabs: View {
    var body: some View {
        TabView {
            NavigationStack { NotesView() }.tabItem { Label("Notes", systemImage: "note.text") }
            NavigationStack { DevicesView() }.tabItem { Label("Devices", systemImage: "iphone.gen3") }
            NavigationStack { StatusView() }.tabItem { Label("Status", systemImage: "info.circle") }
        }
    }
}

struct PendingSheet: Identifiable {
    let pending: AppModel.PendingInvite
    var id: String { pending.text }
}

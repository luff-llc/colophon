import SwiftUI
#if os(iOS)
import BackgroundTasks
#endif
import ColophonSession
import ColophonHosts

@main struct ColophonSampleApp: App {
    // One host follows the open session and its home streams across all windows.
    private static let library = makeLibrary()

    #if os(iOS)
    /// The background refresh this app may ask for (`BGTaskSchedulerPermittedIdentifiers` in Info.plist).
    private static let refresh = (Bundle.main.bundleIdentifier ?? "") + ".refresh"
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        window
            .onChange(of: phase) { _, phase in if phase == .background { Self.askForRefresh() } }
            .backgroundTask(.appRefresh(Self.refresh)) {
                await Self.askForRefresh()
                // Syncs, and tells of new changes waiting to take effect.
                await Self.library?.backgroundRefresh()
            }
    }

    /// iOS decides when the refresh runs, and whether it does.
    private static func askForRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: refresh)
        request.earliestBeginDate = .now + 15 * 60
        try? BGTaskScheduler.shared.submit(request)
    }
    #else
    var body: some Scene { window }
    #endif

    private var window: some Scene {
        WindowGroup {
            if let library = Self.library {
                SampleView(library: library)
            } else {
                ContentUnavailableView("Configure Colophon Sample", systemImage: "gearshape",
                    description: Text("Choose a signing team and set COLOPHON_SAMPLE_HOME to your HTTPS home origin in Xcode."))
            }
        }
    }

    @MainActor private static func makeLibrary() -> Library? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "ColophonAccessGroup") as? String,
              let bundle = Bundle.main.bundleIdentifier, group.hasSuffix("." + bundle),
              let value = Bundle.main.object(forInfoDictionaryKey: "ColophonHome") as? String,
              let origin = URL(string: value), origin.scheme == "https", let host = origin.host(), !host.isEmpty,
              origin.user == nil, origin.password == nil, origin.query == nil, origin.fragment == nil,
              origin.path.isEmpty || origin.path == "/" else { return nil }
        let directory = URL.applicationSupportDirectory.appending(path: "ColophonSample")
        let app = DeviceApp(deviceLabel: "Colophon Sample", namespaces: ["reading.saved"], deviceNamespaces: ["reading.saved"],
                            libraryNamespaces: ["reading.saved"], records: .privateContainer(directory), privateContainer: directory,
                            keychain: DeviceKeychain(accessGroup: group))
        return Library(app: app, settings: LibraryFlowSettings(
            appName: "Colophon Sample", defaultHomeBase: HomeProvisioning(origin: origin).libraries,
            defaultHomeLabel: host, relyingParty: host))
    }
}

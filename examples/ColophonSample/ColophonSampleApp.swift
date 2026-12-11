import SwiftUI
import ColophonSession

@main struct ColophonSampleApp: App {
    // One library flow for the process, shared by every window.
    @State private var flow = Self.makeLibraryFlow()

    var body: some Scene {
        WindowGroup {
            if let flow {
                SampleView(flow: flow)
            } else {
                ContentUnavailableView("Configure Colophon Sample", systemImage: "gearshape",
                    description: Text("Choose a signing team and set COLOPHON_SAMPLE_HOME to your HTTPS home origin in Xcode."))
            }
        }
    }

    @MainActor private static func makeLibraryFlow() -> DeviceLibraryFlow? {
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
        return DeviceLibraryFlow(app: app, settings: LibraryFlowSettings(
            appName: "Colophon Sample", defaultHomeBase: HomeProvisioning(origin: origin).libraries,
            defaultHomeLabel: host, relyingParty: host))
    }
}

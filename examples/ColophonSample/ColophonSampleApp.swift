import SwiftUI
import ColophonSession
import ColophonSessionUI

@main struct ColophonSampleApp: App {
    // One library flow for the process, shared by every window. Build it in one place: more settings are coming.
    @State private var flow = Self.makeLibraryFlow()

    var body: some Scene {
        WindowGroup { SampleView(flow: flow) }
    }

    @MainActor static func makeLibraryFlow() -> DeviceLibraryFlow {
        let home = URL.applicationSupportDirectory.appending(path: "ColophonSample")
        let app = DeviceApp(deviceLabel: "Colophon Sample", namespaces: ["reading.saved"], deviceNamespaces: ["reading.saved"],
                            libraryNamespaces: ["reading.saved"], records: .privateContainer(home), privateContainer: home,
                            keychain: DeviceKeychain(accessGroup: "org.luff.ColophonSample", softwareKeys: true))
        return DeviceLibraryFlow(app: app, settings: LibraryFlowSettings(
            appName: "Colophon Sample", defaultHomeBase: URL(string: "https://home.example")!, defaultHomeLabel: "Home",
            relyingParty: "example.org"))
    }
}

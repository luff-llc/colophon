import SwiftUI
#if os(iOS)
import UIKit
#endif

/// What the shared library screens need to know about the app that shows them: its name, what its things are called,
/// its accent and, optionally, a piece of its artwork for the full screens.
public struct LibraryFlowPresentation {
    /// "Tawny".
    public var appName: String
    /// What this app keeps, as a person names the whole of it: "reading list", "shows", "notes".
    public var collection: String
    /// What one of its things is called, plural: "books", "episodes", "notes".
    public var items: String
    /// The app's accent. The screens tint their buttons with it (titles turn white or near-black to suit it); the QR card stays black on white.
    public var accent: Color
    /// Shown above the title of a full screen at ordinary text sizes. Nil: an SF Symbol.
    public var artwork: Image?
    /// The device this runs on, as a person says it: "iPhone", "iPad", "Mac". Set by the platform; previews override it.
    public var device: String

    @MainActor public init(appName: String, collection: String, items: String, accent: Color = .accentColor,
                artwork: Image? = nil, device: String = LibraryFlowPresentation.currentDevice) {
        self.appName = appName; self.collection = collection; self.items = items
        self.accent = accent; self.artwork = artwork; self.device = device
    }

    /// The platform's own noun for this device.
    @MainActor public static var currentDevice: String {
        #if os(macOS)
        return "Mac"
        #elseif os(visionOS)
        return "Apple Vision Pro"
        #elseif os(iOS)
        return UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #else
        return "device"
        #endif
    }

    /// The words every screen uses, for this app on this device.
    public var words: LibraryFlowWords { LibraryFlowWords(appName: appName, collection: collection, items: items, device: device) }
}

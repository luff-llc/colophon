import CoreImage.CIFilterBuiltins
import SwiftUI
#if os(iOS)
import UIKit
#endif

/// A QR code: black modules on white with a four-module quiet zone, sharp at any size, for camera reliability.
struct LibraryQRCode: View {
    let text: String
    let label: String
    @State private var image: CGImage?

    var body: some View {
        Group {
            if let image {
                Image(decorative: image, scale: 1).interpolation(.none).resizable().scaledToFit()
            } else {
                Color.white
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityElement()
        .accessibilityLabel(label)
        .accessibilityAddTraits(.isImage)
        .task(id: text) {
            let text = self.text
            image = await Task.detached { Self.render(text) }.value
        }
    }

    nonisolated static func render(_ text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = text.count > 400 ? "L" : "M"
        let scale: CGFloat = 8
        guard let code = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) else { return nil }
        let extent = code.extent.insetBy(dx: -4 * scale, dy: -4 * scale)
        let output = code.composited(over: CIImage(color: .white).cropped(to: extent))
        return CIContext().createCGImage(output, from: extent)
    }
}

extension View {
    /// Raises the screen to full brightness while this view is on screen and the app is in front, so another device's
    /// camera reads the code; the person's brightness comes back when it goes away or the app leaves the front.
    func libraryFullBrightness() -> some View { modifier(LibraryFullBrightness()) }
}

private struct LibraryFullBrightness: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    @State private var visible = false
    @State private var saved: CGFloat?

    func body(content: Content) -> some View {
        content
            .onAppear { visible = true; update() }
            .onDisappear { visible = false; update() }
            .onChange(of: scenePhase) { update() }
    }

    private func update() {
        #if os(iOS)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let screen = (scenes.first { $0.activationState == .foregroundActive } ?? scenes.first)?.screen else { return }
        if visible && scenePhase == .active {
            if saved == nil { saved = screen.brightness }
            screen.brightness = 1
        } else if let previous = saved {
            screen.brightness = previous
            saved = nil
        }
        #endif
    }
}

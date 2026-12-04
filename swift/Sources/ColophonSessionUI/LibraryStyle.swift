import CoreImage.CIFilterBuiltins
import SwiftUI
#if os(iOS)
import UIKit
#endif

/// The layout of every full library screen: artwork, a title, one or two sentences, then the controls. Centered, at most
/// 520 points wide, scrolling at large text sizes, the artwork left out at accessibility sizes. It rises in once, unless
/// Reduce Motion is on.
struct LibraryScreenLayout<Top: View, Actions: View>: View {
    let artwork: Image?
    let symbol: String
    let title: String
    let lines: [String]
    var identifier: String
    @ViewBuilder var top: () -> Top
    @ViewBuilder var actions: () -> Actions
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = false

    var body: some View {
        // Centered when it fits; scrolling when it does not (large text, small windows).
        ViewThatFits(in: .vertical) {
            stack.frame(maxWidth: .infinity, maxHeight: .infinity)
            ScrollView { stack }.scrollBounceBehavior(.basedOnSize)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(identifier)
        .onAppear {
            guard !reduceMotion else { shown = true; return }
            withAnimation(.spring(duration: 0.5, bounce: 0.1)) { shown = true }
        }
    }

    private var stack: some View {
            VStack(spacing: 20) {
                if !typeSize.isAccessibilitySize, artwork != nil || !symbol.isEmpty {
                    Group {
                        if let artwork {
                            artwork.resizable().scaledToFit().frame(maxWidth: 120, maxHeight: 120)
                        } else {
                            Image(systemName: symbol).font(.system(size: 56, weight: .regular)).foregroundStyle(.tint)
                                .symbolRenderingMode(.hierarchical).frame(height: 72)
                        }
                    }
                    .accessibilityHidden(true)
                    .padding(.bottom, 4)
                }
                VStack(spacing: 12) {
                    Text(title)
                        .font(.title.weight(.bold))
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier(identifier + ".title")
                    ForEach(lines, id: \.self) { line in
                        Text(line).font(.body).foregroundStyle(.secondary)
                    }
                }
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                top()
                VStack(spacing: 6) { actions() }
                    .padding(.top, 8)
            }
            .padding(.horizontal, 28)
            .padding(.vertical, 32)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
            .opacity(shown || reduceMotion ? 1 : 0)
            .offset(y: shown || reduceMotion ? 0 : 14)
    }
}

/// The primary button of a library screen: a full-width capsule in the app's accent.
struct LibraryPrimaryButton: View {
    let title: String
    var identifier: String
    var working = false
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            ZStack {
                Text(title).opacity(working ? 0 : 1)
                if working { ProgressView().controlSize(.regular).tint(.white) }
            }
            .font(.headline)
            .frame(maxWidth: 360, minHeight: 34)
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .controlSize(.large)
        .accessibilityIdentifier(identifier)
        .accessibilityLabel(title)
    }
}

/// A quiet control: text in the accent, at least 44 points tall.
struct LibraryQuietButton: View {
    let title: String
    var identifier: String
    var role: ButtonRole? = nil
    var secondaryStyle = false
    let action: () -> Void
    var body: some View {
        Button(role: role, action: action) {
            Text(title)
                .font(.callout.weight(.medium))
                .multilineTextAlignment(.center)
                .frame(minHeight: 44)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .foregroundStyle(secondaryStyle ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tint))
        .accessibilityIdentifier(identifier)
    }
}

/// A card in the app's own list or over its content: rounded, on the grouped background.
struct LibraryCardBackground: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: .rect(cornerRadius: 20, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).strokeBorder(.separator.opacity(0.5), lineWidth: 0.5))
    }
}

extension View {
    func libraryCard() -> some View { modifier(LibraryCardBackground()) }
}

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

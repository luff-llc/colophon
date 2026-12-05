import ColophonSession
import CoreImage
import SwiftUI
import Typecase
#if os(iOS)
import UIKit
import VisionKit
#elseif os(macOS)
import AppKit
#endif

/// Let a device, an app or an agent in: read the code it shows or the line it prints (the camera on iPhone and iPad, paste
/// everywhere), then "Let … in?", showing what it calls itself, what it will read, change and suggest, and for an app or
/// agent when its access ends, with Allow and Don't Allow.
struct LibraryLetDeviceInSheet: View {
    let flow: any LibraryFlow
    let presentation: LibraryFlowPresentation
    var forAgents = false
    @State private var asking: DeviceAsking?
    @State private var problem: String?
    @State private var allowed: String?
    @State private var reading = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    typealias W = LibraryFlowWords.LetIn

    private var words: LibraryFlowWords { presentation.words }

    var body: some View {
        NavigationStack {
            Group {
                if let allowed {
                    CenteredScreen(artwork: nil, symbol: "checkmark.circle.fill", title: words.letInDone(allowed), lines: [],
                                        identifier: "library.letIn.done") {
                        EmptyView()
                    } actions: {
                        PrimaryActionButton(title: LibraryFlowWords.AddPasskey.doneButton, identifier: "library.letIn.finish") { dismiss() }
                    }
                } else if let asking {
                    LibraryAskingCard(asking: asking, words: words, working: flow.isWorking) { chosen in
                        Task {
                            await flow.allow(chosen)
                            if flow.notice == nil { allowed = chosen.name } else { self.asking = nil }
                        }
                    } refuse: {
                        Task { await flow.refuse(asking); dismiss() }
                    }
                } else {
                    reader
                }
            }
            .animation(reduceMotion ? nil : .spring(duration: 0.4), value: asking)
            .animation(reduceMotion ? nil : .spring(duration: 0.4), value: allowed)
            .navigationTitle(forAgents ? W.agentTitle : W.title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                if allowed == nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(W.cancel) {
                            if let asking { Task { await flow.refuse(asking) } }
                            dismiss()
                        }
                        .accessibilityIdentifier("library.letIn.cancel")
                    }
                }
            }
        }
        .actionAccent(presentation.accent)
        .interactiveDismissDisabled(asking != nil || flow.isWorking)
        #if os(macOS)
        .frame(minWidth: 440, idealWidth: 480, minHeight: 460)
        #endif
    }

    @ViewBuilder private var reader: some View {
        #if os(iOS)
        // iOS stops an app that opens the camera without NSCameraUsageDescription: an app that lacks it reads by paste.
        if Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") != nil,
           DataScannerViewController.isSupported, DataScannerViewController.isAvailable {
            ZStack(alignment: .bottom) {
                LibraryQRScanner { text in read(text) }
                    .ignoresSafeArea(edges: .bottom)
                    .accessibilityLabel(W.scanLine)
                VStack(spacing: 8) {
                    Text(problem ?? (forAgents ? W.agentScanLine : W.scanLine))
                        .font(.subheadline.weight(.medium))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 16).padding(.vertical, 10)
                        .background(.regularMaterial, in: .capsule)
                        .accessibilityIdentifier(problem == nil ? "library.letIn.scanLine" : "library.letIn.problem")
                    pasteButton.padding(.horizontal, 16).padding(.vertical, 4).background(.regularMaterial, in: .capsule)
                }
                .padding(24)
            }
        } else {
            pasteReader(unavailableCamera: true)
        }
        #else
        pasteReader(unavailableCamera: false)
        #endif
    }

    private func pasteReader(unavailableCamera: Bool) -> some View {
        CenteredScreen(artwork: nil, symbol: unavailableCamera ? "camera" : "doc.on.clipboard",
                            title: unavailableCamera ? W.cameraUnavailable : W.title,
                            lines: [unavailableCamera ? W.cameraLine : W.pasteLine], identifier: "library.letIn.paste") {
            if let problem {
                Text(problem).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    .accessibilityIdentifier("library.letIn.problem")
            }
        } actions: {
            PrimaryActionButton(title: W.paste, identifier: "library.letIn.pasteButton", working: reading) { paste() }
        }
    }

    private var pasteButton: some View {
        Button(W.paste, systemImage: "doc.on.clipboard") { paste() }
            .font(.callout.weight(.medium))
            .frame(minHeight: 44)
            .accessibilityIdentifier("library.letIn.pasteButton")
    }

    private func paste() {
        guard let text = LibraryPasteboard.code() else { problem = W.nothingToPaste; return }
        read(text)
    }

    private func read(_ text: String) {
        guard !reading else { return }
        reading = true
        Task {
            defer { reading = false }
            if let found = await flow.read(code: text) { problem = nil; asking = found } else { problem = W.notForThisLibrary }
        }
    }
}

/// "Let … in?": its own name, shown as its claim, and what it will read, change and suggest. An app or agent also gets
/// a choice of when its access ends: never later than the end it asked for.
struct LibraryAskingCard: View {
    let asking: DeviceAsking
    let words: LibraryFlowWords
    let working: Bool
    let allow: (DeviceAsking) -> Void
    let refuse: () -> Void
    @State private var length: AccessLength = .month

    enum AccessLength: Hashable, CaseIterable { case day, month, never }

    private var choices: [AccessLength] {
        guard let asked = asking.askedEnd else { return AccessLength.allCases }
        return [AccessLength.day, .month].filter { end(for: $0, now: Date()).map { $0 < asked } ?? false }
    }

    private func end(for length: AccessLength, now: Date) -> Date? {
        switch length {
        case .day: now.addingTimeInterval(86_400)
        case .month: now.addingTimeInterval(30 * 86_400)
        case .never: asking.askedEnd
        }
    }

    private var chosen: DeviceAsking {
        var chosen = asking
        if asking.kind != .device { chosen.ends = choices.contains(length) ? end(for: length, now: Date()) : asking.askedEnd }
        return chosen
    }

    var body: some View {
        let shown = chosen
        let text = words.letIn(shown)
        CenteredScreen(artwork: nil, symbol: asking.kind == .device ? "laptopcomputer.and.iphone" : "sparkles",
                       title: text.title, lines: text.lines, identifier: "library.letIn.asking") {
            if asking.kind != .device {
                Picker(LibraryFlowWords.LetIn.endTitle, selection: $length) {
                    ForEach(choices, id: \.self) { choice in Text(label(choice)).tag(choice) }
                    if asking.askedEnd != nil { Text(LibraryFlowWords.LetIn.endAsked).tag(AccessLength.never) }
                }
                .pickerStyle(.menu)
                .accessibilityIdentifier("library.letIn.end")
                .onAppear { if !choices.contains(length) { length = choices.last ?? .never } }
            }
        } actions: {
            PrimaryActionButton(title: LibraryFlowWords.LetIn.allow, identifier: "library.letIn.allow", working: working) {
                allow(chosen)
            }
            QuietActionButton(title: LibraryFlowWords.LetIn.refuse, identifier: "library.letIn.refuse", role: .destructive,
                              secondaryStyle: true, action: refuse)
        }
        .disabled(working)
    }

    private func label(_ length: AccessLength) -> String {
        switch length {
        case .day: LibraryFlowWords.LetIn.endDay
        case .month: LibraryFlowWords.LetIn.endMonth
        case .never: LibraryFlowWords.LetIn.endNever
        }
    }
}

/// The code on the pasteboard: text, or a picture of a QR code (a screenshot or photo of the other device's screen).
enum LibraryPasteboard {
    @MainActor static func code() -> String? {
        #if os(macOS)
        let board = NSPasteboard.general
        if let text = board.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty { return text }
        guard let data = board.data(forType: .png) ?? board.data(forType: .tiff), let image = CIImage(data: data) else { return nil }
        return qr(in: image)
        #elseif os(iOS)
        let board = UIPasteboard.general
        if let text = board.string?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty { return text }
        guard let picture = board.image, let image = CIImage(image: picture) else { return nil }
        return qr(in: image)
        #else
        return nil
        #endif
    }

    static func qr(in image: CIImage) -> String? {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return detector?.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }.first
    }
}

#if os(iOS)
/// VisionKit's data scanner, reading the first QR code it sees.
struct LibraryQRScanner: UIViewControllerRepresentable {
    let found: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                qualityLevel: .balanced, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        try? scanner.startScanning()
        return scanner
    }

    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(found: found) }

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let found: @MainActor (String) -> Void
        private var last: String?
        init(found: @escaping @MainActor (String) -> Void) { self.found = found }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            for item in addedItems {
                if case .barcode(let code) = item, let text = code.payloadStringValue, text != last {
                    last = text
                    found(text)
                    return
                }
            }
        }
    }
}
#endif

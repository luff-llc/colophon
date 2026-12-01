import SwiftUI

public struct PairingCodeView: View {
    @StateObject private var passkeys = LibraryKeyPresentation()
    public let code: String
    public init(code: String) { self.code = code }
    public var body: some View {
        Text(code)
            .font(.largeTitle.monospaced().bold())
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
            .accessibilityLabel("Pairing code")
            .accessibilityValue(code.map(String.init).joined(separator: " "))
            .accessibilityIdentifier("library.pairingCode")
            .libraryKeyPresentation(passkeys, identity: code)
    }
}

#Preview { PairingCodeView(code: "123456") }

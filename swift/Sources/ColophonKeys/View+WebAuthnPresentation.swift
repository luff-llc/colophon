import SwiftUI

private enum PresentationContextKey: EnvironmentKey {
  static let defaultValue: WebAuthnPresentationContext? = nil
}

public extension EnvironmentValues {
  /// The nearest context mounted with `webAuthnPresentation(_:identity:)`.
  var webAuthnPresentationContext: WebAuthnPresentationContext? {
    get { self[PresentationContextKey.self] }
    set { self[PresentationContextKey.self] = newValue }
  }
}

@MainActor public extension View {
  /// Mounts the originating window for a complete key action. Changing the host's session identity cancels it.
  /// Keep the context in host state; run prompts inside `WebAuthnPresentationContext.perform`.
  func webAuthnPresentation<ID: Equatable>(_ context: WebAuthnPresentationContext, identity: ID) -> some View {
    environment(\.webAuthnPresentationContext, context)
      .background(WebAuthnPresentationAnchor(presentation: context))
      .onAppear { context.appear() }
      .onDisappear { context.disappear() }
      .onChange(of: identity) { _, _ in context.invalidate() }
  }
}

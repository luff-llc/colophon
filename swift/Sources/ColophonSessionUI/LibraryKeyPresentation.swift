import ColophonKeys
import Observation
import SwiftUI

/// One context per view identity. The native probe and the action always use the same window.
@Observable @MainActor final class LibraryKeyPresentation {
    fileprivate let context = WebAuthnPresentationContext()

    func run(_ operation: @MainActor () async -> Void) async {
        await context.withCeremonyScope(operation)
    }

    func start(_ operation: @escaping @MainActor () async -> Void) {
        Task { await run(operation) }
    }
}

extension View {
    @MainActor func libraryKeyPresentation<ID: Equatable>(_ presentation: LibraryKeyPresentation, identity: ID) -> some View {
        webAuthnPresentation(presentation.context, identity: identity)
    }
}

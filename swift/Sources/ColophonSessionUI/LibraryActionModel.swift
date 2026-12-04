import Foundation
import Observation

/// Serializes user gestures on the security notices and keeps their errors, without automatic retries of authority actions.
@Observable @MainActor public final class LibraryActionModel {
    public private(set) var isWorking = false
    public private(set) var error: String?
    public init() {}
    public func clearError() { error = nil }
    public func report(_ failure: any Error) {
        let cocoa = failure as NSError
        if failure is CancellationError || (cocoa.domain == NSCocoaErrorDomain && cocoa.code == NSUserCancelledError) { return }
        error = failure.localizedDescription
    }
    @discardableResult public func run(_ operation: @MainActor () async throws -> Void) async -> Bool {
        guard !isWorking else { return false }
        isWorking = true; error = nil
        defer { isWorking = false }
        do { try Task.checkCancellation(); try await operation(); return true }
        catch { report(error); return false }
    }
}

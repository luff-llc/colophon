import AuthenticationServices
import Foundation
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// One mounted view's window. A ceremony keeps the originating window and library across
/// every assertion, including the assertion after a device-presence prompt.
@MainActor public final class WebAuthnPresentationContext: NSObject {
  @TaskLocal static var current: Scope?

  @MainActor fileprivate final class Lifetime {
    var isCurrent = true
    var window: ASPresentationAnchor?
  }

  @MainActor struct Scope {
    let context: WebAuthnPresentationContext
    fileprivate let generation: UUID
    fileprivate let isCurrent: @MainActor @Sendable () -> Bool
    fileprivate let lifetime = Lifetime()

    // Lifecycle notifications can update several scopes from another task.
    fileprivate func mountedWindow() throws -> ASPresentationAnchor? {
      guard lifetime.isCurrent, isCurrent(), context.generation == generation,
        context.isPresented != false else { throw CancellationError() }
      guard let window = context.presentationAnchor else { return nil }
      if let captured = lifetime.window {
        guard captured === window else { throw CancellationError() }
        return captured
      }
      lifetime.window = window
      return window
    }

    func capturedWindow() throws -> ASPresentationAnchor {
      try Task.checkCancellation()
      guard let window = try mountedWindow() else { throw CancellationError() }
      return window
    }

    func withCeremony<T>(_ operation: @MainActor (ASPresentationAnchor) async throws -> T) async throws -> T {
      guard !context.ceremonyInFlight, context.activeAction == nil || context.activeAction === lifetime else {
        throw KeyProviderError.busy
      }
      context.ceremonyInFlight = true
      defer { context.ceremonyInFlight = false }
      let window = try await windowWhenMounted()
      return try await operation(window)
    }

    func windowWhenMounted() async throws -> ASPresentationAnchor {
      try Task.checkCancellation()
      if let window = try mountedWindow() { return window }
      let id = UUID()
      try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
          _ = enqueuePresentation(id: id, { continuation.resume() }, onFailure: { continuation.resume(throwing: $0) })
        }
      } onCancel: {
        Task { @MainActor in
          context.takePending(id)?.fail(CancellationError())
        }
      }
      return try capturedWindow()
    }

    func enqueuePresentation(id: UUID = UUID(), _ start: @escaping @MainActor () -> Void,
      onFailure: @escaping @MainActor (Error) -> Void) -> UUID
    {
      if Task.isCancelled {
        onFailure(CancellationError())
        return id
      }
      context.pendingPresentations[id] = Pending(scope: self, start: start, fail: onFailure)
      // Check readiness and start the presentation in the same MainActor turn.
      context.update()
      if context.pendingPresentations[id] != nil {
        context.pendingPresentations[id]?.timeout = Task { @MainActor in
          do {
            try await context.sleep(context.mountTimeout)
            context.takePending(id)?.fail(KeyProviderError.presentationTimedOut)
          } catch {
            context.takePending(id)?.fail(error)
          }
        }
      }
      return id
    }

    func removePendingPresentation(_ id: UUID) { _ = context.takePending(id) }

    func observeInvalidation(_ cancel: @escaping @MainActor () -> Void) -> UUID {
      let id = UUID()
      context.invalidationHandlers[id] = (self, cancel)
      context.update()
      return id
    }

    func removeInvalidationObserver(_ id: UUID) { context.invalidationHandlers[id] = nil }

    func finish() {
      lifetime.isCurrent = false
      lifetime.window = nil
      context.update()
    }
  }

  private let readinessOverride: (@MainActor (ASPresentationAnchor) throws -> Bool)?
  private weak var window: ASPresentationAnchor?
  private var hasMountedWindow = false
  private var generation = UUID()
  // nil until the first appearance, false after dismissal.
  private var isPresented: Bool?
  private struct Pending {
    let scope: Scope
    let start: @MainActor () -> Void
    let fail: @MainActor (Error) -> Void
    var timeout: Task<Void, Never>?
  }

  private var activeAction: Lifetime?
  private var ceremonyInFlight = false
  private let mountTimeout: Duration
  private let sleep: @MainActor (Duration) async throws -> Void
  private var pendingPresentations: [UUID: Pending] = [:]
  private var invalidationHandlers: [UUID: (Scope, @MainActor () -> Void)] = [:]

  /// Creates a context for one visible host view and its originating window.
  public override convenience init() { self.init(readinessOverride: nil) }

  /// Internal deterministic readiness seam. Scope/window/session validation is never overridden.
  init(readinessOverride: (@MainActor (ASPresentationAnchor) throws -> Bool)?, mountTimeout: Duration = .seconds(10),
    sleep: @escaping @MainActor (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) {
    self.mountTimeout = mountTimeout
    self.sleep = sleep
    self.readinessOverride = readinessOverride
    super.init()
    #if os(macOS)
    let names: [Notification.Name] = [NSApplication.didBecomeActiveNotification, NSApplication.didHideNotification,
      NSWindow.didBecomeKeyNotification, NSWindow.willCloseNotification, NSWindow.didMiniaturizeNotification]
    #else
    let names: [Notification.Name] = [UIScene.didActivateNotification, UIScene.didEnterBackgroundNotification,
      UIScene.didDisconnectNotification, UIWindow.didBecomeVisibleNotification, UIWindow.didBecomeHiddenNotification]
    #endif
    for name in names {
      NotificationCenter.default.addObserver(self, selector: #selector(lifecycleChanged(_:)), name: name, object: nil)
    }
  }

  deinit { NotificationCenter.default.removeObserver(self) }

  /// The originating window while its host is mounted and presented.
  public var presentationAnchor: ASPresentationAnchor? { isPresented == true ? window : nil }

  /// Binds this context to an AppKit or UIKit host window.
  public func mount(_ window: ASPresentationAnchor?) {
    // A SwiftUI task may start before its probe first attaches. It can use that first window,
    // but detaching or replacing a previously mounted window invalidates every older scope.
    if hasMountedWindow && (window == nil || self.window !== window) { generation = UUID() }
    hasMountedWindow = window != nil
    self.window = window
    update()
  }

  /// Marks the host as presented.
  public func appear() {
    isPresented = true
    update()
  }

  /// Cancels actions when the host disappears.
  public func disappear() {
    isPresented = false
    invalidate()
  }

  /// Cancels actions when the selected host session changes.
  public func invalidate() {
    generation = UUID()
    update()
  }

  func unmount(_ window: ASPresentationAnchor?) {
    guard self.window === window else { return }
    if hasMountedWindow { mount(nil) } else { invalidate() }
  }

  /// Kit actions also do work that needs no window (including background refresh). Only a
  /// ceremony checks the captured scope. An unstructured task cannot use it after the action ends.
  package func withCeremonyScope(_ operation: @MainActor () async -> Void) async {
    let scope = Scope(context: self, generation: generation, isCurrent: { true })
    defer { scope.finish() }
    await Self.$current.withValue(scope) { await operation() }
  }

  /// Runs a complete key action in this host's mounted window for the selected session.
  ///
  /// Mount this context with `View.webAuthnPresentation(_:identity:)` before starting the action.
  /// Keep all prompts for one action inside `operation`; the window and session stay bound
  /// across suspension. Cancellation, disappearance or replacement invalidates the action.
  /// - Returns: The operation's result while the originating presentation is still current.
  /// - Throws: `KeyProviderError.busy` if another action or ceremony holds the context,
  ///   `KeyProviderError.presentationTimedOut` after ten seconds waiting for a window,
  ///   `CancellationError` if the presentation expires, or the operation's error.
  public func perform<T: Sendable>(isCurrent: @escaping @MainActor @Sendable () -> Bool = { true },
    operation: @escaping @MainActor () async throws -> T) async throws -> T
  {
    guard activeAction == nil, !ceremonyInFlight else { throw KeyProviderError.busy }
    let scope = Scope(context: self, generation: generation, isCurrent: isCurrent)
    activeAction = scope.lifetime
    defer { activeAction = nil }
    // The native lifecycle can cancel between ceremonies too, while a presence prompt is
    // open. Keep that bridge's task handle, propagate caller cancellation, and remove it on exit.
    let task = Task { @MainActor in
      try await Self.$current.withValue(scope) {
        _ = try await scope.windowWhenMounted()
        let result = try await operation()
        _ = try scope.capturedWindow()
        return result
      }
    }
    let observer = scope.observeInvalidation { task.cancel() }
    defer {
      scope.removeInvalidationObserver(observer)
      scope.finish()
    }
    let result = try await withTaskCancellationHandler {
      try await task.value
    } onCancel: {
      task.cancel()
    }
    // The child can finish before this parent resumes; do not return success into a
    // dismissed/replaced window or session in that final scheduling gap.
    _ = try scope.capturedWindow()
    return result
  }

  /// A temporarily inactive scene is normal after AuthenticationServices or Face ID.
  /// A background, disconnected, replaced or unmounted window must never receive the next prompt.
  private func ready(_ scope: Scope) throws -> Bool {
    guard let window = try scope.mountedWindow() else { return false }
    if let readinessOverride { return try readinessOverride(window) }
    #if os(macOS)
    guard !NSApp.isHidden, window.isVisible, !window.isMiniaturized else { throw CancellationError() }
    return NSApp.isActive
    #else
    guard !window.isHidden, let scene = window.windowScene else { throw CancellationError() }
    switch scene.activationState {
    case .foregroundActive: return true
    case .foregroundInactive: return false
    case .background, .unattached: throw CancellationError()
    @unknown default: throw CancellationError()
    }
    #endif
  }

  @objc private func lifecycleChanged(_ notification: Notification) {
    #if os(macOS)
    if notification.name == NSApplication.didHideNotification {
      invalidate()
      return
    }
    if (notification.name == NSWindow.willCloseNotification || notification.name == NSWindow.didMiniaturizeNotification),
      let changed = notification.object as? NSWindow, changed === window {
      invalidate()
      return
    }
    #else
    if (notification.name == UIScene.didEnterBackgroundNotification || notification.name == UIScene.didDisconnectNotification),
      let scene = notification.object as? UIWindowScene, scene === window?.windowScene {
      invalidate()
      return
    }
    #endif
    update()
  }

  private func takePending(_ id: UUID) -> Pending? {
    let pending = pendingPresentations.removeValue(forKey: id)
    pending?.timeout?.cancel()
    return pending
  }

  private func update() {
    for (id, pending) in Array(pendingPresentations) {
      guard pendingPresentations[id] != nil else { continue }
      do {
        if try ready(pending.scope) { takePending(id)?.start() }
      } catch {
        takePending(id)?.fail(error)
      }
    }
    for (id, (scope, cancel)) in Array(invalidationHandlers) {
      guard invalidationHandlers[id] != nil else { continue }
      do { _ = try ready(scope) }
      catch {
        if invalidationHandlers.removeValue(forKey: id) != nil { cancel() }
      }
    }
  }

}

import AuthenticationServices
import Foundation
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// A yes or no question the SDK asks the person itself, before it signs something they have to agree to.
package struct PersonQuestion: Sendable, Equatable {
  package let title: String
  package let message: String
  package let yes: String
  package let no: String

  package init(title: String, message: String, yes: String, no: String) {
    self.title = title
    self.message = message
    self.yes = yes
    self.no = no
  }
}

extension WebAuthnPresentationContext {
  /// Shows `question` as a system alert in the window passkeys are asked from, with the same lifecycle checks: it goes
  /// away unanswered when that window does. True only when the person chose `yes`. No app calls this or gets to answer it.
  package static func ask(_ question: PersonQuestion) async throws -> Bool {
    guard let scope = current ?? ambient?.ambientScope() else { throw KeyProviderError.unsupportedHere }
    let window = try scope.capturedWindow()
    let prompt = QuestionPrompt(question)
    var observer: UUID?
    var pending: UUID?
    defer {
      if let observer { scope.removeInvalidationObserver(observer) }
      if let pending { scope.removePendingPresentation(pending) }
    }
    let answer: Bool = try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        prompt.continuation = continuation
        observer = scope.observeInvalidation { [weak prompt] in prompt?.finish(.failure(CancellationError())) }
        guard prompt.continuation != nil else { return }
        if Task.isCancelled { prompt.finish(.failure(CancellationError())); return }
        pending = scope.enqueuePresentation({ [weak prompt] in prompt?.show(in: window) },
          onFailure: { [weak prompt] error in prompt?.finish(.failure(error)) })
      }
    } onCancel: {
      Task { @MainActor in prompt.finish(.failure(CancellationError())) }
    }
    try scope.checkCurrent()
    return answer
  }
}

@MainActor private final class QuestionPrompt {
  var continuation: CheckedContinuation<Bool, Error>?
  private let question: PersonQuestion
  #if os(macOS)
  private var alert: NSAlert?
  private weak var window: NSWindow?
  #else
  private var alert: UIAlertController?
  private var watch: Task<Void, Never>?
  /// How long a question is on screen before it can be agreed to.
  private static let settling = Duration.milliseconds(500)
  #endif

  init(_ question: PersonQuestion) { self.question = question }

  func show(in window: ASPresentationAnchor) {
    guard continuation != nil else { return }
    #if os(macOS)
    let alert = NSAlert()
    alert.messageText = question.title
    alert.informativeText = question.message
    // Return doesn't agree to anything; Escape refuses.
    alert.addButton(withTitle: question.yes).keyEquivalent = ""
    alert.addButton(withTitle: question.no).keyEquivalent = "\u{1b}"
    self.alert = alert
    self.window = window
    Task { [weak self] in
      guard self?.continuation != nil else { return }
      let response = await alert.beginSheetModal(for: window)
      self?.alert = nil
      self?.finish(.success(response == .alertFirstButtonReturn))
    }
    #else
    guard var top = window.rootViewController else { return finish(.failure(KeyProviderError.unsupportedHere)) }
    while let next = top.presentedViewController, !next.isBeingDismissed { top = next }
    let alert = UIAlertController(title: question.title, message: question.message, preferredStyle: .alert)
    alert.addAction(UIAlertAction(title: question.no, style: .cancel) { [weak self] _ in
      self?.alert = nil
      self?.finish(.success(false))
    })
    let yes = UIAlertAction(title: question.yes, style: .default) { [weak self] _ in
      self?.alert = nil
      self?.finish(.success(true))
    }
    // A tap meant for what was there before the question isn't an answer to it.
    yes.isEnabled = false
    alert.addAction(yes)
    top.present(alert, animated: true)
    guard alert.presentingViewController != nil else { return finish(.failure(KeyProviderError.unsupportedHere)) }
    self.alert = alert
    Task { [weak yes] in
      try? await Task.sleep(for: Self.settling)
      yes?.isEnabled = true
    }
    // An alert taken off the screen by something else than its buttons calls no one: nobody agreed.
    watch = Task { [weak self, weak alert] in
      while !Task.isCancelled, alert?.presentingViewController != nil { try? await Task.sleep(for: .milliseconds(300)) }
      try? await Task.sleep(for: .seconds(1))
      if !Task.isCancelled { self?.finish(.success(false)) }
    }
    #endif
  }

  func finish(_ result: Result<Bool, Error>) {
    guard let continuation else { return }
    self.continuation = nil
    let shown = alert
    alert = nil
    #if os(macOS)
    if let shown, let window { window.endSheet(shown.window, returnCode: .cancel) }
    #else
    watch?.cancel()
    shown?.presentingViewController?.dismiss(animated: true)
    #endif
    continuation.resume(with: result)
  }
}

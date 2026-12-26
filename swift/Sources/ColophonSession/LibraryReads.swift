import ColophonKit
import Foundation

/// Whether a home is new enough for a library, asked before anything is made or signed for it.
enum LibraryReads {
    /// What an app or a home reads, on each request and answer: `accountReadsHeader`, read with `accountReadsOf`.
    static let header = "Colophon-Reads"
    /// What this version of Colophon reads, and so what a library made now may come to need.
    static var own: UInt32 { accountReadsOf(header: accountReadsHeader(app: "", version: "")) }

    /// Stops with `homeNeedsUpdate` when `home` reads less than `needs`, or says nothing about it: a home from before the
    /// header. A 404 for a library it doesn't have counts. One that can't be reached, or that something in front of it
    /// answers for (429, 5xx), is left to the step that follows, which says so.
    static func require(_ home: HomeConfiguration, needs: UInt32) async throws {
        guard needs > 0 else { return }
        // No credentials: this goes to a home that has no part in the library yet.
        let question = HttpRequest(ticket: 0, home: "", method: .get, url: SessionWorker.base(home.endpoint.absoluteString) + "/head",
                                   headers: [], body: Data())
        let answer: HttpAnswer
        do { answer = try await home.transport.send(question) }
        catch { try Task.checkCancellation(); return }
        guard answer.status != 0 else { return }
        let says = said(in: answer.headers)
        if says == 0, answer.status == 429 || answer.status >= 500 { return }
        guard says >= needs else { throw SessionError.homeNeedsUpdate(home.label) }
    }

    static func said(in headers: [Header]) -> UInt32 {
        headers.first { $0.name.caseInsensitiveCompare(header) == .orderedSame }.map { accountReadsOf(header: $0.value) } ?? 0
    }
}

/// Whether the app that asks to come in is new enough for the library, for the screen that lets it in. It never stops
/// anything: a person can let it in all the same (`LibraryFlowWords.appAge`).
public enum LibraryAppAge: Sendable, Equatable {
    /// It reads this library, or any version does. Nothing to say.
    case fine
    /// It said that it can't read this library. It won't open it until it is updated.
    case tooOld
    /// It didn't say, and an older version couldn't.
    case unknown

    /// `reads` is what the app said with its request; nil when it said nothing or the request didn't come by a home.
    init(reads: UInt32?, needs: UInt32) {
        self = if needs == 0 { .fine } else if let reads { reads >= needs ? .fine : .tooOld } else { .unknown }
    }
}

import ColophonKit
import ColophonSession
import Foundation

/// A thing an app has open: an article, a book, a note.
public struct OpenItem: Sendable, Equatable {
    /// The record's ID in its part of the library.
    public var id: String
    public var title: String
    /// The site, the author or the notebook.
    public var from: String?
    /// Where in it, in the app's words: "page 120 of 300".
    public var place: String?
    /// How far through it, 0 to 1.
    public var progress: Double?
    /// The words in front of the person now, only ones already saved in this part of the library. Cut to 1,000 characters.
    public var text: String?

    public init(id: String, title: String, from: String? = nil, place: String? = nil, progress: Double? = nil, text: String? = nil) {
        self.id = id; self.title = title; self.from = from; self.place = place; self.progress = progress; self.text = text
    }
}

/// Says in a part's `open` cell (sessions §S13) what this device has open there, as it opens, moves on and closes.
/// Whoever may read the part can then follow along (`colophon follow`); nothing is written to the library.
///
/// The app makes one, beside its `Library`, and calls `show(_:on:)` when a screen with a thing on it is up or changes and
/// `close(_:)` when it goes. It says nothing until the person turns following on (`LibraryFlow.followAlong`), and keeps the
/// last value until then, so the app never asks. When the app has another session open (`Library.session`), of another
/// library or of the same one opened again, call `show(_:on:)` again for what is open there: what was shown before
/// belongs to the earlier one. As soon as `LibraryFlow.session` is the new one will do; the app needn't wait for the stream.
///
/// In `listening.podcasts` this cell also says that the device may be followed: an agent is told what plays on a device only
/// while that device is here. An app whose devices hand playback over (`NowPlayingSession`) makes one for that part and
/// sets `staysHere` while its player holds an episode. `NowPlayingPublisher` has its own (`NowPlayingPublisher.open`).
@MainActor public final class OpenItemPublisher {
    static let cellName = "open"
    /// §S13: said again this often, and dropped by the others after three times as long.
    static let repeatEvery = Duration.seconds(20)
    static let timeoutMs = 60_000
    /// The most bytes a cell's payload may have (§S1), and so what is said in one.
    static let mostBytes = 8_192
    /// Said again this many times, a second apart, after joining: the others take nothing but a hello from a member until
    /// they have answered each other's hellos (§S3), so what is said right behind the first hello is lost.
    static let repeatsAfterJoining = 2

    /// `of` is the session that was open when it was shown, or nil when none was.
    struct Shown { let screen: AnyHashable; let item: OpenItem; let since: ContinuousClock.Instant; let of: Of? }
    /// A session without keeping it. One that is gone is still not the next one.
    struct Of { weak var session: ColophonSession? }

    /// While true, this device is in the cell also when nothing is open here: whoever follows may be told what it plays.
    /// Like everything else here it is said only while the person lets agents follow along.
    public var staysHere = false {
        didSet { if staysHere, !oldValue { wake() } }
    }

    private let part: String
    private let label: String
    private let clock = ContinuousClock()
    /// The switch as the device has it now, read before anything is said: another app here can have turned it off.
    private let allowed: @MainActor () -> Bool
    /// The session the app has open now. This publisher hears of a new one a moment later (`follow`).
    private let open: @MainActor () -> ColophonSession?
    private var home: (session: ColophonSession, stream: HomeStreamHost)?
    /// The session last told: what is open belongs to it.
    private var earlier: Of?
    /// What the app's screens show, the one shown or changed last at the end.
    private(set) var shown: [Shown] = []
    private var cell: CellSession?
    /// Something was said that the others may still think is open.
    private var saidOpen = false
    private var changed = false
    private var running: Task<Void, Never>?
    private var pause: Task<Void, Never>?

    /// `part` is the part of the library the things are in ("reading.saved"). `label` names this device for the person's
    /// others.
    public init(library: Library, part: String, label: String) {
        self.part = part; self.label = label
        allowed = { [weak library] in library?.stillFollowsAlong() ?? false }
        open = { [weak library] in library?.openSession }
        library.onFollowAlong { [weak self] session, stream in self?.follow(session, stream) }
    }
    /// Without a `Library`: another publisher, or a test, tells it the session and its stream (`follow`).
    package init(part: String, label: String, allowed: @escaping @MainActor () -> Bool = { true }, open: @escaping @MainActor () -> ColophonSession? = { nil }) {
        self.part = part; self.label = label; self.allowed = allowed; self.open = open
    }

    /// `screen` (any value that names it) shows `item`. Of several screens the one shown or changed last is what is told.
    public func show(_ item: OpenItem, on screen: AnyHashable) {
        let last = shown.last
        let was = shown.first { $0.screen == screen }
        shown.removeAll { $0.screen == screen }
        shown.append(Shown(screen: screen, item: item, since: was?.item.id == item.id ? was?.since ?? clock.now : clock.now,
                           of: open().map { Of(session: $0) }))
        if last?.item != item { wake() }
    }

    /// `screen` shows nothing any more; the one before it is told again.
    public func close(_ screen: AnyHashable) {
        let last = shown.last?.item
        shown.removeAll { $0.screen == screen }
        if shown.last?.item != last { wake() }
    }

    package func follow(_ session: ColophonSession?, _ stream: HomeStreamHost?) {
        let saying = running
        saying?.cancel()
        running = nil
        if let cell {
            // Turned off, or another library: say goodbye rather than let the others wait it out. After what was being
            // said, which would otherwise come behind the goodbye and stand until it times out.
            Task { await saying?.value; try? await cell.leave(); cell.close() }
        }
        cell = nil
        saidOpen = false
        if let session {
            // What was shown for another session goes: that one's readers may not be this one's. What the app already showed
            // for this one stays, and before the first session so does what was shown while none was open.
            if earlier?.session !== session {
                let first = earlier == nil
                shown.removeAll { $0.of.map { $0.session !== session } ?? !first }
            }
            earlier = Of(session: session)
        }
        home = session.flatMap { session in stream.map { (session, $0) } }
        wake()
    }

    private func wake() {
        changed = true
        pause?.cancel()
        guard running == nil, let home, saidOpen || staysHere || !shown.isEmpty else { return }
        running = Task { await run(home.session, home.stream) }
    }

    /// Joins the cell when there is something to say, says it at each change (once a second at most), again right after joining
    /// and every `repeatEvery`, and ends once it has said that nothing is open and needn't stay.
    private func run(_ session: ColophonSession, _ stream: HomeStreamHost) async {
        var failures = 0, again = 0
        while !Task.isCancelled {
            changed = false
            // Before each time it is said, the repeats too. The library says so itself (`follow`), which ends this.
            guard allowed() else {
                if !Task.isCancelled { running = nil }
                return
            }
            guard let payload = self.payload() else {
                running = nil
                return
            }
            let isOpen = !shown.isEmpty
            do {
                if self.cell == nil { again = Self.repeatsAfterJoining + 1 }
                let cell = try await joined(session, stream)
                try Task.checkCancellation()
                try await cell.presence(payload)
                try Task.checkCancellation()
                saidOpen = isOpen
                failures = 0
            } catch {
                guard !Task.isCancelled else { return }
                cell?.close()
                cell = nil
                failures += 1
            }
            try? await Task.sleep(for: .seconds(1))
            guard !Task.isCancelled else { return }
            again = max(0, again - 1)
            if changed || again > 0, failures == 0 { continue }
            // Frames said while the stream is down are lost, so it is looked at sooner until it is back.
            let live = await stream.live
            guard !Task.isCancelled else { return }
            if changed, failures == 0 { continue }
            let wait: Duration = failures > 0 ? min(Self.repeatEvery * (1 << min(failures - 1, 5)), .seconds(600)) : live ? Self.repeatEvery : .seconds(3)
            let waiting = Task { _ = try? await Task.sleep(for: wait) }
            pause = waiting
            await withTaskCancellationHandler { await waiting.value } onCancel: { waiting.cancel() }
        }
    }

    private func joined(_ session: ColophonSession, _ stream: HomeStreamHost) async throws -> CellSession {
        if let cell { return cell }
        // Nobody holds this cell, so there is no claim to keep.
        var options = CellHostOptions(account: try ColophonHostAccount(session: session), carrier: stream, namespace: part,
                                      cell: Self.cellName, store: MemoryClaimStore())
        options.policy = try Self.policy()
        let made = try await CellSession.join(options)
        guard !Task.isCancelled else { made.close(); throw CancellationError() }
        cell = made
        return made
    }

    static func policy() throws -> String {
        var policy = try JSONSerialization.jsonObject(with: Data(sessionDefaultPolicy().utf8)) as? [String: Any] ?? [:]
        policy["presenceTimeoutMs"] = timeoutMs
        return String(decoding: try JSONSerialization.data(withJSONObject: policy, options: [.sortedKeys]), as: UTF8.self)
    }

    /// What to say now: what is open, that nothing is, or nil when the others already know that nothing is and this device
    /// needn't stay here.
    private func payload() -> Data? {
        guard let top = shown.last else { return saidOpen || staysHere ? Self.encode(label: label, item: nil, openFor: .zero) : nil }
        // One that fits in no frame (its ID is too long) isn't told, nor is what was open before it left standing.
        return Self.encode(label: label, item: top.item, openFor: clock.now - top.since) ?? Self.encode(label: label, item: nil, openFor: .zero)
    }

    static func encode(label: String, item: OpenItem?, openFor: Duration) -> Data? {
        struct Told: Encodable {
            struct Open: Encodable {
                var id: String, title: String, from: String?, place: String?, progressPermille: Int?, text: String?, forMs: Int64
            }
            var label: String
            var open: Open?
        }
        // By scalar, not by character, so one of many marks isn't longer than it looks.
        func cut(_ text: String?, _ most: Int) -> String? {
            text.flatMap { $0.isEmpty || most == 0 ? nil : String(String.UnicodeScalarView($0.unicodeScalars.prefix(most))) }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        // A character can take six bytes as JSON writes it, so what doesn't fit is cut shorter until it does.
        var most = 1_000
        while true {
            let open = item.map { item in
                Told.Open(id: item.id, title: cut(item.title, min(200, most)) ?? "Untitled", from: cut(item.from, min(200, most)),
                          place: cut(item.place, min(100, most)),
                          progressPermille: item.progress.flatMap { $0.isFinite ? Int((min(max($0, 0), 1) * 1_000).rounded()) : nil },
                          text: cut(item.text, most), forMs: max(0, Int64(openFor / .milliseconds(1))))
            }
            guard let data = try? encoder.encode(Told(label: cut(label, 60) ?? "A device", open: open)) else { return nil }
            if data.count <= mostBytes { return data }
            guard most > 0 else { return nil }
            most /= 2
        }
    }
}

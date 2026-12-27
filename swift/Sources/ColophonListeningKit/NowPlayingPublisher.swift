import ColophonHosts
import ColophonSession
import Foundation

/// Says in the library's `now-playing` cell what this device plays, the moment it changes, and nothing else: it never
/// starts, pauses or moves the player. Whoever may read `listening.podcasts` can then follow along (`colophon follow`).
///
/// The app makes one, beside its `Library`, and calls `update(_:)` whenever its player starts, pauses, seeks, changes
/// speed or changes episode; extra calls are free. The cell is joined at the first play, so a device that only browses
/// never does. Nothing is said until the person turns following on (`LibraryFlow.followAlong`).
///
/// A device that plays keeps the role: another one that starts meanwhile plays too, and is published once this one
/// pauses and it reports again. Handing playback over (Continue Here) is `NowPlayingSession.requestPlayback()`'s, for an
/// app that acts on its answer. Such an app doesn't make one of these: its `NowPlayingSession` says what plays, and an
/// `OpenItemPublisher` for `listening.podcasts` with `staysHere` says that agents may follow this device.
@MainActor public final class NowPlayingPublisher {
    /// Says in the podcasts' `open` cell that this device may be followed, while its player holds an episode. An app that
    /// also tells which episode a screen shows does so here, not with a second publisher for the same part.
    public let open: OpenItemPublisher

    private let label: String
    private let folder: URL
    /// The switch as the device has it now: another app here can have turned it off.
    private let allowed: @MainActor () -> Bool
    /// How often the switch is read while a cell is joined, whether or not the player changes.
    private let lookEvery: Duration
    private let clock = ContinuousClock()
    private var home: (session: ColophonSession, stream: HomeStreamHost)?
    /// Counts the homes there have been, so what was begun for an earlier one is dropped.
    private var generation = 0
    private var cell: NowPlayingSession?
    private var latest: (report: NowPlayingPlayback, at: ContinuousClock.Instant)?
    private var sent: (report: NowPlayingPlayback, at: ContinuousClock.Instant)?
    /// Joining the cell or asking for the role: one at a time.
    private var work: Task<Void, Never>?
    /// What was begun for an earlier home: it lets go of its claims before the next join opens them.
    private var ending: Task<Void, Never>?
    /// Reads the switch while a cell is joined: what plays stands for the others until this device says otherwise.
    private var watch: Task<Void, Never>?

    /// `label` names this device for the person's others. `folder` keeps the claims, one small database per library: a
    /// folder of this app's own, not one other apps share.
    public init(library: Library, label: String, folder: URL) {
        self.label = label; self.folder = folder
        allowed = { [weak library] in library?.stillFollowsAlong() ?? false }
        lookEvery = .seconds(20)
        open = OpenItemPublisher(part: Self.part, label: label, allowed: allowed, open: { [weak library] in library?.openSession })
        library.onFollowAlong { [weak self] session, stream in self?.follow(session, stream) }
    }
    /// For tests: a session and its stream, without a `Library`.
    init(label: String, folder: URL, lookEvery: Duration = .seconds(20), allowed: @escaping @MainActor () -> Bool = { true }) {
        self.label = label; self.folder = folder; self.lookEvery = lookEvery; self.allowed = allowed
        open = OpenItemPublisher(part: Self.part, label: label, allowed: allowed)
    }

    private static let part = "listening.podcasts"

    /// What the player does now; nil when it holds no episode any more.
    public func update(_ report: NowPlayingPlayback?) {
        if let report {
            latest = (report, clock.now)
            // Like the player's cell, joined at the first play.
            if report.playing { open.staysHere = true }
        } else if var last = latest?.report {
            last.positionMs = position(of: latest!)
            last.playing = false
            latest = (last, clock.now)
        }
        if report == nil { open.staysHere = false }
        tell()
    }

    func follow(_ session: ColophonSession?, _ stream: HomeStreamHost?) {
        open.follow(session, stream)
        generation += 1
        work?.cancel()
        let earlier = work ?? ending
        work = nil
        watch?.cancel()
        watch = nil
        if let cell {
            // Turned off, or another library: the others hear that it stopped here, and the role is free, rather than
            // take the last "playing" for live.
            cell.onEvent = nil
            // A request for the role that is still open would take it after the goodbye.
            cell.cancelRequest()
            ending = Task { await cell.leave(); cell.close(); await earlier?.value }
        } else {
            ending = earlier
        }
        cell = nil
        sent = nil
        home = session.flatMap { session in stream.map { (session, $0) } }
        tell()
    }

    private func position(of told: (report: NowPlayingPlayback, at: ContinuousClock.Instant)) -> Int64 {
        guard told.report.playing else { return told.report.positionMs }
        let elapsed = Int64((clock.now - told.at) / .milliseconds(1))
        return told.report.positionMs + elapsed * told.report.ratePermille / 1_000
    }

    /// Whether the others already know `latest`: the same thing plays, where it would have got to by now.
    private func alreadySaid(_ report: NowPlayingPlayback) -> Bool {
        guard let sent, sent.report.episode == report.episode, sent.report.playing == report.playing,
              sent.report.ratePermille == report.ratePermille else { return false }
        return abs(position(of: sent) - report.positionMs) < 1_500
    }

    /// Publishes `latest`, joining the cell or asking for the role first when that is still to do.
    private func tell(asking: Bool = true) {
        guard let latest else { return }
        guard let cell else {
            if latest.report.playing { join() }
            return
        }
        var report = latest.report
        report.positionMs = position(of: latest)
        // The one that plays is never asked to stop; one that is paused lets another have the role at once.
        cell.handoffPolicy = report.playing ? .never : .automatic
        if !alreadySaid(report) {
            // When it is off, the library has said so already (`follow`), and this cell is on its way out.
            guard allowed(), cell === self.cell else { return }
            // A refusal is of an episode or show ID the cell can't carry: it plays without being told.
            guard (try? cell.update(episode: report.episode, show: report.show, positionMs: report.positionMs,
                                    ratePermille: report.ratePermille, playing: report.playing)) != nil else { return }
            sent = (report, clock.now)
        }
        if asking, report.playing, !cell.state.isHolder { takeRole(cell) }
    }

    private func join() {
        guard work == nil, self.home != nil, allowed(), work == nil, let home, let library = home.session.libraryID else { return }
        let mine = generation
        let database = folder.appendingPathComponent("now-playing-\(library).sqlite")
        let earlier = ending
        ending = nil
        work = Task {
            await earlier?.value
            guard mine == generation else { return }
            try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let cell = await NowPlayingSession.open(session: home.session, stream: home.stream, claimsDatabase: database,
                                                    options: NowPlayingOptions(label: label, handoffPolicy: .never))
            guard mine == generation else { cell.close(); return }
            work = nil
            self.cell = cell
            cell.onEvent = { [weak self] event in
                // The stream came back, or the cell opened after all: say it now, not at the next change.
                if case .availabilityChanged(.available) = event { self?.tell() }
            }
            look()
            tell()
        }
    }

    /// Reads the switch now and then, for as long as this cell is joined.
    private func look() {
        let mine = generation, every = lookEvery
        watch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: every)
                guard !Task.isCancelled, let self, mine == self.generation else { return }
                if !self.allowed() {
                    // The library says so itself; without one (a test) it ends here.
                    if mine == self.generation { self.follow(nil, nil) }
                    return
                }
            }
        }
    }

    private func takeRole(_ cell: NowPlayingSession) {
        guard work == nil, allowed(), work == nil, cell === self.cell else { return }
        let mine = generation
        work = Task {
            if case .unavailable(let why) = cell.state.availability, why.isWorthAnotherTry { await cell.retry() }
            let outcome = await cell.requestPlayback()
            guard mine == generation else { return }
            work = nil
            guard case .play = outcome else { return }
            // The cell took the role with the last anchor it knew, which may be another device's: say this one's again.
            sent = nil
            tell(asking: false)
        }
    }
}

private extension NowPlayingUnavailable {
    /// A failure that a new play may clear. The stream comes back by itself, and access is the person's to change.
    var isWorthAnotherTry: Bool {
        switch self {
        case .couldNotJoin, .cellFailed: true
        default: false
        }
    }
}

import Foundation
import os

/// How long each stage of opening a library takes, in the unified log (subsystem `works.luff.colophon`, category
/// `library-flow`, notice level, so a Release build keeps it). A line reads `timing <stage> <ms> ms [detail]`; the
/// detail is counts and kinds only, never a library, key or home. Read on a phone with Console, or
/// `log show --predicate 'subsystem == "works.luff.colophon" && category == "library-flow"' --info`.
///
/// Tests and the opt-in benchmark read the same stages back through `recorded()`.
package enum OpenTiming {
    private static let log = Logger(subsystem: "works.luff.colophon", category: "library-flow")
    private static let kept = OSAllocatedUnfairLock<[Stage]?>(initialState: nil)

    package struct Stage: Sendable, Equatable {
        package let name: String
        package let milliseconds: Double
        package let detail: String
    }

    /// Times `body` as `stage`. A stage that throws is logged too, with `failed` as its detail.
    package static func measure<T>(_ stage: StaticString, detail: @autoclosure () -> String = "",
                                   isolation: isolated (any Actor)? = #isolation,
                                   _ body: () async throws -> T) async rethrows -> T {
        let start = ContinuousClock.now
        do {
            let value = try await body()
            note(stage, since: start, detail: detail())
            return value
        } catch {
            note(stage, since: start, detail: "failed")
            throw error
        }
    }

    /// Logs a stage that started at `start`.
    package static func note(_ stage: StaticString, since start: ContinuousClock.Instant, detail: String = "") {
        let elapsed = ContinuousClock.now - start
        let ms = Double(elapsed.components.seconds) * 1_000 + Double(elapsed.components.attoseconds) / 1e15
        let name = "\(stage)"
        log.notice("timing \(name, privacy: .public) \(Int(ms.rounded()), privacy: .public) ms \(detail, privacy: .public)")
        kept.withLock { $0?.append(Stage(name: name, milliseconds: ms, detail: detail)) }
    }

    /// Logs one run of a scheduler job (`LibraryScheduler`): `timing job.<name> <ms> ms cpu <ms> <detail>`.
    package static func noteJob(_ job: String, since start: ContinuousClock.Instant, cpu: Duration, detail: String) {
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1_000 + Double(d.components.attoseconds) / 1e15 }
        let wall = ms(ContinuousClock.now - start), used = ms(cpu)
        let name = "job." + job
        log.notice("timing \(name, privacy: .public) \(Int(wall.rounded()), privacy: .public) ms cpu \(Int(used.rounded()), privacy: .public) \(detail, privacy: .public)")
        kept.withLock { $0?.append(Stage(name: name, milliseconds: wall, detail: detail)) }
    }

    /// Starts keeping stages in memory (tests and the benchmark), dropping any kept before.
    package static func record() { kept.withLock { $0 = [] } }

    /// The stages kept since `record()`, and stops keeping them.
    package static func recorded() -> [Stage] { kept.withLock { let all = $0 ?? []; $0 = nil; return all } }
}

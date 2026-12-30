import ColophonKit
import Foundation
import Testing
@testable import ColophonSession

/// Concordance foundation.reasons#1: every reason in the core's closed list has words on Apple, with the button its way
/// on asks for, and the device machine's steps decode here. The core's vectors are `conformance/device/reasons.json`.
struct DeviceReasonsTests {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()

    struct Vector: Decodable {
        let reason: LibraryReason
        let stillWorks: LibraryReasonInfo.StillWorks
        let wayOn: LibraryReasonInfo.WayOn
        let quiet: Bool
        let bug: Bool
    }

    static func vectors() throws -> [Vector] {
        let data = try Data(contentsOf: root.appendingPathComponent("conformance/device/reasons.json"))
        return try JSONDecoder().decode([Vector].self, from: data)
    }

    private let words = LibraryFlowWords(appName: "Taupe", collection: "library", items: "episodes", device: "iPhone")

    @Test func everyVectorHasWordsAndTheCoreAgrees() throws {
        let vectors = try Self.vectors()
        #expect(!vectors.isEmpty)
        for vector in vectors {
            let info = vector.reason.info
            #expect(info.stillWorks == vector.stillWorks, "\(vector.reason.code)")
            #expect(info.wayOn.kind == vector.wayOn.kind, "\(vector.reason.code)")
            #expect(info.quiet == vector.quiet, "\(vector.reason.code)")
            #expect(info.bug == vector.bug, "\(vector.reason.code)")
            let said = words.reason(vector.reason, info: info)
            #expect(!said.title.isEmpty, "\(vector.reason.code)")
            #expect(!said.line.isEmpty, "\(vector.reason.code)")
            let waits: Bool = if case .waitsByItself = info.wayOn { true } else { false }
            let needsButton = !waits && info.wayOn != .askKeyHolder && info.wayOn != .nothing
            #expect((said.action != nil) == needsButton, "\(vector.reason.code)")
            // The person never reads a type name, an ID or a code.
            if case .unexpected(let typeName) = vector.reason {
                #expect(!said.title.contains(typeName))
                #expect(!said.line.contains(typeName))
            }
        }
    }

    /// Every code this SDK knows round-trips through the core and gets an answer from it, the write reasons included.
    @Test func everyCodeRoundTripsThroughTheCore() throws {
        let samples: [LibraryReason] = [
            .offline(retryAt: nil), .homeBusy(retryAt: nil), .homeShowsLess(retryAt: nil), .notSyncing, .homeRefusedChanges(.unnamed), .updateRequired,
            .cannotFollow(since: Date(timeIntervalSince1970: 1)), .appAccessEnded(since: nil, removed: true),
            .keysUnavailable, .deviceFull, .storageUnavailable, .homeGone, .copyDamaged(homeHasIt: true), .testLibraryEnded(Date(timeIntervalSince1970: 1)),
            .removed(since: nil, canStillRead: false), .libraryChanged, .passkeyCancelledMadeLibrary,
            .passkeyLibraryNotReached, .passkeyNotForLibrary, .passkeyForAnotherLibrary, .earlierHomeUnreachable,
            .keptHomeUnreachable, .bringInStopped, .writeRefused, .changedSinceSeen, .forAnotherLibrary, .invalidChange,
            .tooManyWaiting, .unexpected(typeName: "SomeError"),
        ]
        let codes = samples.map(\.code)
        #expect(codes == LibraryReason.allCodes)
        for reason in samples {
            let json = try String(decoding: JSONEncoder().encode(reason), as: UTF8.self)
            let read = try JSONDecoder().decode(LibraryReason.self, from: Data(json.utf8))
            #expect(read == reason)
            let answer = try deviceReasonInfo(reasonJson: json)
            let info = try JSONDecoder().decode(LibraryReasonInfo.self, from: Data(answer.utf8))
            let expectBug = reason.code == "unexpected" || reason.code == "invalidChange"
            #expect(info.bug == expectBug, "\(reason.code)")
            #expect(!words.reason(reason, info: info).title.isEmpty)
        }
    }

    /// A first launch on an empty device: the core asks for the quiet passkey, then makes a library, then opens it.
    @Test func theMachineStepsDecodeHere() throws {
        var machine = DeviceMachine()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let facts = DeviceMachine.Facts(records: .init(present: false, library: nil), note: nil, memberKey: "member",
                                        hasOwnerKey: true, testLibrary: false)
        let first = try machine.step(.launch(facts), now: now)
        #expect(first.state == .signingIn)
        let asked: Bool = if case .tryQuietPasskey = first.effects.first { true } else { false }
        #expect(asked)
        let second = try machine.step(.passkeyDone(.noPasskey), now: now)
        let makes: Bool = if case .makeLibrary(withHome: false) = second.effects.first { true } else { false }
        #expect(makes)
        let third = try machine.step(.created(library: "lib"), now: now)
        #expect(third.state == .open(library: "lib", arrival: .created))
    }

    /// Offline at launch: Can't Reach with the next try's time, and a wake at that time or on the network.
    @Test func offlineWakesOnTimeOrNetwork() throws {
        var machine = DeviceMachine()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let note = DeviceMachine.Facts.Note(library: "lib", member: "member", hasHome: true, joiningKeptFrom: nil,
                                            ownerPasskey: false)
        let facts = DeviceMachine.Facts(records: .init(present: true, library: "lib"), note: note, memberKey: "member",
                                        hasOwnerKey: true, testLibrary: false)
        let opening = try machine.step(.launch(facts), now: now)
        let opens: Bool = if case .openLibrary(library: "lib", owner: .ownerKey, syncBrieflyMs: 2_000, syncFirstMs: 10_000, switchingFrom: nil) = opening.effects.first { true } else { false }
        #expect(opens)
        let failed = try machine.step(.failed(.offline), now: now)
        guard case .cannotOpen(.offline(let at)) = failed.state else { Issue.record("not offline: \(failed.state)"); return }
        #expect(at == now.addingTimeInterval(30))
        let wakes: Bool = failed.effects.contains { if case .wake(.atOrNetwork) = $0 { true } else { false } }
        #expect(wakes)
        #expect(DeviceLibraryFlow.problem(for: .keysUnavailable) == .keysUnavailable)
    }
}

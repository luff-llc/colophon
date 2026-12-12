import Foundation
import Testing
import ColophonKit
@testable import ColophonSession

/// The two-home journey against two REAL homes on the network (a home on the person's own computer and one in the cloud),
/// on a throwaway library made here with software keys: never a person's library. Opt-in: it runs only when
/// `COLOPHON_REAL_HOME_A` and `COLOPHON_REAL_HOME_B` name two `https://` home origins. A home whose door asks for a setup
/// code reads it from `COLOPHON_REAL_HOME_A_CODE` / `COLOPHON_REAL_HOME_B_CODE` (the environment only; never a file).
///
/// What it checks, in order: the library gets home A with its passkey at once (no home before); home B is added with the
/// device's owner key and the passkey (a full set, spec §8.7) without waiting out the library's delay; a record written
/// afterwards reaches both homes; B becomes the main home; A is removed at once; and the library keeps syncing with B alone.
///
/// Real homes sign heads on their own clock, so between passes it waits for a home's `Retry-After` (at most 2 s a pass,
/// bounded overall). This is the one test that waits on wall time; every other test drives a test clock.
/// Whether both real homes are named (the suite's trait reads it; a static of the suite itself would be circular).
private let realHomesConfigured = ProcessInfo.processInfo.environment["COLOPHON_REAL_HOME_A"] != nil
    && ProcessInfo.processInfo.environment["COLOPHON_REAL_HOME_B"] != nil

@MainActor @Suite(.serialized, .enabled(if: realHomesConfigured)) struct RealTwoHomesTests {
    nonisolated static let environment = ProcessInfo.processInfo.environment

    private static func provisioning(_ name: String) throws -> HomeProvisioning {
        let text = try #require(environment["COLOPHON_REAL_HOME_\(name)"])
        let origin = try #require(URL(string: text.trimmingCharacters(in: CharacterSet(charactersIn: "/ \n"))))
        try #require(origin.scheme == "https" && origin.host() != nil, "COLOPHON_REAL_HOME_\(name) must be an https origin")
        return HomeProvisioning(origin: origin, bearerToken: environment["COLOPHON_REAL_HOME_\(name)_CODE"])
    }
    /// The home as `DeviceLibraryFlow.addHome` configures it: its place named by the library ID, asked through its door.
    private static func home(_ provisioning: HomeProvisioning, account: String, label: String) -> HomeConfiguration {
        let place = provisioning.libraries.appendingPathComponent(account)
        return HomeConfiguration(endpoint: place, label: label, request: { requested in
            guard requested == account else { throw SessionError.destinationChanged }
            return try await provisioning.request(account: requested, home: place)
        })
    }
    private func describe(_ session: ColophonSession) -> String {
        "phase \(session.phase) error \(session.lastError ?? "-") homes \(session.homes.map { "\($0.endpoints.first ?? "?") \($0.status) main \($0.primary)" }) issues \(session.homeIssues) faults \(session.homeFaults.map { "\($0.fault.kind) \($0.fault.status.map(String.init) ?? "")" })"
    }
    private func current(_ session: ColophonSession) -> [Home] { session.homes.filter { $0.status == .home } }
    private func id(_ session: ColophonSession, at provisioning: HomeProvisioning) -> String? {
        session.homes.first { $0.endpoints.contains { $0.hasPrefix(provisioning.libraries.absoluteString) } }?.id
    }
    /// Syncs until clean and `done` holds, waiting a home's retry time between passes. Bounded (about 90 s).
    private func settle(_ session: ColophonSession, until done: (ColophonSession) -> Bool = { _ in true }) async throws {
        for _ in 0..<45 {
            let ok = await session.syncNow()
            if ok, session.homeIssues.isEmpty, session.homeFaults.isEmpty, done(session) { return }
            try await Task.sleep(for: .seconds(2))
        }
        Issue.record("did not settle: \(describe(session))")
    }

    @Test func aThrowawayLibraryLivesOnTwoRealHomesMovesToOneAndDropsTheOther() async throws {
        let a = try Self.provisioning("A"), b = try Self.provisioning("B")
        let device = Device(createWithoutHome: true)
        let session = device.session
        await session.create()
        try #require(session.phase == .ready, "\(describe(session))")
        let account = try #require(session.libraryID)
        let passkey = TestPasskey()

        // Home A, with the passkey: final at once, since the library had no home.
        let first = try await session.appointHomes([Self.home(a, account: account, label: "A")],
                                                   adding: (key: passkey, label: "Passkey", roles: [.control, .recover]))
        try #require(first == .done, "\(describe(session))")
        try await settle(session)

        // Home B, with every key that can change the library.
        let started = Date()
        let second = try await session.appointHomes([Self.home(b, account: account, label: "B")], cosigners: [passkey])
        #expect(second == .done, "a full set is appointed without the library's delay: \(describe(session))")
        try await settle(session) { current($0).count == 2 }
        try #require(current(session).count == 2, "\(describe(session))")
        #expect(Date().timeIntervalSince(started) < 600, "minutes, not the library's delay")

        // A record written now is receipted by both homes.
        try await session.perform(try .saveLink(id: "two-homes", url: URL(string: "https://example.org/two-homes")!, title: "Two homes"),
                                  observed: session.observedRevision)
        try await settle(session)
        #expect(session.homeIssues.isEmpty && session.homeFaults.isEmpty, "\(describe(session))")

        // B becomes the main home, then A is removed at once.
        let bID = try #require(id(session, at: b)), aID = try #require(id(session, at: a))
        try await session.proposeTransition(try #require(SessionWorker.canonicalJSON(["policy": ["primaryHome": bID]])), cosigners: [passkey])
        try await settle(session) { s in s.homes.contains { $0.id == bID && $0.primary } }
        #expect(session.homes.contains { $0.id == bID && $0.primary }, "B is the main home: \(describe(session))")
        try await session.proposeTransition(try #require(SessionWorker.canonicalJSON(["homes": ["revoke": [aID]]])), cosigners: [passkey])
        try await settle(session) { s in !current(s).contains { $0.id == aID } }
        #expect(current(session).map(\.id) == [bID], "only B is left: \(describe(session))")
        #expect(session.notices.pending.isEmpty, "nothing waits out the delay")

        // The library keeps syncing with B alone.
        try await session.perform(try .saveLink(id: "after-move", url: URL(string: "https://example.org/after-move")!, title: "After the move"),
                                  observed: session.observedRevision)
        try await settle(session)
        #expect(session.homeIssues.isEmpty && session.homeFaults.isEmpty, "\(describe(session))")
        session.stopSync()
    }
}

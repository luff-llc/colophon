import Foundation
import Darwin.malloc
import Testing
@testable import ColophonSession

/// Opt in: `OPEN_SPEED_SIZES=1000,5000 swift test --filter OpenSpeedBenchmark`. Times opening a library on a device
/// whose app works on its earlier library while a bring-in into the device's library waits for its safety period (the
/// shape of a phone mid-journey), for libraries of each size, stage by stage (`OpenTiming`). Nothing here asserts a time:
/// it prints `OPENSPEED` lines for the record, and checks only that each launch opened the earlier library.
private let openSpeedSizes: [Int] = (ProcessInfo.processInfo.environment["OPEN_SPEED_SIZES"] ?? "")
    .split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
private let openSpeedEnabled = !openSpeedSizes.isEmpty

#if DEBUG || targetEnvironment(simulator)
@MainActor struct OpenSpeedBenchmark {
    typealias Fixture = DeviceLibraryFlowTests.Fixture
    typealias FlowHome = DeviceLibraryFlowTests.FlowHome

    @Test(.enabled(if: openSpeedEnabled)) func openingMidJourneyForTheSizesAsked() async throws {
        for size in openSpeedSizes { try await run(size) }
    }

    /// Opt in with `IDLE_CPU_SIZE=4000`: the process's CPU over 2 minutes of sync passes (one every 5 s) on an open library
    /// of that size whose data doesn't change, and how many times its saved state was stored again. The home is in
    /// process, so its CPU is counted too.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["IDLE_CPU_SIZE"] != nil)) func idleCPUOverTwoMinutesOfPasses() async throws {
        let size = Int(ProcessInfo.processInfo.environment["IDLE_CPU_SIZE"] ?? "") ?? 4000
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let place = fixture.homeBase.appendingPathComponent("idle")
        let homeConfiguration = HomeConfiguration(endpoint: place, label: "Home", request: { id in
            try await home.request(account: id, address: place)
        }, transport: home)
        let session = try await ColophonDevice.create(phone, home: homeConfiguration, owner: phone.keychain.ownerKeys)
        defer { session.stopSync() }
        let id = try #require(session.libraryID)
        try await fill(session, count: size, tag: "idle")
        try #require(await session.syncNow())
        try await Task.sleep(for: .seconds(3))
        let saved = phone.privateContainer.appendingPathComponent("Checkpoints").appendingPathComponent("\(id).checkpoint")
        func modified() -> Date? { (try? FileManager.default.attributesOfItem(atPath: saved.path))?[.modificationDate] as? Date }
        func cpu() -> Double {
            var usage = rusage()
            getrusage(RUSAGE_SELF, &usage)
            return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6
        }
        var last = modified(), stored = 0, passes = 0
        let start = cpu(), began = ContinuousClock.now
        while ContinuousClock.now - began < .seconds(120) {
            clock.advance(5_000)
            _ = await session.syncNow()
            passes += 1
            try await Task.sleep(for: .seconds(5))
            let now = modified()
            if now != last { stored += 1; last = now }
        }
        let used = cpu() - start
        print("IDLECPU N=\(size) passes \(passes) cpu \(String(format: "%.2f", used)) s over 120 s (\(String(format: "%.2f", used / 2)) s a minute); saved state stored \(stored) times")
    }

    /// Live heap bytes, in MB. The process footprint keeps freed pages, so it can't show a reader being let go.
    static func footprintMB() -> Int { Int(mstats().bytes_used / 1_048_576) }

    private func fill(_ session: ColophonSession, count: Int, tag: String) async throws {
        var written = 0
        while written < count {
            let batch = min(ColophonSession.maximumBatchCount, count - written)
            let commands = try (0..<batch).map { index -> DomainCommand in
                let url = try #require(URL(string: "https://example.org/\(tag)/\(written + index)"))
                return try .saveLink(url: url, title: "\(tag) \(written + index)")
            }
            _ = try await session.perform(commands, observed: session.observedRevision)
            written += batch
        }
    }

    private func report(_ size: Int, _ moment: String, _ total: Duration, _ stages: [OpenTiming.Stage]) {
        let ms = Double(total.components.seconds) * 1_000 + Double(total.components.attoseconds) / 1e15
        print("OPENSPEED N=\(size) \(moment) total \(Int(ms.rounded())) ms")
        // Sum repeated stages, in the order each first ran.
        var order: [String] = []
        var sums: [String: (ms: Double, count: Int, details: Set<String>)] = [:]
        for stage in stages {
            if sums[stage.name] == nil { order.append(stage.name) }
            var entry = sums[stage.name] ?? (0, 0, [])
            entry.ms += stage.milliseconds
            entry.count += 1
            if !stage.detail.isEmpty { entry.details.insert(stage.detail) }
            sums[stage.name] = entry
        }
        for name in order {
            let entry = sums[name] ?? (0, 0, [])
            print("OPENSPEED N=\(size) \(moment)   \(name) \(Int(entry.ms.rounded())) ms x\(entry.count) \(entry.details.sorted().joined(separator: "; "))")
        }
    }

    private func timed<T>(_ size: Int, _ moment: String, _ body: () async throws -> T) async rethrows -> T {
        OpenTiming.record()
        let start = ContinuousClock.now
        let value = try await body()
        report(size, moment, ContinuousClock.now - start, OpenTiming.recorded())
        return value
    }

    private func run(_ size: Int) async throws {
        let fixture = try Fixture()
        let clock = TestClock(Int64(Date().timeIntervalSince1970 * 1_000))
        let home = FlowHome(clock: clock)
        var phone = fixture.app("Phone", folder: true, transport: home)
        phone.now = { clock.date }
        let earlierPlace = fixture.homeBase.appendingPathComponent("earlier")
        let earlierHome = HomeConfiguration(endpoint: earlierPlace, label: "Home", request: { id in
            try await home.request(account: id, address: earlierPlace)
        }, transport: home)
        let made = try await ColophonDevice.create(phone, home: earlierHome, owner: phone.keychain.ownerKeys)
        let earlier = try #require(made.libraryID)
        try await made.ensureCatalog()
        try await fill(made, count: size, tag: "earlier")
        try #require(await made.syncNow())
        await made.lock()

        // The kept library, as large, whose only key is on another device.
        var mac = fixture.app("Mac", folder: true, items: MemoryKeychainItems(), transport: home)
        mac.deviceLabel = "MacBook"
        mac.now = { clock.date }
        let keptPlace = fixture.homeBase.appendingPathComponent("kept")
        let keptHome = HomeConfiguration(endpoint: keptPlace, label: "Home", request: { id in
            try await home.request(account: id, address: keptPlace)
        }, transport: home)
        let kept = try await ColophonDevice.create(mac, home: keptHome, owner: mac.keychain.ownerKeys)
        defer { kept.stopSync() }
        try await kept.ensureCatalog()
        try await fill(kept, count: size, tag: "kept")
        try #require(await kept.syncNow())
        let keptID = try #require(kept.libraryID)

        try phone.keychain.deselect(earlier)
        var joining = phone
        joining.privateContainer = phone.privateContainer.appendingPathComponent("Libraries").appendingPathComponent(keptID)
        joining.records = .privateContainer(joining.privateContainer)
        guard case .waiting(let ask) = try await ColophonDevice.join(joining, account: keptID, home: keptPlace, homeLabel: "Home")
        else { Issue.record("Expected the phone to ask to join the kept library"); return }
        let scanned = try await kept.scanRequest(ask.request)
        try await kept.approve(scanned.request, pairing: scanned.pairing)
        try #require(await kept.syncNow())
        guard case .opened(let joined) = try await ColophonDevice.open(joining) else { Issue.record("Not admitted"); return }
        joined.stopSync()
        await joined.lock()

        let pair = LibraryPair(source: earlier, kept: keptID)
        var flow = fixture.flow(phone, named: "Reader")
        await flow.start()
        await flow.journeyRefreshFinished()
        await flow.continueWithoutCombining()
        let review = try await flow.previewCombineAside(pair)
        await flow.bringIn(pair)
        guard case .approval(let approval) = flow.journey?.step, let code = approval.request,
              let wrapped = DeviceLibraryFlow.requestEnvelope(code),
              let fields = try JSONSerialization.jsonObject(with: wrapped) as? [String: Any],
              let raw = (fields["request"] as? String).flatMap(DeviceLibraryFlow.requestEnvelope)
        else { Issue.record("Expected the approval step, got \(String(describing: flow.journey?.step))"); return }
        await #expect(throws: CombineFailure.pendingAccess) {
            try await kept.worker.approveImportRequest(raw, spaces: review.importAccessNamespaces)
        }
        try #require(await kept.syncNow())
        await flow.refreshJourney()
        guard case .waiting = flow.journey?.step else {
            Issue.record("Expected the safety period, got \(String(describing: flow.journey?.step))"); return
        }
        await flow.session?.lock()
        await flow.lockAsideReaders()

        // The measured moments, twice each so the second shows a warm process.
        for round in 1...2 {
            flow = fixture.flow(phone, named: "Reader")
            await timed(size, "launch#\(round) (until the app can show its library)") {
                await flow.start()
                #expect(flow.session?.libraryID == earlier)
            }
            await timed(size, "launch#\(round) background read") { await flow.journeyRefreshFinished() }
            await timed(size, "poll#\(round) (watchJourney, every 30 s while waiting)") { await flow.refreshJourney() }
            for _ in 0..<3 { await flow.refreshJourney() }
            let holding = Self.footprintMB()
            let stillWaiting: Bool = if case .waiting = flow.journey?.step { true } else { false }
            #expect(stillWaiting)
            await flow.lockAsideReaders()
            try await Task.sleep(for: .milliseconds(300))
            let asideLocked = Self.footprintMB()
            await flow.session?.lock()
            try await Task.sleep(for: .milliseconds(300))
            let locked = Self.footprintMB()
            print("OPENSPEED N=\(size) memory#\(round) heap \(holding) MB; the bring-in's readers \(holding - asideLocked) MB; then the open session \(asideLocked - locked) MB")
            await timed(size, "foreground#\(round) (unlock, then the poll)") {
                await flow.session?.unlock()
                await flow.refreshJourney()
            }
            await flow.lockAsideReaders()
            await flow.session?.lock()
        }
    }
}
#endif

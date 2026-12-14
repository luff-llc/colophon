import Foundation
import Testing
@testable import ColophonSession

/// Opt in: `OPEN_SPEED_SIZES=1000,5000 swift test --filter OpenSpeedBenchmark`. Times opening a library on a device
/// whose app works on its earlier library while a bring-in into the device's library waits for its safety period (the
/// shape of a phone mid-journey), for libraries of each size, stage by stage (`OpenTiming`). Nothing here asserts a time:
/// it prints `OPENSPEED` lines for the record, and checks only that each launch opened the earlier library.
private let openSpeedSizes: [Int] = (ProcessInfo.processInfo.environment["OPEN_SPEED_SIZES"] ?? "")
    .split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
private let openSpeedEnabled = !openSpeedSizes.isEmpty
/// Seconds of each idle window (`OPEN_SPEED_IDLE_SECONDS`, 0 skips them); run for the largest size only.
private let openSpeedIdleSeconds = Int(ProcessInfo.processInfo.environment["OPEN_SPEED_IDLE_SECONDS"] ?? "") ?? 120

#if DEBUG || targetEnvironment(simulator)
@MainActor struct OpenSpeedBenchmark {
    typealias Fixture = DeviceLibraryFlowTests.Fixture
    typealias FlowHome = DeviceLibraryFlowTests.FlowHome

    @Test(.enabled(if: openSpeedEnabled)) func openingMidJourneyForTheSizesAsked() async throws {
        for size in openSpeedSizes { try await run(size) }
    }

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
        func ms(_ value: Double) -> String { String(Int(value.rounded())) }
        let totalMs = Double(total.components.seconds) * 1_000 + Double(total.components.attoseconds) / 1e15
        // One line per moment: the total, then each stage summed over its runs, in the order each first ran.
        var order: [String] = []
        var sums: [String: (ms: Double, count: Int, details: Set<String>)] = [:]
        for stage in stages {
            if sums[stage.name] == nil { order.append(stage.name) }
            var entry = sums[stage.name] ?? (0, 0, [])
            entry.ms += stage.milliseconds
            entry.count += 1
            if !stage.detail.isEmpty { entry.details.insert(stage.detail.prefix(24).description) }
            sums[stage.name] = entry
        }
        let parts = order.map { name -> String in
            let entry = sums[name] ?? (0, 0, [])
            let times = entry.count > 1 ? " x\(entry.count)" : ""
            let detail = entry.details.isEmpty ? "" : " (\(entry.details.sorted().joined(separator: "/")))"
            return "\(name) \(ms(entry.ms))\(times)\(detail)"
        }
        print("OPENSPEED N=\(size) \(moment): \(ms(totalMs)) ms | \(parts.joined(separator: ", "))")
    }

    private func timed<T>(_ size: Int, _ moment: String, _ body: () async throws -> T) async rethrows -> T {
        OpenTiming.record()
        let start = ContinuousClock.now
        let value = try await body()
        report(size, moment, ContinuousClock.now - start, OpenTiming.recorded())
        return value
    }

    /// Process CPU time (user + system) so far, in milliseconds.
    private func cpuMilliseconds() -> Double {
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        func ms(_ t: timeval) -> Double { Double(t.tv_sec) * 1_000 + Double(t.tv_usec) / 1_000 }
        return ms(usage.ru_utime) + ms(usage.ru_stime)
    }

    /// An app left open on a library for `openSpeedIdleSeconds`, with the gate's journey watch running at its real
    /// 30 s pace and, when `writeEvery` is set, one small write that often (a player saving its place). Prints the
    /// process CPU spent per minute of wall time, and the stages that ran. CPU here includes the in-process test home.
    private func idle(_ size: Int, _ moment: String, _ flow: DeviceLibraryFlow, writeEvery: Duration? = nil) async {
        guard openSpeedIdleSeconds > 0, size == openSpeedSizes.max() else { return }
        let window = Duration.seconds(openSpeedIdleSeconds)
        OpenTiming.record()
        let cpuStart = cpuMilliseconds()
        let start = ContinuousClock.now
        let watch = Task { await flow.watchJourney(every: .seconds(30)) }
        var writes = 0
        if let writeEvery {
            while ContinuousClock.now - start < window {
                try? await Task.sleep(for: writeEvery)
                guard ContinuousClock.now - start < window, let session = flow.session,
                      let url = URL(string: "https://example.org/place/\(writes)"),
                      let command = try? DomainCommand.saveLink(url: url, title: "place \(writes)") else { continue }
                _ = try? await session.perform([command], observed: session.observedRevision)
                writes += 1
            }
        } else {
            try? await Task.sleep(for: window)
        }
        watch.cancel()
        await watch.value
        let wall = ContinuousClock.now - start
        let cpu = cpuMilliseconds() - cpuStart
        let wallMs = Double(wall.components.seconds) * 1_000 + Double(wall.components.attoseconds) / 1e15
        let perMinute = Int((cpu / max(wallMs, 1) * 60_000).rounded())
        let stages = OpenTiming.recorded()
        report(size, "idle-\(moment): cpu \(Int(cpu.rounded())) ms over \(Int((wallMs / 1_000).rounded())) s = \(perMinute) ms/min"
               + (writes > 0 ? ", \(writes) writes" : "") + "; wall", wall, stages)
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
        #expect(flow.session?.libraryID == earlier, "Not Now did not open the earlier library: \(flow.state)")
        await flow.session?.lock()
        flow = fixture.flow(phone, named: "Reader")
        await flow.start()
        await flow.journeyRefreshFinished()
        // The Bring In button showing (found): the shape on a phone that has not started the bring-in.
        await idle(size, "found", flow)
        await idle(size, "found+writes", flow, writeEvery: .seconds(15))
        let review = try await flow.previewCombineAside(pair)
        await flow.bringIn(pair)
        guard case .approval(let approval) = flow.journey?.step, let code = approval.request,
              let wrapped = DeviceLibraryFlow.requestEnvelope(code),
              let fields = try JSONSerialization.jsonObject(with: wrapped) as? [String: Any],
              let raw = (fields["request"] as? String).flatMap(DeviceLibraryFlow.requestEnvelope)
        else { Issue.record("Expected the approval step, got \(String(describing: flow.journey?.step))"); return }
        await idle(size, "approval", flow)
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
            await timed(size, "launch#\(round)") {
                await flow.start()
                #expect(flow.session?.libraryID == earlier)
            }
            await timed(size, "afterLaunch#\(round)") { await flow.journeyRefreshFinished() }
            await timed(size, "poll#\(round)") { await flow.refreshJourney() }
            let stillWaiting: Bool = if case .waiting = flow.journey?.step { true } else { false }
            #expect(stillWaiting)
            await flow.lockAsideReaders()
            await flow.session?.lock()
            await timed(size, "foreground#\(round)") {
                await flow.session?.unlock()
                await flow.refreshJourney()
            }
            await flow.lockAsideReaders()
            await flow.session?.lock()
        }

        // Left open while the bring-in waits: past the first read, so the watch polls at its steady pace.
        flow = fixture.flow(phone, named: "Reader")
        await flow.start()
        await flow.journeyRefreshFinished()
        await flow.refreshJourney()
        await idle(size, "waiting", flow)
        await idle(size, "waiting+writes", flow, writeEvery: .seconds(15))
        await flow.lockAsideReaders()
        await flow.session?.lock()
    }
}
#endif

import ColophonKit
import Foundation

/// What this device decided about a pair of libraries: the person's choice, which library the app works on, and how
/// far a bring-in went. Kept as a signed record in the libraries themselves (`library.devices`, kind `pair`), using
/// the member and both library IDs; the core gives the record's shape (`devicePairWrite`) and reads it back from records this device
/// signed (`deviceDecisions`). What the kept library allowed comes from its history, never from here.
struct PairDecisions: Codable, Equatable, Sendable {
    enum Choice: String, Codable, Sendable { case notNow, separate, bringIn }

    var choice: Choice?
    /// The person confirmed Bring In and copying started: a launch resumes it.
    var bringing = false
    /// The copy finished and the app switched to the kept library.
    var broughtIn = false
    /// The library the app works on. Nil when the record doesn't say (the pair kind has no `working` field yet, asked of
    /// the core): then it follows the choice.
    var working: LibrarySide?
    /// The verified head of the earlier library's close, written once that close reached where the earlier library's
    /// other devices read it. A frozen earlier library without it has only its publication left.
    var closed: String?

    init(choice: Choice? = nil, working: LibrarySide? = nil) {
        self.choice = choice
        self.working = working
    }

    /// The library a relaunch opens.
    var side: LibrarySide {
        if let working { return working }
        if broughtIn { return .kept }
        return choice == .separate ? .kept : .earlier
    }

    /// A stop after the last write can leave no work for the first pass. Only resume a confirmed copy with evidence of
    /// imported records. Recheck under the earlier library's lock before switching.
    func canFinish(_ plan: CombinePlan) -> Bool {
        choice == .bringIn && bringing && plan.alreadyImported > 0 && plan.everythingIn
    }
}

/// What one place, a library's copy here or the waiting file, holds of the person's choice for a pair.
enum KnownDecisions: Equatable, Sendable {
    case none, unreadable, made(PairDecisions)

    /// For a trace line: the choice and the journey's flags, nothing else.
    var trace: String {
        switch self {
        case .none: "absent"
        case .unreadable: "unreadable"
        case .made(let decided): "found (\(DeviceLibraryFlow.describe(decided)))"
        }
    }

    /// Whether a copy may start by itself as far as this place knows: it says Bring Them In, or certainly nothing.
    var allowsCopy: Bool {
        switch self {
        case .none: true
        case .unreadable: false
        case .made(let decided): decided.choice == .bringIn && !decided.broughtIn && decided.closed == nil
        }
    }
}

/// The passkey nudge as this device saw it in one library (`library.devices`, kind `nudge`).
struct DeviceNudge: Equatable, Sendable {
    var count = 0
    var last: Date?
}

extension ColophonSession {
    public nonisolated static let deviceNamespace = "library.devices"

    /// Whether this session reads and writes the device records: the library declared the namespace and the device was
    /// let in with it.
    var keepsDeviceRecords: Bool { namespaceRevisions[Self.deviceNamespace] != nil }

    /// How long a refused read of a decision waits before each further try: about 3 s in all.
    nonisolated static let deviceReadWaits: [Duration] = [.zero, .milliseconds(50), .milliseconds(150), .milliseconds(400), .milliseconds(900), .milliseconds(1500)]
    /// Tests only: how many of a library's next reads of a device record are refused, as a refresh landing in one did.
    #if DEBUG
    static var deviceReadRefusalsForTests: [String: Int] = [:]
    #endif
    private struct ReadRefusal: Decodable { let ok: Bool; let reason: String }

    /// This device's decisions for the ordered pair, from records it signed here. Nil when
    /// this library keeps no device records or holds none for the pair; throws when that couldn't be read.
    func pairDecisions(_ pair: LibraryPair) async throws -> PairDecisions? {
        // No `keepsDeviceRecords` check: a reader opened for every collection its key can read (the earlier library's
        // aside copy) lists no namespace revisions, yet its records answer the query.
        guard let member = memberID else {
            if hasUsableContent { return nil }
            throw SessionError.notReady
        }
        let id = "pair:\(member):\(pair.source):\(pair.kept)"
        guard let record = try await deviceRecord(kind: "pair", id: id, waits: Self.deviceReadWaits) else { return nil }
        return try Self.pairDecisions(pair, member: member, in: record)
    }

    /// What `record` says of the pair, or nil when it holds no choice. One that is here and can't be made out is not one
    /// that isn't here: that throws, as a read that failed does.
    nonisolated static func pairDecisions(_ pair: LibraryPair, member: String, in record: [String: Any]) throws -> PairDecisions? {
        let input = try JSONSerialization.data(withJSONObject: ["member": member, "earlier": pair.source, "kept": pair.kept, "records": [record]])
        let output = try deviceDecisions(inputJson: String(decoding: input, as: UTF8.self))
        let decisions = try JSONDecoder().decode(PairDecisions.self, from: Data(output.utf8))
        guard decisions.choice == nil else { return decisions }
        // A choice a later version knows and this one doesn't. Every version leaves the field out when there is no choice.
        if record["author"] as? String == member, let choice = (record["fields"] as? [String: Any])?["choice"], !(choice is NSNull) {
            throw ColophonError.newerFormat(code: "newerFormat", detail: "")
        }
        return decisions.bringing || decisions.broughtIn ? decisions : nil
    }

    /// As `pairDecisions`, and whether nothing is recorded or the answer can't be had.
    func knownDecisions(_ pair: LibraryPair) async -> KnownDecisions {
        guard let member = memberID, let signed = try? await worker.holdsRecords(of: member, in: Self.deviceNamespace) else { return .unreadable }
        // Only this device writes its choices. While it may not read these records yet, it has written none.
        guard signed else { return .none }
        // A library that isn't open won't answer however often it is asked (`deviceReadWaits`).
        guard hasUsableContent else { return .unreadable }
        do { if let made = try await pairDecisions(pair) { return .made(made) } } catch { return .unreadable }
        guard let arguments = try? JSONSerialization.data(withJSONObject: ["kind": "pair", "id": "pair:\(member):\(pair.source):\(pair.kept)"]),
              let data = try? await query(namespace: Self.deviceNamespace, name: "get", arguments: arguments),
              (try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed)) is NSNull
        else { return .unreadable }
        return .none
    }

    /// Only a successful, empty read permits replaying a locally deferred choice.
    /// Keep the revision from before the query so another decision invalidates the write.
    func missingPairRevision(_ pair: LibraryPair) async -> ObservedRevision? {
        guard keepsDeviceRecords, let member = memberID else { return nil }
        let id = "pair:\(member):\(pair.source):\(pair.kept)"
        let before = observedRevision
        guard let arguments = try? JSONSerialization.data(withJSONObject: ["kind": "pair", "id": id]),
              let data = try? await query(namespace: Self.deviceNamespace, name: "get", arguments: arguments),
              (try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed)) is NSNull
        else { return nil }
        return before
    }

    /// Writes this device's decisions for the pair. False when this library keeps no device records (the namespace
    /// isn't declared, or the device wasn't let in with it): the caller holds the choice in memory.
    @discardableResult
    func keepPairDecisions(_ decisions: PairDecisions, pair: LibraryPair, declaring: Bool, missingAt: ObservedRevision? = nil) async -> Bool {
        if declaring { await declareDeviceRecordsIfMissing() }
        guard let member = memberID,
              let encoded = try? JSONEncoder().encode(decisions),
              let decisionsJSON = try? JSONSerialization.jsonObject(with: encoded),
              let input = try? JSONSerialization.data(withJSONObject: ["member": member, "earlier": pair.source, "kept": pair.kept, "decisions": decisionsJSON]),
              let output = try? devicePairWrite(inputJson: String(decoding: input, as: UTF8.self))
        else { return false }
        // The flow already keeps the one deferred choice for this pair. A second pending write
        // could run after a signed decision arrives with newly readable device records.
        guard keepsDeviceRecords else { return false }
        return await writeDeviceRecord(output, observed: missingAt)
    }

    /// The passkey nudge this device recorded in this library; throws when that couldn't be read.
    func deviceNudge() async throws -> DeviceNudge {
        guard let member = memberID,
              let record = try await deviceRecord(kind: "nudge", id: "nudge:\(member)"),
              let fields = record["fields"] as? [String: Any] else { return DeviceNudge() }
        let lastMs = (fields["lastMs"] as? NSNumber)?.doubleValue
        return DeviceNudge(count: (fields["count"] as? NSNumber)?.intValue ?? 0,
                           last: lastMs.map { Date(timeIntervalSince1970: $0 / 1000) })
    }

    @discardableResult
    func keepDeviceNudge(_ nudge: DeviceNudge, declaring: Bool) async -> Bool {
        if declaring { await declareDeviceRecordsIfMissing() }
        guard let member = memberID else { return false }
        var fields: [String: Any] = ["count": nudge.count]
        if let last = nudge.last { fields["lastMs"] = Int64(last.timeIntervalSince1970 * 1000) }
        let write: [String: Any] = ["kind": "nudge", "id": "nudge:\(member)", "fields": fields]
        guard let data = try? JSONSerialization.data(withJSONObject: write) else { return false }
        let output = String(decoding: data, as: UTF8.self)
        guard keepsDeviceRecords else {
            pendingDeviceRecords["nudge:\(member)"] = output
            DeviceLibraryFlow.trace("nudge in \(libraryID ?? "-") waits for device records (revisions \(namespaceRevisions.keys.sorted()))")
            return false
        }
        pendingDeviceRecords["nudge:\(member)"] = nil
        return await writeDeviceRecord(output)
    }

    /// A key of this library declares the catalog in the background at open; a decision made before that finished
    /// waits for it here instead of being held for the run only. Only for a key of this library (`declaring`, the
    /// flow's `canChangeKeys`): any other device would be refused with `ownerRequired`.
    private func declareDeviceRecordsIfMissing() async {
        guard !keepsDeviceRecords else { return }
        do { try await ensureCatalog() }
        catch { DeviceLibraryFlow.trace("device records: catalog not declared: \(DeviceLibraryFlow.kind(of: error))") }
    }

    /// One record in the core's `{id, author, fields}` shape, read only when this device signed its latest change. Nil
    /// only when the library answered and holds none for this device. Throws when it couldn't be read, which says nothing
    /// about what was decided: a caller waits or stops, and never asks the person again.
    private func deviceRecord(kind: String, id: String, waits: [Duration] = []) async throws -> [String: Any]? {
        let arguments = try JSONSerialization.data(withJSONObject: ["kind": kind, "id": id])
        var waits = waits.makeIterator()
        var data = Data()
        while true {
            do {
                #if DEBUG
                if let account = libraryID, let left = Self.deviceReadRefusalsForTests[account], left > 0 {
                    Self.deviceReadRefusalsForTests[account] = left - 1
                    throw SessionError.staleRevision
                }
                #endif
                // Not refused by a refresh that lands during it: this device's own record is right as of the read.
                data = try await queryObserving(namespace: Self.deviceNamespace, name: "get", arguments: arguments).result
                // The engine answered, but had nothing to answer from yet.
                if let refusal = try? JSONDecoder().decode(ReadRefusal.self, from: data), refusal.reason == "unavailable" {
                    throw SessionError.notReady
                }
                break
            } catch ColophonError.denied(_, let reason, _, _) where reason != .unavailable {
                // The library's own answer: this key reads no device records there.
                DeviceLibraryFlow.trace("device record \(id): not readable in \(libraryID ?? "-") (\(reason))")
                return nil
            } catch let error where !(error is CancellationError) {
                // A locked library stays locked: nothing here may open it again.
                guard phase != .locked, let wait = waits.next() else {
                    DeviceLibraryFlow.trace("device record \(id) couldn't be read in \(libraryID ?? "-"): \(DeviceLibraryFlow.kind(of: error))")
                    throw error
                }
                DeviceLibraryFlow.trace("device record \(id): \(DeviceLibraryFlow.kind(of: error)), reading again")
                try await Task.sleep(for: wait)
                await refresh()
            }
        }
        guard let found = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let value = found["value"] as? [String: Any],
              let author = (found["updated"] as? [String: Any])?["author"] as? String else {
            DeviceLibraryFlow.trace("device record \(id) absent in \(libraryID ?? "-")")
            return nil
        }
        guard author == memberID else {
            DeviceLibraryFlow.trace("device record \(id) in \(libraryID ?? "-") signed by another member")
            return nil
        }
        return ["id": id, "author": author, "fields": value]
    }

    /// Writes the device records shaped before `library.devices` was declared here, now that it is.
    func writePendingDeviceRecords() async {
        guard keepsDeviceRecords, phase != .locked else { return }
        let pending = pendingDeviceRecords
        for (id, output) in pending.sorted(by: { $0.key < $1.key }) {
            // A newer decision for the same record may have been written meanwhile: only the one still pending goes.
            guard pendingDeviceRecords[id] == output else { continue }
            pendingDeviceRecords[id] = nil
            if await writeDeviceRecord(output) { DeviceLibraryFlow.trace("device record \(id) kept once device records landed") }
        }
    }

    /// A deferred decision must still see the empty record observed before replay.
    private func writeDeviceRecord(_ json: String, observed: ObservedRevision? = nil) async -> Bool {
        guard let write = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let kind = write["kind"] as? String, let id = write["id"] as? String,
              var payload = write["fields"] as? [String: Any] else { return false }
        payload["id"] = id
        guard let body = try? JSONSerialization.data(withJSONObject: payload),
              let command = try? DomainCommand(namespace: Self.deviceNamespace, kind: kind, payloadJSON: body) else { return false }
        do {
            if observed != nil { try Task.checkCancellation() }
            try await perform(command, observed: observed ?? observedRevision)
            DeviceLibraryFlow.trace("device record \(id) written in \(libraryID ?? "-")")
            return true
        } catch {
            DeviceLibraryFlow.trace("device record \(kind) not kept: \(DeviceLibraryFlow.kind(of: error))")
            return false
        }
    }
}

import ColophonKit
import Foundation

/// What this device decided about a pair of libraries: the person's choice, which library the app works on, and how
/// far a bring-in went. Kept as a signed record in the libraries themselves (`library.devices`, kind `pair`), never in
/// a file beside them; the core gives the record's shape (`devicePairWrite`) and reads it back from records this device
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

    /// This device's decisions for the pair whose earlier library is `earlier`, from records it signed here. Nil when
    /// this library keeps no device records or holds none for the pair.
    func pairDecisions(earlier: String) async -> PairDecisions? {
        // No `keepsDeviceRecords` check: a reader opened for every collection its key can read (the earlier library's
        // aside copy) lists no namespace revisions, yet its records answer the query.
        guard let member = memberID else { return nil }
        let id = "pair:\(member):\(earlier)"
        // A choice shaped here and waiting for device records to land is this device's newest: it answers, never the
        // older record the library still holds (a read of that one undid a switch under load, Dec 16).
        var found = pendingDeviceRecord(id, author: member)
        if found == nil { found = await deviceRecord(kind: "pair", id: id) }
        guard let record = found,
              let input = try? JSONSerialization.data(withJSONObject: ["member": member, "earlier": earlier, "records": [record]]),
              let output = try? deviceDecisions(inputJson: String(decoding: input, as: UTF8.self)),
              let decisions = try? JSONDecoder().decode(PairDecisions.self, from: Data(output.utf8))
        else { return nil }
        guard decisions.choice != nil || decisions.bringing || decisions.broughtIn else { return nil }
        return decisions
    }

    /// Writes this device's decisions for the pair. False when this library keeps no device records (the namespace
    /// isn't declared, or the device wasn't let in with it): the caller holds the choice in memory.
    @discardableResult
    func keepPairDecisions(_ decisions: PairDecisions, earlier: String, declaring: Bool) async -> Bool {
        if declaring { await declareDeviceRecordsIfMissing() }
        guard let member = memberID,
              let encoded = try? JSONEncoder().encode(decisions),
              let decisionsJSON = try? JSONSerialization.jsonObject(with: encoded),
              let input = try? JSONSerialization.data(withJSONObject: ["member": member, "earlier": earlier, "decisions": decisionsJSON]),
              let output = try? devicePairWrite(inputJson: String(decoding: input, as: UTF8.self))
        else { return false }
        guard keepsDeviceRecords else {
            pendingDeviceRecords["pair:\(member):\(earlier)"] = output
            DeviceLibraryFlow.trace("pair decisions in \(libraryID ?? "-") wait for device records (declaring \(declaring), revisions \(namespaceRevisions.keys.sorted()))")
            return false
        }
        pendingDeviceRecords["pair:\(member):\(earlier)"] = nil
        return await writeDeviceRecord(output)
    }

    /// The passkey nudge this device recorded in this library.
    func deviceNudge() async -> DeviceNudge {
        guard let member = memberID,
              let record = await deviceRecord(kind: "nudge", id: "nudge:\(member)"),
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

    /// A write waiting in `pendingDeviceRecords`, in the core's `{id, author, fields}` shape.
    private func pendingDeviceRecord(_ id: String, author: String) -> [String: Any]? {
        guard let output = pendingDeviceRecords[id],
              let write = try? JSONSerialization.jsonObject(with: Data(output.utf8)) as? [String: Any],
              var fields = write["fields"] as? [String: Any] else { return nil }
        fields["id"] = id
        return ["id": id, "author": author, "fields": fields]
    }

    /// One record in the core's `{id, author, fields}` shape, read only when this device signed its latest change.
    private func deviceRecord(kind: String, id: String) async -> [String: Any]? {
        guard let arguments = try? JSONSerialization.data(withJSONObject: ["kind": kind, "id": id]) else { return nil }
        let data: Data
        do { data = try await query(namespace: Self.deviceNamespace, name: "get", arguments: arguments) }
        catch {
            DeviceLibraryFlow.trace("device record \(id) unread in \(libraryID ?? "-"): \(DeviceLibraryFlow.kind(of: error))")
            return nil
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

    /// Writes a `{kind, id, fields}` record the core shaped. Over whatever the library holds now: a device's own
    /// decision has no one else's change to be fenced against.
    private func writeDeviceRecord(_ json: String) async -> Bool {
        guard let write = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let kind = write["kind"] as? String, let id = write["id"] as? String,
              var payload = write["fields"] as? [String: Any] else { return false }
        payload["id"] = id
        guard let body = try? JSONSerialization.data(withJSONObject: payload),
              let command = try? DomainCommand(namespace: Self.deviceNamespace, kind: kind, payloadJSON: body) else { return false }
        do {
            try await perform(command, observed: observedRevision)
            return true
        } catch {
            DeviceLibraryFlow.trace("device record \(kind) not kept: \(DeviceLibraryFlow.kind(of: error))")
            return false
        }
    }
}

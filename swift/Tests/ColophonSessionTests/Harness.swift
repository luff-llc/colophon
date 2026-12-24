import Foundation
import Testing
import ColophonKeys
import ColophonSavedKit
@testable import ColophonSession

/// One device of a test account: a session over a shared medium, with software keys.
@MainActor final class Device {
    let home: URL
    let medium: MemoryMedium
    let member: SoftwareKeys
    let owner: SoftwareKeys
    let session: ColophonSession
    let secrets: MemoryDeviceSecrets
    let configuration: SessionConfiguration
    private let makeSession: @MainActor () -> ColophonSession
    init(medium: MemoryMedium = MemoryMedium(), member: SoftwareKeys = SoftwareKeys(), owner: SoftwareKeys = SoftwareKeys(),
         homes: [HomeConfiguration] = [], createWithoutHome: Bool = true, recovery: SoftwareKeys? = nil, additional: [AdditionalController] = [], namespaces: [String] = ["reading.saved"], services: [ServiceTerms] = [], libraryNamespaces: [String]? = nil,
         history: HistoryAccess? = nil, headQuorum: Int? = nil, keys: (any AsyncKeyProvider)? = nil, ownerKey: (any AsyncKeyProvider)? = nil, clock: @escaping @Sendable () -> Date = { Date() }) {
        self.medium = medium; self.member = member; self.owner = owner
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString), secrets = MemoryDeviceSecrets()
        self.home = home; self.secrets = secrets
        let configuration = SessionConfiguration(memberLabel: "Test device", namespaces: namespaces, services: services, libraryNamespaces: libraryNamespaces, location: .memory(medium),
            privateContainer: home, keys: keys ?? member, ownerController: ownerKey ?? owner, recoveryKeys: recovery, homes: homes, createWithoutHome: createWithoutHome, additionalControllers: additional,
            deviceSecrets: secrets, history: history, headQuorum: headQuorum, now: clock)
        self.configuration = configuration
        makeSession = { ColophonSession(configuration: configuration) }
        session = makeSession()
    }
    /// Another session over this device's medium, private container and device secrets: a relaunch.
    func relaunch() -> ColophonSession { makeSession() }
    isolated deinit { try? FileManager.default.removeItem(at: home) }
}

// MARK: Pairing before approval (§7.3, §9.1)

/// The six-digit code between a joining device and an approving one, each through its own session, with the messages
/// passed between them as an app would carry them: the request with the commitment, the nonce, the reveal. Both screens' digits are
/// compared and both devices confirm. Returns the request the approving device sees and its confirmed pairing.
@MainActor func pairByCode(joining: ColophonSession, approving: ColophonSession) async throws -> (AccessRequest, AccountPairing) {
    let raw = try await joining.exportRequest()
    let j = try await joining.beginJoinPairing()
    let start = try await approving.beginApproval(commitment: try j.commitment())
    let reveal = try #require(try j.receiveNonce(na: start.nonce))
    let code = try await approving.approvalCode(pairing: start.pairing, e: reveal.e, nb: reveal.nb)
    #expect(code == (try j.digits()), "both screens show the same six digits")
    #expect(code.count == 6 && code.allSatisfy(\.isNumber))
    try j.confirm(); try start.pairing.confirm()
    let info = try accountRequestInfo(raw: raw)
    return (AccessRequest(id: info.member, label: info.label, kind: info.kind, termsJSON: info.termsJson, record: info.raw), start.pairing)
}

/// Pairs by the code and approves.
@MainActor func approveByCode(joining: ColophonSession, approving: ColophonSession, grant: RecordGrantOptions? = nil) async throws {
    let (request, pairing) = try await pairByCode(joining: joining, approving: approving)
    try await approving.approve(request, pairing: pairing, grant: grant)
}

/// The scan path: the approving device scans the joining device's request (its canonical envelope) and approves it.
@MainActor func approveByScan(joining: ColophonSession, approving: ColophonSession, grant: RecordGrantOptions? = nil) async throws {
    let scanned = try await approving.scanRequest(try await joining.exportRequest())
    try await approving.approve(scanned.request, pairing: scanned.pairing, grant: grant)
}

// MARK: Changes of law

/// Makes this library's changes of law wait `seconds`; the device's owner key may call them off.
@MainActor func makeChangesWait(_ session: ColophonSession, owner: any AsyncKeyProvider, seconds: Int = 3_600) async throws {
    let veto = try await KeyCustody.keyID(of: owner)
    try await session.performAct("delay.set", arguments: Data(#"{"seconds":\#(seconds),"veto":{"key":"\#(veto)"}}"#.utf8))
}

/// The library's laptop key alone lets in another home, from outside this device's session: this device holds no key
/// that signed it. The engine is the owner's (it holds the owner's slot); every signature is the laptop's.
@MainActor func changeAsLaptop(_ device: Device, laptop: SoftwareKeys, home: String = "https://second.example") async throws {
    let ownerID = try await KeyCustody.keyID(of: device.owner), laptopID = try await KeyCustody.keyID(of: laptop)
    let account = try #require(device.session.libraryID)
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    let listing = try device.medium.listing().map { ListedPath(path: $0.path, version: $0.version) }
    let engine = try await ColophonEngine.open(source: MediumSource(device.medium), listing: listing,
        identity: AccountIdentity(kind: .controller, id: ownerID), account: account, namespaces: ["reading.saved"],
        deviceKey: try SecretBytes.random(count: 32), nowMs: now)
    let custody = try await KeyCustody([device.owner, laptop])
    let slot = try #require(try await engine.run { try $0.slots() }.first { $0.controllers.contains { $0.id == ownerID } })
    let inputs = try await engine.run { try $0.beginUnlockSlot(index: slot.index) }
    _ = try await engine.finishUnlockSlot(index: slot.index, secrets: try await custody.answer(unlock: inputs))
    let raw = try SimHome(base: home).memberRequest(account: account, createdMs: now - 5_000)
    let act: [String: Any] = ["act": "home.add", "args": ["request": raw.base64EncodedString(), "terms": ["serves": ["home"]]]]
    let change = try #require(SessionWorker.canonicalJSON(["operation": "do", "acts": [act]]))
    let statement = try await engine.run { try $0.lawStatement(changeJson: change, keysJson: [], signers: [laptopID]) }
    let vote = try await custody.sign(statement, by: laptopID, form: laptop.form, challenge: "")
    let written = try await engine.execute(custody: custody) { engine in
        try withEntropy(32) { try engine.beginLawWithHomes(changeJson: change, homeAddresses: [home], keysJson: [], signers: [laptopID], evidence: [vote], entropy: $0) }
    }
    try device.medium.write(written.stores.map { MediumWrite(path: $0.path, bytes: $0.bytes) })
    await engine.lock()
}

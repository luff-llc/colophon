import Foundation
import Testing
import ColophonKit
import ColophonKeys
@testable import ColophonSession

/// Only the presence ceremony is available through this adapter.
private struct PresenceCeremonies: WebAuthnCeremonies {
    let key: TestPasskey
    var userHandle: Data?
    var failure: KeyProviderError?
    var supportsSecurityKeys: Bool { false }
    func supportsPRF(kind: CredentialKind) -> Bool { false }
    func register(kind: CredentialKind, rpID: String, userID: Data, userName: String, challenge: Data) async throws -> Registration {
        throw KeyProviderError.unsupportedHere
    }
    func assert(kind: CredentialKind, rpID: String, credential: Data, challenge: Data, prfSalt: Data?,
                requireVerification: Bool) async throws -> AssertionResult {
        throw KeyProviderError.unsupportedHere
    }
    func assertDiscoverable(rpID: String, challenge: Data, requireVerification: Bool,
                            preferImmediatelyAvailable: Bool) async throws -> AssertionResult {
        #expect(requireVerification && preferImmediatelyAvailable)
        #expect(challenge.count == 32)
        if let failure { throw failure }
        let encoded = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let a = try key.assert(from: "https://" + rpID, challenge: encoded, prfSalt: nil)
        return AssertionResult(credentialID: key.credential, signature: a.signature, authenticatorData: a.authenticatorData,
                               clientData: a.clientData, prfOutput: nil, userHandle: userHandle)
    }
}

/// A history read with a passkey before admission, and recovery and self-approval built on it (0.5.7), against the REAL
/// relay as the home (`relay/server.js` with the Rust home module, history for members only). A device that holds only
/// the account ID, the home's base and the person's passkey reads and verifies the history, then enrols itself with the
/// passkey and opens a session the owner's other device sees through the home. Refused: a passkey that is no controller
/// (the home's `refused:revoked`), a passkey of another relying party, an assertion from an origin that is no authority
/// origin of the descriptor (the home's `refused:origin`), a `recover`-only passkey asked to approve. The same journeys
/// run in Kotlin (`PasskeyRecoveryTest.kt`).
@MainActor @Suite(.serialized) struct PasskeyRecoveryTests {
    private let base = "https://home-passkey.test/v1/accounts/swift"
    private var home: URL { URL(string: base + "/")! }

    private func settle(_ device: Device) async throws {
        for _ in 0..<40 {
            if await device.session.syncNow(), device.session.homeIssues.isEmpty, device.session.homeFaults.isEmpty { return }
            try await Task.sleep(for: .milliseconds(150))
        }
        Issue.record("the device did not settle: \(device.session.phase) \(device.session.homeIssues)")
    }
    private func rejected(_ code: String, _ body: () async throws -> Void) async {
        do { try await body(); Issue.record("expected \(code)") }
        catch let JoinError.rejected(c, d) { #expect(c == code, "\(c) \(d)") }
        catch { Issue.record("expected \(code), got \(error)") }
    }
    private func refusedByHome(_ code: String, _ body: () async throws -> Void) async {
        do { try await body(); Issue.record("expected the home to refuse with \(code)") }
        catch let JoinError.refused(status, c) { #expect(status == 403 && c == code, "\(status) \(c ?? "-")") }
        catch { Issue.record("expected \(code), got \(error)") }
    }
    private final class ReviewFailure: Error {}

    private func expectRefusal(_ failure: (any Error)?, _ approve: @MainActor () async throws -> ColophonSession) async {
        do {
            _ = try await approve()
            Issue.record("approval continued after refusal")
        } catch {
            if let original = failure as? ReviewFailure {
                #expect(error as? ReviewFailure === original)
            } else if failure is CancellationError {
                #expect(error is CancellationError)
            } else {
                #expect(error as? JoinError == .notAccepted)
            }
        }
    }

    private func owner(_ relay: RelayHome, passkey: TestPasskey, roles: [ControllerRole]) -> Device {
        Device(homes: [HomeConfiguration(endpoint: home, request: { account in
            try relay.start(account: account)
            return try relay.memberRequest(account: account)
        }, transport: relay.transport())], createWithoutHome: false,
               additional: [AdditionalController(provider: passkey, label: "Passkey", roles: roles)], history: .members)
    }
    private func fresh(_ relay: RelayHome) -> Device {
        Device(homes: [HomeConfiguration(endpoint: home, transport: relay.transport())], createWithoutHome: false)
    }
    private func ready(_ session: ColophonSession) async throws {
        for _ in 0..<20 where session.phase != .ready {
            await session.syncNow(); await session.refresh(); try await Task.sleep(for: .milliseconds(100))
        }
        #expect(session.phase == .ready, "\(session.phase)")
    }

    @Test func aCancelledPresenceCheckIsAmbiguous() async {
        let key = TestPasskey()
        let passkeys = DiscoverablePasskeys(rp: key.rp, ceremonies: PresenceCeremonies(key: key, failure: .cancelled))
        guard case .notCompleted(.noResponse) = await passkeys.checkPresence() else {
            Issue.record("expected an incomplete presence check"); return
        }
    }

    @Test func presenceReportsABusyPresentation() async {
        let key = TestPasskey()
        let passkeys = DiscoverablePasskeys(rp: key.rp, ceremonies: PresenceCeremonies(key: key, failure: .busy))
        guard case .notCompleted(.busy) = await passkeys.checkPresence() else {
            Issue.record("expected the presentation to be busy"); return
        }
    }

    @Test func aMissingOrUnreadableRequestCannotResumeAJoin() async throws {
        let device = Device()
        let join = ColophonJoin.recovery(configuration: device.configuration, account: String(repeating: "ab", count: 32), home: home)
        let member = try await join.memberID()
        let path = OwnRequest.path(member)
        #expect(try await join.existingRequest(memberID: member) == nil)
        let raw = try await join.request()
        #expect(try await join.existingRequest(memberID: member) == raw)
        device.medium.setFault(.throwOnRead("offline"))
        await #expect(throws: StorageError.unavailable("offline")) { try await join.existingRequest(memberID: member) }
        await #expect(throws: StorageError.unavailable("offline")) { try await join.request() }
        device.medium.setFault(.none)
        device.medium.remove(path)
        let passkey = TestPasskey()
        await #expect(throws: JoinError.missingRequest(path: path)) {
            try await join.approveOwnJoinWithPasskey(TestPasskeyAuthenticator(passkey: passkey), accept: { _ in Issue.record("reviewed a missing request"); return false }) { _ in device.session }
        }
        await #expect(throws: JoinError.missingRequest(path: path)) { try await join.fetchHistory() }
        #expect(passkey.assertCount == 0)
        #expect(device.medium.snapshot().isEmpty)
    }

    @Test func publicSelfApprovalStartsAFolderJoin() async throws {
        let owner = Device()
        await owner.session.create()
        let device = Device(medium: owner.medium.copy(), owner: owner.owner)
        let path = OwnRequest.path(try await KeyCustody.keyID(of: device.member))
        let account = try #require(owner.session.libraryID)
        let resume = device.relaunch()
        await #expect(throws: JoinError.missingRequest(path: path)) {
            try await resume.approveOwnRequest(expected: Data([1]), account: account)
        }
        #expect(device.medium.snapshot()[path] == nil)
        try await device.session.approveOwnRequest()
        #expect(device.session.phase == .ready)
        #expect(device.medium.snapshot()[path] != nil)
    }

    @Test func restoringAWaitingSessionKeepsAMissingRequestAbsent() async throws {
        let owner = Device()
        await owner.session.create()
        let device = Device(medium: owner.medium.copy())
        await device.session.restore()
        let request = try await device.session.exportRequest()
        let path = OwnRequest.path(try #require(device.session.memberID))
        device.medium.remove(path)
        let resumed = device.relaunch()
        await resumed.restore()
        await #expect(throws: SessionError.invalidCommand) { try await resumed.approveOwnRequest(expected: request) }
        #expect(device.medium.snapshot()[path] == nil)
    }

    @Test(.timeLimit(.minutes(10))) func recoverFromTheHomeWithAPasskey() async throws {
        let relay = RelayHome(base: base, port: RelayHome.freePort())
        defer { relay.stop() }
        let passkey = TestPasskey()
        let owner = owner(relay, passkey: passkey, roles: [.approve, .control])
        await owner.session.create()
        owner.session.stopSync()
        try #require(owner.session.phase == .ready)
        try await owner.session.perform(try .saveLink(id: "a", url: URL(string: "https://example.org/a")!, title: "A"), observed: owner.session.observedRevision)
        try await settle(owner)
        let account = try #require(owner.session.libraryID)
        let passkeyID = try await KeyCustody.keyID(of: passkey)

        // A new device: the account ID, the home's base and the passkey. Nothing else.
        let device = fresh(relay)
        let recovery = ColophonJoin.recovery(configuration: device.configuration, account: account, home: home)
        var before = passkey.assertCount
        let read = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: passkey))
        #expect((2...3).contains(passkey.assertCount - before), "gets: \(passkey.assertCount - before)")
        #expect(read.signerController.id == passkeyID)
        #expect(read.signerController.ownSlot)
        #expect(read.signer.view.signing == passkey.key.publicKey.x963Representation)
        #expect(read.controllers.map(\.id) == [passkeyID], "the one current passkey controller")
        let ownerFiles = Set(owner.medium.snapshot().keys.filter { $0.hasPrefix("authority/") })
        #expect(Set(read.files.keys) == ownerFiles)
        // With the key ID (an invite names it): exactly two gets.
        before = passkey.assertCount
        _ = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: passkeyID)
        #expect(passkey.assertCount - before == 2)
        #expect(device.medium.snapshot().keys.allSatisfy { !$0.hasPrefix("authority/") }, "a read stores nothing")

        // Refused: a passkey that is no controller; an assertion for another rp; an origin that is no authority origin;
        // another passkey's key ID.
        await refusedByHome("refused:revoked") { _ = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: TestPasskey())) }
        await rejected("badSignature") {
            _ = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: TestPasskey(rp: "other.example"), claimedRP: passkey.rp))
        }
        await refusedByHome("refused:origin") {
            _ = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: passkey, origin: "https://keys.\(passkey.rp)"), ownerKeyID: passkeyID)
        }
        await rejected("badSignature") { _ = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: String(repeating: "00", count: 16)) }

        // Recover: the history stored, this device's member approved by the passkey, the session opened.
        var restored: OwnerPasskey?
        var recovered: Device?
        let getsBeforeRecovery = passkey.assertCount
        let session = try await ColophonJoin.recoverWithPasskey(configuration: device.configuration, account: account, home: home,
            passkey: TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: passkeyID, accept: { history in
                #expect(device.medium.snapshot().isEmpty)
                return history.accountID == account
            }) { ownerPasskey in
            #expect(passkey.assertCount == getsBeforeRecovery + 2, "one identification and one page")
            restored = ownerPasskey
            let d = Device(medium: device.medium, member: device.member, homes: [HomeConfiguration(endpoint: home, transport: relay.transport())],
                           createWithoutHome: false, ownerKey: passkey)
            recovered = d
            return d.session
        }
        session.stopSync()
        #expect(restored?.view.signing == passkey.key.publicKey.x963Representation)
        try await ready(session)
        #expect(session.memberID == (try await KeyCustody.keyID(of: device.member)))
        try await session.perform(try .saveLink(id: "b", url: URL(string: "https://example.org/b")!, title: "B"), observed: session.observedRevision)
        #expect(await session.syncNow())
        _ = recovered

        // The owner's device sees the new member through the home, and the member's own key now reads the history.
        let memberID = try #require(session.memberID)
        var seen = false
        for _ in 0..<40 where !seen {
            await owner.session.syncNow(); await owner.session.refresh()
            seen = owner.session.members.contains { $0.id == memberID }
            if !seen { try await Task.sleep(for: .milliseconds(150)) }
        }
        #expect(seen, "the owner sees the recovered member")
        if case .admitted = try await recovery.fetchHistory() {} else { Issue.record("the recovered member is admitted") }
    }

    @Test(.timeLimit(.minutes(10))) func approveOwnJoinWithAPasskey() async throws {
        let relay = RelayHome(base: base, port: RelayHome.freePort())
        defer { relay.stop() }
        let passkey = TestPasskey()
        let owner = owner(relay, passkey: passkey, roles: [.approve, .control])
        await owner.session.create()
        owner.session.stopSync()
        try await settle(owner)
        let account = try #require(owner.session.libraryID)
        let entries = owner.medium.snapshot().filter { $0.key.hasPrefix("authority/") }.sorted { $0.key < $1.key }.map { ByteString(bytes: $0.value) }
        let report = try accountVerifyHistory(objects: AuthorityObjects(entries: entries, pending: [], heads: [], predecessor: []), nowMs: RelayHome.nowMs())
        let passkeyID = try await KeyCustody.keyID(of: passkey)

        // A short invite's join: the joiner waits, then approves itself with the owner's passkey (named by key ID).
        let memberKeys = CountingKeys()
        let joiner = Device(homes: [HomeConfiguration(endpoint: home, transport: relay.transport())], createWithoutHome: false,
                            keys: memberKeys, ownerKey: passkey)
        let join = ColophonJoin(configuration: joiner.configuration, account: account, home: home, seq: UInt64(report.branch.count), head: report.branch.last!)
        let auth = TestPasskeyAuthenticator(passkey: passkey)
        let unlocks = passkey.prfRequests
        let signatures = passkey.ownerSignatures
        let failures: [(any Error)?] = [nil, ReviewFailure(), CancellationError()]
        for failure in failures {
            await expectRefusal(failure) {
                try await ColophonJoin.recoverWithPasskey(configuration: joiner.configuration, account: account, home: home,
                                                         passkey: auth, accept: { history in
                    #expect(history.accountID == account)
                    #expect(joiner.medium.snapshot().isEmpty && memberKeys.signs == 0)
                    if let failure { throw failure }
                    return false
                }) { _ in Issue.record("opened after refusal"); return joiner.session }
            }
            #expect(joiner.medium.snapshot().isEmpty && memberKeys.signs == 0)
            #expect(passkey.prfRequests == unlocks && passkey.ownerSignatures == signatures)
        }
        let request = try await join.request()
        let memberID = try await join.memberID()
        #expect(try await join.fetchHistory() == .notAdmitted)
        let otherAccount = Data(String(repeating: "f", count: 64).utf8)
        let discoverable = DiscoverablePasskeys(rp: auth.rp, ceremonies: PresenceCeremonies(key: passkey, userHandle: otherAccount))
        let beforePresence = passkey.assertCount
        let selected = await discoverable.checkPresence()
        guard case .credential(let id) = selected else {
            Issue.record("expected the discoverable passkey"); return
        }
        #expect(passkey.assertCount == beforePresence + 1)
        #expect(id.credentialID == passkey.credential && id.userHandle == otherAccount)
        let before = passkey.assertCount
        await #expect(throws: JoinError.identificationNotCompleted(.noResponse)) {
            try await join.readHistoryWithPasskey(auth, identification: .notCompleted(.noResponse))
        }
        let read = try await join.readHistoryWithPasskey(auth, ownerKeyID: passkeyID, identification: selected)
        #expect(passkey.assertCount == before + 1)
        #expect(read.accountID == account && read.signerController.id == passkeyID)
        #expect(read.policy.memberRule == "single" && read.policy.threshold == 1)
        #expect(read.homes.map(\.id) == [relay.id])
        #expect(read.namespaces == owner.configuration.libraryNamespaces)
        let other = TestPasskey(credential: Data([9]))
        let wrongPoint = PasskeyIdentification(credentialID: passkey.credential, signingKey: other.key.publicKey.x963Representation)
        await rejected("badSignature") {
            _ = try await join.readHistoryWithPasskey(auth, identification: .credential(wrongPoint))
        }
        let wrongID = PasskeyIdentification(credentialID: other.credential, signingKey: passkey.key.publicKey.x963Representation)
        let relabeled = TestPasskeyAuthenticator(passkey: passkey, reportedCredential: other.credential)
        await rejected("badSignature") {
            _ = try await join.readHistoryWithPasskey(relabeled, identification: .credential(wrongID))
        }
        let (body, challenge) = try PasskeyIdentification.localChallenge()
        let encoded = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let assertion = try await auth.get(challenge: encoded, credential: nil)
        let forged = PasskeyGet(credential: assertion.credential, signature: Data([0]), authenticatorData: assertion.authenticatorData,
                                clientData: assertion.clientData)
        for evidence in [PasskeyIdentification(body: body, assertion: forged),
                         PasskeyIdentification(body: body + Data([0]), assertion: assertion)] {
            await rejected("badSignature") {
                _ = try await join.readHistoryWithPasskey(auth, identification: .credential(evidence))
            }
        }
        let misleadingHandle = Data((try await KeyCustody.keyID(of: other)).utf8)
        let hinted = PasskeyIdentification(body: body, assertion: assertion, userHandle: misleadingHandle)
        let verifiedWithoutOwnerID = try await join.readHistoryWithPasskey(auth, identification: .credential(hinted))
        #expect(verifiedWithoutOwnerID.accountID == account && verifiedWithoutOwnerID.signerController.id == passkeyID)
        let memberSigns = memberKeys.signs
        for failure in failures {
            let before = passkey.assertCount
            var reviewed = false
            await expectRefusal(failure) {
                try await join.approveOwnJoinWithPasskey(auth, ownerKeyID: passkeyID, identification: selected, accept: { verified in
                    reviewed = true
                    #expect(verified.policy == read.policy && verified.homes == read.homes)
                    #expect(verified.namespaces == read.namespaces && verified.accountID == account)
                    #expect(verified.signerController == read.signerController)
                    if let failure { throw failure }
                    return false
                }) { _ in Issue.record("opened after refusal"); return joiner.session }
            }
            #expect(reviewed && passkey.assertCount == before + 1)
            #expect(passkey.prfRequests == unlocks && passkey.ownerSignatures == signatures)
            #expect(memberKeys.signs == memberSigns)
            #expect(try await join.existingRequest(memberID: memberID) == request)
            #expect(joiner.medium.snapshot().keys.allSatisfy { !$0.hasPrefix("authority/") })
        }
        // A session whose owner is not the passkey that read the history.
        await rejected("refused:conflict") {
            _ = try await join.approveOwnJoinWithPasskey(TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: passkeyID, accept: { $0.accountID == account }) { _ in
                Device(medium: joiner.medium, member: joiner.member, homes: [HomeConfiguration(endpoint: home, transport: relay.transport())],
                       createWithoutHome: false, keys: memberKeys).session
            }
        }
        // Deliver another device's signed entry during restore, after the opened store passed its file check.
        let writer = Device(medium: owner.medium.copy(), member: owner.member, owner: owner.owner)
        let recovering = fresh(relay)
        let receiving = Device(medium: recovering.medium, member: recovering.member, ownerKey: passkey)
        let recovery = ColophonJoin.recovery(configuration: recovering.configuration, account: account, home: home)
        let requestPath = OwnRequest.path(try await recovery.memberID())
        await #expect(throws: JoinError.historyChanged) {
            try await ColophonJoin.recoverWithPasskey(configuration: recovering.configuration, account: account, home: home,
                passkey: auth, ownerKeyID: passkeyID, accept: { $0.accountID == account }) { _ in
                try await writer.session.addController(SoftwareKeys(), label: "Another controller")
                let added = writer.medium.snapshot().filter { $0.key.hasPrefix("authority/") && read.files[$0.key] == nil }
                try #require(added.count == 1)
                let (path, bytes) = try #require(added.first)
                let medium = receiving.medium
                medium.setReadHook { reading in
                    if reading == requestPath {
                        medium.setReadHook(nil)
                        medium.put(path, bytes)
                    }
                }
                return receiving.session
            }
        }
        #expect(passkey.prfRequests == unlocks && passkey.ownerSignatures == signatures)
        #expect(receiving.medium.snapshot().filter { $0.key.hasPrefix("authority/") }
                == writer.medium.snapshot().filter { $0.key.hasPrefix("authority/") })
        #expect(try await recovery.fetchHistory() == .notAdmitted)

        var kept: Device?
        let known = PasskeyIdentification(credentialID: passkey.credential, signingKey: passkey.key.publicKey.x963Representation)
        let session = try await join.approveOwnJoinWithPasskey(auth, ownerKeyID: passkeyID, identification: .credential(known), accept: { $0.accountID == account }) { _ in
            let d = Device(medium: joiner.medium, member: joiner.member, homes: [HomeConfiguration(endpoint: home, transport: relay.transport())],
                           createWithoutHome: false, keys: memberKeys, ownerKey: passkey)
            kept = d
            return d.session
        }
        session.stopSync()
        try await ready(session)
        #expect(passkey.prfRequests > unlocks && passkey.ownerSignatures > signatures)
        _ = kept
        if case .admitted = try await join.fetchHistory() {} else { Issue.record("the home holds the grant") }
    }

    @Test(.timeLimit(.minutes(10))) func aRecoverOnlyPasskeyReadsButDoesNotApprove() async throws {
        let relay = RelayHome(base: base, port: RelayHome.freePort())
        defer { relay.stop() }
        let passkey = TestPasskey()
        let owner = owner(relay, passkey: passkey, roles: [.recover])
        await owner.session.create()
        owner.session.stopSync()
        try await settle(owner)
        let account = try #require(owner.session.libraryID)
        let passkeyID = try await KeyCustody.keyID(of: passkey)
        let device = fresh(relay)
        let recovery = ColophonJoin.recovery(configuration: device.configuration, account: account, home: home)
        // §13.4: a recover controller reads the history.
        let read = try await recovery.readHistoryWithPasskey(TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: passkeyID)
        #expect(read.signerController.roles == [.recover])
        _ = try await recovery.request()
        // It cannot grant at once: refused before anything is stored or signed.
        let gets = passkey.assertCount
        await rejected("refused:outOfScope") {
            _ = try await recovery.approveOwnJoinWithPasskey(TestPasskeyAuthenticator(passkey: passkey), ownerKeyID: passkeyID, accept: { _ in Issue.record("reviewed an ineligible signer"); return false }) { _ in
                Issue.record("no session is opened"); return device.session
            }
        }
        #expect(passkey.assertCount - gets == 2, "only the read's gets")
        #expect(device.medium.snapshot().keys.allSatisfy { !$0.hasPrefix("authority/") }, "nothing stored")
    }
}

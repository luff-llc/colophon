import ColophonKit
import ColophonKeys
import CryptoKit
import Dispatch
import Foundation
import os

enum CombineFailure: Error, Equatable {
    case homeRequired, pendingAccess, itemsUnavailable, importAccessRequired

    var message: String {
        switch self {
        case .homeRequired: "The kept library needs an available home."
        case .pendingAccess: "The kept library is waiting for access to take effect. Try again later."
        case .importAccessRequired: "This key needs access to bring items into the kept library."
        case .itemsUnavailable: "Some items could not be carried into the kept library."
        }
    }

    static func message(for error: any Error) -> String {
        if let failure = error as? LibraryExpiryFailure { return failure.message }
        if let failure = error as? CombineFailure { return failure.message }
        if let error = error as? AccountError, case .Host(let code, _) = error, code == "combineAccessPending" {
            return Self.pendingAccess.message
        }
        if let error = error as? SessionError, error == .ownerRequired {
            return "Combining needs a key for each library."
        }
        return "The libraries could not be combined. Try again."
    }
}

/// What the source library's current rule needs before this device can close it.
public enum CloseAsideFailure: String, Error, Decodable, Sendable {
    case needsPasskey, needsOtherDevice, notAllowed
}

struct CombineSigningSession: Sendable {
    let engine: ColophonEngine
    let custody: KeyCustody
    let keyID: String
}

@MainActor enum LibraryCombine {
    private static func withReaders<T: Sendable>(
        source: ColophonSession, kept: SessionWorker,
        _ body: @escaping @Sendable (AccountEngine, AccountEngine) async throws -> T
    ) async throws -> T {
        try await source.worker.withCombineReader { sourceReader in
            let from = try await sourceReader.engine.run { $0 }
            return try await kept.withCombineReader { keptReader in
                let into = try await keptReader.engine.run { $0 }
                return try await body(from, into)
            }
        }
    }

    static func bringInPlan(from source: ColophonSession, into kept: ColophonSession, spaces: [String],
                            importer: SessionWorker? = nil) async throws -> CombinePlan {
        // A preview only reads. The earlier library's reader session already opens every collection, exactly what a
        // second engine loaded from disk would see, so the preview looks through it. The kept side keeps its own reader:
        // the open session there sees only this app's collections, and the plan must be the one the copy checks.
        guard source.worker.configuration.openedNamespaces.isEmpty else {
            return try await bringInPlanWithReaders(from: source, into: kept, spaces: spaces, importer: importer)
        }
        return try await source.worker.withPlanReader { from in
            try await (importer ?? kept.worker).withCombineReader { keptReader in
                let into = try await keptReader.engine.run { $0 }
                let json = try from.bringInPlanJson(into: into, spaces: spaces)
                return try CombinePlan.read(json)
            }
        }
    }

    static func bringInPlanWithReaders(from source: ColophonSession, into kept: ColophonSession, spaces: [String],
                                       importer: SessionWorker? = nil) async throws -> CombinePlan {
        try await withReaders(source: source, kept: importer ?? kept.worker) { from, into in
            let json = try from.bringInPlanJson(into: into, spaces: spaces)
            return try CombinePlan.read(json)
        }
    }

    static func bringIn(from source: ColophonSession, into kept: ColophonSession, spaces: [String],
                        reviewed: CombinePlan, importer: SessionWorker? = nil) async throws {
        let json = try await withReaders(source: source, kept: importer ?? kept.worker) { from, into in
            let current = try from.bringInPlanJson(into: into, spaces: spaces)
            let plan = try JSONDecoder().decode(CombinePlan.self, from: Data(current.utf8))
            guard reviewed.review != nil, plan.review == reviewed.review || plan.showsTheSame(as: reviewed)
            else { throw SessionError.destinationChanged }
            guard plan.canBringIn else {
                throw plan.blockers.isEmpty ? CombineFailure.itemsUnavailable : CombineFailure.importAccessRequired
            }
            do { return try from.bringInBatchesJson(into: into, spaces: spaces) }
            catch AccountError.Refused(_, "notGranted", _) { throw CombineFailure.importAccessRequired }
        }
        try await (importer ?? kept.worker).bringInBatches(json, from: source)
        try await settle(from: source, into: kept, importer: importer)
        await kept.refresh()
    }

    /// Where both libraries say something about one thing, the newest change stands (`toSettleJson`). It is worked out
    /// from the kept library alone, so a copy that was stopped finishes it.
    static func settle(from source: ColophonSession, into kept: ColophonSession, importer: SessionWorker? = nil) async throws {
        guard let from = source.libraryID else { throw SessionError.notReady }
        let worker = importer ?? kept.worker
        for _ in 0..<8 {
            let json = try await worker.withCombineReader { reader in
                try await reader.engine.run { try $0.toSettleJson(source: from) }
            }
            guard json != "[]" else { return }
            try await worker.bringInBatches(json, from: source)
        }
    }

    private struct CloseKeys: Decodable {
        let reason: CloseAsideFailure?
        let alreadyClosed: Bool
    }

    static func frozen(_ source: ColophonSession, at head: String) async throws -> Bool {
        let engine = try await source.worker.requireOpenEngine()
        return try await engine.run {
            guard try $0.headDigest() == head else { throw SessionError.destinationChanged }
            return try closeKeys($0, held: []).alreadyClosed
        }
    }

    nonisolated private static func closeKeys(_ engine: AccountEngine, held: [String]) throws -> CloseKeys {
        let checked = try engine.closeAsideKeysJson(held: held)
        return try JSONDecoder().decode(CloseKeys.self, from: Data(checked.utf8))
    }

    static func closeAside(_ source: ColophonSession, into kept: ColophonSession,
                           keys: [any AsyncKeyProvider]) async throws -> String {
        let custody = try await KeyCustody(keys)
        let held = custody.providers.keys.sorted()
        let worker = source.worker
        let head = try await worker.withClosingLibrary {
            try await worker.withCombineReader { reader in
                let from = try await reader.engine.run { $0 }
                if let reason = try closeKeys(from, held: held).reason { throw reason }
                let listing = try await worker.combineRecordListing()
                let host = CloseAsideHost(worker: worker, reader: reader, custody: custody, closingRecords: listing)
                try await kept.worker.withCombineReader { destination in
                    let into = try await destination.engine.run { $0 }
                    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                        DispatchQueue.global(qos: .userInitiated).async {
                            continuation.resume(with: Result {
                                do { try from.closeAsideRun(into: into, held: held, host: host) }
                                catch AccountError.Host(let code, _) {
                                    DeviceLibraryFlow.trace("close: the host refused: \(code)")
                                    if let refusal = CloseAsideFailure(rawValue: code) { throw refusal }
                                    if code == "closeCancelled" { throw CancellationError() }
                                    throw CombineFailure.itemsUnavailable
                                }
                            })
                        }
                    }
                }
                guard try closeKeys(from, held: held).alreadyClosed else { throw SessionError.notReady }
                return try from.headDigest()
            }
        }
        await source.refresh()
        return head
    }
}

private func perform<T: Sendable>(_ operation: @escaping @Sendable () async throws -> T) throws -> T {
    let completed = DispatchSemaphore(value: 0)
    let result = OSAllocatedUnfairLock<Result<T, any Error>?>(initialState: nil)
    Task {
        let outcome: Result<T, any Error>
        do { outcome = .success(try await operation()) }
        catch { outcome = .failure(error) }
        result.withLock { $0 = outcome }
        completed.signal()
    }
    completed.wait()
    do {
        guard let outcome = result.withLock({ $0 }) else { throw CombineFailure.itemsUnavailable }
        return try outcome.get()
    } catch is CancellationError {
        throw AccountError.Host(code: "closeCancelled", detail: "The change was cancelled.")
    } catch let refusal as CloseAsideFailure {
        throw AccountError.Host(code: refusal.rawValue, detail: "The library needs another key.")
    } catch let failure as CombineFailure {
        let code = failure == .pendingAccess ? "combineAccessPending" : "combineHost"
        throw AccountError.Host(code: code, detail: failure.message)
    } catch {
        DeviceLibraryFlow.trace("close: a step failed: \(DeviceLibraryFlow.kind(of: error))")
        throw AccountError.Host(code: "combineHost", detail: "The combine could not finish.")
    }
}

private final class CloseAsideHost: CloseAsideSessionHost {
    let worker: SessionWorker
    let reader: CombineSigningSession
    let custody: KeyCustody
    /// The records the core has checked: nothing is signed or sent over others.
    private let closingRecords: OSAllocatedUnfairLock<Set<MediumEntry>>
    /// A home has the freeze: it is stored whatever else changed here.
    private let accepted = OSAllocatedUnfairLock(initialState: false)

    init(worker: SessionWorker, reader: CombineSigningSession, custody: KeyCustody, closingRecords: Set<MediumEntry>) {
        self.worker = worker
        self.reader = reader
        self.custody = custody
        self.closingRecords = OSAllocatedUnfairLock(initialState: closingRecords)
    }

    func sign(steps: [AccountSigningStep]) throws -> [Signature] {
        try perform { [custody] in
            var proofs: [Signature] = []
            for step in steps {
                do { proofs += try await custody.sign([step]) }
                catch { throw Self.signingFailure(error, form: step.form) }
            }
            return proofs
        }
    }

    func signLaw(signers: [String], body: Data) throws -> [Signature] {
        try perform { [custody] in
            let challenge = SessionWorker.base64url(Data(SHA256.hash(data: body)))
            var proofs: [Signature] = []
            for signer in signers {
                let provider = try custody.provider(for: signer)
                do { proofs.append(try await custody.sign(body, by: signer, form: provider.form, challenge: challenge)) }
                catch { throw Self.signingFailure(error, form: provider.form) }
            }
            return proofs
        }
    }

    private static func signingFailure(_ error: any Error, form: SignForm) -> any Error {
        if error is CancellationError || (error as? KeyProviderError) == .cancelled { return CancellationError() }
        if form == .webauthn { return CloseAsideFailure.needsPasskey }
        if error is KeyProviderError || error is KeyCustodyError { return CloseAsideFailure.needsOtherDevice }
        return error
    }

    func store(stores: [Store]) throws {
        let expected: Set<MediumEntry>? = accepted.withLock { $0 } ? nil : closingRecords.withLock { $0 }
        try perform { [self] in try await worker.storeCombine(stores, on: reader.engine, closingRecords: expected) }
    }

    func publish() throws {
        let settled = try perform { [self] in try await worker.settleClose(as: reader) }
        closingRecords.withLock { $0 = settled }
    }

    func sendClose(request: HttpRequest) throws -> HttpAnswer {
        let expected = closingRecords.withLock { $0 }
        let answer = try perform { [self] in
            try await worker.sendClose(request, as: reader, closingRecords: expected)
        }
        if answer.status == 200 { accepted.withLock { $0 = true } }
        return answer
    }
}

import ColophonKit
import Dispatch
import Foundation
import os

enum CombineFailure: Error, Equatable {
    case libraryRequired, homeRequired, differentLibraries, invalidLabel, pendingAccess, itemsUnavailable

    var message: String {
        switch self {
        case .libraryRequired: "Open the library before combining."
        case .homeRequired: "The kept library needs an available home."
        case .differentLibraries: "Choose two different libraries."
        case .invalidLabel: "Enter a name for the new library."
        case .pendingAccess: "The kept library is waiting for access to take effect. Try again later."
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

struct CombineSigningSession: Sendable {
    let engine: ColophonEngine
    let custody: KeyCustody
    let keyID: String
}

struct CombineCreation: Sendable {
    let label: String
    let declarations: [CatalogNamespace]
    let importerKey: any AsyncKeyProvider
}

@MainActor enum LibraryCombine {
    static func run(from source: ColophonSession, into kept: ColophonSession, keepKeys: [String],
                    importerKey: any AsyncKeyProvider, expires: LibraryExpirySpec? = nil) async throws -> LibrarySuccessor {
        guard let sourceID = source.libraryID, let keptID = kept.libraryID else { throw CombineFailure.libraryRequired }
        guard sourceID != keptID else { throw CombineFailure.differentLibraries }
        let sourceWorker = source.worker
        let keptWorker = kept.worker
        let syncSource = source.hasUsableContent
        let successor = try await sourceWorker.withClosingLibrary {
            try await sourceWorker.withCombineReader { sourceReader in
                if syncSource { try await sourceWorker.publishCombine(as: sourceReader) }
                return try await keptWorker.withCombineReader { keptReader in
                    try await keptWorker.publishCombine(as: keptReader)
                    return try await execute(source: source, kept: kept, sourceReader: sourceReader, keptReader: keptReader,
                                             keepKeys: keepKeys, importerKey: importerKey, expires: expires)
                }
            }
        }
        await kept.refresh()
        return successor
    }

    private nonisolated static func execute(source: ColophonSession, kept: ColophonSession,
                                            sourceReader: CombineSigningSession, keptReader: CombineSigningSession,
                                            keepKeys: [String], importerKey: any AsyncKeyProvider,
                                            expires: LibraryExpirySpec?) async throws -> LibrarySuccessor {
        let sourceWorker = source.worker
        let keptWorker = kept.worker
        let from = try await sourceReader.engine.run { $0 }
        let into = try await keptReader.engine.run { $0 }
        let closingRecords = try await sourceWorker.combineRecordListing()
        return try await sourceWorker.withOwnerForMove { engine, custody, id in
            let sourceSigner = CombineSigningSession(engine: engine, custody: custody, keyID: id)
            return try await keptWorker.withOwnerForMove { engine, custody, id in
                let keptSigner = CombineSigningSession(engine: engine, custody: custody, keyID: id)
                let close = try await sourceSigner.engine.run { $0 }
                let keep = try await keptSigner.engine.run { $0 }
                let host = CombineHostBridge(source: source, kept: kept, sourceSigner: sourceSigner, keptSigner: keptSigner,
                                             keptReader: keptReader, importerKey: importerKey, closingRecords: closingRecords)
                return try await withCheckedThrowingContinuation { continuation in
                    // The core calls back between phases. Give it a separate queue so callbacks
                    // may use either engine or await the home without blocking their executors.
                    DispatchQueue.global(qos: .userInitiated).async {
                        continuation.resume(with: Result {
                            let json = try close.combineRun(readers: [from], into: into, intoOwner: keep,
                                                            keepKeys: keepKeys, host: host, expires: expires)
                            return try JSONDecoder().decode(LibrarySuccessor.self, from: Data(json.utf8))
                        })
                    }
                }
            }
        }
    }

    static func newLibrary(label: String, from source: ColophonSession, app: DeviceApp, home: HomeConfiguration,
                           importerKey: any AsyncKeyProvider, expires: LibraryExpirySpec?) async throws -> (ColophonSession, LibraryExpirySpec?) {
        let label = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...200).contains(label.utf8.count), !label.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw CombineFailure.invalidLabel }
        guard let sourceID = source.libraryID else { throw CombineFailure.libraryRequired }
        let folder = app.privateContainer.appendingPathComponent("Combine", isDirectory: true)
            .appendingPathComponent(sourceID, isDirectory: true)
        let declarations = try await source.worker.combineDeclarations()
        let spaces = declarations.map(\.namespace)
        let config = SessionConfiguration(memberLabel: app.deviceLabel, namespaces: spaces,
            location: .privateContainer(folder), privateContainer: folder,
            keys: app.keychain.keys, ownerController: app.keychain.ownerKeys,
            homes: [home], deviceSecrets: app.keychain.secrets, now: app.now)
        let kept = ColophonSession(configuration: config)
        var ready = false
        defer { if !ready { kept.stopSync() } }
        await kept.restore()
        if kept.phase == .noLibrary {
            let plan = try await source.worker.previewCombine(into: nil, keepKeys: [], expires: expires)
            guard plan.conflictsExpected != nil else { throw CombineFailure.itemsUnavailable }
            _ = try await kept.worker.create(combine: CombineCreation(label: label, declarations: declarations, importerKey: importerKey), expires: expires)
            await kept.refresh()
        }
        guard kept.hasUsableContent else { throw CombineFailure.libraryRequired }
        let worker = kept.worker
        let deadline = try await worker.withOwnerForMove { engine, custody, id in
            let deadline = try await engine.run { try $0.testCopyExpiryMs() }
            guard (deadline == nil) == (expires == nil) else { throw CombineFailure.homeRequired }
            try await worker.publishCombine(as: CombineSigningSession(engine: engine, custody: custody, keyID: id))
            return deadline
        }
        let effectiveExpiry = expires.flatMap { spec in
            deadline.map { LibraryExpirySpec(home: spec.home, stagingPrefix: spec.stagingPrefix, expiresMs: $0) }
        }
        ready = true
        return (kept, effectiveExpiry)
    }
}

private final class CombineHostBridge: CombineSessionHost {
    let source: ColophonSession
    let kept: ColophonSession
    let sourceSigner: CombineSigningSession
    let keptSigner: CombineSigningSession
    let keptReader: CombineSigningSession
    let importerKey: any AsyncKeyProvider
    let closingRecords: Set<MediumEntry>

    init(source: ColophonSession, kept: ColophonSession, sourceSigner: CombineSigningSession,
         keptSigner: CombineSigningSession, keptReader: CombineSigningSession, importerKey: any AsyncKeyProvider,
         closingRecords: Set<MediumEntry>) {
        self.source = source
        self.kept = kept
        self.sourceSigner = sourceSigner
        self.keptSigner = keptSigner
        self.keptReader = keptReader
        self.importerKey = importerKey
        self.closingRecords = closingRecords
    }

    func sign(kept: Bool, steps: [AccountSigningStep]) throws -> [Signature] {
        let signer = kept ? keptSigner : sourceSigner
        return try perform { try await signer.custody.sign(steps) }
    }

    func signLaw(kept: Bool, body: Data) throws -> Data {
        let signer = kept ? keptSigner : sourceSigner
        return try perform { try await signer.custody.provider(for: signer.keyID).sign(body: body) }
    }

    func importBatches(batchesJson: String) throws {
        try perform { [self] in
            let reader = try await keptReader.engine.run { $0 }
            try await kept.worker.importCombineBatches(batchesJson, from: source, owner: keptSigner, reader: reader, key: importerKey)
        }
    }

    func store(kept: Bool, stores: [Store]) throws {
        let session = kept ? self.kept : source
        let signer = kept ? keptSigner : sourceSigner
        try perform { try await session.worker.storeCombine(stores, on: signer.engine, closingRecords: kept ? nil : self.closingRecords) }
    }

    func publish(kept: Bool) throws {
        let session = kept ? self.kept : source
        let signer = kept ? keptSigner : sourceSigner
        try perform {
            try await session.worker.publishCombine(as: signer)
            if kept { try await session.worker.refreshCombineReader(self.keptReader) }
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
        } catch let failure as CombineFailure {
            let code = failure == .pendingAccess ? "combineAccessPending" : "combineHost"
            throw AccountError.Host(code: code, detail: failure.message)
        } catch {
            throw AccountError.Host(code: "combineHost", detail: "The combine could not finish.")
        }
    }
}

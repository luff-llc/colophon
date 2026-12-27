import CryptoKit
import Foundation

enum BlobStagePlan: Sendable {
    case published(BlobManifestInfo)
    case write(AccountBlobWriter)
}

struct StagedBlob: Sendable {
    let digest: String
    let size: Int
    let mediaType: String
    /// The signed manifest to publish; nil when identical content is already published (a reference suffices).
    let manifest: Data?
}

extension SessionWorker {
    func sealCombineBlobs(in json: String, space: String, from source: ColophonSession) async throws -> String {
        guard var batch = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              var children = batch["children"] as? [[String: Any]] else { throw CombineFailure.itemsUnavailable }
        let engine = try await requireOpenEngine()
        for index in children.indices where children[index]["kind"] as? String == "colophon.blobPublish" {
            guard var payload = children[index]["payload"] as? [String: Any],
                  let manifest = payload["manifest"] as? [String: Any],
                  let descriptor = manifest["descriptor"] as? [String: Any],
                  let digest = descriptor["digest"] as? String, let size = descriptor["size"] as? Int,
                  let mediaType = descriptor["mediaType"] as? String else { throw CombineFailure.itemsUnavailable }
            let availability = try await engine.run { try $0.blobAvailability(namespace: space, digest: digest) }
            if availability.state == .complete {
                let held = try await engine.run { try $0.blobManifestJson(namespace: space, digest: digest) }
                if let envelope = try JSONSerialization.jsonObject(with: Data(held.utf8)) as? [String: Any],
                   let value = envelope["value"] as? [String: Any],
                   let current = (value["manifest"] as? [String: Any]) ?? (value["descriptor"] == nil ? nil : value),
                   Self.canonicalJSON(current["descriptor"] ?? [:]) == Self.canonicalJSON(descriptor) {
                    payload["manifest"] = current
                    children[index]["payload"] = payload
                    continue
                }
            }
            let file = try await source.blobFile(namespace: space, digest: digest)
            defer { try? FileManager.default.removeItem(at: file) }
            let writer = try await engine.run { engine in
                try withEntropy(32) { try engine.beginBlob(namespace: space, mediaType: mediaType, entropy: $0) }
            }
            let sealed = try await BlobIO.store(.file(file), writer: writer, worker: self,
                                                expected: .init(digest: digest, size: size), progress: nil)
            payload["manifest"] = try JSONSerialization.jsonObject(with: sealed)
            children[index]["payload"] = payload
        }
        batch["children"] = children
        guard let sealed = Self.canonicalJSON(batch) else { throw CombineFailure.itemsUnavailable }
        return sealed
    }

    /// The engine half of an upload, inside the gate and quick: the published manifest when identical content is
    /// already published, else a blob writer. Streaming runs outside the gate (`BlobIO.store`).
    func beginBlobStage(namespace: String, mediaType: String, digest: String) async throws -> BlobStagePlan {
        try await inGate {
            let engine = try requireEngine()
            if let existing = try? await blobManifestLocked(engine, namespace: namespace, digest: digest) { return .published(existing) }
            let writer = try await engine.run { engine in try withEntropy(32) { try engine.beginBlob(namespace: namespace, mediaType: mediaType, entropy: $0) } }
            return .write(writer)
        }
    }

    /// Each write runs on the same serial executor as folder listings. A refresh triggered by one
    /// chunk cannot hold the shared folder lock against the next. Never hold the gate across a stream.
    func storeBlobChunk(_ chunk: BlobChunk) throws {
        try Task.checkCancellation()
        try storage().write([MediumWrite(path: chunk.path, bytes: chunk.bytes)])
    }

    /// Seals one chunk of a published file again, byte for byte as its manifest names it, and stores it if it isn't here.
    func restoreBlobChunk(namespace: String, digest: String, index: Int, plaintext: Data) async throws {
        let chunk = try await requireEngine().run {
            try $0.resealBlobChunk(namespace: namespace, digest: digest, index: UInt64(index), plaintext: plaintext)
        }
        try storeBlobChunk(chunk)
    }

    private func blobManifestLocked(_ engine: ColophonEngine, namespace: String, digest: String) async throws -> BlobManifestInfo {
        let text = try await engine.run { try $0.blobManifestJson(namespace: namespace, digest: digest) }
        guard let info = Self.parseManifest(text) else { throw BlobError.unpublished }
        return info
    }
    func blobManifest(namespace: String, digest: String) async throws -> BlobManifestInfo {
        try await blobManifestLocked(try requireEngine(), namespace: namespace, digest: digest)
    }
    static func parseManifest(_ text: String) -> BlobManifestInfo? {
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any], object["ok"] as? Bool == true,
              var value = object["value"] as? [String: Any] else { return nil }
        if let inner = value["manifest"] as? [String: Any] { value = inner }
        let descriptor = (value["descriptor"] as? [String: Any]) ?? value
        guard let digest = descriptor["digest"] as? String, let size = (descriptor["size"] as? NSNumber)?.uint64Value,
              let chunks = value["chunks"] as? [Any] else { return nil }
        return BlobManifestInfo(digest: digest, size: size, mediaType: (descriptor["mediaType"] as? String) ?? "application/octet-stream", chunks: chunks.count)
    }
    func blobAvailability(namespace: String, digest: String) async throws -> BlobAvailability {
        let engine = try requireEngine()
        let manifest: BlobManifestInfo
        do { manifest = try await blobManifestLocked(engine, namespace: namespace, digest: digest) }
        catch let error as ColophonError where error.isStorageSuspended { throw error }
        catch { return .unpublished }
        let availability = try await engine.run { try $0.blobAvailability(namespace: namespace, digest: digest) }
        switch availability.state {
        case .complete: return .available
        case .partial: return .missing(presentChunks: Int(availability.present), totalChunks: Int(availability.total))
        case .missing: return .missing(presentChunks: 0, totalChunks: manifest.chunks)
        case .inaccessible: return .inaccessible(reason: availability.detail ?? "not readable")
        }
    }
    func blobChunk(namespace: String, digest: String, index: Int) async throws -> Data {
        let engine = try requireEngine()
        do { return try await engine.run { try $0.blobChunk(namespace: namespace, digest: digest, index: UInt64(index)) } }
        catch let error as ColophonError where !error.isStorageSuspended {
            switch error {
            case .unavailable(_, let detail): throw BlobError.missing(detail)
            case .denied(_, _, _, let detail): throw BlobError.inaccessible(detail)
            case .malformed(_, let detail), .badSignature(_, _, let detail): throw BlobError.invalid(detail)
            default: throw error
            }
        }
    }
    func requiredBlobFetches(namespace: String) async throws -> [String] {
        try await requireEngine().run { try $0.requiredBlobFetches(namespace: namespace) }
    }
    func homeIDs() async throws -> [String] { try await requireEngine().run { try $0.exchangeHomes() }.map(\.id) }
    func wantBlob(home: String, namespace: String, digest: String) async throws {
        _ = try await requireEngine().run { try $0.exchangeWantBlob(home: home, namespace: namespace, digest: digest) }
    }
}

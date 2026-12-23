import ColophonKitStorage
import Foundation

/// Waits for the files of a library folder that iCloud offloaded from this device.
enum RecordsDownload {
    /// Lists the records until nothing is missing. Each listing asks iCloud for what it misses; the next comes
    /// after `recheck`. A changed count is progress (a folder that arrives shows what is in it, so the
    /// count can grow); `patience` without any throws the last `StorageError.downloading`.
    static func wait(for location: StorageLocation, patience: Duration, recheck: Duration = .seconds(1),
                     left: @MainActor (Int) -> Void) async throws {
        let medium = try location.resolve()
        guard var missing = try await missing(in: medium) else { return }
        var progressed = ContinuousClock.now
        while true {
            await left(missing)
            try await Task.sleep(for: recheck)
            guard let now = try await self.missing(in: medium) else { return }
            if now != missing { progressed = .now }
            missing = now
            if ContinuousClock.now - progressed > patience { throw StorageError.downloading(missing) }
        }
    }

    @concurrent private static func missing(in medium: any RecordMedium) async throws -> Int? {
        do { _ = try medium.listing(); return nil }
        catch StorageError.downloading(let files) { return files }
    }
}

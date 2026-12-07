#if DEBUG
import Foundation
internal import ColophonRehearsalFFI

/// Launch arguments supplied to an app by a release rehearsal.
public struct LibraryRehearsalArguments: Sendable {
    public let address: String
    public let keyFile: URL

    /// Pass `ProcessInfo.processInfo.arguments`. Nil means neither rehearsal flag was supplied.
    /// An incomplete or duplicate pair throws so the caller can fail the rehearsal.
    public init?(arguments: [String]) throws {
        let libraryFlags = arguments.indices.filter { arguments[$0] == "--rehearse-library" }
        let keyFlags = arguments.indices.filter { arguments[$0] == "--rehearse-key" }
        if libraryFlags.isEmpty, keyFlags.isEmpty { return nil }
        guard libraryFlags.count == 1, keyFlags.count == 1,
              let address = Self.value(after: libraryFlags[0], in: arguments),
              let path = Self.value(after: keyFlags[0], in: arguments) else {
            throw SessionError.invalidCommand
        }
        self.address = address
        keyFile = URL(fileURLWithPath: path)
    }

    private static func value(after index: Int, in arguments: [String]) -> String? {
        guard arguments.indices.contains(index + 1) else { return nil }
        let value = arguments[index + 1]
        guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !value.hasPrefix("--") else { return nil }
        return value
    }
}

struct RehearsalMember: Decodable {
    let format: String
    let account: String
    let member: String
    let namespaces: [String]
    let seq: UInt64
    let head: String
    let request: Data
    let joined: Bool
    let controller: Bool?

    init(file: URL) throws {
        self = try JSONDecoder().decode(Self.self, from: AtomicFile.read(file, maximumBytes: 1 << 20))
        guard format == "colophon-cli/member/1", joined, controller != true else {
            throw SessionError.invalidCommand
        }
    }

    /// A place URL alone carries no account ID. The signed history must verify for the file's account.
    func namedPlace(_ address: String) -> (account: String, home: URL)? {
        let parts = address.split(whereSeparator: \.isWhitespace)
        guard parts.count == 1, let url = URL(string: String(parts[0])),
              !url.path(percentEncoded: false).trimmingCharacters(in: ["/"]).isEmpty else { return nil }
        return DeviceLibraryFlow.parseAddress("\(account) \(parts[0])")
    }

    static func keys(file: URL) throws -> SoftwareKeys {
        var json = try AtomicFile.read(file, maximumBytes: 4096)
        defer { json.resetBytes(in: json.startIndex..<json.endIndex) }
        return try JSONDecoder().decode(KeyFile.self, from: json).keys
    }

    private struct KeyFile: Decodable {
        let keys: SoftwareKeys
        private enum CodingKeys: String, CodingKey { case format, seed, signing, agreement }

        init(from decoder: any Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            func scalar(_ field: CodingKeys) throws -> SecretBytes {
                var bytes = try fields.decode(Data.self, forKey: field)
                defer { bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex) }
                guard bytes.count == 32 else { throw SessionError.invalidCommand }
                return SecretBytes(copying: bytes)
            }
            switch try fields.decode(String.self, forKey: .format) {
            case "colophon-cli/key/1":
                let seed = try scalar(.seed)
                let scalars = try SecretBytes(count: 64) { output in
                    let first = output.bindMemory(to: UInt8.self).baseAddress
                    let derived = seed.withUnsafeBytes { input in
                        colophon_apple_derive_software_keys(input.bindMemory(to: UInt8.self).baseAddress,
                                                           first, first?.advanced(by: 32))
                    }
                    guard derived else { throw SessionError.invalidCommand }
                }
                keys = try scalars.withUnsafeBytes { bytes in
                    try SoftwareKeys(signingPrivateKey: SecretBytes(copying: UnsafeRawBufferPointer(rebasing: bytes[..<32])),
                                     agreementPrivateKey: SecretBytes(copying: UnsafeRawBufferPointer(rebasing: bytes[32...])))
                }
            case "colophon-cli/key/2":
                keys = try SoftwareKeys(signingPrivateKey: scalar(.signing), agreementPrivateKey: scalar(.agreement))
            default:
                throw SessionError.invalidCommand
            }
        }
    }
}
#endif

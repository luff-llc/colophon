// colophon-touch-id: a key in this Mac's Secure Enclave that signs only after Touch ID.
//
// `colophon` runs it (crates/colophon-cli/src/touch.rs) and it stands beside that program. One
// verb as its argument, one line of JSON in, one out:
//
//   create  {}                                 -> {"credential", "signing"}
//   find    {"credentials": [..]}              -> {"found": <index> | null}
//   sign    {"credential", "message", "reason"} -> {"signature"}
//
// Bytes are base64. `credential` is the key as the Secure Enclave wrapped it: only this Mac can
// use it, and only after a finger it knew when it made the key: enrolling another ends the key. Nothing is kept here or in the keychain.
import CryptoKit
import Foundation
import LocalAuthentication

struct Failure: Error {
    let words: String
}

typealias Key = SecureEnclave.P256.Signing.PrivateKey

func bytes(_ value: Any?) throws -> Data {
    guard let text = value as? String, let data = Data(base64Encoded: text) else {
        throw Failure(words: "the request can't be read")
    }
    return data
}

func create() throws -> [String: Any] {
    var why: NSError?
    guard SecureEnclave.isAvailable,
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &why)
    else {
        throw Failure(words: "Touch ID can't be used on this Mac now: \(why?.localizedDescription ?? "it has no Secure Enclave")")
    }
    guard
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)
    else { throw Failure(words: "this Mac can't make a key that needs Touch ID") }
    let key = try Key(accessControl: access)
    return [
        "credential": key.dataRepresentation.base64EncodedString(),
        "signing": key.publicKey.x963Representation.base64EncodedString(),
    ]
}

func find(_ request: [String: Any]) throws -> [String: Any] {
    guard let all = request["credentials"] as? [String] else { throw Failure(words: "the request can't be read") }
    // Another Mac's key does not open here. Opening one asks nobody anything.
    let found = all.firstIndex { text in
        Data(base64Encoded: text).flatMap { try? Key(dataRepresentation: $0) } != nil
    }
    return ["found": found.map { $0 as Any } ?? NSNull()]
}

func sign(_ request: [String: Any]) throws -> [String: Any] {
    let context = LAContext()
    // macOS shows: "colophon-touch-id" is trying to <reason>.
    context.localizedReason = request["reason"] as? String ?? "sign for a library"
    // Each signature takes its own touch.
    context.touchIDAuthenticationAllowableReuseDuration = 0
    let key = try Key(dataRepresentation: bytes(request["credential"]), authenticationContext: context)
    let signature = try key.signature(for: bytes(request["message"]))
    return ["signature": signature.derRepresentation.base64EncodedString()]
}

do {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard let request = try JSONSerialization.jsonObject(with: input) as? [String: Any] else {
        throw Failure(words: "the request can't be read")
    }
    let answer: [String: Any]
    switch CommandLine.arguments.dropFirst().first {
    case "create": answer = try create()
    case "find": answer = try find(request)
    case "sign": answer = try sign(request)
    default: throw Failure(words: "colophon runs this program: see `colophon help`")
    }
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: answer))
} catch {
    let words = (error as? Failure)?.words ?? error.localizedDescription
    FileHandle.standardError.write(Data("Touch ID: \(words)\n".utf8))
    exit(1)
}

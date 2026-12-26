import Foundation
import Testing
@testable import ColophonSession

/// The computer's key is offered for retiring only once this device and a passkey are both checked keys.
struct LibraryKeySetupTests {
    /// Wave 4d: a freshly erased iPhone knows no device names yet. The other phone's key is then another device's, never
    /// a computer's; only what the `colophon` tool writes makes a key a computer's.
    @Test func aKeyIsAComputersOnlyFromWhatTheToolWrites() {
        // Fresh B: the other phone's key names its holder, whose name B can't read yet.
        #expect(!DeviceLibraryFlow.isComputerKey(label: "Taupe on iPhone", holder: "a1b2", device: nil))
        // A key with no holder and an app's label is still not the tool's.
        #expect(!DeviceLibraryFlow.isComputerKey(label: "Reading library", holder: nil, device: nil))
        // The tool's own key: its default label and no holder, or its "<label>'s device".
        #expect(DeviceLibraryFlow.isComputerKey(label: "Owner", holder: nil, device: nil))
        #expect(DeviceLibraryFlow.isComputerKey(label: "MacBook", holder: nil, device: "MacBook's device"))
        // Another phone B does know by name.
        #expect(!DeviceLibraryFlow.isComputerKey(label: "iPhone", holder: "a1b2", device: "Reading iPhone"))
    }

    private func key(_ id: String, _ kind: LibraryKey.Kind, _ name: String) -> LibraryKey {
        LibraryKey(id: id, kind: kind, name: name, made: nil, lastUsed: nil, changesKeys: true, isLastOwner: false)
    }

    @Test func retiringIsOfferedOnlyAfterTheNewKeysAreChecked() {
        let computer = key("mac", .computer, "MacBook")
        let device = key("phone", .thisDevice, "")
        let passkey = key("pk", .passkey, "Passkey")
        func setup(_ keys: [LibraryKey], slotted: Set<String>) -> LibraryKeySetup {
            LibraryKeySetup.from(keys, slotted: slotted, deviceName: "This iPhone", computer: { $0.name })
        }

        let computerOnly = setup([computer], slotted: ["mac"])
        #expect(computerOnly.next == .makeThisDeviceAKey)
        #expect(computerOnly.retirable.isEmpty)

        // This device is a key but has no slot of its own yet: not checked, so still the approval step.
        #expect(setup([computer, device], slotted: ["mac"]).next == .makeThisDeviceAKey)

        let noPasskey = setup([computer, device], slotted: ["mac", "phone"])
        #expect(noPasskey.next == .makePasskey)
        #expect(noPasskey.retirable.isEmpty)

        // A passkey that is a key without its own slot is not checked either.
        let unchecked = setup([computer, device, passkey], slotted: ["mac", "phone"])
        #expect(unchecked.next == .makePasskey)
        #expect(unchecked.retirable.isEmpty)

        let ready = setup([computer, device, passkey], slotted: ["mac", "phone", "pk"])
        #expect(ready.next == .done)
        #expect(ready.retirable.map(\.id) == ["mac"])
        #expect(ready.keys.first { $0.kind == .thisDevice }?.name == "This iPhone")
    }
}

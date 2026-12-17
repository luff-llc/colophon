import Foundation

// "Keys for <library>": its own step, reached from Settings and offered after a bring-in, never inside Bring In. It
// makes this device a key (the one approval on the computer that holds the library's key), then a passkey for the
// library, and only once both are checked keys does it offer to retire the computer's key. Nothing is retired by
// default: the computer stays a key until the person chooses otherwise.

/// Where the open library's keys stand, and the step the screen offers next.
public struct LibraryKeySetup: Sendable, Equatable {
    public struct Key: Sendable, Equatable, Identifiable {
        /// `computer`: the `colophon` tool's key; `device`: another device with the app.
        public enum Kind: Sendable, Equatable { case thisDevice, passkey, securityKey, computer, device }
        public var id: String
        public var kind: Kind
        /// "This iPhone", a passkey's label, "MacBook".
        public var name: String
        /// Checked to open the library: current, with its own slot (the key itself unlocks the library), and able to
        /// sign (this device's key is in its keychain; a passkey's slot was built from its own signed answer).
        public var checked: Bool
        public init(id: String, kind: Kind, name: String, checked: Bool) {
            self.id = id; self.kind = kind; self.name = name; self.checked = checked
        }
    }

    public enum Next: Sendable, Equatable {
        /// This device is not a key yet: the computer that holds the library's key approves once.
        case makeThisDeviceAKey
        /// This device is a key; the library has no passkey of this app yet: "Make a passkey for <library>".
        case makePasskey
        /// This device and a passkey are checked keys.
        case done
    }

    public var keys: [Key]
    public var next: Next
    /// The computers' keys the person may retire: offered only once this device and a passkey are checked keys, so
    /// the library keeps two keys whatever happens. Empty otherwise.
    public var retirable: [Key]

    /// Whether a computer (the `colophon` tool) can make this device a key: one of the library's keys is a computer's.
    /// False when every other key is another device with the app or a passkey: no command to run anywhere.
    public var computerCanApprove: Bool { keys.contains { $0.kind == .computer } }

    public init(keys: [Key], next: Next, retirable: [Key]) {
        self.keys = keys; self.next = next; self.retirable = retirable
    }

    /// The setup the library's keys give. `keys` as `LibraryFlow.keys` lists them; `slotted`: the IDs of the current keys
    /// that have their own slot; `deviceName`: what to call this device.
    static func from(_ keys: [LibraryKey], slotted: Set<String>, deviceName: String,
                     computer: (LibraryKey) -> String) -> LibraryKeySetup {
        let rows: [Key] = keys.filter(\.changesKeys).map { key in
            let kind: Key.Kind = switch key.kind {
            case .thisDevice: .thisDevice
            case .passkey: .passkey
            case .securityKey: .securityKey
            case .otherDevice: .device
            case .computer, .printed: .computer
            }
            let name = switch kind {
            case .thisDevice: deviceName
            case .computer, .device: computer(key)
            default: key.name
            }
            return Key(id: key.id, kind: kind, name: name, checked: slotted.contains(key.id) && kind != .computer && kind != .device)
        }
        let device = rows.first { $0.kind == .thisDevice && $0.checked }
        let passkey = rows.first { $0.kind == .passkey && $0.checked }
        let next: Next = device == nil ? .makeThisDeviceAKey : passkey == nil ? .makePasskey : .done
        let retirable = next == .done ? rows.filter { $0.kind == .computer || $0.kind == .device } : []
        return LibraryKeySetup(keys: rows, next: next, retirable: retirable)
    }
}

/// The one moment a computer approves: this device becomes a key of the library.
public struct LibraryKeyApproval: Sendable, Equatable {
    /// What the computer's key calls it ("MacBook"), or "the computer that made your library".
    public var computer: String
    /// The one command to run there, for a Copy button.
    public var command: String
    public init(computer: String, command: String) { self.computer = computer; self.command = command }
}

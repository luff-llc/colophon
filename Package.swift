// swift-tools-version: 6.0
import PackageDescription

// The Rust-backed Apple SDK on Colophon 0.5. The independent 0.1 package lives in reference/swift.
// ColophonSessionUI draws the shared library screens with Typecase, LUFF's design system. An app that links its own
// Typecase checkout (packages/Typecase, pinned in the app's pins.toml) overrides this declaration with it.
let package = Package(name: "ColophonSDK", platforms: [.macOS(.v15), .iOS(.v18), .visionOS("26.0")], products: [
  .library(name: "ColophonFFI", targets: ["ColophonFFI"]),
  .library(name: "ColophonKit", targets: ["ColophonKit"]),
  .library(name: "ColophonKeys", targets: ["ColophonKeys"]),
  .library(name: "ColophonKitStorage", targets: ["ColophonKitStorage"]),
  .library(name: "ColophonSession", targets: ["ColophonSession"]),
  .library(name: "ColophonSessionUI", targets: ["ColophonSessionUI"]),
  .library(name: "ColophonHosts", targets: ["ColophonHosts"]),
  .library(name: "ColophonBooksKit", targets: ["ColophonBooksKit"]),
  .library(name: "ColophonListeningKit", targets: ["ColophonListeningKit"]),
  .library(name: "ColophonSavedKit", targets: ["ColophonSavedKit"]),
  .library(name: "ColophonNotesKit", targets: ["ColophonNotesKit"]),
], dependencies: [
  .package(url: "https://github.com/luff-llc/typecase.git", branch: "main"),
], targets: [
  .target(name: "ColophonKeys", dependencies: ["ColophonKit"], path: "swift/Sources/ColophonKeys"),
  .testTarget(name: "ColophonKeysTests", dependencies: ["ColophonKeys"], path: "swift/Tests/ColophonKeysTests"),
  .target(name: "ColophonKitStorage", path: "swift/Sources/ColophonKitStorage"),
  .target(name: "ColophonBooksKit", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonBooksKit"),
  // The listening kit includes the `now-playing` cell over the 0.6 hosts (docs/now-playing.md).
  .target(name: "ColophonListeningKit", dependencies: ["ColophonSession", "ColophonHosts", "ColophonKit"], path: "swift/Sources/ColophonListeningKit"),
  .target(name: "ColophonSavedKit", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonSavedKit"),
  .target(name: "ColophonNotesKit", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonNotesKit"),
  .target(name: "ColophonSession", dependencies: ["ColophonKit", "ColophonKitStorage", "ColophonKeys"], path: "swift/Sources/ColophonSession"),
  .target(name: "ColophonSessionUI", dependencies: ["ColophonSession", "ColophonKeys", "ColophonHosts",
                                                .product(name: "Typecase", package: "typecase")], path: "swift/Sources/ColophonSessionUI"),
  // The 0.6 hosts: the home stream over URLSessionWebSocketTask and session cells (docs/hosts-06.md §6).
  .target(name: "ColophonHosts", dependencies: ["ColophonSession"], path: "swift/Sources/ColophonHosts",
          linkerSettings: [.linkedLibrary("sqlite3")]),
  .testTarget(name: "ColophonHostsTests", dependencies: ["ColophonHosts", "ColophonSession", "ColophonKit", "ColophonListeningKit"], path: "swift/Tests/ColophonHostsTests"),
  .testTarget(name: "ColophonSessionUITests", dependencies: ["ColophonSessionUI", "ColophonSession"], path: "swift/Tests/ColophonSessionUITests"),
  .testTarget(name: "ColophonDomainKitTests", dependencies: ["ColophonBooksKit", "ColophonListeningKit", "ColophonSavedKit", "ColophonNotesKit"], path: "swift/Tests/ColophonDomainKitTests"),
  .testTarget(name: "ColophonSessionTests", dependencies: ["ColophonSession", "ColophonSessionUI", "ColophonKitStorage", "ColophonSavedKit", "ColophonKeys"], path: "swift/Tests/ColophonSessionTests"),
  .testTarget(name: "ColophonStorageTests", dependencies: ["ColophonKitStorage", "ColophonFolderHelper"], path: "swift/Tests/ColophonStorageTests"),
  // A second process for the folder medium's crash and cross-process tests. Not a product; never shipped.
  .executableTarget(name: "ColophonFolderHelper", dependencies: ["ColophonKitStorage"], path: "swift/Tests/ColophonFolderHelper"),
  // JSON-line device for the cross-SDK tests. Not a library product; never shipped.
  .executableTarget(name: "ColophonCrossDevice", dependencies: ["ColophonSession", "ColophonKitStorage"], path: "swift/Tests/ColophonCrossDevice"),
  .binaryTarget(name: "ColophonFFI", path: "sdk/apple/ColophonFFI.xcframework"),
  .target(name: "ColophonKit", dependencies: ["ColophonFFI"], path: "swift/Sources/ColophonKit",
          exclude: ["Generated/ColophonFFI.h", "Generated/ColophonFFI.modulemap"],
          linkerSettings: [.linkedLibrary("resolv")]),
  .testTarget(name: "ColophonKitTests", dependencies: ["ColophonKit"], path: "swift/Tests/ColophonKitTests"),
], swiftLanguageModes: [.v6])

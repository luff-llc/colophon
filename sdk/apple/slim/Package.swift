// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ColophonIdentity",
    platforms: [.macOS(.v14), .iOS(.v17), .visionOS("26.0")],
    products: [.library(name: "ColophonIdentity", targets: ["ColophonIdentity"])],
    targets: [
        .binaryTarget(name: "ColophonFFI", path: "ColophonFFI.xcframework"),
        .target(
            name: "ColophonIdentity",
            dependencies: ["ColophonFFI"],
            exclude: ["ColophonFFI.h", "ColophonFFI.modulemap"],
            linkerSettings: [.linkedLibrary("resolv")]
        )
    ]
)

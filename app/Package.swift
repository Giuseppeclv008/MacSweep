// swift-tools-version: 6.0

import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let repoRoot = packageDir.deletingLastPathComponent()
let rustReleaseDir = repoRoot.appendingPathComponent("core/target/release").path
let rustIncludeDir = repoRoot.appendingPathComponent("core/crates/macsweep-ffi/include").path

let package = Package(
    name: "MacSweep",
    defaultLocalization: "it",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "MacSweepKit",
            targets: ["MacSweepKit"]
        ),
        .executable(
            name: "MacSweepApp",
            targets: ["MacSweepApp"]
        ),
    ],
    targets: [
        .target(
            name: "CMacSweepCore",
            path: "Sources/CMacSweepCore",
            publicHeadersPath: ".",
            cSettings: [
                .unsafeFlags(["-I\(rustIncludeDir)"])
            ]
        ),
        .target(
            name: "MacSweepKit",
            dependencies: ["CMacSweepCore"],
            path: "Sources/MacSweepKit",
            resources: [
                .process("Resources")
            ],
            linkerSettings: [
                .unsafeFlags(["-L\(rustReleaseDir)", "-lmacsweep_core"]),
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("IOKit"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("IOBluetooth"),
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
            ]
        ),
        .executableTarget(
            name: "MacSweepApp",
            dependencies: ["MacSweepKit"],
            path: "Sources/MacSweepApp"
        ),
        .testTarget(
            name: "MacSweepAppTests",
            dependencies: ["MacSweepKit"],
            path: "Tests/MacSweepAppTests"
        ),
    ]
)

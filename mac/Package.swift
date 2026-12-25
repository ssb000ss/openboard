// swift-tools-version: 6.2
import Foundation
import PackageDescription

// The package lives in mac/; the Rust core is beside it in core/.
let repositoryRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().path
let rustCoreLibrary = "\(repositoryRoot)/core/target/release/libopenboard_core.a"
// Release builds optimize for size; build.sh retries with -O if a compiler crashes on that.
let releaseOptimization = ProcessInfo.processInfo.environment["OPENBOARD_SWIFT_OPTIMIZE"] ?? "-Osize"
// Swift 6.2.4 emits incomplete DWARF 5 name indexes (including KeyPath entries),
// which fail dsymutil's input verification. DWARF 4 keeps full, valid debug info.
let debugInfoSettings: [SwiftSetting] = [
    .unsafeFlags(["-dwarf-version=4"], .when(platforms: [.macOS])),
]

let package = Package(
    name: "OpenBoard",
    platforms: [.macOS(.v15)],
    targets: [
        .target(
            name: "OpenBoardCoreFFI",
            linkerSettings: [
                // Use the static archive, not the adjacent dylib. Its Rust implementation
                // symbols are private to this image; XCTest bundles must not export them.
                // Otherwise unused rusqlite APIs retain references to newer SQLite symbols.
                .unsafeFlags(["-Xlinker", "-load_hidden", "-Xlinker", rustCoreLibrary,
                              "-Xlinker", "-dead_strip"], .when(platforms: [.macOS])),
                .linkedLibrary("iconv"),
                // Connector secrets go to the Keychain (keyring), and the core's own SQLite encrypts with
                // CommonCrypto (see core/Cargo.toml).
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
            ]
        ),
        .target(
            name: "OpenBoardCore",
            dependencies: ["OpenBoardCoreFFI"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .executableTarget(
            name: "OpenBoard",
            dependencies: ["OpenBoardCore"],
            swiftSettings: [
                .defaultIsolation(MainActor.self),
                // Smaller code; SwiftUI does the heavy drawing, so the app's own code isn't hot.
                .unsafeFlags([releaseOptimization], .when(configuration: .release)),
            ]
        ),
        .testTarget(name: "OpenBoardTests", dependencies: ["OpenBoard"]),
        .testTarget(name: "DebugSymbolsTests", dependencies: ["OpenBoard"]),
    ]
)

// Apply after declaring targets so new test targets cannot silently retain DWARF 5.
for target in package.targets where [.regular, .executable, .test].contains(target.type) {
    target.swiftSettings = (target.swiftSettings ?? []) + debugInfoSettings
}

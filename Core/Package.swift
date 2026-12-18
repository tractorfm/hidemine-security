// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "HideMineCore",
    platforms: [.iOS(.v15), .macOS(.v12), .macCatalyst(.v15)],
    products: [
        .library(name: "HideMineCore", targets: ["HideMineCore"]),
    ],
    targets: [
        // Reference Argon2 implementation (P-H-C/phc-winner-argon2, tag 20190702), vendored unmodified.
        .target(
            name: "CArgon2",
            exclude: ["LICENSE"],
            cSettings: [.unsafeFlags(["-O3"], .when(configuration: .debug))]
        ),
        .target(name: "HideMineCore", dependencies: ["CArgon2"]),
        .testTarget(name: "HideMineCoreTests", dependencies: ["HideMineCore"]),
    ]
)

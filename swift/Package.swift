// swift-tools-version:5.9
//
// Shipside for Swift: the verifier (ShipsideVerify), Sigstore provenance checks for
// signer tools (ShipsideProvenance), hardware signing backends (ShipsideSigning), the signer's
// review logic (ShipsideSignerCore) and the macOS signer CLI (shipside-signer).

import PackageDescription

let package = Package(
    name: "Shipside",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "ShipsideVerify", targets: ["ShipsideVerify"]),
        .library(name: "ShipsideProvenance", targets: ["ShipsideProvenance"]),
        .library(name: "ShipsideSigning", targets: ["ShipsideSigning"]),
        .library(name: "ShipsideSignerCore", targets: ["ShipsideSignerCore"]),
        .executable(name: "shipside-signer", targets: ["shipside-signer"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Yubico/yubikit-swift", exact: "1.5.0"),
    ],
    targets: [
        // The verifier. CryptoKit only; no third-party code.
        .target(name: "ShipsideVerify"),

        // Sigstore provenance verification for signer tools (FORMAT §5.3, §8.2 step 4).
        .target(
            name: "ShipsideProvenance",
            dependencies: ["ShipsideVerify"],
            exclude: ["README.md"],
            resources: [.process("Resources")]
        ),

        // Signer backends: Secure Enclave (CryptoKit), YubiKey PIV over CryptoTokenKit (macOS)
        // and YubiKey PIV over Yubico's YubiKit (NFC, USB-C and Lightning; used by the iOS app).
        .target(
            name: "ShipsideSigning",
            dependencies: [
                "ShipsideVerify",
                .product(name: "YubiKit", package: "yubikit-swift"),
            ]
        ),

        // What the signer checks before signing (FORMAT §8): signer state, pinned roots,
        // release and metadata review.
        .target(
            name: "ShipsideSignerCore",
            dependencies: ["ShipsideVerify", "ShipsideSigning", "ShipsideProvenance"]
        ),

        .executableTarget(
            name: "shipside-signer",
            dependencies: ["ShipsideVerify", "ShipsideSigning", "ShipsideProvenance", "ShipsideSignerCore"]
        ),

        // Test-only helpers: software keys, an in-memory log, bundle and ledger builders.
        .target(
            name: "ShipsideTestSupport",
            dependencies: ["ShipsideVerify"],
            path: "Tests/ShipsideTestSupport"
        ),
        .testTarget(name: "ShipsideVerifyTests", dependencies: ["ShipsideVerify", "ShipsideTestSupport"]),
        .testTarget(name: "ShipsideSigningTests", dependencies: ["ShipsideSigning", "ShipsideVerify"]),
        .testTarget(
            name: "ShipsideSignerCoreTests",
            dependencies: ["ShipsideSignerCore", "ShipsideSigning", "ShipsideVerify", "ShipsideProvenance", "ShipsideTestSupport"]
        ),
        .testTarget(
            name: "ShipsideProvenanceTests",
            dependencies: ["ShipsideProvenance", "ShipsideVerify"],
            exclude: ["Fixtures"]
        ),
    ]
)

// swift-tools-version: 6.2
import PackageDescription

let crypto: [Target.Dependency] = [
    .product(name: "Crypto", package: "swift-crypto"),
    .product(name: "_CryptoExtras", package: "swift-crypto")
]

let package = Package(
    name: "minimal-webauthn",
    platforms: [.macOS(.v26)],
    products: [.library(name: "MinimalWebAuthn", targets: ["MinimalWebAuthn"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", "3.15.1"..<"6.0.0"),
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.5.0")
    ],
    targets: [
        .target(name: "MinimalWebAuthn", dependencies: crypto),
        .testTarget(name: "MinimalWebAuthnTests", dependencies: ["MinimalWebAuthn"] + crypto)
    ]
)

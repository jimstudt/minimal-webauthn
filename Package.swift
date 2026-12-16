// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "minimal-webauthn",
    platforms: [.macOS(.v13)],
    products: [.library(name: "MinimalWebAuthn", targets: ["MinimalWebAuthn"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", "3.15.1"..<"6.0.0")
    ],
    targets: [
        .target(name: "MinimalWebAuthn", dependencies: [.product(name: "Crypto", package: "swift-crypto")]),
        .testTarget(name: "MinimalWebAuthnTests", dependencies: [
            "MinimalWebAuthn", .product(name: "Crypto", package: "swift-crypto")
        ])
    ]
)

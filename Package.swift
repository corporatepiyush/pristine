// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Pristine",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "pristine", targets: ["PristineCLI"]),
    ],
    targets: [
        // Linux-only header re-exports (epoll/eventfd/sendfile). The header is
        // empty on Darwin, and the dependency below is Linux-conditioned, so
        // macOS builds never import it.
        .target(
            name: "CLinuxExtras",
            path: "Sources/CLinuxExtras",
            publicHeadersPath: "include"
        ),
        // Use the platform zlib headers/library (SDK on macOS, zlib1g-dev on
        // Linux) instead of an arbitrary Homebrew prefix. The module map
        // supplies `link "z"`.
        .systemLibrary(
            name: "CZlib",
            path: "Sources/CZlib",
            providers: [
                .apt(["zlib1g-dev"]),
                .brew(["zlib"]),
            ]
        ),
        // Linux crypto backend. macOS uses CryptoKit and does not link this.
        .systemLibrary(
            name: "COpenSSL",
            path: "Sources/COpenSSL",
            pkgConfig: "openssl",
            providers: [
                .apt(["libssl-dev"]),
                .brew(["openssl@3"]),
            ]
        ),
        .systemLibrary(
            name: "CZstd",
            path: "Sources/CZstd",
            pkgConfig: "libzstd",
            providers: [
                .apt(["libzstd-dev"]),
                .brew(["zstd"]),
            ]
        ),
        .systemLibrary(
            name: "CLz4",
            path: "Sources/CLz4",
            pkgConfig: "liblz4",
            providers: [
                .apt(["liblz4-dev"]),
                .brew(["lz4"]),
            ]
        ),
        // Argon2id is supplied by libargon2 on both platforms.
        .systemLibrary(
            name: "CArgon2",
            path: "Sources/CArgon2",
            pkgConfig: "libargon2",
            providers: [
                .apt(["libargon2-dev"]),
                .brew(["argon2"]),
            ]
        ),
        // The VM, value ABI, builtins, reader, and compiler currently share one
        // compilation unit. Feature modules are extracted only after their
        // interfaces are frozen; see docs/ARCHITECTURE.md.
        .target(
            name: "PristineCore",
            dependencies: [
                .target(name: "CLinuxExtras", condition: .when(platforms: [.linux])),
                "COpenSSL",
                "CZlib",
                "CZstd",
                "CLz4",
                "CArgon2",
            ],
            path: "Sources/PristineCore"
        ),
        .executableTarget(
            name: "PristineCLI",
            dependencies: ["PristineCore"],
            path: "Sources/PristineCLI"
        ),
        .testTarget(
            name: "PristineCoreTests",
            dependencies: ["PristineCore"],
            path: "tests/PristineCoreTests"
        ),
    ]
)

// swift-tools-version: 5.9
import PackageDescription

let releaseSwiftSettings: [SwiftSetting] = [
    .unsafeFlags(["-Osize"], .when(configuration: .release)),
]

let releaseDeadStripSettings: [LinkerSetting] = [
    .unsafeFlags(["-Xlinker", "-dead_strip"], .when(configuration: .release)),
]

let package = Package(
    name: "CealerBrowserApp",
    defaultLocalization: "zh-Hans",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "CealerBrowser", targets: ["CealerBrowser"]),
    ],
    targets: [
        .binaryTarget(
            name: "SnirectCoreGo",
            path: "Frameworks/SnirectCoreGo.xcframework"
        ),
        .target(
            name: "CealerCore",
            dependencies: ["SnirectCoreGo"],
            path: "Sources/CealerCore",
            swiftSettings: releaseSwiftSettings,
            linkerSettings: [
                .linkedFramework("Network"),
                .linkedFramework("Security"),
            ] + releaseDeadStripSettings
        ),
        .target(
            name: "CealerBrowser",
            dependencies: ["CealerCore"],
            path: "Sources/CealerBrowser",
            swiftSettings: releaseSwiftSettings,
            linkerSettings: [
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("Network"),
                .linkedFramework("Security"),
                .linkedFramework("WebKit"),
            ] + releaseDeadStripSettings
        ),
    ]
)

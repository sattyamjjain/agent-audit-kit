// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "WeatherServer",
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.12.0"),
    ],
    targets: [
        .executableTarget(name: "WeatherServer", dependencies: [
            .product(name: "NIO", package: "swift-nio"),
        ]),
    ]
)

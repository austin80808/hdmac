// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "HDMac",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "HDKit", targets: ["HDKit"]),
        .executable(name: "hdctl", targets: ["hdctl"]),
        .executable(name: "hdsim", targets: ["hdsim"]),
        .executable(name: "HDMac", targets: ["HDMac"]),
    ],
    targets: [
        .target(name: "HDKit"),
        .executableTarget(name: "hdctl", dependencies: ["HDKit"]),
        .executableTarget(name: "hdsim", dependencies: ["HDKit"]),
        .executableTarget(name: "HDMac", dependencies: ["HDKit"]),
        .executableTarget(name: "hdcheck", dependencies: ["HDKit"]),
    ]
)

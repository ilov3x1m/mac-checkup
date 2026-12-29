// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MacCheckup",
    platforms: [.macOS(.v14)],
    targets: [
        // Small C layer: temperature sensors, fans and SSD wear are only reachable from C.
        .target(name: "CSensors", linkerSettings: [.linkedFramework("IOKit"), .linkedFramework("CoreFoundation")]),
        // Every check lives here and knows nothing about the window, so it can be tested.
        .target(name: "CheckupCore", dependencies: ["CSensors"]),
        // The VPN: encryption, connection and settings. It knows nothing about the window either.
        .target(name: "CTunnel"),
        .target(name: "Tunnel", dependencies: ["CTunnel"], linkerSettings: [.linkedFramework("SystemConfiguration")]),
        // The only part that runs with administrator rights, kept as small as possible.
        .executableTarget(name: "TunnelHelper", dependencies: ["Tunnel", "CTunnel"]),
        // The window.
        .executableTarget(name: "MacCheckup", dependencies: ["CheckupCore", "Tunnel"]),
        .testTarget(name: "CheckupCoreTests", dependencies: ["CheckupCore"]),
        .testTarget(name: "TunnelTests", dependencies: ["Tunnel", "CTunnel"]),
        .testTarget(name: "MacCheckupTests", dependencies: ["MacCheckup", "CheckupCore", "Tunnel"]),
    ]
)

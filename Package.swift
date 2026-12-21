// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

let package = Package(
    name: "SecureKeyAgent",
    platforms: [.macOS("26.0")],
    products: [.executable(name: "secure-key-agent", targets: ["SecureKeyAgent"])],
    targets: [
        .executableTarget(name: "SecureKeyAgent", linkerSettings: [.linkedLibrary("bsm")]),
        .testTarget(name: "SecureKeyAgentTests", dependencies: ["SecureKeyAgent"])
    ]
)

// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

let package = Package(
  name: "SecureKeyAgent",
  platforms: [.macOS("26.0")],
  targets: [
    .target(name: "KeyModel", path: "Sources/Shared"),
    .executableTarget(name: "KeyManager", dependencies: ["KeyModel"], path: "Sources/App"),
    .executableTarget(
      name: "SecureKeyAgent", dependencies: ["KeyModel"], path: "Sources/Agent",
      linkerSettings: [.linkedLibrary("bsm")]),
    .testTarget(
      name: "KeyManagerTests", dependencies: ["KeyManager", "KeyModel"], path: "Tests/AppTests"),
    .testTarget(
      name: "SecureKeyAgentTests", dependencies: ["SecureKeyAgent", "KeyModel"],
      path: "Tests/AgentTests"),
  ]
)

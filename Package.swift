// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

let package = Package(
  name: "SecureKeyAgent",
  platforms: [.macOS("26.0")],
  targets: [
    .target(
      name: "CArgon2", path: "Sources/ThirdParty/Argon2", exclude: ["README.md", "LICENSE"],
      publicHeadersPath: "include"),
    .target(name: "KeyModel", path: "Sources/Shared"),
    .executableTarget(name: "KeyManager", dependencies: ["KeyModel"], path: "Sources/App"),
    .executableTarget(
      name: "SecureKeyAgent", dependencies: ["KeyModel", "CArgon2"], path: "Sources/Agent",
      linkerSettings: [.linkedLibrary("bsm")]),
    .testTarget(
      name: "KeyManagerTests", dependencies: ["KeyManager", "KeyModel"], path: "Tests/AppTests"),
    .testTarget(
      name: "SecureKeyAgentTests", dependencies: ["SecureKeyAgent", "KeyModel"],
      path: "Tests/AgentTests"),
  ]
)

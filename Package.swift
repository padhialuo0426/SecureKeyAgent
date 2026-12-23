// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

let package = Package(
  name: "SecureKeyAgent",
  platforms: [.macOS("26.0")],
  products: [
    .executable(name: "secure-key-agent", targets: ["SecureKeyAgent"]),
    .executable(name: "KeyManager", targets: ["KeyManager"]),
  ],
  targets: [
    .target(name: "KeyModel"),
    .executableTarget(name: "KeyManager", dependencies: ["KeyModel"]),
    .executableTarget(
      name: "SecureKeyAgent", dependencies: ["KeyModel"], linkerSettings: [.linkedLibrary("bsm")]),
    .testTarget(name: "SecureKeyAgentTests", dependencies: ["SecureKeyAgent", "KeyModel"]),
  ]
)

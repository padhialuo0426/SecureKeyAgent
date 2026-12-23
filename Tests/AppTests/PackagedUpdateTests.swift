// SPDX-License-Identifier: Apache-2.0
import AppKit
import CryptoKit
import Foundation
import Testing

@testable import KeyManager

/// Exercise the publisher and installer together on a local release build.
/// All signatures and app replacements stay inside a disposable directory.
@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["SKA_TEST_PACKAGED_UPDATE"] == "1"))
func packagedUpdateRoundTrip() async throws {
  let files = FileManager.default
  let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()
  let dir = try UpdateTools.workspace(in: .temporaryDirectory)
  defer { try? files.removeItem(at: dir) }
  let dist = dir.appendingPathComponent(".build/dist")
  let signers = dir.appendingPathComponent("Resources/Updates/allowed_signers")
  let info = dir.appendingPathComponent(".build/SecureKeyAgent.app/Contents/Info.plist")
  for folder in [dist, signers.deletingLastPathComponent(), info.deletingLastPathComponent()] {
    try files.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  try files.copyItem(
    at: root.appendingPathComponent(".build/SecureKeyAgent.app/Contents/Info.plist"), to: info)
  let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: info), format: nil)
  let version = try #require((plist as? [String: Any])?["CFBundleShortVersionString"] as? String)
  let name = "SecureKeyAgent-\(version)-macOS-arm64.dmg"
  let image = dist.appendingPathComponent(name)
  try files.copyItem(at: root.appendingPathComponent(".build/dist/" + name), to: image)
  let key = dir.appendingPathComponent("test-key")
  try UpdateTools.run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key.path])
  let configure = Process()
  configure.executableURL = URL(fileURLWithPath: "/bin/sh")
  configure.arguments = [
    root.appendingPathComponent("Scripts/Release/configure-signer.sh").path,
    key.appendingPathExtension("pub").path,
  ]
  configure.currentDirectoryURL = dir
  configure.environment = ["PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null"]
  try configure.run()
  configure.waitUntilExit()
  try #require(configure.terminationStatus == 0)
  let bundled = dir.appendingPathComponent(
    ".build/SecureKeyAgent.app/Contents/Resources/UpdateSigners")
  try files.createDirectory(
    at: bundled.deletingLastPathComponent(), withIntermediateDirectories: true)
  try files.copyItem(at: signers, to: bundled)
  let signer = Process()
  signer.executableURL = URL(fileURLWithPath: "/bin/sh")
  signer.arguments = [root.appendingPathComponent("Scripts/Release/sign-update.sh").path]
  signer.currentDirectoryURL = dir
  signer.environment = ["PATH": "/usr/bin:/bin", "UPDATE_SIGNING_KEY": key.path]
  try signer.run()
  signer.waitUntilExit()
  try #require(signer.terminationStatus == 0)
  let marker = try String(contentsOf: image.appendingPathExtension("update.md"), encoding: .utf8)
  let data = try Data(contentsOf: image)
  let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  let asset = GitHubRelease.Asset(
    name: name, size: data.count, digest: "sha256:" + digest, state: "uploaded",
    browser_download_url: GitHubRelease.website.appendingPathComponent(
      "releases/download/v\(version)/\(name)"
    ).absoluteString)
  let release = GitHubRelease(
    tag_name: "v" + version, draft: false, prerelease: false, body: marker, assets: [asset])
  let older = try #require(AppVersion("0.0.0"))
  let parsed = try release.newer(than: older)
  let package = try #require(parsed)
  let work = try UpdateTools.workspace(in: dir)
  let candidate = try await package.stage(in: work, signers: signers) { requested, limit in
    #expect(requested == package.url)
    #expect(limit == data.count)
    return data
  }
  let appBundle = try #require(Bundle(url: candidate))
  let icon = try #require(BundledAppIcon.load(from: appBundle))
  let pixels = try #require(icon.tiffRepresentation.flatMap { NSBitmapImageRep(data: $0) })
  // Sample the background to the left of the key, clear of the rounded edge.
  let color = try #require(
    pixels.colorAt(x: pixels.pixelsWide / 4, y: pixels.pixelsHigh / 3)?.usingColorSpace(.sRGB))
  #expect(color.alphaComponent > 0.9)
  #expect(abs(color.blueComponent - color.redComponent) < 0.2)
  let installed = dir.appendingPathComponent("SecureKeyAgent.app")
  if let previous = ProcessInfo.processInfo.environment["SKA_TEST_PREVIOUS_APP"] {
    try files.copyItem(at: URL(fileURLWithPath: previous), to: installed)
  } else {
    try files.createDirectory(at: installed, withIntermediateDirectories: false)
  }
  let original = try files.attributesOfItem(atPath: installed.path)[.systemFileNumber] as? NSNumber
  do {
    try await UpdateInstaller.replace(current: installed, candidate: candidate) { url in
      try package.verifyBundle(url)
      throw UpdateError.launch
    }
    Issue.record("Expected a simulated startup failure")
  } catch UpdateError.launch {}
  #expect(
    try files.attributesOfItem(atPath: installed.path)[.systemFileNumber] as? NSNumber == original)
  try await UpdateInstaller.replace(current: installed, candidate: candidate) { url in
    try package.verifyBundle(url)
  }
  try package.verifyBundle(installed)
  #expect(
    try files.attributesOfItem(atPath: candidate.path)[.systemFileNumber] as? NSNumber == original)
}

// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing

@testable import KeyManager

/// Replay the GitHub release contract with real disk images and a disposable
/// signer. The previous app supplies the trust root. Never run either GUI,
/// register login items or open the production key library here.
@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["SKA_OTA_PAIR"] != nil))
func isolatedOTAPair() async throws {
  let folder = URL(
    fileURLWithPath: try #require(ProcessInfo.processInfo.environment["SKA_OTA_PAIR"]))
  let files = FileManager.default
  let root = try UpdateTools.workspace(in: .temporaryDirectory)
  defer { try? files.removeItem(at: root) }
  let installed = root.appendingPathComponent("SecureKeyAgent.app")
  let mount = root.appendingPathComponent("mounted")
  try files.createDirectory(at: mount, withIntermediateDirectories: false)
  let first = folder.appendingPathComponent("SecureKeyAgent-1.2.0-macOS-arm64.dmg")
  try UpdateTools.run(
    "/usr/bin/hdiutil",
    ["attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount.path, first.path])
  do {
    try UpdateTools.run(
      "/usr/bin/ditto", [mount.appendingPathComponent("SecureKeyAgent.app").path, installed.path])
  } catch {
    try? UpdateTools.run("/usr/bin/hdiutil", ["detach", mount.path])
    throw error
  }
  try UpdateTools.run("/usr/bin/hdiutil", ["detach", mount.path])
  try UpdateTools.run("/usr/bin/codesign", ["--verify", "--deep", "--strict", installed.path])
  func installedVersion() throws -> String {
    let data = try Data(contentsOf: installed.appendingPathComponent("Contents/Info.plist"))
    let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
    return try #require((plist as? [String: Any])?["CFBundleShortVersionString"] as? String)
  }
  let version = try #require(AppVersion(try installedVersion()))
  try #require(version.description == "1.2.0")
  let signers = installed.appendingPathComponent("Contents/Resources/UpdateSigners")
  let file = "SecureKeyAgent-1.3.0-macOS-arm64.dmg"
  let image = try Data(contentsOf: folder.appendingPathComponent(file))
  let marker = try String(
    contentsOf: folder.appendingPathComponent(file + ".update.md"), encoding: .utf8)
  let hash = SHA256.hash(data: image).map { String(format: "%02x", $0) }.joined()
  let url = GitHubRelease.website.appendingPathComponent("releases/download/v1.3.0/" + file)
  let response: [String: Any] = [
    "tag_name": "v1.3.0", "prerelease": false, "draft": false, "body": marker,
    "assets": [
      [
        "name": file, "size": image.count, "state": "uploaded",
        "browser_download_url": url.absoluteString, "digest": "sha256:" + hash,
      ]
    ],
  ]
  let release = try JSONDecoder().decode(
    GitHubRelease.self, from: JSONSerialization.data(withJSONObject: response))
  let parsed = try release.newer(than: version)
  let update = try #require(parsed)
  try update.verifySignature(signers: signers)
  var altered = image
  altered[0] ^= 1
  #expect(throws: UpdateError.self) { try update.verifyImage(altered) }
  let work = try UpdateTools.workspace(in: root)
  let next = try await update.stage(in: work, signers: signers) { request, limit in
    try #require(request == url && limit == image.count)
    return image
  }
  do {
    try await UpdateInstaller.replace(current: installed, candidate: next) { _ in
      throw UpdateError.launch
    }
    Issue.record("Launch failure should roll back")
  } catch UpdateError.launch {}
  #expect(try installedVersion() == "1.2.0")
  try await UpdateInstaller.replace(current: installed, candidate: next) { current in
    try update.verifyBundle(current)
    try UpdateTools.run(
      current.appendingPathComponent("Contents/Helpers/secure-key-agent-manager").path,
      ["security-status"])
  }
  #expect(try installedVersion() == "1.3.0")
  try update.verifySignature(signers: signers)
  #expect(try release.newer(than: update.version) == nil)
}

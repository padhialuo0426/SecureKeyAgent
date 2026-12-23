// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import KeyModel
import ServiceManagement
import Testing

@testable import KeyManager

private func sampleRelease(
  _ tag: String, draft: Bool = false, preview: Bool = false,
  signed: Bool = true, foreign: Bool = false
) throws -> GitHubRelease {
  let file = "SecureKeyAgent-\(tag.dropFirst())-macOS-arm64.dmg"
  let source = foreign ? "other/example" : GitHubRelease.project
  let signature = Data("-----BEGIN SSH SIGNATURE-----\nexample".utf8).base64EncodedString()
  let json: [String: Any] = [
    "tag_name": tag, "draft": draft, "prerelease": preview,
    "body": signed ? "Notes\r\n<!-- SecureKeyAgent-Update-v1:\(signature) -->\r\n" : "",
    "assets": [
      [
        "state": "uploaded", "name": file, "size": 12,
        "digest": "sha256:" + String(repeating: "a", count: 64),
        "browser_download_url": "https://github.com/\(source)/releases/download/\(tag)/\(file)",
      ]
    ],
  ]
  return try JSONDecoder().decode(
    GitHubRelease.self, from: JSONSerialization.data(withJSONObject: json))
}

@Test func updateVersionIsNumericAndStable() throws {
  let current = try #require(AppVersion("1.2.0"))
  #expect(try sampleRelease("v1.10.0").newer(than: current)?.version.description == "1.10.0")
  #expect(try sampleRelease("v1.2.0", signed: false).newer(than: current) == nil)
  #expect(try sampleRelease("v1.1.0").newer(than: current) == nil)
  for value in ["1.2", "1.2.0-rc1", "02.0.0", "1.2.-1", "2.0.0/other", "2..0", "2.0.0.1"] {
    #expect(AppVersion(value) == nil)
  }
  for release in [
    try sampleRelease("v2.0.0", draft: true), try sampleRelease("v2.0.0", preview: true),
    try sampleRelease("v2.0.0", signed: false), try sampleRelease("v2.0.0", foreign: true),
  ] {
    #expect(throws: UpdateError.self) { try release.newer(than: current) }
  }
}

@Test func updateSignatureBindsTheEntireManifest() async throws {
  let dir = try UpdateTools.workspace(in: .temporaryDirectory)
  defer { try? FileManager.default.removeItem(at: dir) }
  let key = dir.appendingPathComponent("test-key")
  try UpdateTools.run("/usr/bin/ssh-keygen", ["-t", "ed25519", "-N", "", "-q", "-f", key.path])
  let signers = dir.appendingPathComponent("signers")
  let pub = try String(contentsOf: key.appendingPathExtension("pub"), encoding: .utf8)
  try Data(("securekeyagent-release namespaces=\"securekeyagent-update-v1\" " + pub).utf8).write(
    to: signers)
  let data = Data("isolated update".utf8)
  let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  let current = try #require(AppVersion("1.2.0"))
  let parsed = try sampleRelease("v2.0.0").newer(than: current)
  let sample = try #require(parsed)
  func package(_ signature: Data, size: Int) -> UpdatePackage {
    UpdatePackage(
      version: sample.version, url: sample.url, size: size, digest: hash, signature: signature)
  }
  let manifest = dir.appendingPathComponent("manifest")
  try package(Data(), size: data.count).manifest.write(to: manifest)
  try UpdateTools.run(
    "/usr/bin/ssh-keygen",
    ["-Y", "sign", "-n", "securekeyagent-update-v1", "-f", key.path, manifest.path])
  let signature = try Data(contentsOf: manifest.appendingPathExtension("sig"))
  let signed = package(signature, size: data.count)
  try signed.verifySignature(signers: signers)
  try signed.verifyImage(data)
  let wrongKey = dir.appendingPathComponent("other-key")
  try UpdateTools.run(
    "/usr/bin/ssh-keygen", ["-t", "ed25519", "-N", "", "-q", "-f", wrongKey.path])
  let other = try String(contentsOf: wrongKey.appendingPathExtension("pub"), encoding: .utf8)
  let otherSigners = dir.appendingPathComponent("other-signers")
  try Data(("securekeyagent-release namespaces=\"securekeyagent-update-v1\" " + other).utf8).write(
    to: otherSigners)
  do {
    _ = try await signed.stage(in: dir, signers: otherSigners) { _, _ in
      Issue.record("Untrusted release reached download")
      return data
    }
    Issue.record("Untrusted signer accepted")
  } catch UpdateError.signature {}
  do {
    _ = try await signed.stage(in: dir, signers: signers) { _, _ in
      throw URLError(.notConnectedToInternet)
    }
    Issue.record("Missing download error")
  } catch let error as URLError { #expect(error.code == .notConnectedToInternet) }
  #expect(!FileManager.default.fileExists(atPath: dir.appendingPathComponent("release.dmg").path))
  let version = try #require(AppVersion("2.0.1"))
  let changed = UpdatePackage(
    version: version, url: sample.url, size: data.count, digest: hash, signature: signature)
  #expect(throws: UpdateError.self) { try changed.verifySignature(signers: signers) }
  #expect(throws: UpdateError.self) {
    try signed.verifyImage(Data(repeating: 1, count: data.count))
  }
  #expect(throws: UpdateError.self) {
    try package(signature, size: 1).verifySignature(signers: signers)
  }
  #expect(throws: UpdateError.self) { try sample.verifySignature(signers: signers) }
}

@MainActor @Test func failedLaunchRollsBackAppSwap() async throws {
  let parent = try UpdateTools.workspace(in: .temporaryDirectory)
  defer { try? FileManager.default.removeItem(at: parent) }
  let current = parent.appendingPathComponent("current.app")
  let candidate = parent.appendingPathComponent("offer.app")
  for dir in [current, candidate] {
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    try Data(dir.lastPathComponent.utf8).write(to: dir.appendingPathComponent("name"))
  }
  func name(_ dir: URL) throws -> String {
    try String(contentsOf: dir.appendingPathComponent("name"), encoding: .utf8)
  }
  do {
    try await UpdateInstaller.replace(current: current, candidate: candidate) { url in
      #expect(try name(url) == "offer.app")
      throw UpdateError.launch
    }
    Issue.record("Missing launch error")
  } catch UpdateError.launch {}
  #expect(try name(current) == "current.app")
  try await UpdateInstaller.replace(current: current, candidate: candidate) { _ in }
  #expect(try name(current) == "offer.app")
}

private actor FakeRegistrations: RegistrationClient {
  var states: [BackgroundAgent: SMAppService.Status]
  var attempts: [BackgroundAgent: Int] = [:]
  var stops: [BackgroundAgent: Int] = [:]
  let failures: Int
  init(ssh: SMAppService.Status, gpg: SMAppService.Status, failures: Int = 0) {
    states = [.ssh: ssh, .gpg: gpg]
    self.failures = failures
  }
  func registration(_ agent: BackgroundAgent) -> SMAppService.Status { states[agent] ?? .notFound }
  func unregisterForUpdate(_ agent: BackgroundAgent) {
    stops[agent, default: 0] += 1
    states[agent] = .notRegistered
  }
  func registerForUpdate(_ agent: BackgroundAgent) {
    attempts[agent, default: 0] += 1
    states[agent] = .enabled
  }
  func confirmRunning(_ agent: BackgroundAgent) throws {
    if agent == .ssh && attempts[agent, default: 0] <= failures { throw UpdateError.launch }
  }
}

@Test func updateOnlyRestoresEnabledServices() async {
  let client = FakeRegistrations(ssh: .enabled, gpg: .notRegistered, failures: 1)
  let plan = await ServiceRecovery.enabled(client)
  #expect(plan == [.ssh])
  let result = await ServiceRecovery.restore(plan, using: client)
  #expect(result.restored == [.ssh])
  #expect(await client.attempts == [.ssh: 2])
  #expect(await client.stops == [.ssh: 2])
}

@Test func approvalAndPartialFailureRemainVisible() async {
  let waiting = FakeRegistrations(ssh: .requiresApproval, gpg: .notRegistered)
  let pending = await ServiceRecovery.restore([.ssh], using: waiting)
  #expect(pending.approval == [.ssh])
  #expect(await waiting.attempts.isEmpty)
  #expect(await waiting.stops.isEmpty)
  let mixed = FakeRegistrations(ssh: .notRegistered, gpg: .notRegistered, failures: 3)
  let result = await ServiceRecovery.restore([.ssh, .gpg], using: mixed)
  #expect(result.restored == [.gpg])
  #expect(result.failures[.ssh] != nil)
  #expect(await mixed.attempts == [.ssh: 2, .gpg: 1])
}

@Test func serviceRecoveryTracksTheUpgradeBoundary() async {
  let client = FakeRegistrations(ssh: .enabled, gpg: .enabled)
  #expect(await ServiceRecovery.plan(using: client, changed: false, pending: []) == [])
  let plan = await ServiceRecovery.plan(using: client, changed: true, pending: [.ssh])
  #expect(plan == [.ssh, .gpg])
  await client.unregisterForUpdate(.ssh)
  await client.unregisterForUpdate(.gpg)
  // Restart the old app after an interrupted upgrade, with both services stopped.
  let interrupted = await ServiceRecovery.plan(using: client, changed: false, pending: plan)
  #expect(interrupted == plan)
  let result = await ServiceRecovery.restore(interrupted, using: client)
  #expect(result.restored == plan)
  #expect(await client.attempts == [.ssh: 1, .gpg: 1])
  #expect(await client.stops == [.ssh: 1, .gpg: 1])
}

@Test func disabledServicesStayDisabledAcrossUpgrades() async {
  for enabled in [[], [BackgroundAgent.gpg], [BackgroundAgent.ssh], [BackgroundAgent.ssh, .gpg]] {
    let client = FakeRegistrations(
      ssh: enabled.contains(.ssh) ? .enabled : .notRegistered,
      gpg: enabled.contains(.gpg) ? .enabled : .notRegistered)
    let plan = await ServiceRecovery.plan(using: client, changed: true, pending: [])
    let result = await ServiceRecovery.restore(plan, using: client)
    #expect(result.restored == enabled)
    #expect(await ServiceRecovery.enabled(client) == enabled)
    #expect(await client.stops.count == enabled.count)
  }
}

@Test func updateConsentAndVersionSkipping() {
  func action(
    _ version: String = "2.0.0", manual: Bool = false, checks: Bool = true, install: Bool = false,
    skipped: String? = nil
  ) -> UpdatePolicy.Action {
    UpdatePolicy.action(
      version: version, manual: manual, checks: checks, automaticInstall: install, skipped: skipped)
  }
  #expect(action() == .offer)
  #expect(action(checks: false, install: true) == .ignore)
  #expect(action(install: true) == .countdown)
  #expect(action(install: true, skipped: "2.0.0") == .ignore)
  #expect(action("2.0.1", install: true, skipped: "2.0.0") == .countdown)
  #expect(action(manual: true, checks: false, install: true, skipped: "2.0.0") == .offer)
}

@Test func updatePreflightRejectsUnwritableAndFullDisk() throws {
  #expect(throws: UpdateError.self) {
    try UpdatePolicy.preflight(size: 1024, available: 100, writable: true)
  }
  #expect(throws: UpdateError.self) {
    try UpdatePolicy.preflight(size: 1024, available: nil, writable: false)
  }
  try UpdatePolicy.preflight(size: 1024, available: 1_000_000_000, writable: true)
}

@Test func diagnosticsDistinguishRegistrationAndConnection() {
  #expect(ServiceDiagnostic(registration: .requiresApproval, socket: "idle").state == .approval)
  #expect(ServiceDiagnostic(registration: .enabled, socket: "running").state == .running)
  #expect(ServiceDiagnostic(registration: .enabled, socket: "other").state == .occupied)
  #expect(ServiceDiagnostic(registration: .enabled, socket: "unavailable").state == .starting)
  #expect(ServiceDiagnostic(registration: .notRegistered, socket: "idle").state == .off)
  #expect(ServiceDiagnostic(registration: .notRegistered, socket: "running").state == .occupied)
}

@MainActor @Test func failedRollbackPreservesPreviousApp() async throws {
  let root = try UpdateTools.workspace(in: .temporaryDirectory)
  defer { try? FileManager.default.removeItem(at: root) }
  let current = root.appendingPathComponent("app")
  let candidate = root.appendingPathComponent("candidate")
  try Data("original".utf8).write(to: current)
  try Data("replacement".utf8).write(to: candidate)
  do {
    try await UpdateInstaller.replace(current: current, candidate: candidate) { url in
      try FileManager.default.moveItem(at: url, to: root.appendingPathComponent("moved"))
      throw UpdateError.launch
    }
    Issue.record("Expected rollback failure")
  } catch UpdateError.rollback(let location) {
    #expect(location == candidate.path)
    #expect(try Data(contentsOf: candidate) == Data("original".utf8))
  }
}

@MainActor @Test func updatePreferencesAndPostponementAreIndependent() async throws {
  let suite = "test.update." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }
  let center = UpdateCenter(defaults: defaults)
  #expect(center.automatic && !center.automaticInstall)
  let installed = try #require(AppVersion("1.2.0"))
  let next = try sampleRelease("v2.0.0").newer(than: installed)
  center.available = next
  center.automaticInstall = true
  center.countdown = 60
  #expect(!center.tick())
  #expect(center.countdown == 59)
  center.countdown = 1
  #expect(center.tick())
  #expect(!center.tick())
  center.postpone(skip: false)
  #expect(center.countdown == nil && center.skipped == nil && center.available == nil)
  center.available = next
  center.postpone(skip: true)
  let reloaded = UpdateCenter(defaults: defaults)
  #expect(reloaded.automaticInstall && reloaded.skipped == "2.0.0")
  reloaded.countdown = 10
  reloaded.automatic = false
  #expect(reloaded.countdown == nil && !reloaded.automaticInstall)
  let off = UpdateCenter(defaults: defaults)
  #expect(!off.automatic && !off.automaticInstall)
}

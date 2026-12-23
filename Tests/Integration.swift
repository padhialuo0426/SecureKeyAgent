// SPDX-License-Identifier: Apache-2.0
import Darwin
// Run from the package root with swift Tests/Integration.swift
import Foundation

struct TestFailure: Error {
  let reason: String
  init(_ s: String) { reason = s }
}
let fm = FileManager.default
let root = URL(fileURLWithPath: fm.currentDirectoryPath)
func integration() throws {
  umask(0o077)
  let temp = URL(fileURLWithPath: "/tmp/ska-test-" + UUID().uuidString)
  try fm.createDirectory(at: temp, withIntermediateDirectories: false)
  defer { try? fm.removeItem(at: temp) }
  let app = temp.appendingPathComponent("secure-key-agent").path
  let vault = temp.appendingPathComponent("vault")
  let allow = vault.appendingPathComponent("fixture-approved")
  let sock = vault.appendingPathComponent("agent.sock").path
  func start(_ bin: String, _ args: [String], pipe: Pipe? = nil) throws -> Process {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: bin)
    p.arguments = args
    p.currentDirectoryURL = temp
    var env = ProcessInfo.processInfo.environment
    env["SSH_AUTH_SOCK"] = sock
    p.environment = env
    p.standardInput = FileHandle.nullDevice
    if let pipe { p.standardOutput = pipe }
    try p.run()
    return p
  }
  @discardableResult func run(_ bin: String, _ args: [String], ok: Bool = true) throws -> Data {
    let pipe = Pipe()
    let p = try start(bin, args, pipe: pipe)
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    guard p.terminationReason == .exit && (p.terminationStatus == 0) == ok else {
      throw TestFailure("\(args) status \(p.terminationStatus)")
    }
    return data
  }
  // Include every feature directory. Keep the fixture separate from the installed binary.
  let sourceRoot = root.appendingPathComponent("Sources/SecureKeyAgent")
  let sources = try fm.subpathsOfDirectory(atPath: sourceRoot.path)
    .filter { $0.hasSuffix(".swift") }
    .sorted()
    .map { sourceRoot.appendingPathComponent($0).path }
  try run(
    "/usr/bin/swiftc",
    [
      "-lbsm", "-swift-version", "6", "-target", "arm64-apple-macos26.0", "-D",
      "INTEGRATION_FIXTURE", "-o",
      app,
    ] + sources)
  try fm.createDirectory(at: vault, withIntermediateDirectories: false)
  try Data().write(to: allow)
  try run(app, ["ssh", "_mux", "demo", String(repeating: "a", count: 40)], ok: false)
  let defaults = try run(app, ["policy", "list"])
  guard String(decoding: defaults, as: UTF8.self).contains("L1 session · SSH 10 min · GPG 10 min")
  else { throw TestFailure("Wrong defaults") }
  try run(app, ["policy", "default", "auto"], ok: false)
  try run(app, ["policy", "default", "automatic"], ok: false)
  try run(app, ["policy", "default", "deny"])
  try fm.removeItem(at: allow)
  try run(app, ["policy", "default", "session"], ok: false)
  guard String(decoding: try run(app, ["policy", "default"]), as: UTF8.self).contains("L3 deny")
  else { throw TestFailure("Revoked downgrade persisted") }
  try Data().write(to: allow)
  try run(app, ["policy", "default", "session"])
  let policy = vault.appendingPathComponent("ssh-timeout.json")
  for value in ["1", "2", "5", "10", "30"] {
    try run(app, ["ssh", "timeout", value])
    let before = try Data(contentsOf: policy)
    try run(app, ["ssh", "lock"])
    guard try Data(contentsOf: policy) != before else { throw TestFailure("Revocation failed") }
    let status = try run(app, ["ssh", "timeout"])
    guard String(decoding: status, as: UTF8.self).contains(" " + value + " min ") else {
      throw TestFailure("Interval changed")
    }
  }
  for arg in ["0", "-1", "3", "11", "31", "5m"] {
    try run(app, ["ssh", "timeout", arg], ok: false)
  }
  for algorithm in ["mldsa44-ed25519", "ecdsa"] {
    try run(app, ["ssh", "generate", algorithm])
    try run(app, ["ssh", "generate", algorithm], ok: false)
    try run(vault.appendingPathComponent("askpass").path, [], ok: false)
    let agent = try start(app, ["ssh", "serve-local"])
    do {
      defer {
        if agent.isRunning { kill(agent.processIdentifier, SIGTERM) }
        agent.waitUntilExit()
      }
      for _ in 0..<200 {
        if fm.fileExists(atPath: sock) { break }
        usleep(10000)
      }
      guard fm.fileExists(atPath: sock) else { throw TestFailure("No socket") }
      try run(app, ["ssh", "serve-local"], ok: false)
      // A pending client must not occupy the signing listener or prevent pruning.
      let idle = socket(AF_UNIX, SOCK_STREAM, 0)
      guard idle >= 0 else { throw TestFailure("socket") }
      defer { close(idle) }
      var addr = sockaddr_un()
      addr.sun_family = sa_family_t(AF_UNIX)
      addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
      guard sock.utf8CString.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
        throw TestFailure("Socket path")
      }
      withUnsafeMutableBytes(of: &addr.sun_path) {
        $0.copyBytes(from: sock.utf8CString.map { UInt8(bitPattern: $0) })
      }
      let connected = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          connect(idle, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
      }
      guard connected == 0 else { throw TestFailure("Connect idle client") }
      let begin = ContinuousClock.now
      try run("/usr/bin/ssh-add", ["-l"])
      guard begin.duration(to: .now) < .seconds(5) else {
        throw TestFailure("Idle client blocked listener")
      }
      let test = ["-T", "vault/identity.pub"]
      try run("/usr/bin/ssh-add", test)
      try fm.removeItem(at: allow)
      try run("/usr/bin/ssh-add", test, ok: false)
      try Data().write(to: allow)
      try run("/usr/bin/ssh-add", test)
    }
    guard !fm.fileExists(atPath: sock) else { throw TestFailure("Socket left behind") }
    for name in ["SSH.json", "identity.pub", "identity"] {
      try fm.removeItem(at: vault.appendingPathComponent(name))
    }
    print("PASS · " + algorithm)
  }
  try run(app, ["gpg", "init"])
  let config = vault.appendingPathComponent("gpg/gpg-agent.conf")
  let originalConfig = try Data(contentsOf: config)
  try (originalConfig + Data("# changed".utf8)).write(to: config)
  try run(app, ["gpg", "init"], ok: false)
  try originalConfig.write(to: config)
  try run(app, ["gpg", "init"])
  try run(vault.appendingPathComponent("pinentry").path, [], ok: false)
  @discardableResult func gpg(_ args: [String], ok: Bool = true) throws -> Data {
    try run(app, ["gpg", "--batch", "--no-tty"] + args, ok: ok)
  }
  try gpg(["--homedir", "unused", "--list-keys"], ok: false)
  try gpg(["--quick-gen-key", "Test <test@example.invalid>", "brainpoolP512r1", "cert,sign", "1d"])
  let listing = String(decoding: try gpg(["--with-colons", "--list-keys"]), as: UTF8.self)
  guard
    let fp = listing.split(separator: "\n").first(where: { $0.hasPrefix("fpr:") })?.split(
      separator: ":"
    ).last
  else { throw TestFailure("Missing fingerprint") }
  try gpg(["--quick-add-key", String(fp), "ky1024_bp512", "encr", "1d"])
  let data = Data("temporary message".utf8)
  try data.write(to: temp.appendingPathComponent("message"))
  try gpg(["-r", String(fp), "-o", "msg.gpg", "--sign", "--encrypt", "message"])
  let decrypt = ["--decrypt", "msg.gpg"]
  guard try gpg(decrypt) == data else { throw TestFailure("Wrong plaintext") }
  try fm.removeItem(at: allow)
  let denied = try gpg(decrypt, ok: false)
  guard denied.isEmpty else { throw TestFailure("Unexpected plaintext") }
  try gpg(["--detach-sign", "message"], ok: false)
  try Data().write(to: allow)
  let status = String(
    decoding: try gpg(["--status-fd", "1", "-o", "plain"] + decrypt), as: UTF8.self)
  guard status.contains("VALIDSIG " + fp), status.contains("DECRYPTION_OKAY"),
    try Data(contentsOf: temp.appendingPathComponent("plain")) == data
  else { throw TestFailure("Recovery failed") }
  guard !fm.fileExists(atPath: vault.appendingPathComponent("gpg/S.gpg-agent").path) else {
    throw TestFailure("GPG socket remains")
  }
  print("PASS · GnuPG")
  let gpgPolicy = vault.appendingPathComponent("gpg-timeout.json")
  for n in ["1", "2", "5", "10", "30"] {
    try run(app, ["gpg", "timeout", n])
    let before = try Data(contentsOf: gpgPolicy)
    try run(app, ["gpg", "lock"])
    guard try Data(contentsOf: gpgPolicy) != before else {
      throw TestFailure("GPG revocation failed")
    }
  }
  try run(app, ["gpg", "timeout", "11"], ok: false)
  let agent = try start(app, ["gpg", "serve"])
  defer {
    if agent.isRunning { kill(agent.processIdentifier, SIGTERM) }
    agent.waitUntilExit()
  }
  for _ in 0..<300 {
    if fm.fileExists(atPath: vault.appendingPathComponent("gpg/S.gpg-agent").path) { break }
    usleep(10000)
  }
  guard try gpg(decrypt) == data else { throw TestFailure("Broker decrypt failed") }
  try gpg(["--detach-sign", "-o", "test.sig", "message"])
  try gpg(["--verify", "test.sig", "message"])
  try fm.removeItem(at: allow)
  try gpg(["-o", "refused.sig", "--detach-sign", "message"], ok: false)
  guard try gpg(decrypt, ok: false).isEmpty else {
    throw TestFailure("Broker permitted denied request")
  }
  try Data().write(to: allow)
  let fprs = String(decoding: try gpg(["--with-colons", "--list-keys"]), as: UTF8.self).split(
    separator: "\n"
  ).filter { $0.hasPrefix("fpr:") }.map { String($0.split(separator: ":").last!) }
  guard fprs.count == 2 else { throw TestFailure("Expected two GPG fingerprints") }
  try run(app, ["policy", "set", "gpg", fprs[1], "auto", "persistent"], ok: false)
  try run(app, ["policy", "set", "gpg", fprs[1], "deny"])
  guard try gpg(decrypt, ok: false).isEmpty else { throw TestFailure("L3 decrypted") }
  try gpg(["--detach-sign", "-o", "separate.sig", "message"])
  try run(app, ["policy", "set", "gpg", fprs[0], "deny"])
  try gpg(["--detach-sign", "-o", "blocked.sig", "message"], ok: false)
  try gpg(["--verify", "separate.sig", "message"])
  try run(app, ["policy", "reset", "gpg", fprs[1]])
  guard try gpg(decrypt) == data else { throw TestFailure("Subkey reset failed") }
  print("PASS · GPG proxy and per-key policies")
}
do { try integration() } catch {
  print("FAIL", error)
  exit(1)
}

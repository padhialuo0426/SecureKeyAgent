// SPDX-License-Identifier: Apache-2.0
import Darwin
// Run from the package root with swift Tests/Integration/Services.swift
import Foundation

struct TestFailure: Error {
  let reason: String
  init(_ s: String) { reason = s }
}
let fm = FileManager.default
let root = URL(fileURLWithPath: fm.currentDirectoryPath)
func integration() throws {
  umask(0o077)
  let work = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
  let temp = work.appendingPathComponent("test app")
  try fm.createDirectory(at: temp, withIntermediateDirectories: true)
  defer { try? fm.removeItem(at: work) }
  let bundled = CommandLine.arguments.contains("--bundled")
  if bundled {
    let contents = root.appendingPathComponent(".build/SecureKeyAgent.app/Contents")
    try fm.copyItem(
      at: contents.appendingPathComponent("Frameworks"),
      to: work.appendingPathComponent("Frameworks"))
    for tool in ["gpg", "gpg-agent"] {
      try fm.copyItem(
        at: contents.appendingPathComponent("Helpers/" + tool),
        to: temp.appendingPathComponent(tool))
    }
  }
  let app = temp.appendingPathComponent("secure-key-agent").path
  let vault = temp.appendingPathComponent("vault")
  let allow = vault.appendingPathComponent("fixture-approved")
  var sock = vault.appendingPathComponent("agent.sock").path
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
  let sourceRoot = root.appendingPathComponent("Sources/Agent")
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
    ] + (bundled ? ["-D", "BUNDLED_GPG_TEST"] : []) + sources + [
      root.appendingPathComponent("Sources/Shared/KeyModel.swift").path
    ])
  if bundled {
    for name in ["askpass", "job-askpass", "named-askpass", "pinentry"] {
      try fm.createSymbolicLink(
        atPath: temp.appendingPathComponent(name).path, withDestinationPath: "secure-key-agent")
    }
  }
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
    try run((bundled ? temp : vault).appendingPathComponent("askpass").path, [], ok: false)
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
  for (kind, size) in [
    ("ed25519", 0), ("rsa", 2048), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521),
    ("mldsa44-ed25519", 0),
  ] {
    let name = "demo-" + kind + String(size)
    let args = ["keys", "ssh", name, kind, String(size)]
    guard try run(app, args) == Data(("named:" + name + "\n").utf8) else {
      throw TestFailure("Missing named key receipt")
    }
    try run(app, args, ok: false)
    try run(app, ["keys", "check", "named:" + name])
    if kind == "rsa" {
      try run(app, ["policy", "set", "named", name, "session"])
      let row = try run(app, ["policy", "list"])
      guard
        String(decoding: row, as: UTF8.self).split(separator: "\n").contains(where: {
          $0.hasPrefix("named " + name + " · ") && $0.hasSuffix("L1 session")
        })
      else { throw TestFailure("RSA session policy") }
    }
    let pub = try run(app, ["keys", "public", "named:" + name])
    try pub.write(to: temp.appendingPathComponent("named.pub"))
    sock = String(decoding: try run(app, ["keys", "socket", name]), as: UTF8.self)
      .trimmingCharacters(in: .newlines)
    guard sock.hasPrefix(vault.path + "/n-") else { throw TestFailure("Named socket path") }
    let server = try start(app, ["keys", "serve", name])
    defer {
      if server.isRunning { kill(server.processIdentifier, SIGTERM) }
      server.waitUntilExit()
    }
    for _ in 0..<200 {
      if fm.fileExists(atPath: sock) { break }
      usleep(10000)
    }
    try run("/usr/bin/ssh-add", ["-T", "named.pub"])
    try run(app, ["policy", "set", "named", name, "deny"])
    let policyRows = String(decoding: try run(app, ["policy", "list"]), as: UTF8.self)
    guard
      policyRows.split(separator: "\n").contains(where: {
        $0.hasPrefix("named " + name + " · ") && $0.hasSuffix("L3 deny")
      })
    else { throw TestFailure("Policy list omitted named key") }
    try run("/usr/bin/ssh-add", ["-T", "named.pub"], ok: false)
    guard try run(app, ["keys", "public", "named:" + name]) == pub else {
      throw TestFailure("Public key changed under deny")
    }
    print("PASS · named " + name)
  }
  do {
    let name = "demo-ed255190"
    try run(app, ["policy", "reset", "named", name])
    try run(app, ["_service", "prepare", "ssh", "named:" + name])
    try run(app, ["_service", "prepare", "ssh", "job:unknown"], ok: false)
    sock = vault.appendingPathComponent("agent.sock").path
    try run(app, ["keys", "public", "named:" + name]).write(
      to: temp.appendingPathComponent("named.pub"))
    let service = try start(app, ["_service", "run", "ssh"])
    defer {
      if service.isRunning { kill(service.processIdentifier, SIGTERM) }
      service.waitUntilExit()
    }
    for _ in 0..<250 {
      if fm.fileExists(atPath: sock) { break }
      usleep(10000)
    }
    guard try run(app, ["_service", "status", "ssh"]) == Data("running\n".utf8) else {
      throw TestFailure("SSH service status")
    }
    try run("/usr/bin/ssh-add", ["-T", "named.pub"])
    print("PASS · SSH background service with a named key")
  }
  let namedItems =
    try JSONSerialization.jsonObject(with: run(app, ["keys", "list"])) as? [String: Any]
  guard
    let named = (namedItems?["keys"] as? [[String: Any]])?.first(where: {
      $0["id"] as? String == "named:demo-rsa2048"
    }),
    let fingerprint = named["fingerprint"] as? String
  else { throw TestFailure("RSA missing") }
  let originalRSA = vault.appendingPathComponent("named-ssh/demo-rsa2048/identity")
  let protectedBytes = try Data(contentsOf: originalRSA)
  let exportFile = temp.appendingPathComponent("export-test")
  let plain = ["_export", "plaintext", "named:demo-rsa2048", fingerprint, exportFile.path]
  try run(app, plain + ["EXPORT PLAINTEXT"], ok: false)  // L3
  try run(app, ["policy", "set", "named", "demo-rsa2048", "always"])
  try run(app, plain + ["wrong"], ok: false)
  guard !fm.fileExists(atPath: exportFile.path) else { throw TestFailure("Unexpected export") }
  try run(app, plain + ["EXPORT PLAINTEXT"])
  try run(app, plain + ["EXPORT PLAINTEXT"], ok: false)
  let checkPublic = try run("/usr/bin/ssh-keygen", ["-y", "-P", "", "-f", exportFile.path])
  let publicRSA = try run(app, ["keys", "public", "named:demo-rsa2048"])
  guard
    checkPublic.split(separator: 32).prefix(2).elementsEqual(
      publicRSA.split(separator: 32).prefix(2)),
    try Data(contentsOf: originalRSA) == protectedBytes
  else { throw TestFailure("RSA export mismatch") }
  try fm.removeItem(at: exportFile)
  try run(app, ["_export", "database", "named:demo-rsa2048", fingerprint, "rsa.skalibrary"])
  print(
    "PASS · temporary RSA private export, policy, confirmation, no overwrite and original preservation"
  )
  try run(app, ["_delete", "named:demo-rsa2048", "wrong"], ok: false)
  try fm.removeItem(at: allow)
  try run(app, ["_delete", "named:demo-rsa2048", fingerprint], ok: false)
  try Data().write(to: allow)
  try run(app, ["_delete", "named:demo-rsa2048", fingerprint])
  try run(app, ["keys", "public", "named:demo-rsa2048"], ok: false)
  print("PASS · RSA L1 and confirmed removal")
  try run(app, ["_service", "prepare", "gpg"])
  let config = vault.appendingPathComponent("gpg/gpg-agent.conf")
  let originalConfig = try Data(contentsOf: config)
  try (originalConfig + Data("# changed".utf8)).write(to: config)
  try run(app, ["gpg", "init"], ok: false)
  try originalConfig.write(to: config)
  try run(app, ["gpg", "init"])
  try run((bundled ? temp : vault).appendingPathComponent("pinentry").path, [], ok: false)
  @discardableResult func gpg(_ args: [String], ok: Bool = true) throws -> Data {
    try run(app, ["gpg", "--batch", "--no-tty"] + args, ok: ok)
  }
  try gpg(["--homedir", "unused", "--list-keys"], ok: false)
  let primaryReceipt = try run(
    app, ["keys", "gpg", "Test <test@example.invalid>", "brainpoolP512r1", "0", "cert,sign", "1d"])
  let listing = String(decoding: try gpg(["--with-colons", "--list-keys"]), as: UTF8.self)
  guard
    let fp = listing.split(separator: "\n").first(where: { $0.hasPrefix("fpr:") })?.split(
      separator: ":"
    ).last
  else { throw TestFailure("Missing fingerprint") }
  guard primaryReceipt == Data(("gpg:" + fp + "\n").utf8) else {
    throw TestFailure("Primary receipt")
  }
  let subReceipt = try run(app, ["keys", "subkey", String(fp), "ky1024_bp512", "0", "encr", "1d"])
  let inventory =
    try JSONSerialization.jsonObject(with: run(app, ["keys", "list"])) as? [String: Any]
  let items = (inventory?["keys"] as? [[String: Any]])?.filter {
    $0["provider"] as? String == "gpg"
  }
  guard let items, items.count == 2, items[1]["parent"] as? String == String(fp),
    let id = items[1]["id"] as? String, subReceipt == Data((id + "\n").utf8),
    try run(app, ["keys", "public", id]).starts(
      with: Data("-----BEGIN PGP PUBLIC KEY BLOCK-----".utf8))
  else { throw TestFailure("GPG inventory or public certificate failed") }
  try run(app, ["keys", "subkey", String(fp), "ky1024_bp512", "0", "sign", "1d"], ok: false)
  try run(app, ["keys", "ssh", "../outside", "ed25519", "0"], ok: false)
  try run(app, ["keys", "enclave", "unsafe", "unknown"], ok: false)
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
  let agent = try start(app, ["_service", "run", "gpg"])
  defer {
    if agent.isRunning { kill(agent.processIdentifier, SIGTERM) }
    agent.waitUntilExit()
  }
  for _ in 0..<300 {
    if fm.fileExists(atPath: vault.appendingPathComponent("gpg/S.gpg-agent").path) { break }
    usleep(10000)
  }
  guard try run(app, ["_service", "status", "gpg"]) == Data("running\n".utf8) else {
    throw TestFailure("GPG service status")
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
  let catalog = String(decoding: try run(app, ["keys", "catalog"]), as: UTF8.self)
  if catalog.contains("ietf27") {
    try run(
      app, ["keys", "gpg", "Format <format@example.invalid>", "ietf27", "0", "cert,sign", "1d"])
    let table = String(
      decoding: try gpg(["--allow-9980", "--with-colons", "--list-keys", "format@example.invalid"]),
      as: UTF8.self)
    guard
      let owner = table.split(separator: "\n").first(where: { $0.hasPrefix("fpr:") })?.split(
        separator: ":"
      ).last
    else { throw TestFailure("RFC primary") }
    try run(app, ["keys", "subkey", String(owner), "mlk768", "0", "encr", "1d"])
    try gpg([
      "--allow-9980", "-u", String(owner), "-r", String(owner), "-o", "rfc.gpg", "--sign",
      "--encrypt", "message",
    ])
    guard try gpg(["--allow-9980", "--decrypt", "rfc.gpg"]) == data else {
      throw TestFailure("RFC round trip")
    }
    print("PASS · GnuPG RFC 9580/9980")
  }
  try run(app, ["policy", "reset", "gpg", fprs[0]])
  try run(app, ["_export", "database", "gpg:" + fprs[1], fprs[1], "selected.skalibrary"])
  try run(
    app, ["_export", "plaintext", "gpg:" + fprs[1], fprs[1], "not-created", "EXPORT PLAINTEXT"],
    ok: false)
  print("PASS · selected GPG database export")
  for archive in ["rsa", "selected"] {
    let home = work.appendingPathComponent(archive)
    let restoreVault = home.appendingPathComponent("vault")
    try fm.createDirectory(at: restoreVault, withIntermediateDirectories: true)
    let restore = home.appendingPathComponent("secure-key-agent")
    try fm.copyItem(atPath: app, toPath: restore.path)
    if bundled {
      for name in ["gpg", "gpg-agent", "named-askpass", "pinentry"] {
        try fm.copyItem(
          at: temp.appendingPathComponent(name), to: home.appendingPathComponent(name))
      }
    }
    try Data().write(to: restoreVault.appendingPathComponent("fixture-approved"))
    try run(restore.path, ["_library", "restore", archive + ".skalibrary"])
    let restored =
      try JSONSerialization.jsonObject(with: run(restore.path, ["keys", "list"])) as? [String: Any]
    guard let list = restored?["keys"] as? [[String: Any]] else {
      throw TestFailure("No restored keys")
    }
    if archive == "rsa" {
      guard list.count == 1, list[0]["fingerprint"] as? String == fingerprint else {
        throw TestFailure("RSA archive scope")
      }
      try run(restore.path, ["keys", "check", "named:demo-rsa2048"])
    } else {
      let privateKeys = list.filter { ($0["hasPrivateMaterial"] as? Bool) == true }
      guard privateKeys.count == 1, privateKeys[0]["fingerprint"] as? String == fprs[1],
        try run(restore.path, ["gpg", "--batch", "--no-tty", "--decrypt", "msg.gpg"]) == data
      else { throw TestFailure("GPG private subkey archive scope") }
    }
  }
  print("PASS · isolated per-key restore, RSA pair verification and GPG subkey decryption")
  try run(app, ["_delete", "gpg:" + fprs[0], fprs[0]], ok: false)
  try run(app, ["_delete", "gpg:" + fprs[1], fprs[1]])
  try run(app, ["keys", "public", "gpg:" + fprs[0]])
  try run(app, ["keys", "public", "gpg:" + fprs[1]], ok: false)
  try run(app, ["_delete", "gpg:" + fprs[0], fprs[0]])
  try run(app, ["keys", "public", "gpg:" + fprs[0]], ok: false)
  print("PASS · subkey-only and primary removal")
}
do { try integration() } catch {
  print("FAIL", error)
  exit(1)
}

import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation

struct GPGKey: Equatable {
  let fingerprint: String
  let grips: [String]
  var target: String { "gpg/" + fingerprint }
  static func keys(_ data: Data) -> [GPGKey] {
    var result = [GPGKey]()
    var fingerprint: String?
    for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
      let cols = line.split(separator: ":", omittingEmptySubsequences: false)
      if ["pub", "sub", "sec", "ssb"].contains(cols[0]) { fingerprint = nil }
      guard cols.count > 9 else { continue }
      let value = String(cols[9]).uppercased()
      if cols[0] == "fpr", [40, 64].contains(value.count), value.allSatisfy(\.isHexDigit) {
        fingerprint = value
      }
      if cols[0] == "grp", let fp = fingerprint {
        let grips = value.split(whereSeparator: { !$0.isHexDigit }).map(String.init)
        if (1...2).contains(grips.count), grips.allSatisfy({ $0.count == 40 }) {
          result.append(Self(fingerprint: fp, grips: grips))
        }
        fingerprint = nil
      }
    }
    return result
  }
  static func list() throws -> [Self] {
    guard fm.fileExists(atPath: gpgHome.appendingPathComponent("pubring.kbx").path) else {
      return []
    }
    let p = Process()
    let pipe = Pipe()
    p.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg"))
    p.environment = childEnv
    p.arguments = [
      "--no-options", "--no-autostart", "--no-auto-check-trustdb", "--homedir", gpgHome.path,
      "--batch", "--no-tty", "--with-colons", "--with-keygrip", "--list-keys",
    ]
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = pipe
    p.standardError = FileHandle.nullDevice
    try p.run()
    let rows = try pipe.fileHandleForReading.readToEnd() ?? Data()
    p.waitUntilExit()
    try require(p.terminationStatus == 0, "Cannot read public key metadata")
    return keys(rows)
  }
  static func resolve(_ fp: String) throws -> Self {
    let matches = try list().filter { $0.fingerprint == fp.uppercased() }
    guard matches.count == 1 else { throw Failure("Use a full GPG primary or subkey fingerprint") }
    return matches[0]
  }
}

enum PolicyCommand {
  static func list() throws {
    let rules = try PolicyStore.load()
    out(
      "Default · " + rules.standard.label
        + " · SSH \(rules.sshMinutes) min · GPG \(rules.gpgMinutes) min")
    func temporary(_ gpg: Bool) throws -> Set<String> {
      guard fm.fileExists(atPath: TemporaryGrants.path(gpg)) else { return [] }
      return Set(try TemporaryGrants.request(gpg, "list").split(separator: "\n").map(String.init))
    }
    let ssh = try temporary(false)
    let gpg = try temporary(true)
    for name in try SSHKeychain.names() {
      let id = try SSHKeychain.read(name).identity
      let level = rules.effective(id.target)
      out(
        "ssh \(name) · \(id.fingerprint) · "
          + (ssh.contains(id.target)
            ? "L0 auto temporary" : level.label + (level == .auto ? " persistent" : "")))
    }
    for key in try GPGKey.list() {
      let temp =
        rules.gpgLevel(key.grips) != .deny && gpg.contains(key.grips.joined(separator: "+"))
      out(
        "gpg \(key.fingerprint) · " + (temp ? "L0 auto temporary" : rules.gpgLevel(key.grips).label)
      )
    }
    for pair in [("native/signing", SecureEnclaveSigner.handle), ("local/identity", identity)]
    where fm.fileExists(atPath: pair.1.path) {
      out(pair.0 + " · " + rules.effective(pair.0).label)
    }
    for name in try KeyManagerCLI.entries(NamedSSH.root) {
      let identity = try NamedSSH.read(name)
      out(
        "named " + name + " · " + identity.fingerprint + " · "
          + rules.effective("named/" + identity.fingerprint).label)
    }
    for name in try KeyManagerCLI.entries(EnclaveKey.folder, extension: ".json") {
      let key = try EnclaveKey.read(name)
      out(
        "enclave " + name + " · " + KeyManagerCLI.fingerprint(key.publicBytes) + " · "
          + rules.effective(key.target).label)
    }
    try AutomationJob.list(rules)
  }
  static func main(_ args: [String]) throws {
    switch args.first {
    case "list" where args.count == 1: return try list()
    case "timeout" where args.count <= 2:
      return try PolicyStore.duration(args.dropFirst().first, ssh: true, gpg: true)
    case "default" where args.count == 1:
      out(try PolicyStore.load().standard.label)
      return
    case "default" where args.count == 2:
      guard let next = AccessLevel(rawValue: args[1]), next != .auto else {
        throw Failure("Default: session, always, deny")
      }
      try PolicyStore.change("default → " + next.label) { $0.standard = next }
      out("Default · " + next.label)
      return
    default: break
    }
    let reset = args.first == "reset"
    try require(
      (reset && args.count == 3) || (args.first == "set" && (4...5).contains(args.count)), usage)
    let kind = args[1]
    let name = args[2]
    let level = reset ? nil : AccessLevel(rawValue: args[3])
    try require(reset || level != nil, "Unknown policy")
    let lifespan = args.count == 5 ? args[4] : "temporary"
    try require(
      args.count < 5 || (level == .auto && ["temporary", "persistent"].contains(lifespan)), usage)
    var target: String
    var grips = [String]()
    var record: SSHRecord?
    switch kind {
    case "ssh":
      let r = try SSHKeychain.read(name)
      target = r.identity.target
      record = r
    case "gpg":
      let k = try GPGKey.resolve(name)
      target = k.target
      grips = k.grips
    case "named", "enclave":
      try require(
        reset || level == .always || level == .deny,
        "Only always or deny for hardware and named keys")
      if kind == "named" {
        target = "named/" + (try NamedSSH.read(name).fingerprint)
      } else {
        target = try EnclaveKey.read(name).target
      }
    case "job":
      try require(level == .deny || level == .auto, "Job policies: auto or deny")
      try require(args.count == 4, "Jobs are persistent")
      return try AutomationJob.update(name, enable: level == .auto)
    case "local" where name == "identity", "native" where name == "signing":
      try require(
        reset || level == .always || level == .deny, "Only always or deny for standalone keys")
      target = kind + "/" + name
    default: throw Failure("Unknown policy target")
    }
    if level == .auto && lifespan == "temporary" {
      let rules = try PolicyStore.load()
      try rules.requireUsable(target, grips: grips)
      try require(
        rules.effective(target) != .auto,
        "Already persistent; reset the rule before using temporary auto")
      try PolicyConsent.warning(kind == "gpg" ? target : name + " " + target, persistent: false)
      let expected = kind == "gpg" ? grips.joined(separator: "+") : target
      let response = try TemporaryGrants.request(kind == "gpg", TemporaryGrants.grantRequest(name))
      try require(response == expected, "Grant confirmation mismatch")
      out(target + " · L0 auto temporary")
      return
    }
    if level == .auto {
      guard let record else { throw Failure("Persistent auto is only available for SSH") }
      try PolicyStore.change(target + " → auto", verifiedByKey: true) { state in
        let envelope = try Automation.persistent(record)
        state.rules[target] = KeyRule(level: .auto, label: name, signingEnvelope: envelope)
      }
    } else {
      try PolicyStore.change(target + " → " + (level?.label ?? "inherit")) { state in
        if let level {
          state.rules[target] = KeyRule(level: level, label: name, grips: grips)
        } else {
          state.rules.removeValue(forKey: target)
        }
        state.revision = UUID()
      }
    }
    let updated = try PolicyStore.load()
    let actual = grips.isEmpty ? updated.effective(target) : updated.gpgLevel(grips)
    out(target + " · " + actual.label + (actual == .auto ? " persistent" : ""))
  }
}

import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation

struct GPGKey: Equatable {
  let fingerprint: String
  let grips: [String]
  var revoked = false
  var target: String { "gpg/" + fingerprint }
  static func keys(_ data: Data) -> [GPGKey] {
    var result = [GPGKey]()
    var fingerprint: String?
    var revoked = false
    var parentRevoked = false
    for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
      let cols = line.split(separator: ":", omittingEmptySubsequences: false)
      if ["pub", "sub", "sec", "ssb"].contains(cols[0]) {
        fingerprint = nil
        let invalid = cols.count > 1 && cols[1] == "r"
        if cols[0] == "pub" || cols[0] == "sec" { parentRevoked = invalid }
        revoked = parentRevoked || invalid
      }
      guard cols.count > 9 else { continue }
      let value = String(cols[9]).uppercased()
      if cols[0] == "fpr", [40, 64].contains(value.count), value.allSatisfy(\.isHexDigit) {
        fingerprint = value
      }
      if cols[0] == "grp", let fp = fingerprint {
        let grips = value.split(whereSeparator: { !$0.isHexDigit }).map(String.init)
        if (1...2).contains(grips.count), grips.allSatisfy({ $0.count == 40 }) {
          result.append(Self(fingerprint: fp, grips: grips, revoked: revoked))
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
    return keys(
      try ManagedGPG.publicData([
        "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys", "--list-keys",
      ]))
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
      out(
        pair.0 + " · "
          + (ssh.contains(pair.0) ? "L0 auto temporary" : rules.effective(pair.0).label))
    }
    for name in try KeyManagerCLI.entries(NamedSSH.root) {
      let identity = try NamedSSH.read(name)
      out(
        "named " + name + " · " + identity.fingerprint + " · "
          + (ssh.contains("named/" + identity.fingerprint)
            ? "L0 auto temporary" : rules.effective("named/" + identity.fingerprint).label))
    }
    for name in try KeyManagerCLI.entries(EnclaveKey.folder, extension: ".json") {
      let key = try EnclaveKey.read(name)
      out(
        "enclave " + name + " · " + KeyManagerCLI.fingerprint(key.publicBytes) + " · "
          + rules.effective(key.target).label)
    }
    try AutomationJob.list(rules)
  }
  static func main(_ args: [String], desktop: DesktopGrant? = nil) throws {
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
    var protectedKey: ProtectedIdentity?
    var selector = name
    var display = name
    var fingerprint = name
    switch kind {
    case "ssh":
      let r = try SSHKeychain.read(name)
      target = r.identity.target
      record = r
      fingerprint = r.identity.fingerprint
    case "gpg":
      let k = try GPGKey.resolve(name)
      target = k.target
      grips = k.grips
      if level == .auto {
        try require(!k.revoked, "Revoked GPG key")
        try require(
          k.grips.allSatisfy {
            fm.fileExists(
              atPath: gpgHome.appendingPathComponent("private-keys-v1.d/" + $0 + ".key").path)
          }, "No local GPG private key")
        protectedKey = try .gpg(k)
      }
    case "named", "local":
      if kind == "local" { try require(name == "identity", "Unknown local identity") }
      let id = try kind == "named" ? NamedSSH.read(name) : SSHAgent.localIdentity()
      target = kind == "named" ? "named/" + id.fingerprint : "local/identity"
      selector = kind + ":" + name
      display = name + " " + id.fingerprint
      fingerprint = id.fingerprint
      if level == .auto { protectedKey = try .ssh(id, local: kind == "local") }
    case "enclave":
      try require(
        reset || level == .always || level == .deny,
        "This Secure Enclave key requires user presence")
      target = try EnclaveKey.read(name).target
    case "job":
      try require(level == .deny || level == .auto, "Job policies: auto or deny")
      try require(args.count == 4, "Jobs are persistent")
      return try AutomationJob.update(name, enable: level == .auto)
    case "native" where name == "signing":
      try require(
        reset || level == .always || level == .deny, "Only always or deny for standalone keys")
      target = kind + "/" + name
    default: throw Failure("Unknown policy target")
    }
    if level == .auto {
      let rules = try PolicyStore.load()
      try rules.requireUsable(target, grips: grips)
      if let desktop {
        try require(desktop.fingerprint == fingerprint, "Key changed")
      }
    }
    if level == .auto && lifespan == "temporary" {
      let rules = try PolicyStore.load()
      try require(
        rules.effective(target) != .auto,
        "Already persistent; reset the rule before using temporary auto")
      try PolicyConsent.warning(display + " " + target, persistent: false, desktop: desktop)
      let expected = kind == "gpg" ? grips.joined(separator: "+") : target
      let response = try TemporaryGrants.request(
        kind == "gpg", TemporaryGrants.grantRequest(selector))
      try require(response == expected, "Grant confirmation mismatch")
      out(target + " · L0 auto temporary")
      return
    }
    if level == .auto {
      try PolicyStore.change(target + " → auto", verifiedByKey: true) { state in
        try state.requireUsable(target, grips: grips)
        let envelope: Envelope
        if let record {
          envelope = try Automation.persistent(record, desktop: desktop)
        } else if let protectedKey, protectedKey.target == target {
          try PolicyConsent.warning(display, persistent: true, desktop: desktop)
          let material = try protectedKey.authorizeUse(label: display)
          envelope = try Automation.wrap(material, binding: protectedKey.binding)
        } else {
          throw Failure("Unattended use not available")
        }
        state.rules[target] = KeyRule(
          level: .auto, label: name, grips: grips, signingEnvelope: envelope)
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

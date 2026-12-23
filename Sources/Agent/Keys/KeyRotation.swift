// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum KeyRotation {
  static func select(_ args: [String], from keys: [KeyInfo]) throws -> (KeyInfo, KeyInfo) {
    guard args.count == 6,
      let old = keys.first(where: { $0.id == args[1] && $0.fingerprint == args[2] }),
      let next = keys.first(where: { $0.id == args[3] && $0.fingerprint == args[4] }),
      old.acceptsReplacement(next),
      (args[0] == "check" && args[5].isEmpty)
        || (args[0] == "retire" && old.provider != .gpg
          && args[5] == "RETIRE " + old.fingerprint.suffix(8))
    else { throw Failure("Refresh and verify both rotation fingerprints.") }
    return (old, next)
  }

  static func main(_ args: [String]) throws {
    #if !INTEGRATION_FIXTURE
      try DesktopGrant.verifyParent(of: getpid())
    #endif
    let state = try PolicyStore.load()
    let keys = try KeyManagerCLI.inventory().keys
    let (old, next) = try select(args, from: keys)
    if let parent = next.parent {
      guard let owner = keys.first(where: { $0.fingerprint == parent }), !owner.isRevoked,
        (owner.expires ?? 0) == 0 || Double(owner.expires ?? 0) > Date.now.timeIntervalSince1970
      else { throw Failure("Renew the primary certificate first") }
    }
    var proof = try verify(next)
    if old.provider == .gpg && old.parent == nil {
      let previous = keys.filter { $0.parent == old.fingerprint && $0.canRotate }
      let replacements = keys.filter {
        $0.parent == next.fingerprint && $0.canRotate
          && (($0.expires ?? 0) == 0 || Double($0.expires ?? 0) > Date.now.timeIntervalSince1970)
      }
      let required = Set(previous.flatMap(\.roles))
      let offered = Set(replacements.flatMap(\.roles) + next.roles)
      try require(
        required.isSubset(of: offered),
        "Add matching subkeys to the replacement certificate before retiring the original.")
      for sub in replacements where !required.isDisjoint(with: sub.roles) {
        if try verify(sub) == "metadata" { proof = "metadata" }
      }
    }
    try PolicyStore.check(state)
    _ = try select(args, from: KeyManagerCLI.inventory().keys)
    if args[0] == "check" {
      out(proof)
      return
    }
    try PolicyConsent.authenticate("L3 · " + old.fingerprint + " → " + next.fingerprint)
    let target: String
    switch old.protection {
    case "local": target = "local/identity"
    case "native": target = "native/signing"
    case "named", "ssh", "enclave": target = old.protection + "/" + old.fingerprint
    default: throw Failure("Use OpenPGP certificate management")
    }
    try PolicyStore.change("L3 · " + old.fingerprint, verifiedByKey: true) { rules in
      try require(rules == state, "Policy changed")
      _ = try select(args, from: KeyManagerCLI.inventory().keys)
      rules.rules[target] = KeyRule(level: .deny, label: old.fingerprint)
    }
  }

  static func verify(_ key: KeyInfo) throws -> String {
    if key.provider == .gpg { return try verifyGPG(key) }
    if key.provider == .enclave {
      let item = try EnclaveKey.read(key.name)
      try require(
        KeyManagerCLI.fingerprint(item.publicBytes) == key.fingerprint, "Hardware key changed")
      try item.approved { try item.check(ctx: $0) }
      return "pair"
    }
    func check(_ id: SSHIdentity, _ socket: AgentSocket) throws {
      try require(id.fingerprint == key.fingerprint, "Key changed")
      try socket.sendPacket(Data([11]))
      try require(
        socket.packet().starts(with: Data([12]) + SSHFrame.number(1) + SSHFrame.field(id.blob)),
        "Public key mismatch")
      let flags: Int = id.algorithm == "ssh-rsa" ? 4 : 0
      let challenge = Data(("SecureKeyAgent rotation check " + UUID().uuidString).utf8)
      try socket.sendPacket(
        Data([13]) + SSHFrame.field(id.blob) + SSHFrame.field(challenge) + SSHFrame.number(flags))
      try require(socket.packet(timeout: 180).first == 14, "SSH signing check failed")
    }
    switch key.protection {
    case "named":
      let identity = try NamedSSH.read(key.name)
      try NamedSSH.withKey(identity) { try check(identity, $0) }
    case "ssh":
      let record = try SSHKeychain.read(key.name)
      try record.withOpenedKey(for: .sign(nil)) { data in
        try PrivateAgent.withKey(data, wipeAfterWrite: true) { try check(record.identity, $0) }
      }
    case "local":
      let id = try SSHAgent.localIdentity()
      try SSHAgent.encrypted(identity)
      try SSHImport.withFile(identity) { data in
        try PrivateAgent.withKey(data, wipeAfterWrite: true, local: true) { try check(id, $0) }
      }
    default: throw Failure("Unsupported SSH replacement")
    }
    return "sign"
  }

  private static func verifyGPG(_ key: KeyInfo) throws -> String {
    let dir = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot prepare verification")
    defer { try? fm.removeItem(at: dir) }
    let challenge = Data(("SecureKeyAgent local rotation check " + UUID().uuidString).utf8)
    let source = dir.appendingPathComponent("message")
    try challenge.write(to: source, options: .withoutOverwriting)
    let options =
      ["--batch", "--no-tty", "--no-auto-key-retrieve", "--no-auto-check-trustdb"]
      + (ManagedGPG.supportsIETF ? ["--allow-9980"] : [])
    let selector = key.fingerprint + "!"
    if key.roles.contains("sign") {
      let sig = dir.appendingPathComponent("signature").path
      try GPGAgent.execute(
        options + ["--local-user", selector, "--output", sig, "--detach-sign", source.path])
      let status = try ManagedGPG.publicData(["--status-fd", "1", "--verify", sig, source.path])
      try require(
        String(decoding: status, as: UTF8.self).contains(
          "[GNUPG:] VALIDSIG " + key.fingerprint + " "), "Wrong signing key")
    }
    if key.roles.contains("encr") {
      let encrypted = dir.appendingPathComponent("encrypted").path
      let copy = dir.appendingPathComponent("decrypted")
      try GPGAgent.execute(
        options + [
          "--trust-model", "always", "--recipient", selector, "--output", encrypted, "--encrypt",
          source.path,
        ])
      try GPGAgent.execute(options + ["--output", copy.path, "--decrypt", encrypted])
      try require(Data(contentsOf: copy) == challenge, "Decryption check failed")
    }
    if key.roles.contains("sign") || key.roles.contains("encr") { return "pair" }
    // Certification-only and authentication-only keys require a real external use test.
    let data = try ManagedGPG.publicData([
      "--with-colons", "--with-keygrip", "--list-secret-keys", key.parent ?? key.fingerprint,
    ])
    try require(
      GPGKey.keys(data).contains { $0.fingerprint == key.fingerprint && !$0.revoked },
      "No usable secret key")
    return "metadata"
  }
}

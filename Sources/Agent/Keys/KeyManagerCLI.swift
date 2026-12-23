// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum KeyManagerCLI {
  static func fingerprint(_ data: Data) -> String {
    "SHA256:"
      + Data(SHA256.hash(data: data)).base64EncodedString().replacingOccurrences(of: "=", with: "")
  }
  static func validateBits(_ algorithm: Algorithm, _ size: Int) throws {
    if algorithm.sizes.isEmpty {
      try require(size == 0, "This algorithm has a fixed size")
    } else {
      try require(algorithm.sizes.contains(size), "Unsupported size for " + algorithm.title)
    }
  }
  static func entries(_ folder: URL, extension suffix: String? = nil) throws -> [String] {
    guard fm.fileExists(atPath: folder.path) else { return [] }
    try secureDirectory(folder)
    return try fm.contentsOfDirectory(atPath: folder.path).sorted().compactMap { file in
      guard !file.hasPrefix(".") else { return nil }
      if let suffix { return file.hasSuffix(suffix) ? String(file.dropLast(suffix.count)) : nil }
      return file
    }
  }
  static func inventory(live: Bool = false) throws -> Inventory {
    let rules = try PolicyStore.load()
    var keys = [KeyInfo]()
    var warnings = [String]()
    func add(_ kind: String, _ id: SSHIdentity, level: AccessLevel) {
      let names = [
        "ssh-mldsa44-ed25519": "ML-DSA-44 + Ed25519", "ssh-ed25519": "Ed25519",
        "ecdsa-sha2-nistp521": "ECDSA P-521", "ecdsa-sha2-nistp384": "ECDSA P-384",
        "ecdsa-sha2-nistp256": "ECDSA P-256", "ssh-rsa": "RSA",
        "sk-ssh-ed25519@openssh.com": "Ed25519 · FIDO",
        "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA P-256 · FIDO",
      ]
      keys.append(
        KeyInfo(
          kind + ":" + id.name, .ssh, id.name, names[id.algorithm] ?? id.algorithm, id.fingerprint,
          ["sign", "auth"], kind, level.rawValue, policyGroup: kind, policyName: id.name))
      keys[keys.count - 1].activityTag = ActivityLog.tag(id.fingerprint)
    }
    do {
      for name in try SSHKeychain.names() {
        do {
          let id = try SSHKeychain.read(name).identity
          add("ssh", id, level: rules.effective(id.target))
        } catch { warnings.append("SSH " + name + " · " + error.localizedDescription) }
      }
    } catch { warnings.append("Keychain: " + error.localizedDescription) }
    for name in try entries(NamedSSH.root) {
      do {
        let id = try NamedSSH.read(name)
        add("named", id, level: rules.effective("named/" + id.fingerprint))
      } catch { warnings.append("SSH: " + name) }
    }
    for name in try entries(AutomationJob.root) {
      do {
        let id = try AutomationJob.read(name)
        add("job", id, level: rules.effective(AutomationJob.target(id)))
      } catch { warnings.append("Job: " + name) }
    }
    if fm.fileExists(atPath: sshPublic.path) {
      let c = try String(contentsOf: sshPublic, encoding: .utf8).split(whereSeparator: {
        $0.isWhitespace
      })
      if c.count >= 2, let pub = Data(base64Encoded: String(c[1])) {
        add(
          "local", SSHIdentity(name: "identity", algorithm: String(c[0]), blob: pub),
          level: rules.effective("local/identity"))
      }
    }
    let gpgAvailable =
      (try? GPGTools.path("gpg")) != nil && (try? GPGTools.path("gpg-agent")) != nil
    if gpgAvailable {
      do { keys += try ManagedGPG.list(rules) } catch {
        warnings.append("GPG: " + error.localizedDescription)
      }
    } else {
      warnings.append("GnuPG unavailable")
    }
    if fm.fileExists(atPath: SecureEnclaveSigner.publicKey.path) {
      let pub = try Data(contentsOf: SecureEnclaveSigner.publicKey)
      keys.append(
        KeyInfo(
          "native:signing", .enclave, "signing", "ML-DSA-87", fingerprint(pub), ["sign"], "native",
          rules.effective("native/signing").rawValue, policyGroup: "native", policyName: "signing"))
    }
    for name in try entries(EnclaveKey.folder, extension: ".json") {
      do {
        let item = try EnclaveKey.read(name)
        guard let a = Catalog.enclave.first(where: { $0.id == item.algorithm }) else { continue }
        keys.append(
          KeyInfo(
            "enclave:" + name, .enclave, name, a.title, fingerprint(item.publicBytes), a.roles,
            "enclave", rules.effective(item.target).rawValue, policyGroup: "enclave",
            policyName: name))
      } catch { warnings.append("Enclave: " + name) }
    }
    if live {
      func query(_ gpg: Bool, _ action: String) -> Set<String> {
        guard fm.fileExists(atPath: TemporaryGrants.path(gpg)),
          let reply = try? TemporaryGrants.request(gpg, action)
        else { return [] }
        return Set(reply.split(separator: "\n").map(String.init))
      }
      func sessions(_ gpg: Bool) -> LiveSessions {
        guard fm.fileExists(atPath: TemporaryGrants.path(gpg)) else { return [:] }
        do {
          let response = try TemporaryGrants.request(gpg, "sessions")
          return try JSONDecoder().decode(LiveSessions.self, from: Data(response.utf8))
        } catch {
          warnings.append((gpg ? "GPG" : "SSH") + " · Session status unavailable")
          return [:]
        }
      }
      let sshSessions = sessions(false)
      let gpgSessions = sessions(true)
      let served = query(false, "targets")
      let active = query(false, "list")
      let gpgRunning = fm.fileExists(atPath: TemporaryGrants.path(true))
      let gpgActive = query(true, "list")
      let metadata = gpgActive.isEmpty && gpgSessions.isEmpty ? [] : (try? GPGKey.list()) ?? []
      for i in keys.indices {
        let key = keys[i]
        if key.provider == .gpg {
          keys[i].temporaryAvailable = gpgRunning
          if let record = metadata.first(where: { $0.fingerprint == key.fingerprint }) {
            if key.level == "session" {
              keys[i].sessions = gpgSessions[record.grips.joined(separator: "+")]
            }
            keys[i].temporaryGrant =
              key.level != "deny" && gpgActive.contains(record.grips.joined(separator: "+"))
          }
        } else if key.provider == .ssh {
          let target =
            key.protection == "local" ? "local/identity" : key.protection + "/" + key.fingerprint
          if key.level == "session" { keys[i].sessions = sshSessions[target] }
          keys[i].temporaryAvailable = served.contains(target)
          keys[i].temporaryGrant = key.level != "deny" && active.contains(target)
        }
        if keys[i].temporaryGrant == true { keys[i].level = "auto" }
      }
    }
    return Inventory(
      keys: keys,
      algorithms: [
        "ssh": Catalog.ssh, "gpg": gpgAvailable ? ManagedGPG.algorithms : [],
        "enclave": SecureEnclave.isAvailable ? Catalog.enclave : [],
      ], warnings: warnings, sshMinutes: rules.sshMinutes, gpgMinutes: rules.gpgMinutes,
      defaultLevel: rules.standard.rawValue)
  }
  static func exported(_ item: KeyInfo) throws -> Data {
    switch item.protection {
    case "ssh": return Data((try SSHKeychain.read(item.name).identity.line + "\n").utf8)
    case "job": return Data((try AutomationJob.read(item.name).line + "\n").utf8)
    case "named": return Data((try NamedSSH.read(item.name).line + "\n").utf8)
    case "local": return try Data(contentsOf: sshPublic)
    case "gpg":
      return try ManagedGPG.publicData(["--armor", "--export", item.parent ?? item.fingerprint])
    case "native": return try Data(contentsOf: SecureEnclaveSigner.publicKey)
    case "enclave": return try EnclaveKey.read(item.name).publicBytes
    default: throw Failure("Unknown provider")
    }
  }
  static func printJSON<T: Encodable>(_ value: T) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
    out(String(decoding: try encoder.encode(value), as: UTF8.self))
  }
  static func main(_ a: [String]) throws {
    switch a.first {
    case "list" where a.count == 1: try printJSON(inventory(live: true))
    case "catalog" where a.count == 1:
      try printJSON(["ssh": Catalog.ssh, "gpg": ManagedGPG.algorithms, "enclave": Catalog.enclave])
    case "public" where a.count == 2:
      guard let entry = try inventory().keys.first(where: { $0.id == a[1] }) else {
        throw Failure("Key not found")
      }
      let bytes = try exported(entry)
      try require(!bytes.isEmpty, "No public material")
      try FileHandle.standardOutput.write(contentsOf: bytes)
    case "ssh-public" where a.count == 2:
      if a[1].hasPrefix("enclave:") {
        let item = try EnclaveKey.read(String(a[1].dropFirst(8)))
        out(try EnclaveSSH.publicLine(for: item))
      } else {
        guard let entry = try inventory().keys.first(where: { $0.id == a[1] && $0.provider == .ssh })
        else { throw Failure("SSH key not found") }
        let bytes = try exported(entry)
        try require(!bytes.isEmpty, "No public material")
        try FileHandle.standardOutput.write(contentsOf: bytes)
      }
    case "ssh" where (4...5).contains(a.count):
      guard let size = Int(a[3]) else { throw Failure("Invalid size") }
      let format: KeyInfo.PrivateExportFormat
      if a.count == 5 {
        guard let parsed = KeyInfo.PrivateExportFormat(rawValue: a[4]) else {
          throw Failure("Unsupported SSH key format")
        }
        format = parsed
      } else {
        format = .openssh
      }
      try NamedSSH.create(a[1], kind: a[2], bits: size, format: format)
      out("named:" + a[1])
    case "socket" where a.count == 2:
      _ = try NamedSSH.read(a[1])
      out(NamedSSH.socket(a[1]))
    case "serve" where a.count == 2: try NamedSSH.serve(a[1])
    case "enclave" where a.count == 3:
      try EnclaveKey.create(a[1], algorithm: a[2])
      out("enclave:" + a[1])
    case "gpg" where a.count == 6, "subkey" where a.count == 6:
      guard let size = Int(a[3]) else { throw Failure("Invalid size") }
      let id = try ManagedGPG.generate(
        a[1], algorithm: a[2], bits: size, role: a[4], expiry: a[5], sub: a[0] == "subkey")
      out(id)
    case "check" where a.count == 2:
      if a[1].hasPrefix("enclave:") {
        let item = try EnclaveKey.read(String(a[1].dropFirst(8)))
        try item.approved { try item.check(ctx: $0) }
      } else if a[1].hasPrefix("named:") {
        let id = try NamedSSH.read(String(a[1].dropFirst(6)))
        try NamedSSH.withKey(id) { socket in
          try socket.sendPacket(Data([11]))
          let reply = try socket.packet()
          try require(
            reply.starts(with: Data([12, 0, 0, 0, 1]) + SSHFrame.field(id.blob)),
            "Key does not match public file")
        }
      } else {
        throw Failure("Key check unavailable")
      }
      out("OK")
    case "sign" where a.count == 4, "verify" where a.count == 4:
      let item = try EnclaveKey.read(a[1])
      let input = try readBoundedFile(URL(fileURLWithPath: a[2]))
      let output = URL(fileURLWithPath: a[3])
      if a[0] == "sign" {
        try SSHExport.withDestination(output.path) { _, write in
          let sig = try item.approved(file: input) { try item.sign(input, ctx: $0) }
          try item.verify(sig, message: input)
          try sig.withUnsafeBytes(write)
        }
      } else {
        try item.verify(try readBoundedFile(output, limit: 65536), message: input)
      }
      out("OK")
    default: throw Failure(Help.render("keys"))
    }
  }
}

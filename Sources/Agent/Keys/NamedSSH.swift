// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum NamedSSH {
  static let root = vault.appendingPathComponent("named-ssh")
  static func directory(_ name: String) throws -> URL {
    try SSHIdentity.validateName(name)
    return root.appendingPathComponent(name)
  }
  static func read(_ name: String) throws -> SSHIdentity {
    let folder = try directory(name)
    try require(fm.fileExists(atPath: folder.path), "Unknown SSH key")
    try secureDirectory(folder)
    let url = folder.appendingPathComponent("identity.pub")
    try regular(url)
    let cols = try String(contentsOf: url, encoding: .utf8).split(whereSeparator: {
      $0.isWhitespace
    })
    guard cols.count >= 2, let bytes = Data(base64Encoded: String(cols[1])) else {
      throw Failure("Invalid OpenSSH public key")
    }
    let id = SSHIdentity(name: name, algorithm: String(cols[0]), blob: bytes)
    try require(
      (SSHIdentity.algorithms.contains(id.algorithm)
        || ["sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"].contains(
          id.algorithm))
        && bytes.starts(with: SSHFrame.field(Data(id.algorithm.utf8))), "Unsupported SSH algorithm")
    return id
  }
  static func create(
    _ name: String, kind: String, bits: Int, format: KeyInfo.PrivateExportFormat = .openssh
  ) throws {
    guard let spec = Catalog.ssh.first(where: { $0.id == kind }) else {
      throw Failure("Invalid SSH key type")
    }
    try KeyManagerCLI.validateBits(spec, bits)
    try secureDirectory(vault)
    try secureDirectory(root)
    let folder = try directory(name)
    try lock("named-" + name) {
      try require(mkdir(folder.path, 0o700) == 0, "Name already in use")
      var keep = false
      defer { if !keep { try? fm.removeItem(at: folder) } }
      let key = folder.appendingPathComponent("identity")
      let env = try Envelope.fileProtection()
      try JSONEncoder().encode(env).write(
        to: folder.appendingPathComponent("envelope"), options: .withoutOverwriting)
      var vars = childEnv
      vars["SSH_ASKPASS"] = try helper("named-askpass").path
      vars["SKA_NAMED"] = name
      var formatArgs: [String] = []
      switch format {
      case .openssh: break
      case .pem: formatArgs = ["-m", "PEM"]
      case .pkcs8: formatArgs = ["-m", "PKCS8"]
      }
      let args =
        ["-q", "-t", kind] + (bits == 0 ? [] : ["-b", String(bits)]) + formatArgs
        + ["-C", name, "-f", key.path]
      try run("/usr/bin/ssh-keygen", args, env: vars, limit: 180)
      try SSHAgent.encrypted(key)
      _ = try read(name)
      keep = true
    }
  }
  static func ask() throws {
    let parent = getppid()
    let path = try parentPath()
    guard ["/usr/bin/ssh-keygen", "/usr/bin/ssh-add"].contains(path),
      let grand = TerminalSession.info(parent)?.kp_eproc.e_ppid,
      try ProcessSecurity.inspect(pid: grand).hash == ProcessSecurity.inspect().hash,
      TerminalSession.info(parent)?.kp_eproc.e_ppid == grand, getppid() == parent,
      let name = ProcessInfo.processInfo.environment["SKA_NAMED"]
    else { throw Failure("Unexpected caller") }
    if path == "/usr/bin/ssh-add" && ProcessInfo.processInfo.environment["SKA_FILE_APPROVAL"] == "1"
    {
      return try GPGPinentry.request()
    }
    let file = try directory(name).appendingPathComponent("envelope")
    try regular(file)
    let rules = try PolicyStore.load()
    if path == "/usr/bin/ssh-add" { try rules.permit("named/" + read(name).fingerprint) }
    let box = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: file))
    let domain = Data(("SecureKeyAgent/named/v1/" + name).utf8)
    let reason =
      path == "/usr/bin/ssh-keygen"
      ? PromptLanguage.current.text(
        "protect the new SSH key", "保护新 SSH 密钥", "保護新的 SSH 金鑰", "新しい SSH 鍵を保護", "새 SSH 키 보호")
      : TouchIDPrompt.legacySSH.reason()
    var prompt = reason + " · " + name
    if path == "/usr/bin/ssh-keygen",
      let destination = ProcessInfo.processInfo.environment["SKA_EXPORT_DESTINATION"]
    {
      try require(
        !destination.isEmpty
          && !destination.unicodeScalars.contains(where: {
            CharacterSet.controlCharacters.contains($0)
          }), "Invalid export destination")
      let id = try read(name)
      try rules.permit(id.namedTarget)
      prompt = TouchIDPrompt.export(name, id.fingerprint, destination).reason()
    }
    let raw = try box.unlockFile(reason: prompt, binding: domain)
    try PolicyStore.check(rules)
    try Passphrase.ssh.emitJob(
      HKDF<SHA256>.deriveKey(inputKeyMaterial: raw, info: domain, outputByteCount: 32))
  }
  static func withKey<T>(_ id: SSHIdentity, _ body: (AgentSocket) throws -> T) throws -> T {
    let file = try directory(id.name).appendingPathComponent("identity")
    let rules = try PolicyStore.load()
    try rules.permit("named/" + id.fingerprint)
    try SSHAgent.encrypted(file)
    return try SSHImport.withFile(file, requireOpenSSH: false) { bytes in
      let result = try PrivateAgent.withKey(
        bytes, wipeAfterWrite: true, local: true, named: id.name, body)
      try PolicyStore.check(rules)
      return result
    }
  }
  static func socket(_ name: String) -> String {
    let tag = SHA256.hash(data: Data(name.utf8)).prefix(8).map { String(format: "%02x", $0) }
      .joined()
    return vault.appendingPathComponent("n-" + tag + ".sock").path
  }
  static func serve(_ name: String, at destination: String? = nil) throws {
    let id = try read(name)
    let path = destination ?? socket(name)
    try lock("named-" + name) {
      try FileSigningPool.serve(id, local: false, path: path)
    }
  }
}

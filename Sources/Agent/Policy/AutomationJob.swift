// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

/// Dedicated identities have no alias in the personal SSH Keychain or socket.
enum AutomationJob {
  static let root = vault.appendingPathComponent("jobs")
  static func dir(_ name: String) throws -> URL {
    try SSHIdentity.validateName(name)
    return root.appendingPathComponent(name)
  }
  static func socket(_ name: String) -> String {
    let tag = SHA256.hash(data: Data(name.utf8)).prefix(8).map { String(format: "%02x", $0) }
      .joined()
    return vault.appendingPathComponent("a-" + tag + ".sock").path
  }
  static func read(_ name: String) throws -> SSHIdentity {
    let url = try dir(name).appendingPathComponent("identity.pub")
    let fields = try String(contentsOf: url, encoding: .utf8).split(whereSeparator: {
      $0.isWhitespace
    })
    guard fields.count >= 2, let blob = Data(base64Encoded: String(fields[1])) else {
      throw Failure("Missing job identity")
    }
    let id = SSHIdentity(name: name, algorithm: String(fields[0]), blob: blob)
    try id.validate()
    return id
  }
  static func target(_ id: SSHIdentity) -> String { "job/" + id.fingerprint }
  static func generate(_ name: String, kind: String) throws {
    try require(
      ["ecdsa", "ed25519", "mldsa44-ed25519"].contains(kind), "Unsupported SSH algorithm")
    try secureDirectory(vault)
    try secureDirectory(root)
    let folder = try dir(name)
    try lock("job-" + name) {
      try require(!fm.fileExists(atPath: folder.path), "Job already exists")
      try PolicyConsent.warning("SSH job · " + name + " · " + kind, persistent: true)
      try PolicyConsent.approve("L0 AUTO · " + name + " · " + kind)
      try require(mkdir(folder.path, 0o700) == 0, "Cannot create job directory")
      var keep = false
      defer { if !keep { try? fm.removeItem(at: folder) } }
      let key = folder.appendingPathComponent("identity")
      let (env, _) = try Automation.create()
      try JSONEncoder().encode(env).write(
        to: folder.appendingPathComponent("envelope"), options: .withoutOverwriting)
      var options = childEnv
      options["SSH_ASKPASS"] = try helper("job-askpass").path
      options["SKA_JOB"] = name
      let bits = kind == "ecdsa" ? ["-b", "521"] : []
      try run("/usr/bin/ssh-keygen", ["-q", "-t", kind] + bits + ["-f", key.path], env: options)
      try SSHAgent.encrypted(key)
      let id = try read(name)
      try PolicyStore.change("job " + name, verifiedByKey: true) {
        $0.rules[target(id)] = KeyRule(level: .auto, label: name)
      }
      keep = true
      out("L0 auto · " + name + " · " + id.fingerprint + " · " + socket(name))
    }
  }
  static func update(_ name: String, enable: Bool, desktop: DesktopGrant? = nil) throws {
    let id = try read(name)
    if enable {
      try PolicyConsent.warning(name + " " + id.fingerprint, persistent: true, desktop: desktop)
    }
    try PolicyStore.change(
      "job " + name + " " + id.fingerprint + " → " + (enable ? "L0 auto" : "deny")
    ) {
      $0.rules[target(id)] = KeyRule(level: enable ? .auto : .deny, label: name)
    }
    out("job " + name + " · " + (enable ? "L0 auto" : "L3 deny"))
  }
  static func list(_ rules: AccessPolicy) throws {
    if !fm.fileExists(atPath: root.path) { return }
    for name in try fm.contentsOfDirectory(atPath: root.path).sorted() {
      let id = try read(name)
      out("job " + name + " · " + id.fingerprint + " · " + rules.effective(target(id)).label)
    }
  }
  static func ask() throws {
    let parent = getppid()
    let path = try parentPath()
    guard ["/usr/bin/ssh-keygen", "/usr/bin/ssh-add"].contains(path),
      let grand = TerminalSession.info(parent)?.kp_eproc.e_ppid,
      try ProcessSecurity.inspect(pid: grand).hash == ProcessSecurity.inspect().hash,
      TerminalSession.info(parent)?.kp_eproc.e_ppid == grand, getppid() == parent,
      let name = ProcessInfo.processInfo.environment["SKA_JOB"]
    else { throw Failure("Invalid job caller") }
    let file = try dir(name).appendingPathComponent("envelope")
    try regular(file)
    if path == "/usr/bin/ssh-add" { try PolicyStore.load().permit(target(read(name))) }
    let env = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: file))
    let secret = try Automation.raw(env)
    let derived = HKDF<SHA256>.deriveKey(
      inputKeyMaterial: secret, info: Data(("SecureKeyAgent/job/v1/" + name).utf8),
      outputByteCount: 32)
    try Passphrase.ssh.emitJob(derived)
  }
  static func serve(_ name: String) throws {
    let id = try read(name)
    let file = try dir(name).appendingPathComponent("identity")
    _ = try helper("job-askpass")
    try lock("job-" + name) {
      try SSHAgent.listen(path: socket(name)) { request, _ in
        try SSHFrame.route(request, keys: [id]) { _, packet in
          let rules = try PolicyStore.load()
          try require(rules.effective(target(id)) == .auto, "Job disabled")
          try SSHAgent.encrypted(file)
          let result = try SSHImport.withFile(file) { bytes in
            try PrivateAgent.withKey(bytes, wipeAfterWrite: true, local: true, job: name) {
              socket in
              try socket.sendPacket(packet)
              let response = try socket.packet()
              try require(response.first == 14, "Invalid worker response")
              return response
            }
          }
          try PolicyStore.check(rules)
          return result
        }
      }
    }
  }
}

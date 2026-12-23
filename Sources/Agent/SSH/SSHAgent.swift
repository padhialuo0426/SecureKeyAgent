// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

enum SSHAgent {
  static func encrypted(_ file: URL) throws {
    try regular(file)
    let data = try readBoundedFile(file, limit: 65536)
    let valid = data.withUnsafeBytes { raw -> Bool in
      if PEMKey.isOpenSSH(raw) {
        let prefix =
          Data("openssh-key-v1\0".utf8) + SSHFrame.field(Data("aes256-ctr".utf8))
          + SSHFrame.field(Data("bcrypt".utf8))
        let lines = String(decoding: data.prefix(200), as: UTF8.self).split(
          whereSeparator: \.isNewline)
        guard lines.count >= 2, lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----",
          let decoded = Data(base64Encoded: String(lines[1].prefix(64)))
        else { return false }
        return decoded.starts(with: prefix)
      }
      return PEMKey.isPrivateKeyPEM(raw) && !PEMKey.isPlaintext(raw)
    }
    guard valid else {
      throw Failure("Refusing unprotected or unsupported SSH identity")
    }
  }
  static func generate(_ kind: String) throws {
    try require(["ecdsa", "mldsa44-ed25519"].contains(kind), "Unsupported SSH algorithm")
    try secureDirectory(vault)
    try PolicyStore.load().permit("local/identity")
    try lock("ssh") {
      try require(
        !fm.fileExists(atPath: identity.path) && !fm.fileExists(atPath: sshPublic.path),
        "Identity already exists")
      _ = try helper("askpass")
      try Passphrase.ssh.initialize()
      let staging = vault.appendingPathComponent(UUID().uuidString)
      try secureDirectory(staging)
      defer { try? fm.removeItem(at: staging) }
      let key = staging.appendingPathComponent("key")
      let bits = kind == "ecdsa" ? ["-b", "521"] : []
      try run("/usr/bin/ssh-keygen", ["-q", "-t", kind] + bits + ["-f", key.path])
      try encrypted(key)
      try fm.moveItem(at: key, to: identity)
      do { try fm.moveItem(at: key.appendingPathExtension("pub"), to: sshPublic) } catch {
        try? fm.removeItem(at: identity)
        throw error
      }
      out(sshPublic.path)
    }
  }
  static func localIdentity() throws -> SSHIdentity {
    let fields = try String(contentsOf: sshPublic, encoding: .utf8).split(whereSeparator: {
      $0.isWhitespace
    })
    guard fields.count >= 2, let pub = Data(base64Encoded: String(fields[1])),
      ["ecdsa-sha2-nistp521", "ssh-mldsa44-ed25519"].contains(fields[0]),
      pub.starts(with: SSHFrame.field(Data(fields[0].utf8)))
    else { throw Failure("Invalid public key") }
    return SSHIdentity(name: "identity", algorithm: String(fields[0]), blob: pub)
  }
  static func serve(waitLock: Double = 0) throws {
    try secureDirectory(vault)
    try regular(Passphrase.ssh.file)
    try encrypted(identity)
    _ = try helper("askpass")
    let id = try localIdentity()
    try lock("ssh-daemon", wait: waitLock) {
      try FileSigningPool.serve(id, local: true, path: authSocket)
    }
  }
  static func listen(
    path authSocket: String = authSocket, prune: () -> Void = {},
    _ respond: @escaping @Sendable (Data, SigningPeer?) throws -> Data
  ) throws {
    handleShutdown()
    let server = try AgentSocket()
    try AgentSocket.clearStale(authSocket)
    try server.attach(authSocket, listening: true)
    defer { unlink(authSocket) }
    try require(Darwin.listen(server.fd, 8) == 0, "Cannot listen")
    out("SSH_AUTH_SOCK=" + authSocket)
    let slots = DispatchSemaphore(value: 16)
    while stopping == 0 {
      prune()
      if try !server.readable() { continue }
      guard let client = try? server.acceptClient(), slots.wait(timeout: .now()) == .success else {
        continue
      }
      DispatchQueue.global(qos: .userInitiated).async {
        defer { slots.signal() }
        let peer = SigningPeer(client)
        do {
          while stopping == 0 {
            let request = try client.packet()
            let result: Data
            do { result = try respond(request, peer) } catch { result = Data([5]) }
            try client.sendPacket(result)
          }
        } catch { return }
      }
    }
  }
}

// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

enum SSHAgent {
  static func encrypted(_ file: URL) throws {
    try regular(file)
    let f = try FileHandle(forReadingFrom: file)
    defer { try? f.close() }
    let prefix =
      Data("openssh-key-v1\0".utf8) + SSHFrame.field(Data("aes256-ctr".utf8))
      + SSHFrame.field(Data("bcrypt".utf8))
    let lines = String(decoding: try f.read(upToCount: 160) ?? Data(), as: UTF8.self).split(
      separator: "\n")
    guard lines.count >= 2, lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----",
      let data = Data(base64Encoded: String(lines[1].prefix(64))), data.starts(with: prefix)
    else {
      throw Failure("Refusing unprotected or unsupported SSH identity")
    }
  }
  static func generate(_ kind: String) throws {
    try require(["ecdsa", "mldsa44-ed25519"].contains(kind), "Unsupported SSH algorithm")
    try secureDirectory(vault)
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
  // One OpenSSH worker per operation. No persistent decrypted identity in the listener.
  static func sign(_ request: Data) throws -> Data {
    try encrypted(identity)
    let staging = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
    try secureDirectory(staging)
    defer { try? fm.removeItem(at: staging) }
    let path = staging.appendingPathComponent("s").path
    let worker = try process("/usr/bin/ssh-agent", ["-D", "-a", path, "-t", "20"], quiet: true)
    defer { stop(worker) }
    for _ in 0..<200 {
      if fm.fileExists(atPath: path) { break }
      try require(worker.isRunning && stopping == 0, "Agent worker unavailable")
      usleep(10000)
    }
    let socket = try AgentSocket()
    try socket.attach(path, listening: false)
    var env = childEnv
    env["SSH_AUTH_SOCK"] = path
    try run("/usr/bin/ssh-add", ["-q", identity.path], env: env, limit: 90)
    try require(unlink(path) == 0, "Cannot detach agent socket")
    try socket.sendPacket(request)
    let response = try socket.packet()
    try require(response.first == 14, "Invalid worker response")
    return response
  }
  static func serve() throws {
    try secureDirectory(vault)
    try regular(Passphrase.ssh.file)
    try encrypted(identity)
    _ = try helper("askpass")
    let fields = try String(contentsOf: sshPublic, encoding: .utf8).split(whereSeparator: {
      $0.isWhitespace
    })
    guard fields.count >= 2, let pub = Data(base64Encoded: String(fields[1])),
      ["ecdsa-sha2-nistp521", "ssh-mldsa44-ed25519"].contains(fields[0]),
      pub.starts(with: SSHFrame.field(Data(fields[0].utf8)))
    else { throw Failure("Invalid public key") }
    try lock("ssh") {
      try listen { request, _ in try SSHFrame.response(request, publicKey: pub, sign: sign) }
    }
  }
  static func listen(prune: () -> Void = {}, _ respond: (Data, SigningPeer?) throws -> Data) throws
  {
    handleShutdown()
    let server = try AgentSocket()
    var s = stat()
    if lstat(authSocket, &s) == 0 {
      try require(
        s.st_uid == getuid() && s.st_mode & S_IFMT == S_IFSOCK, "Refusing to replace path")
      // A live listener holds the exclusive lock.
      try require(unlink(authSocket) == 0, "Stale socket cleanup failed")
    }
    try server.attach(authSocket, listening: true)
    defer { unlink(authSocket) }
    try require(Darwin.listen(server.fd, 8) == 0, "Cannot listen")
    out("SSH_AUTH_SOCK=" + authSocket)
    while stopping == 0 {
      prune()
      if try !server.readable() { continue }
      do {
        let client = try server.acceptClient()
        let peer = SigningPeer(client)
        while stopping == 0 {
          let request = try client.packet(idle: prune)
          let answer: Data
          do { answer = try respond(request, peer) } catch {
            warn("SSH signing denied")
            answer = Data([5])
          }
          try client.sendPacket(answer)
        }
      } catch { continue }
    }
  }
}

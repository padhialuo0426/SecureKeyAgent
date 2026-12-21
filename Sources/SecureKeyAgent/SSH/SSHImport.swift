// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

enum SSHImport {
  // The only accepted source is an explicitly named regular file owned by this user.
  static func withFile<T>(_ file: URL, _ use: (UnsafeMutableRawBufferPointer) throws -> T) throws
    -> T
  {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    try require(fd >= 0, "Cannot open source key. Check the path and avoid symbolic links.")
    defer { close(fd) }
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_uid == getuid()
        && s.st_mode & 0o077 == 0 && s.st_size > 0 && s.st_size <= 65536,
      "Expected a private, owner-only OpenSSH file up to 64 KiB")
    return try LockedMemory.withBytes(count: Int(s.st_size)) { bytes in
      var offset = 0
      while offset < bytes.count {
        let n = read(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Source key changed or read failed")
        offset += n
      }
      var after = stat()
      try require(
        fstat(fd, &after) == 0 && after.st_size == s.st_size
          && after.st_mtimespec.tv_sec == s.st_mtimespec.tv_sec
          && after.st_mtimespec.tv_nsec == s.st_mtimespec.tv_nsec
          && bytes.starts(with: "-----BEGIN OPENSSH PRIVATE KEY-----".utf8),
        "Expected one unchanged OpenSSH private key")
      return try use(bytes)
    }
  }

  // Only system OpenSSH parses private key material. Input goes through a pipe, never argv.
  static func load(
    _ material: UnsafeMutableRawBufferPointer, into path: String, wipeAfterWrite: Bool
  ) throws {
    let input = Pipe()
    let p = try ForegroundChild(
      "/usr/bin/ssh-add", ["-q", "-k", "-"],
      env: [
        "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "SSH_AUTH_SOCK": path,
        "SSH_ASKPASS_REQUIRE": "never", "HOME": vault.path,
      ], input: input.fileHandleForReading.fileDescriptor)
    try input.fileHandleForReading.close()
    var offset = 0
    while offset < material.count {
      let wrote = write(
        input.fileHandleForWriting.fileDescriptor, material.baseAddress!.advanced(by: offset),
        material.count - offset)
      if wrote < 0 && errno == EINTR { continue }
      try require(wrote > 0, "Cannot write to OpenSSH")
      offset += wrote
    }
    if wipeAfterWrite { LockedMemory.wipe(material) }
    try input.fileHandleForWriting.close()
    try p.wait(90)
  }

  static func withKey<T>(
    _ bytes: UnsafeMutableRawBufferPointer, wipeAfterWrite: Bool,
    _ operation: (AgentSocket) throws -> T
  ) throws -> T {
    let staging = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
    try secureDirectory(staging)
    defer { try? fm.removeItem(at: staging) }
    let path = staging.appendingPathComponent("s").path
    let p = try process("/usr/bin/ssh-agent", ["-D", "-a", path, "-t", "10"], quiet: true)
    defer { stop(p) }
    for _ in 0..<200 {
      if fm.fileExists(atPath: path) { break }
      try require(p.isRunning && stopping == 0, "Agent worker unavailable")
      usleep(10000)
    }
    let socket = try AgentSocket()
    try socket.attach(path, listening: false)
    try load(bytes, into: path, wipeAfterWrite: wipeAfterWrite)
    try require(unlink(path) == 0, "Cannot detach agent socket")
    return try operation(socket)
  }
  static func importedIdentity(_ bytes: UnsafeMutableRawBufferPointer, name: String) throws
    -> SSHIdentity
  {
    try withKey(bytes, wipeAfterWrite: false) { socket in
      try socket.sendPacket(Data([11]))
      let reply = try socket.packet()
      try require(
        reply.first == 12 && reply.count >= 9 && SSHFrame.length(reply.dropFirst()) == 1,
        "Expected a single SSH identity")
      let size = SSHFrame.length(reply.dropFirst(5))
      try require(
        size > 4 && size <= 8192 && reply.count >= 9 + size + 4, "Bad SSH identity length")
      let pub = Data(reply.dropFirst(9).prefix(size))
      let n = SSHFrame.length(pub)
      try require(n > 0 && n < pub.count - 4, "Bad algorithm field")
      let algorithm = String(decoding: pub.dropFirst(4).prefix(n), as: UTF8.self)
      let id = SSHIdentity(name: name, algorithm: algorithm, blob: pub)
      try id.validate()
      return id
    }
  }
  static func add(_ name: String, path: String) throws {
    handleShutdown()
    try SSHIdentity.validateName(name)
    try secureDirectory(vault)
    try lock("ssh") {
      let names = try SSHKeychain.names()
      try require(
        names.count < 24 && !names.contains(name), "Name already exists or 24-key limit reached")
      let record = try withFile(URL(fileURLWithPath: path)) { material in
        let id = try importedIdentity(material, name: name)
        for other in names {
          try require(
            SSHKeychain.read(other).identity.blob != id.blob, "This key already exists as " + other)
        }
        return try SSHRecord.seal(material, as: id)
      }
      try SSHKeychain.insert(record)
      let id = record.identity
      out("Imported \(id.name) \(id.algorithm) \(id.fingerprint)")
    }
  }

  static func worker(_ args: [String]) throws {
    handleShutdown()
    let record = try SSHKeychain.read(args[1])
    let input = try AgentSocket(dup(STDIN_FILENO))
    var approval: SigningAuthorization?
    if args.count == 4 {
      guard let pid = pid_t(args[2]), pid > 1, let setting = SigningWindow.current(),
        setting.revision.uuidString == args[3]
      else { throw Failure("Stale signing policy") }
      approval = SigningAuthorization(setting, pid: pid)
    }
    repeat {
      let request: Data
      do { request = try input.packet(timeout: 1900) } catch { return }
      if let approval, approval.deadline.expired(at: .now) {
        // Explicit expiry before touching the key. Never auto-retry a denied request.
        try input.sendPacket(Data([255]))
        return
      }
      let response = try SSHFrame.route(request, keys: [record.identity]) { _, request in
        try record.withOpenedKey(for: .sign(approval)) { bytes in
          if approval != nil { try input.sendPacket(Data([254])) }
          return try withKey(bytes, wipeAfterWrite: true) { socket in
            try socket.sendPacket(request)
            let reply = try socket.packet()
            try require(reply.first == 14, "OpenSSH signing failed")
            return reply
          }
        }
      }
      try input.sendPacket(response)
    } while approval != nil && stopping == 0
  }

  static func main(_ args: [String]) throws {
    switch args.first {
    case "session-id" where args.count == 1:
      guard let session = TerminalSession.identify(getpid()) else { exit(1) }
      out(session.tag)
    case "_mux" where args.count == 3:
      try ConnectionSharing.check(args[1], hash: args[2])
    case "timeout" where args.count <= 2: try SigningWindow.configure(args.dropFirst().first)
    case "lock" where args.count == 1: try SigningWindow.revoke()
    case "export" where args.count == 4 && args[2] == "--output":
      try SSHExport.export(name: args[1], path: args[3])
    case "import" where args.count == 3: try add(args[1], path: args[2])
    case "list" where args.count == 1:
      for name in try SSHKeychain.names() {
        let id = try SSHKeychain.read(name).identity
        out("\(id.name) \(id.algorithm) \(id.fingerprint)")
      }
    case "public" where args.count == 2: out(try SSHKeychain.read(args[1]).identity.line)
    case "remove" where args.count == 3:
      try secureDirectory(vault)
      try lock("ssh") { try SSHKeychain.remove(args[1], confirm: args[2]) }
    case "serve":
      try secureDirectory(vault)
      try lock("ssh") {
        let names = args.count == 1 ? try SSHKeychain.names() : Array(args.dropFirst())
        try require(
          !names.isEmpty && names.count <= 24 && Set(names).count == names.count,
          "Select 1–24 distinct identities")
        let keys = try names.map { try SSHKeychain.read($0).identity }
        let pool = SigningPool()
        try SSHAgent.listen(prune: pool.prune) { request, peer in
          if request.starts(with: ConnectionSharing.prefix) {
            return try pool.mux(request, keys: keys, peer: peer)
          }
          return try SSHFrame.route(request, keys: keys) { id, packet in
            try pool.sign(id, packet, peer: peer)
          }
        }
      }
    case "_sign" where args.count == 2 || args.count == 4:
      try ProcessSecurity.validateParent()
      try worker(args)
    default: throw Failure(usage)
    }
  }
}

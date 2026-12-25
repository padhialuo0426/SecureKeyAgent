// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum SSHImport {
  // The only accepted source is an explicitly named regular file owned by this user.
  static func withFile<T>(
    _ file: URL, requireOpenSSH: Bool = true,
    _ use: (UnsafeMutableRawBufferPointer) throws -> T
  ) throws -> T {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    try require(fd >= 0, "Cannot open source key. Check the path and avoid symbolic links.")
    defer { close(fd) }
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_uid == getuid()
        && s.st_mode & 0o077 == 0 && s.st_size > 0 && s.st_size <= 65536,
      "Expected a private, owner-only SSH or PEM key file up to 64 KiB")
    return try LockedMemory.withBytes(count: Int(s.st_size)) { bytes in
      var offset = 0
      while offset < bytes.count {
        let n = read(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Source key changed or read failed")
        offset += n
      }
      var after = stat()
      let raw = UnsafeRawBufferPointer(bytes)
      let validHeader =
        requireOpenSSH ? PEMKey.isOpenSSH(raw) : PEMKey.isPrivateKeyPEM(raw)
      try require(
        fstat(fd, &after) == 0 && after.st_size == s.st_size
          && after.st_mtimespec.tv_sec == s.st_mtimespec.tv_sec
          && after.st_mtimespec.tv_nsec == s.st_mtimespec.tv_nsec
          && validHeader,
        requireOpenSSH
          ? "Expected one unchanged OpenSSH private key"
          : "Expected one unchanged OpenSSH or PEM private key")
      return try use(bytes)
    }
  }

  static func importedIdentity(_ bytes: UnsafeMutableRawBufferPointer, name: String) throws
    -> SSHIdentity
  {
    try PrivateAgent.withKey(bytes, wipeAfterWrite: false) { socket in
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
  private static func readPassphraseFromStdin<T>(
    _ body: (UnsafeRawBufferPointer?) throws -> T
  ) throws -> T {
    try LockedMemory.withBytes(count: 1025) { buffer in
      var total = 0
      while total < buffer.count {
        let n = read(STDIN_FILENO, buffer.baseAddress!.advanced(by: total), buffer.count - total)
        if n < 0 && errno == EINTR { continue }
        try require(n >= 0, "Cannot read passphrase")
        if n == 0 { break }
        total += n
      }
      try require(total <= 1024, "Passphrase too long")
      while total > 0 && (buffer[total - 1] == 10 || buffer[total - 1] == 13) { total -= 1 }
      guard total > 0 else { return try body(nil) }
      return try body(UnsafeRawBufferPointer(rebasing: buffer.prefix(total)))
    }
  }

  static func add(_ name: String, path: String, passphraseStdin: Bool = false) throws {
    handleShutdown()
    try SSHIdentity.validateName(name)
    try secureDirectory(vault)
    try lock("ssh-mutate", wait: 2.0) {
      let names = try SSHKeychain.names()
      try require(
        names.count < 24 && !names.contains(name), "Name already exists or 24-key limit reached")
      func importWith(_ passphrase: UnsafeRawBufferPointer?) throws -> SSHRecord {
        try withFile(URL(fileURLWithPath: path), requireOpenSSH: false) { material in
          func sealMaterial(_ bytes: UnsafeMutableRawBufferPointer) throws -> SSHRecord {
            let id = try importedIdentity(bytes, name: name)
            for other in names {
              try require(
                SSHKeychain.read(other).identity.blob != id.blob,
                "This key already exists as " + other)
            }
            return try SSHRecord.seal(bytes, as: id)
          }
          let raw = UnsafeRawBufferPointer(material)
          if let passphrase {
            var normalized = try PEMKey.convertWithKeygen(
              raw, to: "openssh", passphrase: passphrase)
            defer { normalized.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
            return try LockedMemory.withBytes(count: normalized.count) { buf in
              normalized.copyBytes(to: buf)
              return try sealMaterial(buf)
            }
          }
          if !PEMKey.isPlaintext(raw) {
            if TerminalAuth.isInteractiveTTY {
              let t = PromptLanguage.current.text
              let prompt = t(
                "Passphrase for \(name): ", "请输入 \(name) 的私钥口令：", "請輸入 \(name) 的私鑰口令：",
                "\(name) のパスフレーズ: ", "\(name)의 암호: ")
              return try TerminalAuth.withPromptedSecret(prompt: prompt) { secret in
                try require(!secret.isEmpty, "Empty passphrase")
                var normalized = try PEMKey.convertWithKeygen(
                  raw, to: "openssh", passphrase: secret)
                defer { normalized.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
                return try LockedMemory.withBytes(count: normalized.count) { buf in
                  normalized.copyBytes(to: buf)
                  return try sealMaterial(buf)
                }
              }
            }
            throw Failure("This private key is encrypted. Enter its passphrase to import.")
          }
          if var edOpenSSH = PEMKey.ed25519PKCS8ToOpenSSH(raw) {
            defer { edOpenSSH.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
            return try LockedMemory.withBytes(count: edOpenSSH.count) { buf in
              edOpenSSH.copyBytes(to: buf)
              return try sealMaterial(buf)
            }
          }
          return try sealMaterial(material)
        }
      }
      let record =
        if passphraseStdin {
          try readPassphraseFromStdin(importWith)
        } else {
          try importWith(nil)
        }
      try SSHKeychain.insert(record)
      VaultNotifier.post()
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
      do {
        request = try input.packet(
          timeout: 1900,
          idle: {
            if let auth = approval,
              auth.deadline.expired(at: .now) || SigningWindow.current() != auth.window
            {
              auth.context.invalidate()
            }
          })
      } catch { return }
      if let approval, approval.deadline.expired(at: .now) {
        // Explicit expiry before touching the key. Never auto-retry a denied request.
        try input.sendPacket(Data([255]))
        return
      }
      let response = try SSHFrame.route(request, keys: [record.identity]) { _, request in
        try record.withOpenedKey(for: .sign(approval)) { bytes in
          if approval != nil { try input.sendPacket(Data([254])) }
          return try PrivateAgent.withKey(bytes, wipeAfterWrite: true) { socket in
            try socket.sendPacket(request)
            let reply = try socket.packet()
            try require(reply.first == 14, "OpenSSH signing failed")
            return reply
          }
        }
      }
      try approval?.check()
      try input.sendPacket(response)
    } while approval != nil && stopping == 0
  }

  static func main(_ args: [String]) throws {
    switch args.first {
    case "session-id" where args.count == 1:
      guard let session = TerminalSession.identify(getpid()) else { exit(1) }
      out(session.tag)
    case "_mux" where args.count == 3:
      exit(1)
    case "export" where args.count == 4 && args[2] == "--output":
      try SSHExport.export(name: args[1], path: args[3])
    case "import" where args.count == 3:
      try add(args[1], path: args[2])
    case "import" where args.count == 4 && args[3] == "--passphrase-stdin":
      try add(args[1], path: args[2], passphraseStdin: true)
    case "new" where (3...6).contains(args.count):
      let name = args[1]
      let kind = args[2]
      var size = 0
      var format: KeyInfo.PrivateExportFormat = .openssh
      var idx = 3
      if idx < args.count && !args[idx].hasPrefix("-") {
        guard let parsed = Int(args[idx]) else {
          throw UsageError("Invalid bit size '\(args[idx])'", topic: "ssh")
        }
        size = parsed
        idx += 1
      }
      while idx < args.count {
        if args[idx] == "--format", idx + 1 < args.count {
          guard let parsed = KeyInfo.PrivateExportFormat(rawValue: args[idx + 1]) else {
            throw UsageError("Unsupported format '\(args[idx + 1])' (use openssh, pem, or pkcs8)", topic: "ssh")
          }
          format = parsed
          idx += 2
        } else {
          throw UsageError("Unknown option '\(args[idx])'", topic: "ssh")
        }
      }
      try NamedSSH.create(name, kind: kind, bits: size, format: format)
      VaultNotifier.post()
      out("named:" + name)
    case "rm" where args.count == 3:
      try secureDirectory(vault)
      try lock("ssh-mutate", wait: 2.0) { try SSHKeychain.remove(args[1], confirm: args[2]) }
      VaultNotifier.post()
    case "serve":
      try serve(Array(args.dropFirst()))
    case "serve-local" where args.count == 1:
      try SSHAgent.serve()
    case "local-new" where args.count == 2:
      try SSHAgent.generate(args[1])
      VaultNotifier.post()
    case "serve-named" where args.count == 2:
      try NamedSSH.serve(args[1])
    case "socket" where args.count == 2:
      _ = try NamedSSH.read(args[1])
      out(NamedSSH.socket(args[1]))
    case "job":
      try jobMain(Array(args.dropFirst()))
    case "_sign" where args.count == 2 || args.count == 4:
      try ProcessSecurity.validateParent()
      try worker(args)
    default:
      throw UsageError("Unknown ssh subcommand '\(args.first ?? "")'", topic: "ssh")
    }
  }

  private static func jobMain(_ args: [String]) throws {
    switch args.first {
    case "create" where args.count == 4 && args[2] == "--algorithm":
      try AutomationJob.generate(args[1], kind: args[3])
      VaultNotifier.post()
    case "serve" where args.count == 2:
      try AutomationJob.serve(args[1])
    case "socket" where args.count == 2:
      _ = try AutomationJob.read(args[1])
      out(AutomationJob.socket(args[1]))
    case "pub" where args.count == 2:
      out(try AutomationJob.read(args[1]).line)
    default:
      throw UsageError("Invalid ssh job command", hint: "Usage: skamgr ssh job <create|serve|socket|pub> ...", topic: "ssh")
    }
  }

  static func serve(_ namesArg: [String] = [], waitLock: Double = 0) throws {
    try secureDirectory(vault)
    try lock("ssh-daemon", wait: waitLock) {
      let names = namesArg.isEmpty ? try SSHKeychain.names() : namesArg
      try require(
        !names.isEmpty && names.count <= 24 && Set(names).count == names.count,
        "Select 1–24 distinct identities")
      let keys = try names.map { try SSHKeychain.read($0).identity }
      let pool = SigningPool()
      let control = try pool.grants.listen(
        allowed: keys, sessions: { [weak pool] in pool?.sessionSummary() ?? [:] })
      defer {
        withExtendedLifetime(control) {}
        unlink(TemporaryGrants.path(false))
      }
      try SSHAgent.listen(prune: pool.prune) { request, peer in
        return try SSHFrame.route(request, keys: keys) { id, packet in
          try ActivityLog.track(.sshSign, key: id.fingerprint) {
            try pool.sign(id, packet, peer: peer)
          }
        }
      }
    }
  }
}

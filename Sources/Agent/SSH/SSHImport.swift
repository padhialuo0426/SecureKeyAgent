// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import Security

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
      let namedFolder = try NamedSSH.directory(name)
      try require(
        names.count < 24 && !names.contains(name) && !fm.fileExists(atPath: namedFolder.path),
        "Name already exists or 24-key limit reached")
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

  /// Generate a new SSH key under full post-quantum storage protection:
  /// - Software keys (`mldsa44-ed25519`, `ed25519`, `ecdsa`, `rsa`) are sealed directly into
  ///   `SSHKeychain` using Apple Secure Enclave ML-KEM-1024 + AES-256-GCM (`ed25519` is generated
  ///   entirely in locked memory without touching disk; other algorithms use an ephemeral 256-bit
  ///   in-memory passphrase over a verified `named-askpass` socket and wipe scratch files with fsync).
  /// - External FIDO keys (`*-sk`) contain hardware handles only and stay in `NamedSSH`.
  static func create(_ name: String, kind: String, bits: Int) throws -> String {
    handleShutdown()
    guard let spec = Catalog.ssh.first(where: { $0.id == kind }) else {
      throw Failure("Invalid SSH key type")
    }
    try KeyManagerCLI.validateBits(spec, bits)
    try SSHIdentity.validateName(name)
    if spec.external {
      try NamedSSH.create(name, kind: kind, bits: bits)
      VaultNotifier.post()
      return "named:" + name
    }
    try secureDirectory(vault)
    return try lock("ssh-mutate", wait: 2.0) {
      let names = try SSHKeychain.names()
      let namedFolder = try NamedSSH.directory(name)
      try require(
        names.count < 24 && !names.contains(name) && !fm.fileExists(atPath: namedFolder.path),
        "Name already in use or 24-key limit reached")
      func sealMaterial(_ bytes: UnsafeMutableRawBufferPointer) throws -> SSHRecord {
        let id = try importedIdentity(bytes, name: name)
        for other in names {
          try require(
            SSHKeychain.read(other).identity.blob != id.blob,
            "This key already exists as " + other)
        }
        return try SSHRecord.seal(bytes, as: id)
      }

      let record: SSHRecord
      if kind == "ed25519" {
        record = try LockedMemory.withBytes(count: 32) { seedBuf in
          let rc = SecRandomCopyBytes(kSecRandomDefault, 32, seedBuf.baseAddress!)
          try require(rc == errSecSuccess, "Cannot generate random key material")
          var seedData = Data(bytes: seedBuf.baseAddress!, count: 32)
          defer { seedData.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
          guard var encoded = PEMKey.encodeEd25519OpenSSH(seed: seedData, comment: name) else {
            throw Failure("Cannot encode Ed25519 key")
          }
          defer { encoded.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
          return try LockedMemory.withBytes(count: encoded.count) { buf in
            encoded.copyBytes(to: buf)
            return try sealMaterial(buf)
          }
        }
      } else {
        record = try SecureScratch.withDirectory(prefix: "gen") { scratch in
          let keyFile = scratch.appendingPathComponent("identity")
          return try LockedMemory.withBytes(count: 64) { passHex in
            try LockedMemory.withBytes(count: 32) { rawRand in
              let rc = SecRandomCopyBytes(kSecRandomDefault, 32, rawRand.baseAddress!)
              try require(rc == errSecSuccess, "Cannot generate ephemeral passphrase")
              let hex = Array("0123456789abcdef".utf8)
              for i in 0..<32 {
                passHex[2 * i] = hex[Int(rawRand[i] >> 4)]
                passHex[2 * i + 1] = hex[Int(rawRand[i] & 15)]
              }
            }
            let passphrase = UnsafeRawBufferPointer(passHex)
            var env = childEnv
            env["SKA_IMPORT_PASSPHRASE"] = "1"
            env["SSH_ASKPASS"] = try helper("named-askpass").path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            let nullFD = open("/dev/null", O_RDONLY | O_CLOEXEC)
            try require(nullFD >= 0, "Cannot open /dev/null")
            defer { close(nullFD) }
            let args =
              ["-q", "-t", kind] + (bits == 0 ? [] : ["-b", String(bits)])
              + ["-C", name, "-f", keyFile.path]
            let child = try ForegroundChild("/usr/bin/ssh-keygen", args, env: env, input: nullFD)
            let callbackPath = GPGPinentry.path(child.pid)
            let callback = try PrivateAgent.listener(callbackPath)
            defer { unlink(callbackPath) }
            // ssh-keygen invokes SSH_ASKPASS twice when creating an encrypted key (enter + confirm).
            for passAttempt in 0..<2 {
              let waitSeconds = passAttempt == 0 ? 180 : 15
              try BoundedIO.wait(
                callback.fd, event: Int16(POLLIN), until: .now.advanced(by: .seconds(waitSeconds)))
              try GPGPinentry.respond(
                listener: callback, child: child.pid,
                verifyChild: {
                  try require(
                    (try? processPath(child.pid)) == "/usr/bin/ssh-keygen", "Key generator changed")
                }
              ) { fd, validate in
                try validate()
                try BoundedIO.send(passphrase, to: fd, until: .now.advanced(by: .seconds(3)))
                let nl: [UInt8] = [10]
                try nl.withUnsafeBytes {
                  try BoundedIO.send($0, to: fd, until: .now.advanced(by: .seconds(3)))
                }
              }
            }
            try child.wait(30)
            try SSHAgent.encrypted(keyFile)
            return try withFile(keyFile, requireOpenSSH: true) { encryptedBytes in
              var plain = try PEMKey.convertWithKeygen(
                UnsafeRawBufferPointer(encryptedBytes), to: "openssh", passphrase: passphrase)
              defer { plain.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
              return try LockedMemory.withBytes(count: plain.count) { buf in
                plain.copyBytes(to: buf)
                return try sealMaterial(buf)
              }
            }
          }
        }
      }

      try SSHKeychain.insert(record)
      VaultNotifier.post()
      return "ssh:" + name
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
    case "export" where args.count == 4 && args[2] == "--output":
      try SSHExport.export(name: args[1], path: args[3])
    case "import" where args.count == 3:
      try add(args[1], path: args[2])
    case "import" where args.count == 4 && args[3] == "--passphrase-stdin":
      try add(args[1], path: args[2], passphraseStdin: true)
    case "new" where (3...4).contains(args.count):
      let name = args[1]
      let kind = args[2]
      var size = 0
      if args.count == 4 {
        guard let parsed = Int(args[3]) else {
          throw UsageError("Invalid bit size '\(args[3])'", topic: "ssh")
        }
        size = parsed
      }
      out(try create(name, kind: kind, bits: size))
    case "rm" where args.count == 3:
      try secureDirectory(vault)
      try lock("ssh-mutate", wait: 2.0) {
        try SSHKeychain.remove(args[1], confirm: args[2])
        SSHCertificateStore.remove(name: args[1])
      }
      try? KeyMetadataStore.remove(fingerprint: args[2])
      VaultNotifier.post()
    case "cert":
      try SSHCertificateStore.main(Array(args.dropFirst()))
    case "sign":
      try dispatchSSHSign(Array(args.dropFirst()))
    case "verify":
      try dispatchSSHVerify(Array(args.dropFirst()))
    case "fido-import":
      let prefix: String
      if args.count == 3 && args[1] == "--prefix" {
        prefix = args[2]
      } else if args.count == 1 {
        prefix = "fido"
      } else {
        throw UsageError("Usage: skamgr ssh fido-import [--prefix <name>]", topic: "ssh")
      }
      let imported = try FidoDiscovery.discoverAndImport(prefix: prefix)
      if isatty(STDOUT_FILENO) == 0 {
        try KeyManagerCLI.printJSON(imported)
      } else if imported.isEmpty {
        out("All resident FIDO2 keys on this device are already imported.")
      } else {
        for item in imported {
          out("Imported FIDO2 \(item.name) (\(item.fingerprint))")
        }
      }
    case "migrate" where args.count == 1 || (args.count == 2 && args[1] == "--all"):
      _ = try KeyMigration.migrateNamedSSH(nil)
    case "migrate" where args.count == 2:
      _ = try KeyMigration.migrateNamedSSH(args[1])
    case "serve" where args.count == 1:
      try UnifiedSSHAgent.serve()
    case "_sign" where args.count == 2 || args.count == 4:
      try ProcessSecurity.validateParent()
      try worker(args)
    default:
      throw UsageError("Unknown ssh subcommand '\(args.first ?? "")'", topic: "ssh")
    }
  }

  private static func dispatchSSHSign(_ args: [String]) throws {
    var positional: [String] = []
    var output: String?
    var namespace = "file"
    var i = 0
    while i < args.count {
      switch args[i] {
      case "-o", "--output":
        guard i + 1 < args.count else { throw UsageError("Missing value for -o", topic: "ssh") }
        output = args[i + 1]
        i += 2
      case "-n", "--namespace":
        guard i + 1 < args.count else { throw UsageError("Missing value for -n", topic: "ssh") }
        namespace = args[i + 1]
        i += 2
      default:
        positional.append(args[i])
        i += 1
      }
    }
    guard positional.count == 2 else {
      throw UsageError(
        "Usage: skamgr ssh sign <key> <file> [-o <sig>] [-n <namespace>]", topic: "ssh")
    }
    try SSHFileCrypto.sign(
      selector: positional[0], filePath: positional[1], outputPath: output, namespace: namespace)
  }

  private static func dispatchSSHVerify(_ args: [String]) throws {
    var positional: [String] = []
    var namespace = "file"
    var i = 0
    while i < args.count {
      switch args[i] {
      case "-n", "--namespace":
        guard i + 1 < args.count else { throw UsageError("Missing value for -n", topic: "ssh") }
        namespace = args[i + 1]
        i += 2
      default:
        positional.append(args[i])
        i += 1
      }
    }
    guard positional.count == 3 else {
      throw UsageError(
        "Usage: skamgr ssh verify <key> <file> <sig> [-n <namespace>]", topic: "ssh")
    }
    try SSHFileCrypto.verify(
      selector: positional[0], filePath: positional[1], sigPath: positional[2],
      namespace: namespace)
  }
}

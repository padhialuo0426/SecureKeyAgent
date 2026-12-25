// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Shared GPG Keychain sealing helpers plus lossless migration for legacy
/// software `named-ssh` keys.
enum KeyMigration {
  static func killScratchAgent(in scratch: URL) {
    let sockPath = scratch.appendingPathComponent("S.gpg-agent").path
    guard fm.fileExists(atPath: sockPath) else { return }
    if let sock = try? AgentSocket(), (try? sock.attach(sockPath, listening: false)) != nil {
      _ = Data("KILLAGENT\n".utf8).withUnsafeBytes {
        Darwin.write(sock.fd, $0.baseAddress, $0.count)
      }
      usleep(50_000)
    }
  }

  private static func assuanPercentEncode(_ bytes: UnsafeRawBufferPointer) -> Data {
    var out = Data()
    out.reserveCapacity(bytes.count + 8)
    for b in bytes {
      switch b {
      case 0x00: out.append(contentsOf: "%00".utf8)
      case 0x0A: out.append(contentsOf: "%0A".utf8)
      case 0x0D: out.append(contentsOf: "%0D".utf8)
      case 0x25: out.append(contentsOf: "%25".utf8)
      default: out.append(b)
      }
    }
    return out
  }

  /// Re-protect a single keygrip inside an isolated scratch homedir via `gpg-agent --server`
  /// `PASSWD <grip>` using loopback inquiries (never exposing passphrases in argv).
  static func reprotectGrip(
    _ grip: String, in scratch: URL, oldPassphrase: UnsafeRawBufferPointer?, newPassphrase: Data
  ) throws {
    let agentBin = try GPGTools.path("gpg-agent")
    let p = Process()
    p.executableURL = URL(fileURLWithPath: agentBin)
    p.arguments = [
      "--no-options", "--homedir", scratch.path,
      "--disable-scdaemon",
      "--default-cache-ttl", "0", "--max-cache-ttl", "0",
      "--no-allow-external-cache", "--allow-loopback-pinentry", "--server",
    ]
    p.environment = [
      "PATH": ManagerBuild.production ? "/usr/bin:/bin" : "/usr/bin:/bin:/opt/homebrew/bin",
      "HOME": NSHomeDirectory(),
      "LANG": "en_US.UTF-8",
      "GNUPGHOME": scratch.path,
    ]
    let inPipe = Pipe()
    let outPipe = Pipe()
    p.standardInput = inPipe
    p.standardOutput = outPipe
    p.standardError = FileHandle.nullDevice
    try p.run()
    defer {
      try? inPipe.fileHandleForWriting.close()
      try? outPipe.fileHandleForReading.close()
      if p.isRunning { stop(p) }
    }
    try GPGTools.verifyAgent(p)

    let writer = inPipe.fileHandleForWriting
    let reader = outPipe.fileHandleForReading
    var readBuf = Data()
    func readLine() throws -> String {
      while true {
        if let nl = readBuf.firstIndex(of: 10) {
          let slice = readBuf[..<nl]
          readBuf.removeSubrange(...nl)
          return String(decoding: slice, as: UTF8.self).trimmingCharacters(in: .newlines)
        }
        let chunk = reader.availableData
        try require(!chunk.isEmpty, "Unexpected EOF from gpg-agent")
        readBuf.append(chunk)
      }
    }
    func writeRaw(_ data: Data) throws {
      try writer.write(contentsOf: data)
    }

    let greeting = try readLine()
    try require(greeting.hasPrefix("OK"), "gpg-agent rejected startup")
    try writeRaw(Data("OPTION pinentry-mode=loopback\n".utf8))
    try require((try readLine()).hasPrefix("OK"), "gpg-agent rejected loopback mode")
    try writeRaw(Data("PASSWD \(grip.uppercased())\n".utf8))

    var finished = false
    while !finished {
      let line = try readLine()
      if line == "INQUIRE PASSPHRASE" {
        if let oldPassphrase, !oldPassphrase.isEmpty {
          var encoded = assuanPercentEncode(oldPassphrase)
          defer { encoded.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
          var payload = Data("D ".utf8) + encoded + Data("\nEND\n".utf8)
          defer { payload.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
          try writeRaw(payload)
        } else {
          try writeRaw(Data("END\n".utf8))
        }
      } else if line == "INQUIRE NEW_PASSPHRASE" {
        var encoded = newPassphrase.withUnsafeBytes { assuanPercentEncode($0) }
        defer { encoded.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
        var payload = Data("D ".utf8) + encoded + Data("\nEND\n".utf8)
        defer { payload.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
        try writeRaw(payload)
      } else if line == "OK" || line.hasPrefix("OK ") {
        finished = true
      } else if line.hasPrefix("ERR ") {
        throw Failure("Cannot re-protect GPG key \(grip.prefix(10)): \(line)")
      }
    }
    try? writeRaw(Data("BYE\n".utf8))
  }

  /// Read 1–2 `.key` files for `key` from `scratch/private-keys-v1.d/` and seal them into
  /// a `GPGRecord` under `passphrase`.
  static func buildRecord(
    for key: GPGKey, in scratch: URL, passphrase: Data
  ) throws -> GPGRecord {
    var payload = GPGKeyPayload(keyFiles: [:], passphrase: passphrase)
    defer { payload.wipe() }
    for grip in key.grips {
      let url = scratch.appendingPathComponent("private-keys-v1.d/" + grip + ".key")
      payload.keyFiles[grip.uppercased()] = try readBoundedFile(url, limit: 65536)
    }
    return try GPGRecord.seal(payload, fingerprint: key.fingerprint, grips: key.grips)
  }

  /// Losslessly migrate one (or all) legacy software `named-ssh` keys into `SSHKeychain`
  /// (`ML-KEM-1024 + AES-256-GCM`). Hardware FIDO (`*-sk`) keys are skipped.
  static func migrateNamedSSH(_ targetName: String? = nil) throws -> Int {
    try secureDirectory(vault)
    let candidates: [String]
    if let targetName {
      try SSHIdentity.validateName(targetName)
      candidates = [targetName]
    } else {
      candidates = try KeyManagerCLI.entries(NamedSSH.root)
    }

    var migrated = 0
    for name in candidates {
      let id = try NamedSSH.read(name)
      if id.algorithm.hasPrefix("sk-") {
        if targetName != nil {
          throw Failure("FIDO hardware keys stay in named-ssh")
        }
        continue
      }
      try lock("ssh-mutate", wait: 2.0) {
        let rules = try PolicyStore.load()
        try rules.permit(id.namedTarget)
        let existing = try SSHKeychain.names()
        try require(
          existing.count < 24 && !existing.contains(name),
          "Keychain name conflict or 24-key limit reached: \(name)")
        let folder = try NamedSSH.directory(name)
        let original = folder.appendingPathComponent("identity")
        try SSHAgent.encrypted(original)
        let record: SSHRecord = try SecureScratch.withDirectory(prefix: "mig") { scratch in
          let copy = scratch.appendingPathComponent("identity")
          try fm.copyItem(at: original, to: copy)
          try regular(copy)
          var env = childEnv
          env["SKA_NAMED"] = name
          env["SKA_MIGRATE"] = "1"
          env["SSH_ASKPASS"] = try helper("named-askpass").path
          env["SSH_ASKPASS_REQUIRE"] = "force"
          try run(
            "/usr/bin/ssh-keygen", ["-q", "-p", "-N", "", "-f", copy.path], env: env, limit: 180,
            quiet: true)
          return try SSHImport.withFile(copy, requireOpenSSH: false) { bytes in
            let raw = UnsafeRawBufferPointer(bytes)
            func sealBytes(_ buf: UnsafeMutableRawBufferPointer) throws -> SSHRecord {
              let parsed = try SSHImport.importedIdentity(buf, name: name)
              try require(parsed.blob == id.blob, "Migrated SSH public key mismatch")
              return try SSHRecord.seal(buf, as: parsed)
            }
            if PEMKey.isOpenSSH(raw) {
              return try sealBytes(bytes)
            }
            var normalized = try PEMKey.convertWithKeygen(raw, to: "openssh")
            defer { normalized.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
            return try LockedMemory.withBytes(count: normalized.count) { buf in
              normalized.copyBytes(to: buf)
              return try sealBytes(buf)
            }
          }
        }
        try PolicyStore.check(rules)
        try SSHKeychain.insert(record)
        // Carry over non-L0 policy; downgrade persistent L0 safely to L2 so user explicitly re-confirms.
        do {
          try PolicyStore.change("migrate SSH policy " + name, verifiedByKey: true) { rules in
            if let oldRule = rules.rules.removeValue(forKey: id.namedTarget) {
              let nextLevel: AccessLevel = oldRule.level == .auto ? .always : oldRule.level
              rules.rules[record.identity.target] = KeyRule(level: nextLevel, label: name)
            }
          }
        } catch {
          try? SSHKeychain.remove(name, confirm: record.identity.fingerprint)
          throw error
        }
        SecureScratch.wipeDirectory(folder)
        migrated += 1
        out("Migrated SSH \(name) (\(id.fingerprint)) to Apple Keychain.")
      }
    }
    if migrated > 0 {
      VaultNotifier.post()
    } else if targetName == nil {
      out("No legacy software named-ssh keys to migrate.")
    }
    return migrated
  }
}

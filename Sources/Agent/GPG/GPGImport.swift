// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Imports external OpenPGP private keys (.asc or .gpg, encrypted or unencrypted)
/// into the managed GnuPG keyring, re-protecting them under the Secure Enclave
/// derived vault passphrase without leaving unencrypted key material on disk.
enum GPGImport {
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

  private static func readSourceFile(_ path: String) throws -> Data {
    let url = URL(fileURLWithPath: path)
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    try require(fd >= 0, "Cannot open GPG key file. Check the path and avoid symbolic links.")
    defer { close(fd) }
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_uid == getuid()
        && s.st_mode & 0o077 == 0 && s.st_size > 0 && s.st_size <= 1_048_576,
      "Expected a private, owner-only OpenPGP key file up to 1 MiB")
    var data = Data(count: Int(s.st_size))
    try data.withUnsafeMutableBytes { buf in
      var offset = 0
      while offset < buf.count {
        let n = read(fd, buf.baseAddress!.advanced(by: offset), buf.count - offset)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Source key changed or read failed")
        offset += n
      }
    }
    let isArmored =
      String(decoding: data.prefix(64), as: UTF8.self).contains("-----BEGIN PGP ")
    let isBinary = (data.first ?? 0) & 0x80 != 0
    try require(isArmored || isBinary, "Expected an OpenPGP armored (.asc) or binary (.gpg) key")
    return data
  }

  private static func killScratchAgent(in scratch: URL) {
    KeyMigration.killScratchAgent(in: scratch)
  }

  private static func wipeDirectory(_ dir: URL) {
    SecureScratch.wipeDirectory(dir)
  }

  private static func runScratchGPG(
    gpgBin: String, scratch: URL, args: [String], passphrase: UnsafeRawBufferPointer? = nil
  ) throws -> (status: Int32, stdout: Data, stderr: Data) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: gpgBin)
    p.environment = [
      "PATH": ManagerBuild.production ? "/usr/bin:/bin" : "/usr/bin:/bin:/opt/homebrew/bin",
      "HOME": NSHomeDirectory(),
      "LANG": "en_US.UTF-8",
      "GNUPGHOME": scratch.path,
    ]
    var fullArgs = [
      "--no-options", "--homedir", scratch.path, "--batch", "--no-tty",
      "--pinentry-mode", "loopback",
    ] + ManagedGPG.strongCryptoArgs
    if ManagedGPG.supportsIETF { fullArgs.append("--allow-9980") }

    let inPipe: Pipe?
    if passphrase != nil {
      fullArgs += ["--passphrase-fd", "0"]
      inPipe = Pipe()
      p.standardInput = inPipe
    } else {
      fullArgs += ["--passphrase", ""]
      inPipe = nil
      p.standardInput = FileHandle.nullDevice
    }
    p.arguments = fullArgs + args

    let outPipe = Pipe()
    let errPipe = Pipe()
    p.standardOutput = outPipe
    p.standardError = errPipe

    try p.run()
    if let inPipe, let passphrase {
      var payload = Data(passphrase)
      payload.append(10)
      defer { payload.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
      try? inPipe.fileHandleForWriting.write(contentsOf: payload)
      try? inPipe.fileHandleForWriting.close()
    }
    final class PipeResult: @unchecked Sendable {
      var data = Data()
    }
    let outBox = PipeResult()
    let errBox = PipeResult()
    let group = DispatchGroup()
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      outBox.data = outPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    p.waitUntilExit()
    group.wait()
    return (p.terminationStatus, outBox.data, errBox.data)
  }

  private static func primaryFingerprints(from colonsOutput: Data) -> [String] {
    var result: [String] = []
    var expectingPrimaryFpr = false
    for line in String(decoding: colonsOutput, as: UTF8.self).split(separator: "\n") {
      let cols = line.split(separator: ":", omittingEmptySubsequences: false)
      guard !cols.isEmpty else { continue }
      if cols[0] == "sec" {
        expectingPrimaryFpr = true
      } else if cols[0] == "ssb" {
        expectingPrimaryFpr = false
      } else if cols[0] == "fpr", expectingPrimaryFpr, cols.count > 9 {
        result.append(String(cols[9]))
        expectingPrimaryFpr = false
      }
    }
    return result
  }

  static func add(path: String, passphraseStdin: Bool = false) throws {
    handleShutdown()
    try secureDirectory(vault)
    try GPGAgent.initialize()
    let gpgBin = try GPGTools.path("gpg")
    var sourceData = try readSourceFile(path)
    defer { sourceData.withUnsafeMutableBytes { LockedMemory.wipe($0) } }

    func performImport(passphrase: UnsafeRawBufferPointer?) throws -> [String] {
      let scratchParent = SecureScratch.gpgParent
      return try SecureScratch.withDirectory(prefix: "gi", in: scratchParent) { scratch in
        defer { killScratchAgent(in: scratch) }
        let conf = Data("allow-loopback-pinentry\ndefault-cache-ttl 60\nmax-cache-ttl 60\n".utf8)
        try conf.write(
          to: scratch.appendingPathComponent("gpg-agent.conf"), options: .withoutOverwriting)
        let stagedSource = scratch.appendingPathComponent("in.key")
        try SecureScratch.writeExclusive(sourceData, to: stagedSource)

        let imp = try runScratchGPG(
          gpgBin: gpgBin, scratch: scratch, args: ["--import", stagedSource.path],
          passphrase: passphrase)
        let listRes = try runScratchGPG(
          gpgBin: gpgBin, scratch: scratch,
          args: ["--with-colons", "--with-keygrip", "--list-secret-keys"])
        let fingerprints = primaryFingerprints(from: listRes.stdout)
        if fingerprints.isEmpty {
          let stderrText = String(decoding: imp.stderr, as: UTF8.self)
          if stderrText.localizedCaseInsensitiveContains("bad passphrase")
            || stderrText.localizedCaseInsensitiveContains("decryption failed")
            || stderrText.localizedCaseInsensitiveContains("no passphrase")
          {
            throw Failure("This GPG private key is encrypted or the passphrase is incorrect.")
          }
          throw Failure("No GPG private key found in the selected file.")
        }

        // Stop scratch agent before re-protecting each imported primary/subkey with its own
        // unique 256-bit passphrase and sealing directly into Apple Keychain (no plaintext export).
        killScratchAgent(in: scratch)
        let secretKeys = GPGKey.keys(listRes.stdout).filter { key in
          !key.grips.isEmpty
            && key.grips.allSatisfy {
              fm.fileExists(
                atPath: scratch.appendingPathComponent("private-keys-v1.d/" + $0 + ".key").path)
            }
        }
        try require(!secretKeys.isEmpty, "No usable GPG secret key material found")

        var insertedAccounts: [String] = []
        do {
          try lock("gpg-client") {
            for key in secretKeys {
              if GPGKeychain.find(grips: key.grips) != nil { continue }
              var perKeyPass = try GPGKeychain.randomPassphrase()
              defer { perKeyPass.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
              for grip in key.grips {
                let keyFile = scratch.appendingPathComponent("private-keys-v1.d/" + grip + ".key")
                var keyData = try readBoundedFile(keyFile, limit: 65536)
                let isProtected = keyData.range(of: Data("protected-private-key".utf8)) != nil
                let isKyberFragment =
                  keyData.range(of: Data("(private-key (kyber".utf8)) != nil
                keyData.withUnsafeMutableBytes { LockedMemory.wipe($0) }
                if isProtected || !isKyberFragment {
                  try KeyMigration.reprotectGrip(
                    grip, in: scratch, oldPassphrase: passphrase, newPassphrase: perKeyPass)
                }
              }
              let record = try KeyMigration.buildRecord(
                for: key, in: scratch, passphrase: perKeyPass)
              try GPGKeychain.insert(record)
              insertedAccounts.append(record.account)
            }

            // Import ONLY the public certificates into gpgHome (zero secret keys written to disk).
            for fpr in fingerprints {
              let pubBytes = try ManagedGPG.publicData(["--export", fpr], home: scratch)
              let pubFile = scratch.appendingPathComponent("pub-\(fpr).gpg")
              try pubBytes.write(to: pubFile, options: .withoutOverwriting)
              _ = try ManagedGPG.publicData(["--import", pubFile.path], home: gpgHome)
            }
          }
        } catch {
          for account in insertedAccounts { GPGKeychain.deleteRaw(account: account) }
          throw error
        }

        return fingerprints
      }
    }

    let imported: [String]
    if passphraseStdin {
      imported = try readPassphraseFromStdin { try performImport(passphrase: $0) }
    } else {
      do {
        imported = try performImport(passphrase: nil)
      } catch {
        if TerminalAuth.isInteractiveTTY {
          let t = PromptLanguage.current.text
          let prompt = t(
            "Passphrase for GPG key: ", "请输入 GPG 私钥原口令：", "請輸入 GPG 私鑰原密碼：",
            "GPG 秘密鍵のパスフレーズ: ", "GPG 개인 키 암호: ")
          imported = try TerminalAuth.withPromptedSecret(prompt: prompt) { secret in
            try require(!secret.isEmpty, "Empty passphrase")
            return try performImport(passphrase: secret)
          }
        } else {
          throw error
        }
      }
    }

    let finalKeys = try ManagedGPG.list(PolicyStore.load())
    for fpr in imported {
      try require(
        finalKeys.contains { $0.fingerprint == fpr && $0.hasPrivateMaterial == true },
        "Imported GPG private key could not be verified")
      out("Imported GPG " + fpr)
    }
  }
}

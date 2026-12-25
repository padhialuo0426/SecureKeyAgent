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
    let sockPath = scratch.appendingPathComponent("S.gpg-agent").path
    guard fm.fileExists(atPath: sockPath) else { return }
    if let sock = try? AgentSocket(), (try? sock.attach(sockPath, listening: false)) != nil {
      _ = Data("KILLAGENT\n".utf8).withUnsafeBytes {
        Darwin.write(sock.fd, $0.baseAddress, $0.count)
      }
      usleep(50_000)
    }
  }

  private static func wipeDirectory(_ dir: URL) {
    if let items = try? fm.subpathsOfDirectory(atPath: dir.path) {
      for rel in items {
        let file = dir.appendingPathComponent(rel)
        var st = stat()
        if lstat(file.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG && st.st_size > 0 {
          let fd = open(file.path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
          if fd >= 0 {
            let zeros = [UInt8](repeating: 0, count: min(Int(st.st_size), 65536))
            var remaining = Int(st.st_size)
            while remaining > 0 {
              let chunk = min(remaining, zeros.count)
              let written = zeros.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, chunk) }
              if written <= 0 { break }
              remaining -= written
            }
            _ = fsync(fd)
            close(fd)
          }
        }
      }
    }
    try? fm.removeItem(at: dir)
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

  private static func stripPassphrase(
    gpgBin: String, scratch: URL, fingerprint: String, oldPassphrase: UnsafeRawBufferPointer
  ) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: gpgBin)
    p.environment = [
      "PATH": ManagerBuild.production ? "/usr/bin:/bin" : "/usr/bin:/bin:/opt/homebrew/bin",
      "HOME": NSHomeDirectory(),
      "LANG": "en_US.UTF-8",
      "GNUPGHOME": scratch.path,
    ]
    var args = [
      "--no-options", "--homedir", scratch.path, "--batch", "--no-tty",
      "--pinentry-mode", "loopback", "--command-fd", "0", "--status-fd", "2",
    ]
    if ManagedGPG.supportsIETF { args.append("--allow-9980") }
    args += ["--passwd", fingerprint]
    p.arguments = args

    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    p.standardInput = inPipe
    p.standardOutput = outPipe
    p.standardError = errPipe

    try p.run()
    let errHandle = errPipe.fileHandleForReading
    let inHandle = inPipe.fileHandleForWriting
    var buffer = Data()
    var promptCount = 0
    while true {
      let chunk = errHandle.availableData
      if chunk.isEmpty { break }
      buffer.append(chunk)
      while let nl = buffer.firstIndex(of: 10) {
        let lineData = buffer[..<nl]
        buffer.removeSubrange(...nl)
        let line = String(decoding: lineData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        if line == "[GNUPG:] GET_HIDDEN passphrase.enter" {
          promptCount += 1
          if promptCount == 1 {
            var payload = Data(oldPassphrase)
            payload.append(10)
            defer { payload.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
            try? inHandle.write(contentsOf: payload)
          } else {
            try? inHandle.write(contentsOf: Data([10]))
          }
        }
      }
    }
    try? inHandle.close()
    _ = outPipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    try require(p.terminationStatus == 0, "Cannot unlock GPG private key with the given passphrase")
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

  private static func importNormalizedIntoVault(_ secretBundle: Data, gpgBin: String) throws {
    try GPGAgent.withBroker {
      let p = Process()
      p.executableURL = URL(fileURLWithPath: gpgBin)
      p.environment = childEnv
      var args = ["--no-options", "--no-autostart", "--homedir", gpgHome.path, "--batch", "--no-tty"]
        + ManagedGPG.strongCryptoArgs
      if ManagedGPG.supportsIETF { args.append("--allow-9980") }
      args.append("--import")
      p.arguments = args
      let inPipe = Pipe()
      let errPipe = Pipe()
      p.standardInput = inPipe
      p.standardOutput = FileHandle.nullDevice
      p.standardError = errPipe
      try p.run()
      try? inPipe.fileHandleForWriting.write(contentsOf: secretBundle)
      try? inPipe.fileHandleForWriting.close()
      let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      if p.terminationStatus != 0 {
        let detail = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        throw Failure(detail.isEmpty ? "GnuPG import failed" : "GnuPG import failed: \(detail)")
      }
    }
  }

  static func add(path: String, passphraseStdin: Bool = false) throws {
    handleShutdown()
    try secureDirectory(vault)
    try GPGAgent.initialize()
    let gpgBin = try GPGTools.path("gpg")
    var sourceData = try readSourceFile(path)
    defer { sourceData.withUnsafeMutableBytes { LockedMemory.wipe($0) } }

    func performImport(passphrase: UnsafeRawBufferPointer?) throws -> [String] {
      let suffix = String(UUID().uuidString.prefix(8).lowercased())
      let scratch: URL
      if vault.path.utf8.count <= 64 {
        scratch = vault.appendingPathComponent(".gi-" + suffix)
      } else {
        scratch = URL(fileURLWithPath: "/tmp/ska-gi-" + suffix)
      }
      try require(mkdir(scratch.path, 0o700) == 0, "Cannot prepare temporary GPG directory")
      defer {
        killScratchAgent(in: scratch)
        wipeDirectory(scratch)
      }
      let conf = Data("allow-loopback-pinentry\ndefault-cache-ttl 60\nmax-cache-ttl 60\n".utf8)
      try conf.write(to: scratch.appendingPathComponent("gpg-agent.conf"), options: .withoutOverwriting)
      let stagedSource = scratch.appendingPathComponent("in.key")
      let fd = open(stagedSource.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
      try require(fd >= 0, "Cannot stage GPG key")
      let wroteAll = sourceData.withUnsafeBytes {
        Darwin.write(fd, $0.baseAddress, $0.count) == $0.count
      }
      close(fd)
      try require(wroteAll, "Cannot write staged GPG key")

      let imp = try runScratchGPG(
        gpgBin: gpgBin, scratch: scratch, args: ["--import", stagedSource.path],
        passphrase: passphrase)
      let listRes = try runScratchGPG(
        gpgBin: gpgBin, scratch: scratch, args: ["--with-colons", "--list-secret-keys"])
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

      if let passphrase, !passphrase.isEmpty {
        for fpr in fingerprints {
          try stripPassphrase(
            gpgBin: gpgBin, scratch: scratch, fingerprint: fpr, oldPassphrase: passphrase)
        }
      }

      var exported = Data()
      defer { exported.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
      for fpr in fingerprints {
        let exp = try runScratchGPG(
          gpgBin: gpgBin, scratch: scratch, args: ["--export-secret-keys", fpr], passphrase: nil)
        try require(
          exp.status == 0 && !exp.stdout.isEmpty,
          "Cannot prepare GPG private key for import. Check the passphrase.")
        exported.append(exp.stdout)
      }

      killScratchAgent(in: scratch)
      try importNormalizedIntoVault(exported, gpgBin: gpgBin)
      return fingerprints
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

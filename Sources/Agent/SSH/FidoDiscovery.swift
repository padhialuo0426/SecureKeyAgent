// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Discovers and imports FIDO2 resident keys (`-sk` handles) from an attached
/// hardware security key via `/usr/bin/ssh-keygen -K` inside an isolated `SecureScratch`,
/// wrapping each handle under a Secure Enclave `Envelope` in `named-ssh/<name>/`.
enum FidoDiscovery {
  struct ImportedResident: Codable {
    let name: String
    let algorithm: String
    let fingerprint: String
  }

  private static func sanitizeName(_ raw: String, fallback: String) -> String {
    let lowered = raw.lowercased()
      .replacingOccurrences(of: "id_", with: "")
      .replacingOccurrences(of: "_sk_rk", with: "")
    let allowed = lowered.map { ch -> Character in
      (ch.isASCII && (ch.isLowercase || ch.isNumber || ch == "_" || ch == "-")) ? ch : "_"
    }
    var name = String(allowed).trimmingCharacters(in: CharacterSet(charactersIn: "_-"))
    if name.isEmpty { name = fallback }
    if let first = name.first, first == "-" { name = "fido_" + name }
    return String(name.prefix(44))
  }

  static func discoverAndImport(prefix: String = "fido") throws -> [ImportedResident] {
    handleShutdown()
    try secureDirectory(vault)
    try secureDirectory(NamedSSH.root)
    let cleanPrefix = sanitizeName(prefix, fallback: "fido")
    let existingNamedFPs: Set<String> = Set(
      (try? KeyManagerCLI.entries(NamedSSH.root).compactMap { try? NamedSSH.read($0).fingerprint })
        ?? [])
    var usedNames = Set((try? SSHKeychain.names()) ?? [])
      .union((try? KeyManagerCLI.entries(NamedSSH.root)) ?? [])

    let imported: [ImportedResident] = try SecureScratch.withDirectory(prefix: "fido") { scratch in
      let p = Process()
      let errPipe = Pipe()
      p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
      p.arguments = ["-K"]
      p.currentDirectoryURL = scratch
      p.environment = childEnv
      p.standardInput = FileHandle.nullDevice
      p.standardOutput = FileHandle.nullDevice
      p.standardError = errPipe
      try p.run()
      let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      try require(
        p.terminationStatus == 0,
        "FIDO2 discovery failed (ensure a FIDO2 security key is inserted and touched): "
          + String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))

      let files = try fm.contentsOfDirectory(atPath: scratch.path).sorted()
      let pubFiles = files.filter { $0.hasSuffix(".pub") }
      try require(!pubFiles.isEmpty, "No resident FIDO2 SSH keys found on this security key")

      var results = [ImportedResident]()
      var index = 1
      for pubName in pubFiles {
        let privName = String(pubName.dropLast(4))
        let privURL = scratch.appendingPathComponent(privName)
        let pubURL = scratch.appendingPathComponent(pubName)
        guard fm.fileExists(atPath: privURL.path) else { continue }
        let pubText = String(decoding: try readBoundedFile(pubURL, limit: 16384), as: UTF8.self)
          .trimmingCharacters(in: .whitespacesAndNewlines)
        let cols = pubText.split(whereSeparator: \.isWhitespace)
        guard cols.count >= 2,
          ["sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"].contains(
            String(cols[0])),
          let blob = Data(base64Encoded: String(cols[1]))
        else { continue }
        let algo = String(cols[0])
        let fp = KeyManagerCLI.fingerprint(blob)
        if existingNamedFPs.contains(fp) { continue }

        let base = sanitizeName(cleanPrefix + "_" + privName, fallback: "\(cleanPrefix)_\(index)")
        var candidate = base
        var n = 2
        while usedNames.contains(candidate) {
          candidate = String(base.prefix(44)) + "_\(n)"
          n += 1
        }
        try SSHIdentity.validateName(candidate)
        usedNames.insert(candidate)
        index += 1

        let folder = try NamedSSH.directory(candidate)
        let stagedDir = scratch.appendingPathComponent("stage-\(index)", isDirectory: true)
        try require(mkdir(stagedDir.path, 0o700) == 0, "Cannot create staging directory")
        defer { SecureScratch.wipeDirectory(stagedDir) }

        let stagedKey = stagedDir.appendingPathComponent("identity")
        let stagedPub = stagedDir.appendingPathComponent("identity.pub")
        let stagedEnv = stagedDir.appendingPathComponent("envelope")
        let envelope = try Envelope.fileProtection()
        let domain = Data(("SecureKeyAgent/named/v1/" + candidate).utf8)
        let reason =
          PromptLanguage.current.text(
            "protect the new SSH key", "保护新 SSH 密钥", "保護新的 SSH 金鑰", "新しい SSH 鍵を保護",
            "새 SSH 키 보호") + " · " + candidate
        let rawSecret = try envelope.unlockFile(reason: reason, binding: domain)
        let derivedKey = HKDF<SHA256>.deriveKey(
          inputKeyMaterial: rawSecret, info: domain, outputByteCount: 32)
        try SecureScratch.writeExclusive(try JSONEncoder().encode(envelope), to: stagedEnv)
        try SecureScratch.writeExclusive(
          try readBoundedFile(privURL, limit: 65536), to: stagedKey)
        try SecureScratch.writeExclusive(
          Data((algo + " " + String(cols[1]) + " " + candidate + "\n").utf8), to: stagedPub)

        // Encrypt the staged `-sk` handle inside scratch via a single-use verified askpass socket
        // so plaintext never touches `named-ssh/<candidate>/` and only one owner auth is needed.
        var vars = childEnv
        vars["SKA_IMPORT_PASSPHRASE"] = "1"
        vars["SSH_ASKPASS"] = try helper("named-askpass").path
        vars["SSH_ASKPASS_REQUIRE"] = "force"
        let nullFD = open("/dev/null", O_RDONLY | O_CLOEXEC)
        try require(nullFD >= 0, "Cannot open /dev/null")
        defer { close(nullFD) }
        let child = try ForegroundChild(
          "/usr/bin/ssh-keygen", ["-q", "-p", "-P", "", "-f", stagedKey.path],
          env: vars, input: nullFD)
        let callbackPath = GPGPinentry.path(child.pid)
        let callback = try PrivateAgent.listener(callbackPath)
        defer { unlink(callbackPath) }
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
            try Passphrase.ssh.emitJob(derivedKey, to: fd, beforeWrite: validate)
          }
        }
        try child.wait(30)
        try SSHAgent.encrypted(stagedKey)

        try lock("named-" + candidate) {
          try require(
            !(try SSHKeychain.names()).contains(candidate) && !fm.fileExists(atPath: folder.path),
            "Name already in use: \(candidate)")
          try require(rename(stagedDir.path, folder.path) == 0, "Cannot install FIDO2 key")
          var keep = false
          defer { if !keep { SecureScratch.wipeDirectory(folder) } }
          try SSHAgent.encrypted(folder.appendingPathComponent("identity"))
          let verified = try NamedSSH.read(candidate)
          try require(verified.fingerprint == fp, "Imported FIDO2 key mismatch")
          keep = true
          results.append(ImportedResident(name: candidate, algorithm: algo, fingerprint: fp))
        }
      }
      return results
    }
    if !imported.isEmpty {
      VaultNotifier.post()
    }
    return imported
  }
}

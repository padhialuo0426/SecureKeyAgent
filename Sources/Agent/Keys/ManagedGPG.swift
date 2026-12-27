// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum ManagedGPG {
  /// Enforce 256-bit post-quantum symmetric protection and SHA-512 digests across
  /// all GnuPG operations (generation, export, certification, and symmetric envelopes).
  static let strongCryptoArgs = [
    "--s2k-mode", "3",
    "--s2k-cipher-algo", "AES256",
    "--s2k-digest-algo", "SHA512",
    "--cipher-algo", "AES256",
    "--digest-algo", "SHA512",
    "--cert-digest-algo", "SHA512",
  ]
  static let supportsIETF: Bool = {
    guard let options = try? publicData(["--dump-options"], detect: false) else { return false }
    return String(decoding: options, as: UTF8.self).split(separator: "\n").contains("--allow-9980")
  }()
  static var algorithms: [Algorithm] { Catalog.gpg.filter { !$0.ietf || supportsIETF } }
  static func publicData(_ arguments: [String], detect: Bool = true, home: URL = gpgHome) throws
    -> Data
  {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg"))
    process.environment = childEnv
    process.arguments =
      [
        "--no-options", "--no-autostart", "--no-auto-check-trustdb", "--homedir", home.path,
        "--batch", "--no-tty",
      ] + (detect && supportsIETF ? ["--allow-9980"] : []) + arguments
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = pipe
    try process.run()
    let result = try pipe.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    try require(process.terminationStatus == 0, "Cannot read public GnuPG metadata")
    return result
  }
  static func parse(_ bytes: Data, rules: AccessPolicy) -> [KeyInfo] {
    let keys = GPGKey.keys(bytes)
    var entries = [KeyInfo]()
    var root: String?
    var uid = ""
    var current: String?
    var algo = ""
    var roles = [String]()
    var expires: Int?
    var sub = false
    var primaryRevoked = false
    var revoked = false
    func append() {
      guard let fp = current, let owner = root else { return }
      let grips = keys.first { $0.fingerprint == fp }?.grips ?? []
      let policy = rules.gpgLevel(grips)
      let title = Catalog.gpg.first { $0.id == algo }?.title ?? algo
      entries.append(
        KeyInfo(
          "gpg:" + fp, .gpg, uid.isEmpty ? String(fp.suffix(16)) : uid, title, fp, roles, "gpg",
          policy.rawValue, parent: sub ? owner : nil, expires: expires,
          policyGroup: grips.isEmpty ? nil : "gpg", policyName: fp, formatID: algo))
      entries[entries.count - 1].revoked = revoked
    }
    for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
      let c = line.split(separator: ":", omittingEmptySubsequences: false)
      guard c.count >= 10 else { continue }
      switch c[0] {
      case "pub", "sub":
        append()
        current = nil
        sub = c[0] == "sub"
        if !sub {
          root = nil
          uid = ""
        }
        if !sub { primaryRevoked = c[1] == "r" }
        revoked = primaryRevoked || c[1] == "r"
        let capabilities = c.count > 11 ? String(c[11]) : ""
        roles = [("c", "cert"), ("s", "sign"), ("e", "encr"), ("a", "auth")].compactMap {
          capabilities.contains($0.0) ? $0.1 : nil
        }
        algo = c.count > 16 ? String(c[16]) : ""
        let formats = [
          "25": "ietf25", "27": "ietf27", "35": "mlk768", "37": "mlk768_np384",
          "39": "mlk768_bp384",
        ]
        if let name = formats[String(c[3])] { algo = name }
        if algo.isEmpty {
          let family =
            ["1": "RSA", "2": "RSA", "3": "RSA", "17": "DSA", "16": "ElGamal"][String(c[3])]
            ?? "OpenPGP"
          algo = family + " " + c[2]
        }
        expires = Int(c[6])
      case "fpr":
        if current == nil {
          current = String(c[9])
          if !sub { root = current }
        }
      case "uid":
        if uid.isEmpty { uid = String(c[9]).replacingOccurrences(of: "\\x3a", with: ":") }
      default: break
      }
    }
    append()
    return entries
  }
  static func list(_ rules: AccessPolicy) throws -> [KeyInfo] {
    guard fm.fileExists(atPath: gpgHome.appendingPathComponent("pubring.kbx").path) else {
      return []
    }
    let data = try publicData([
      "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys", "--list-keys",
    ])
    let metadata = GPGKey.keys(data)
    var entries = parse(data, rules: rules).map { value -> KeyInfo in
      var entry = value
      if entry.parent == nil {
        entry.revocationCertificate = fm.fileExists(
          atPath: gpgHome.appendingPathComponent("openpgp-revocs.d/" + entry.fingerprint + ".rev")
            .path)
      }
      let grips = metadata.first { $0.fingerprint == entry.fingerprint }?.grips ?? []
      if !grips.isEmpty { entry.activityTag = ActivityLog.tag(grips.joined(separator: "+")) }
      entry.hasPrivateMaterial = GPGKeychain.hasPrivateMaterial(for: grips)
      if entry.hasPrivateMaterial == true {
        entry.keychainSealed = GPGKeychain.find(grips: grips) != nil
      }
      return entry
    }
    // A GPG certificate family with zero private keys across primary and all subkeys is a public contact.
    let familiesWithPrivate = Set(
      entries.filter { $0.hasPrivateMaterial == true }.map { $0.parent ?? $0.fingerprint })
    for i in entries.indices {
      let root = entries[i].parent ?? entries[i].fingerprint
      if !familiesWithPrivate.contains(root) {
        entries[i].isContact = true
      }
    }
    return entries
  }
  static func generate(
    _ value: String, algorithm: String, bits: Int, role: String, expiry: String, sub: Bool
  ) throws -> String {
    guard let spec = algorithms.first(where: { $0.id == algorithm }) else {
      throw Failure("Unknown GPG algorithm")
    }
    try KeyManagerCLI.validateBits(spec, bits)
    let uses = role.split(separator: ",").map(String.init)
    try require(
      !uses.isEmpty && Set(uses).count == uses.count && uses.allSatisfy { spec.roles.contains($0) }
        && uses.contains("cert") != sub && uses.joined(separator: ",") == role,
      "Invalid usage for this GPG algorithm")
    try require(
      !uses.contains("encr") || uses.count == 1 || algorithm == "rsa",
      "An elliptic curve key cannot combine signing and encryption")
    try require(
      expiry == "0" || expiry.wholeMatch(of: /[1-9][0-9]{0,3}[dwmy]/) != nil,
      "Use 0, Nd, Nw, Nm or Ny")
    try require(
      !value.hasPrefix("-") && !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        && value.utf8.count <= 255
        && !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
      "Invalid GPG identity")
    if sub {
      guard
        let primary = try list(PolicyStore.load()).first(where: {
          $0.parent == nil && $0.fingerprint == value.uppercased()
        })
      else { throw Failure("Choose a primary fingerprint") }
      try require(
        primary.level != "deny" && !primary.isRevoked, "Primary key is disabled or revoked")
      try require(
        primary.ietfPrimary == spec.ietf, "Choose a subkey matching the primary key format")
    } else {
      try GPGAgent.initialize()
    }
    return try generateIntoKeychain(
      value, algorithm: algorithm, bits: bits, role: role, expiry: expiry, sub: sub, spec: spec)
  }

  /// Generates a new OpenPGP primary key or subkey inside an isolated `SecureScratch`,
  /// seals its private material into `GPGKeychain` (`ML-KEM-1024 + AES-256-GCM`) with a
  /// unique per-key 256-bit passphrase, and syncs only public certificates into `gpgHome`.
  private static func generateIntoKeychain(
    _ value: String, algorithm: String, bits: Int, role: String, expiry: String, sub: Bool,
    spec: Algorithm
  ) throws -> String {
    let gpgBin = try GPGTools.path("gpg")
    let kind = algorithm + (bits == 0 ? "" : String(bits))
    let uses = role.split(separator: ",").map(String.init)
    let before = Set(try list(PolicyStore.load()).map(\.id))
    let scratchParent = SecureScratch.gpgParent

    func runScratch(
      _ scratch: URL, args: [String], passphrase: UnsafeRawBufferPointer?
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
      ] + strongCryptoArgs
      if spec.ietf || supportsIETF { fullArgs.append("--allow-9980") }
      let inPipe: Pipe?
      if passphrase != nil {
        fullArgs += ["--passphrase-fd", "0"]
        inPipe = Pipe()
        p.standardInput = inPipe
      } else {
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
      final class PipeResult: @unchecked Sendable { var data = Data() }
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

    return try lock("gpg-client") {
      try GPGAgent.initialize()
      var newPass = try GPGKeychain.randomPassphrase()
      defer { newPass.withUnsafeMutableBytes { LockedMemory.wipe($0) } }

      var insertedAccount: String?
      do {
        try SecureScratch.withDirectory(prefix: "gpg", in: scratchParent) { scratch in
          defer { KeyMigration.killScratchAgent(in: scratch) }
          let conf = Data(
            "allow-loopback-pinentry\ndefault-cache-ttl 60\nmax-cache-ttl 60\n".utf8)
          try conf.write(
            to: scratch.appendingPathComponent("gpg-agent.conf"), options: .withoutOverwriting)

          if !sub {
            var genArgs = [
              "--personal-cipher-preferences", "AES256",
              "--personal-digest-preferences", "SHA512",
              "--quick-gen-key", value, kind, role, expiry,
            ]
            if spec.ietf { genArgs.insert("--allow-9980", at: 0) }
            let res = try newPass.withUnsafeBytes {
              try runScratch(scratch, args: genArgs, passphrase: $0)
            }
            try require(res.status == 0, "GnuPG key generation failed")
            let meta = try publicData(
              ["--with-colons", "--with-keygrip", "--list-keys"], home: scratch)
            let created = GPGKey.keys(meta)
            try require(created.count == 1, "Unexpected number of generated GPG primary keys")
            let record = try KeyMigration.buildRecord(
              for: created[0], in: scratch, passphrase: newPass)
            try GPGKeychain.insert(record)
            insertedAccount = record.account

            // Export public certificate and copy revocation certificate into gpgHome.
            let pubExport = try publicData(["--export", created[0].fingerprint], home: scratch)
            let pubFile = scratch.appendingPathComponent("pub.gpg")
            try pubExport.write(to: pubFile, options: .withoutOverwriting)
            _ = try publicData(["--import", pubFile.path], home: gpgHome)
            // Carry over native ultimate ownertrust generated by --quick-gen-key (works for both v4 and v6/RFC 9580).
            let exportedTrust = try publicData(["--export-ownertrust"], home: scratch)
            if !exportedTrust.isEmpty {
              let trustFile = scratch.appendingPathComponent("ownertrust.txt")
              try exportedTrust.write(to: trustFile, options: .withoutOverwriting)
              _ = try publicData(["--import-ownertrust", trustFile.path], home: gpgHome)
            }

            let revName = created[0].fingerprint + ".rev"
            let srcRev = scratch.appendingPathComponent("openpgp-revocs.d/" + revName)
            if fm.fileExists(atPath: srcRev.path) {
              let dstDir = gpgHome.appendingPathComponent("openpgp-revocs.d", isDirectory: true)
              try secureDirectory(dstDir)
              let dstRev = dstDir.appendingPathComponent(revName)
              if !fm.fileExists(atPath: dstRev.path) {
                try readBoundedFile(srcRev, limit: 1024 * 1024).write(
                  to: dstRev, options: .withoutOverwriting)
              }
            }
          } else {
            let primaryFpr = value.uppercased()
            let primaryKey = try GPGKey.resolve(primaryFpr)
            let rules = try PolicyStore.load()
            try require(rules.gpgLevel(primaryKey.grips) != .deny, "Primary key is disabled")
            let privDir = scratch.appendingPathComponent("private-keys-v1.d", isDirectory: true)
            try secureDirectory(privDir)

            // Import primary public certificate into scratch.
            let pubBytes = try publicData(["--export", primaryFpr], home: gpgHome)
            let pubFile = scratch.appendingPathComponent("primary.gpg")
            try pubBytes.write(to: pubFile, options: .withoutOverwriting)
            _ = try publicData(["--import", pubFile.path], home: scratch)

            // Unseal primary private key from Apple Keychain into scratch temporarily to bind the new subkey.
            var primaryPassBox: LockedBox?
            defer { primaryPassBox?.wipe() }
            let reason = PromptLanguage.current.text(
              "add a GPG subkey", "添加 GPG 子密钥", "新增 GPG 子金鑰", "GPG 副鍵を追加", "GPG 하위 키 추가")
              + " · " + String(primaryFpr.suffix(16))
            guard let sealed = GPGKeychain.find(grips: primaryKey.grips) else {
              throw Failure("Primary GPG key not found in Apple Keychain")
            }
            try sealed.withOpenedPayload(reason: reason, rules: rules, allowAuto: false) {
              payload in
              primaryPassBox = try payload.passphrase.withUnsafeBytes { try LockedBox(copying: $0) }
              for (grip, data) in payload.keyFiles {
                let dst = privDir.appendingPathComponent(grip + ".key")
                try SecureScratch.writeExclusive(data, to: dst)
              }
            }
            guard let primaryPassBox else { throw Failure("Missing primary GPG passphrase") }

            let beforeMeta = try publicData(
              ["--with-colons", "--with-keygrip", "--list-keys", primaryFpr], home: scratch)
            let beforeGrips = Set(GPGKey.keys(beforeMeta).flatMap(\.grips))
            let addRes = try primaryPassBox.withUnsafeBytes { oldBuf in
              try runScratch(
                scratch, args: ["--quick-add-key", primaryFpr, kind, role, expiry],
                passphrase: oldBuf)
            }
            try require(addRes.status == 0, "GnuPG subkey generation failed")

            // Kill cached scratch agent before re-protecting the newly created subkey with its own 256-bit passphrase.
            KeyMigration.killScratchAgent(in: scratch)
            let meta = try publicData(
              ["--with-colons", "--with-keygrip", "--list-keys", primaryFpr], home: scratch)
            let added = GPGKey.keys(meta).filter {
              $0.fingerprint != primaryFpr && Set($0.grips).isDisjoint(with: beforeGrips)
            }
            try require(added.count == 1, "Unexpected generated GPG subkey count")
            let subKey = added[0]
            for grip in subKey.grips {
              let keyFile = privDir.appendingPathComponent(grip + ".key")
              var data = try readBoundedFile(keyFile, limit: 65536)
              let isProtected = data.range(of: Data("protected-private-key".utf8)) != nil
              data.withUnsafeMutableBytes { LockedMemory.wipe($0) }
              if isProtected {
                try primaryPassBox.withUnsafeBytes { oldBuf in
                  try KeyMigration.reprotectGrip(
                    grip, in: scratch, oldPassphrase: oldBuf, newPassphrase: newPass)
                }
              }
            }
            let record = try KeyMigration.buildRecord(
              for: subKey, in: scratch, passphrase: newPass)
            try GPGKeychain.insert(record)
            insertedAccount = record.account

            // Export updated public certificate with new subkey back into gpgHome.
            let updatedPub = try publicData(["--export", primaryFpr], home: scratch)
            let updatedFile = scratch.appendingPathComponent("updated.gpg")
            try updatedPub.write(to: updatedFile, options: .withoutOverwriting)
            _ = try publicData(["--import", updatedFile.path], home: gpgHome)
          }
        }
      } catch {
        if let account = insertedAccount { GPGKeychain.deleteRaw(account: account) }
        throw error
      }

      let fresh = try list(PolicyStore.load()).filter {
        !before.contains($0.id) && $0.parent == (sub ? value.uppercased() : nil)
      }
      try require(
        fresh.count == 1 && fresh[0].policyGroup == "gpg" && Set(uses).isSubset(of: fresh[0].roles),
        "GnuPG did not return a usable new key. Inspect the keyring before retrying.")
      return fresh[0].id
    }
  }
}

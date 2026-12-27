// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Handles GPG file signing, detached signature verification, file encryption/decryption,
/// and public-only OpenPGP contact certificate import/removal using the bundled GnuPG binary.
enum GPGFileCrypto {
  private static func openRegularInput(_ path: String, maxBytes: Int64? = nil) throws -> FileHandle
  {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    try require(fd >= 0, "Cannot open file (check path and avoid symbolic links)")
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
      close(fd)
      throw Failure("Expected a regular file")
    }
    if let maxBytes, !(st.st_size > 0 && st.st_size <= maxBytes) {
      close(fd)
      throw Failure("File size out of allowed bounds")
    }
    let flags = fcntl(fd, F_GETFL)
    if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  }

  private static func runGPGWithInput(
    args: [String], input: FileHandle, home: URL = gpgHome
  ) throws {
    let p = Process()
    let errPipe = Pipe()
    p.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg"))
    p.environment = childEnv
    p.arguments = ["--no-options", "--no-autostart", "--homedir", home.path] + args
    p.standardInput = input
    p.standardOutput = FileHandle.nullDevice
    p.standardError = errPipe
    try p.run()
    final class Box: @unchecked Sendable { var data = Data() }
    let errBox = Box()
    let group = DispatchGroup()
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    while p.isRunning && stopping == 0 {
      usleep(20_000)
    }
    if p.isRunning {
      stop(p)
      group.wait()
      throw Failure("GPG operation interrupted")
    }
    p.waitUntilExit()
    group.wait()
    try require(
      p.terminationReason == .exit && p.terminationStatus == 0,
      "GPG operation failed: "
        + String(decoding: errBox.data, as: UTF8.self).trimmingCharacters(
          in: .whitespacesAndNewlines))
  }

  private static func copyFileAtomically(from source: URL, to destination: String) throws {
    let fd = open(source.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    try require(fd >= 0, "Cannot read staged GPG output")
    defer { close(fd) }
    try SSHExport.withDestinationStream(destination) { writeChunk in
      var buf = [UInt8](repeating: 0, count: 65536)
      defer { buf.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
      while true {
        let n = Darwin.read(fd, &buf, buf.count)
        if n < 0 && errno == EINTR { continue }
        try require(n >= 0, "Failed reading staged output")
        if n == 0 { break }
        try buf.withUnsafeBytes { raw in
          try writeChunk(UnsafeRawBufferPointer(rebasing: raw.prefix(n)))
        }
      }
    }
  }

  /// Import public-only OpenPGP contact certificates (.asc / .gpg) into `gpgHome`.
  /// Explicitly rejects private key blocks so contacts remain strictly public-only.
  static func importContact(path: String) throws -> [String] {
    handleShutdown()
    try secureDirectory(vault)
    try GPGAgent.initialize()
    let raw = try readBoundedFile(URL(fileURLWithPath: path), limit: 1_048_576)
    try require(!raw.isEmpty, "File size out of allowed bounds")
    try require(
      raw.range(of: Data("BEGIN PGP PRIVATE KEY".utf8)) == nil,
      "This file contains a private key; use 'gpg import' instead")
    let isArmored = raw.range(of: Data("-----BEGIN PGP PUBLIC KEY BLOCK-----".utf8)) != nil
    let isBinary = (raw.first ?? 0) & 0x80 != 0
    try require(isArmored || isBinary, "Expected an OpenPGP public certificate (.asc or .gpg)")

    return try SecureScratch.withDirectory(prefix: "ct", in: SecureScratch.gpgParent) { scratch in
      let staged = scratch.appendingPathComponent("contact.asc")
      try SecureScratch.writeExclusive(raw, to: staged)
      _ = try ManagedGPG.publicData(["--import", "--", staged.path], home: scratch)
      // Reject files containing any secret key packets.
      let secCheck = try ManagedGPG.publicData(
        ["--with-colons", "--list-secret-keys"], home: scratch)
      let secText = String(decoding: secCheck, as: UTF8.self)
      let hasSecretLine = secText.split(whereSeparator: \.isNewline).contains { line in
        let first =
          line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        return first == "sec" || first == "sec#" || first == "ssb" || first == "ssb#"
      }
      try require(!hasSecretLine, "Contact import accepts public certificates only")

      let pubList = try ManagedGPG.publicData(
        ["--with-colons", "--with-keygrip", "--list-keys"], home: scratch)
      let primaries = ManagedGPG.parse(pubList, rules: PolicyStore.initial())
        .filter { $0.parent == nil }
        .map(\.fingerprint)
      try require(!primaries.isEmpty, "No valid OpenPGP public key found in file")
      let importedGrips = Set(
        GPGKey.keys(pubList).flatMap { $0.grips.map { $0.uppercased() } })
      let primariesUpper = Set(primaries.map { $0.uppercased() })

      try lock("gpg-client") {
        let ownedRecords = try GPGKeychain.allRecords()
        let ownedGrips = Set(ownedRecords.flatMap { $0.grips.map { $0.uppercased() } })
        let ownedRecordFprs = Set(ownedRecords.map { $0.fingerprint.uppercased() })
        var ownedPrimaryFprs = ownedRecordFprs
        if fm.fileExists(atPath: gpgHome.appendingPathComponent("pubring.kbx").path) {
          let existingRaw = try ManagedGPG.publicData([
            "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys",
            "--list-keys",
          ])
          let existingGrips = Dictionary(
            GPGKey.keys(existingRaw).map {
              ($0.fingerprint.uppercased(), $0.grips.map { $0.uppercased() })
            },
            uniquingKeysWith: { a, b in a + b })
          for entry in ManagedGPG.parse(existingRaw, rules: PolicyStore.initial()) {
            let fp = entry.fingerprint.uppercased()
            let grips = existingGrips[fp] ?? []
            if !ownedGrips.isDisjoint(with: grips) || ownedRecordFprs.contains(fp) {
              ownedPrimaryFprs.insert((entry.parent ?? entry.fingerprint).uppercased())
            }
          }
        }
        try require(
          ownedPrimaryFprs.isDisjoint(with: primariesUpper)
            && ownedGrips.isDisjoint(with: importedGrips),
          "Refusing to import a contact that collides with a locally owned private GPG key")

        let exported = try ManagedGPG.publicData(["--export", "--"] + primaries, home: scratch)
        let bundle = scratch.appendingPathComponent("validated.gpg")
        try SecureScratch.writeExclusive(exported, to: bundle)
        _ = try ManagedGPG.publicData(["--import", "--", bundle.path], home: gpgHome)
      }
      VaultNotifier.post()
      return primaries
    }
  }

  /// Remove a public-only GPG contact certificate from `gpgHome`.
  static func removeContact(fingerprint: String) throws {
    let fpr = fingerprint.uppercased()
    try secureDirectory(vault)
    try lock("gpg-client") {
      let ownedAccounts = try GPGKeychain.accounts()
      let ownedGrips = Set(
        ownedAccounts.flatMap { $0.split(separator: "+").map { String($0).uppercased() } })
      let keys = try ManagedGPG.list(PolicyStore.load())
      let family = keys.filter { $0.fingerprint == fpr || $0.parent == fpr }
      guard let primary = family.first(where: { $0.parent == nil }) else {
        throw Failure("Contact certificate not found")
      }
      let gpgKeys = try GPGKey.list()
      let familyFprs = Set(family.map { $0.fingerprint.uppercased() })
      let familyKeys = gpgKeys.filter { familyFprs.contains($0.fingerprint.uppercased()) }
      try require(
        familyKeys.count == family.count,
        "Cannot verify keygrips for contact removal")
      let familyGrips = Set(familyKeys.flatMap { $0.grips.map { $0.uppercased() } })
      let familyAccounts = Set(familyKeys.map { GPGRecord.accountKey(for: $0.grips) })
      try require(
        primary.isPublicContact
          && family.allSatisfy { $0.hasPrivateMaterial != true }
          && ownedGrips.isDisjoint(with: familyGrips)
          && Set(ownedAccounts).isDisjoint(with: familyAccounts),
        "Refusing to remove a key with local private material via contact removal")
      let options = ManagedGPG.supportsIETF ? ["--allow-9980"] : []
      _ = try ManagedGPG.publicData(
        options + ["--yes", "--delete-key", "--", primary.fingerprint], home: gpgHome)
      for item in family {
        try? KeyMetadataStore.remove(fingerprint: item.fingerprint)
      }
    }
    VaultNotifier.post()
  }

  static func sign(
    selector: String, filePath: String, outputPath: String? = nil, armor: Bool = true
  ) throws {
    handleShutdown()
    let input = try openRegularInput(filePath)
    defer { try? input.close() }
    let inv = try KeyManagerCLI.inventory(live: false)
    let key = try KeySelector.resolve(selector, in: inv.keys)
    try require(
      key.provider == .gpg && key.canSignFiles,
      "Selected GPG key cannot sign files (check role, revocation, and policy)")

    let destination = outputPath ?? (filePath + (armor ? ".asc" : ".sig"))
    try SecureScratch.withDirectory(prefix: "gsig", in: SecureScratch.gpgParent) { scratch in
      let staged = scratch.appendingPathComponent("out.sig")
      var args = ["--batch", "--no-tty", "--no-auto-check-trustdb"] + ManagedGPG.strongCryptoArgs
      if ManagedGPG.supportsIETF { args.append("--allow-9980") }
      if armor { args.append("--armor") }
      args += ["--local-user", key.fingerprint + "!", "--output", staged.path, "--detach-sign"]
      try GPGTools.validateArguments(args)
      try GPGAgent.withBroker {
        try runGPGWithInput(args: args, input: input, home: gpgHome)
      }
      try copyFileAtomically(from: staged, to: destination)
    }
    out(destination)
  }

  static func verify(filePath: String, sigPath: String) throws {
    handleShutdown()
    let input = try openRegularInput(filePath)
    defer { try? input.close() }
    let sigBytes = try readBoundedFile(URL(fileURLWithPath: sigPath), limit: 1_048_576)
    try require(!sigBytes.isEmpty, "File size out of allowed bounds")

    let (status, errText, exitCode): (String, String, Int32) = try SecureScratch.withDirectory(
      prefix: "gsig", in: SecureScratch.gpgParent
    ) { scratch in
      let sigCopy = scratch.appendingPathComponent("input.sig")
      try SecureScratch.writeExclusive(sigBytes, to: sigCopy)
      let p = Process()
      let outPipe = Pipe()
      let errPipe = Pipe()
      p.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg"))
      p.environment = childEnv
      var args = [
        "--no-options", "--no-autostart", "--no-auto-check-trustdb", "--homedir", gpgHome.path,
        "--batch", "--no-tty", "--status-fd", "1",
      ]
      if ManagedGPG.supportsIETF { args.append("--allow-9980") }
      args += ["--verify", "--", sigCopy.path, "-"]
      p.arguments = args
      p.standardInput = input
      p.standardOutput = outPipe
      p.standardError = errPipe
      try p.run()
      final class Box: @unchecked Sendable { var data = Data() }
      let outBox = Box()
      let errBox = Box()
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
      return (
        String(decoding: outBox.data, as: UTF8.self),
        String(decoding: errBox.data, as: UTF8.self).trimmingCharacters(
          in: .whitespacesAndNewlines),
        p.terminationStatus
      )
    }

    let rejectedPrefixes = [
      "[GNUPG:] REVKEYSIG ",
      "[GNUPG:] EXPKEYSIG ",
      "[GNUPG:] EXPSIG ",
      "[GNUPG:] BADSIG ",
      "[GNUPG:] ERRSIG ",
    ]
    var validFpr: String?
    var hasGoodSig = false
    var goodUID: String?
    var rejected = false
    for line in status.split(separator: "\n") {
      if rejectedPrefixes.contains(where: { line.hasPrefix($0) }) {
        rejected = true
      } else if line.hasPrefix("[GNUPG:] VALIDSIG ") {
        let parts = line.split(separator: " ")
        if parts.count >= 3 { validFpr = String(parts[2]) }
      } else if line.hasPrefix("[GNUPG:] GOODSIG ") {
        let parts = line.split(separator: " ", maxSplits: 3)
        if parts.count >= 3 {
          hasGoodSig = true
          if parts.count >= 4 { goodUID = String(parts[3]) }
        }
      }
    }
    try require(
      exitCode == 0 && !rejected && validFpr != nil && hasGoodSig,
      "GPG signature verification failed: " + errText)
    let signer = (goodUID?.isEmpty == false ? goodUID! : validFpr!)
    out("Verified GPG signature · \(signer) · \(validFpr!)")
  }

  static func encrypt(
    recipients: [String], filePath: String, outputPath: String? = nil, armor: Bool = true
  ) throws {
    handleShutdown()
    try require(!recipients.isEmpty, "Choose at least one recipient GPG key")
    let input = try openRegularInput(filePath)
    defer { try? input.close() }
    let inv = try KeyManagerCLI.inventory(live: false)
    let now = Date.now.timeIntervalSince1970
    var recipientArgs = [String]()
    for query in recipients {
      let resolved = try KeySelector.resolve(query, in: inv.keys)
      try require(resolved.provider == .gpg && !resolved.isRevoked, "Invalid GPG recipient: \(query)")
      let target: KeyInfo
      if resolved.roles.contains("encr") {
        target = resolved
      } else if resolved.parent == nil,
        let sub = inv.keys.first(where: {
          $0.provider == .gpg && $0.parent == resolved.fingerprint && $0.roles.contains("encr")
            && !$0.isRevoked && (($0.expires ?? 0) == 0 || Double($0.expires ?? 0) > now)
        })
      {
        target = sub
      } else {
        throw Failure("Recipient '\(resolved.name)' has no usable encryption key")
      }
      if let exp = target.expires, exp > 0 {
        try require(Double(exp) > now, "Recipient key is expired: \(target.name)")
      }
      recipientArgs += ["--recipient", target.fingerprint + "!"]
    }

    let destination = outputPath ?? (filePath + (armor ? ".asc" : ".gpg"))
    try SecureScratch.withDirectory(prefix: "genc", in: SecureScratch.gpgParent) { scratch in
      let staged = scratch.appendingPathComponent("out.enc")
      var args =
        ["--no-auto-check-trustdb", "--batch", "--no-tty"] + ManagedGPG.strongCryptoArgs
        + ["--trust-model", "always"]
      if ManagedGPG.supportsIETF { args.append("--allow-9980") }
      if armor { args.append("--armor") }
      args += recipientArgs + ["--output", staged.path, "--encrypt"]
      try runGPGWithInput(args: args, input: input, home: gpgHome)
      try copyFileAtomically(from: staged, to: destination)
    }
    out(destination)
  }

  static func decrypt(filePath: String, outputPath: String) throws {
    handleShutdown()
    let input = try openRegularInput(filePath)
    defer { try? input.close() }
    try SecureScratch.withDirectory(prefix: "gdec", in: SecureScratch.gpgParent) { scratch in
      let staged = scratch.appendingPathComponent("out.plain")
      var args = ["--batch", "--no-tty", "--no-auto-check-trustdb"]
      if ManagedGPG.supportsIETF { args.append("--allow-9980") }
      args += ["--output", staged.path, "--decrypt"]
      try GPGTools.validateArguments(args)
      try GPGAgent.withBroker {
        try runGPGWithInput(args: args, input: input, home: gpgHome)
      }
      try copyFileAtomically(from: staged, to: outputPath)
    }
    out(outputPath)
  }
}

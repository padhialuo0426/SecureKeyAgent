// SPDX-License-Identifier: Apache-2.0
import CArgon2
import CryptoKit
import Darwin
import Foundation
import Security

#if canImport(KeyModel)
  import KeyModel
#endif

/// The v1 header fixes the KDF and its cost. No archive-supplied work factors.
/// Inner key ciphertext is unchanged. Only the device envelopes are replaced.
enum BackupArchive {
  typealias Contents = LibraryArchive.Contents
  static let magic = Data("SecureKeyAgent/backup/argon2id/v1\0".utf8)
  static let saltSize = 16
  // RFC 9106 section 4, first recommended Argon2id profile. Fail closed on
  // allocation failure. A file cannot request arbitrary memory or CPU work.
  static let memoryKiB: UInt32 = 2 * 1024 * 1024
  static let passes: UInt32 = 1
  static let lanes: UInt32 = 4
  private struct DeviceBox: Codable {
    let owner: Envelope
    let encrypted: Data
  }

  static func derive(_ password: Data, salt: Data) throws -> SymmetricKey {
    try require(
      (16...1024).contains(password.count) && salt.count == saltSize,
      "Invalid password length or salt")
    return try LockedMemory.withBytes(count: 32) { result in
      let code = password.withUnsafeBytes { pass in
        salt.withUnsafeBytes { s in
          argon2id_hash_raw(
            passes, memoryKiB, lanes, pass.baseAddress, pass.count, s.baseAddress, s.count,
            result.baseAddress, result.count)
        }
      }
      try require(
        code == 0, "Argon2id failed. Close other applications to free memory and try again.")
      return SymmetricKey(data: UnsafeRawBufferPointer(result))
    }
  }

  static func seal(_ secret: SymmetricKey, using key: SymmetricKey, binding: Data) throws -> Data {
    try secret.withUnsafeBytes { raw in
      try LockedMemory.withBytes(count: raw.count) { buffer in
        buffer.copyMemory(from: raw)
        return try LockedMemory.seal(buffer, using: key, binding: binding)
      }
    }
  }
  private static func local(_ secret: SymmetricKey, binding: Data) throws -> Envelope {
    #if INTEGRATION_FIXTURE
      var box = Envelope(
        key: Data(), ct: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) },
        deviceOwner: true)
      let key = SymmetricKey(data: box.ct)
    #else
      let owner = try WrappingKey(accessControl: policy())
      let pair = try owner.publicKey.encapsulate()
      var box = Envelope(key: owner.dataRepresentation, ct: pair.encapsulated, deviceOwner: true)
      let key = pair.sharedSecret
    #endif
    box.sealedSecret = try seal(secret, using: key, binding: binding)
    return box
  }

  private static func convert(
    _ source: Contents, root: SymmetricKey, exporting: Bool, reason: String
  ) throws -> Contents {
    let transport = HKDF<SHA256>.deriveKey(
      inputKeyMaterial: root, info: magic + Data("entries".utf8), outputByteCount: 32)
    func change(_ box: Envelope, _ binding: Data) throws -> Envelope {
      let domain = magic + binding
      if exporting {
        let secret = try box.unlockFile(reason: reason, binding: binding)
        let sealed = try seal(secret, using: transport, binding: domain)
        return Envelope(key: Data(), ct: Data(), sealedSecret: sealed)
      }
      guard box.key.isEmpty, box.ct.isEmpty, let sealed = box.sealedSecret else {
        throw Failure("Invalid portable envelope")
      }
      let secret = try Envelope.recover(sealed, with: transport, binding: domain)
      return try local(secret, binding: binding)
    }
    var files = source.files
    for (path, bytes) in source.files {
      try require(
        LibraryArchive.accepted(path) && !path.hasPrefix("enclave/") && !path.hasPrefix("signing.")
          && !["gpg/trustdb.gpg", "gpg/tofu.db", "git-allowed-signers"].contains(path),
        "Unsupported portable entry")
      var binding: Data?
      if path == "GPG.json" { binding = Passphrase.gpg.binding }
      if path == "SSH.json" { binding = Passphrase.ssh.binding }
      if path.hasSuffix("/envelope") {
        binding = Data(("SecureKeyAgent/named/v1/" + path.split(separator: "/")[1]).utf8)
      }
      if let binding {
        let box = try JSONDecoder().decode(Envelope.self, from: bytes)
        files[path] = try JSONEncoder().encode(change(box, binding))
      }
      if path.hasSuffix("identity.pub") {
        try require(!bytes.starts(with: Data("sk-".utf8)), "Hardware entries cannot be transferred")
      }
    }
    let records = try source.records.map { record in
      try record.identity.validate()
      let box = try change(record.wrapped, record.identity.binding)
      return SSHRecord(identity: record.identity, wrapped: box, ciphertext: record.ciphertext)
    }
    return Contents(records: records, files: files, fingerprints: source.fingerprints)
  }

  static func encode(_ contents: Contents, password: Data, portable: Bool, reason: String) throws
    -> Data
  {
    var salt = Data(count: saltSize)
    let rc = salt.withUnsafeMutableBytes {
      SecRandomCopyBytes(kSecRandomDefault, saltSize, $0.baseAddress!)
    }
    try require(rc == errSecSuccess, "Cannot generate backup salt")
    let header = magic + Data([portable ? 1 : 0]) + salt
    let root = try derive(password, salt: salt)
    let encoder = PropertyListEncoder()
    encoder.outputFormat = .binary
    let payload: Data
    if portable {
      payload = try encoder.encode(convert(contents, root: root, exporting: true, reason: reason))
    } else {
      let owner = try Envelope.fileProtection()
      let secret = try owner.unlockFile(reason: reason, binding: header)
      guard
        let inner = try AES.GCM.seal(
          encoder.encode(contents), using: secret, authenticating: header
        ).combined
      else { throw Failure("Cannot seal local backup") }
      payload = try encoder.encode(DeviceBox(owner: owner, encrypted: inner))
    }
    guard let sealed = try AES.GCM.seal(payload, using: root, authenticating: header).combined,
      header.count + sealed.count <= LibraryArchive.maxSize
    else { throw Failure("Backup too large") }
    return header + sealed
  }

  static func decode(_ bytes: Data, password: Data, reason: String = "") throws -> (Contents, Bool)
  {
    let n = magic.count + 1 + saltSize
    try require(
      bytes.starts(with: magic) && bytes.count > n + 28 && bytes.count <= LibraryArchive.maxSize
        && bytes[magic.count] <= 1, "Unsupported backup. Select an Argon2id v1 archive.")
    let header = bytes.prefix(n)
    let root = try derive(password, salt: Data(header.suffix(saltSize)))
    let plain: Data
    do {
      plain = try AES.GCM.open(
        AES.GCM.SealedBox(combined: bytes.dropFirst(n)), using: root, authenticating: header)
    } catch { throw Failure("Incorrect recovery password or damaged archive") }
    let decoder = PropertyListDecoder()
    let portable = bytes[magic.count] == 1
    let contents: Contents
    if portable {
      let wrapped = try decoder.decode(Contents.self, from: plain)
      contents = try convert(wrapped, root: root, exporting: false, reason: "")
    } else {
      let device = try decoder.decode(DeviceBox.self, from: plain)
      try require(device.owner.deviceOwner == true, "Invalid local backup")
      let key = try device.owner.unlockFile(reason: reason, binding: Data(header))
      let inner = try AES.GCM.open(
        AES.GCM.SealedBox(combined: device.encrypted), using: key, authenticating: header)
      contents = try decoder.decode(Contents.self, from: inner)
    }
    try require(
      contents.files.keys.allSatisfy(LibraryArchive.accepted) && !contents.fingerprints.isEmpty,
      "Invalid library contents")
    return (contents, portable)
  }

  // GnuPG 2.5 stores a hybrid key as two files. Its Kyber component can
  // use the private-key tag. Accept it only as the matching second grip of
  // a complete hybrid key with an owner-protected ECC component.
  static func validateGPG(_ files: [String: Data], keys: [GPGKey]) throws {
    let prefix = "gpg/private-keys-v1.d/"
    var unmatched = Set(files.keys.filter { $0.hasPrefix(prefix) })
    func contains(_ data: Data, _ label: String) -> Bool { data.range(of: Data(label.utf8)) != nil }
    for key in keys {
      let paths = key.grips.map { prefix + $0 + ".key" }
      let parts = paths.compactMap { files[$0] }
      guard !parts.isEmpty else { continue }
      try require(
        parts.count == paths.count && files["GPG.json"] != nil
          && !parts.contains(where: { contains($0, "shadowed-private-key") }),
        "Incomplete or hardware-backed GPG key")
      try require(contains(parts[0], "protected-private-key"), "Expected a protected software key")
      if parts.count == 2 {
        let supported =
          contains(parts[1], "protected-private-key")
          || (contains(parts[0], "(ecc ")
            && (contains(parts[1], "(private-key (kyber768 ")
              || contains(parts[1], "(private-key (kyber1024 ")))
        try require(supported, "Unsupported GPG hybrid key format")
      }
      unmatched.subtract(paths)
    }
    try require(unmatched.isEmpty, "Unknown GPG private material")
  }

  static func main(_ args: [String]) throws {
    guard args.count >= 3 else { throw Failure("Incomplete backup request") }
    let save = args[0] == "save"
    let portable = save && args.count >= 4 && args[3] == "portable"
    if save {
      guard [4, 6].contains(args.count), ["local", "portable"].contains(args[3]),
        args[2] == (portable ? "EXPORT PORTABLE" : "")
      else { throw Failure("Confirm backup scope") }
    } else {
      guard args.count == 3,
        (args[0] == "inspect" && args[2].isEmpty)
          || (args[0] == "restore" && args[2] == "RESTORE BACKUP")
      else { throw Failure("Confirm backup operation") }
    }
    #if !INTEGRATION_FIXTURE
      try DesktopGrant.verifyParent(of: getpid())
    #endif
    var statInfo = stat()
    try require(
      fstat(STDIN_FILENO, &statInfo) == 0 && (statInfo.st_mode & S_IFMT) == S_IFIFO,
      "Use a private password pipe")
    try LockedMemory.withBytes(count: 1025) { buffer in
      var length = 0
      while length < 1025 {
        let n = Darwin.read(STDIN_FILENO, buffer.baseAddress!.advanced(by: length), 1025 - length)
        if n < 0 && errno == EINTR { continue }
        try require(n >= 0, "Cannot read recovery password")
        if n == 0 { break }
        length += n
      }
      try require((16...1024).contains(length), "Choose a longer recovery password")
      let password = Data(
        bytesNoCopy: buffer.baseAddress!, count: length, deallocator: .none)
      try runBackup(args, password: password, portable: portable)
    }
  }

  private static func runBackup(_ args: [String], password: Data, portable: Bool) throws {
    let url = URL(fileURLWithPath: args[1]).standardizedFileURL
    let folder = url.deletingLastPathComponent().resolvingSymlinksInPath().path
    let base = vault.resolvingSymlinksInPath().path
    try require(
      folder != base && !folder.hasPrefix(base + "/"), "Use a location outside the library")
    let t = PromptLanguage.current.text
    let label: String
    switch args[0] {
    case "save":
      label =
        !portable
        ? t("Create device-bound backup", "创建同机备份", "建立本機備份", "ローカルバックアップ", "로컬 백업")
        : t(
          "Export portable software keys", "跨设备导出软件密钥", "跨裝置匯出軟體金鑰", "ソフトウェア鍵を移行", "소프트웨어 키 내보내기")
    case "restore":
      label = t(
        "Restore a backup on this Mac", "在本机恢复备份", "在本機還原軟體金鑰", "この Mac に鍵を復元", "이 Mac에 키 복원"
      )
    default: label = t("Check backup", "检查备份", "檢查跨裝置備份", "移行用バックアップを確認", "이동식 백업 확인")
    }
    let reason = label + (args.count == 6 ? " · " + args[5] : "") + " · " + url.path
    try PolicyConsent.authenticate(reason)
    if args[0] == "save" {
      try lock("gpg-client") {
        let rules = try PolicyStore.load()
        let selection: KeyInfo?
        if args.count == 6 {
          guard
            let key = try KeyManagerCLI.inventory().keys.first(where: {
              $0.id == args[4] && $0.fingerprint == args[5]
            }), key.canExportPrivate
          else { throw Failure("Key unavailable for backup") }
          selection = key
        } else {
          selection = nil
        }
        let box = try selection.flatMap {
          $0.provider == .gpg ? try LibraryArchive.publicBox($0) : nil
        }
        func snapshot() throws -> Contents {
          if let selection { return try LibraryArchive.single(selection, publicBox: box) }
          return try LibraryArchive.capture(portable: portable)
        }
        let source = try snapshot()
        if portable {
          let report = try LibraryArchive.inspectContents(source, portable: true)
          let privateFiles = source.files.keys.filter {
            $0 == "identity" || $0.hasSuffix("/identity")
          }.count
          let privateGPG = try GPGKey.list().filter { key in
            key.grips.allSatisfy { source.files["gpg/private-keys-v1.d/" + $0 + ".key"] != nil }
          }.count
          try require(
            report.deviceBound.isEmpty && !report.privateKeys.isEmpty
              && report.privateKeys.count == source.records.count + privateFiles + privateGPG,
            "Review incomplete keys before transfer")
        }
        let bytes = try encode(source, password: password, portable: portable, reason: reason)
        try require(snapshot() == source, "Library changed during backup")
        try PolicyStore.check(rules)
        try SSHExport.withDestination(url.path) { _, write in try bytes.withUnsafeBytes(write) }
        try require(LibraryArchive.read(url) == bytes, "Backup read-back failed")
      }
    } else {
      let (contents, isPortable) = try decode(
        LibraryArchive.read(url), password: password, reason: reason)
      var report = try LibraryArchive.inspectContents(contents, portable: isPortable)
      if isPortable {
        try require(
          report.deviceBound.isEmpty && !report.privateKeys.isEmpty, "No transferable keys")
      }
      report.portable = isPortable
      if args[0] == "inspect" {
        try KeyManagerCLI.printJSON(report)
      } else {
        try LibraryArchive.restoreContents(contents)
      }
    }
  }
}

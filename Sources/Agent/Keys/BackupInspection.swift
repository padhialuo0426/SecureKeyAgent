// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

extension LibraryArchive {
  // Only public GnuPG metadata needs staging. Never import a record into the
  // user's Keychain, start an agent, or write secret files to inspect a backup.
  static func inspectContents(_ contents: Contents, portable: Bool = false) throws -> BackupReport {
    let dir = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot create private inspection folder")
    defer { try? fm.removeItem(at: dir) }
    var metadata: Data?
    if let box = contents.files["gpg/pubring.kbx"] {
      try box.write(to: dir.appendingPathComponent("pubring.kbx"), options: .withoutOverwriting)
      metadata = try ManagedGPG.publicData(
        ["--with-colons", "--with-keygrip", "--list-keys"], home: dir)
    }
    if portable {
      try BackupArchive.validateGPG(contents.files, keys: metadata.map(GPGKey.keys) ?? [])
    }
    return try report(contents, gpg: metadata)
  }

  static func report(_ contents: Contents, gpg: Data?) throws -> BackupReport {
    let files = contents.files
    var keys = [String]()
    var publicOnly = [String]()
    var hardware = [String]()
    func has(_ path: String) -> Bool { files[path]?.isEmpty == false }
    func envelope(_ path: String) throws -> Bool {
      guard let bytes = files[path] else { return false }
      let value = try JSONDecoder().decode(Envelope.self, from: bytes)
      return !value.ct.isEmpty
    }
    var names = Set<String>()
    for record in contents.records {
      try record.identity.validate()
      try require(
        names.insert(record.identity.name).inserted && !record.ciphertext.isEmpty
          && !record.wrapped.ct.isEmpty, "Invalid SSH record")
      keys.append(record.identity.fingerprint)
    }
    for (path, bytes) in files {
      if path.hasPrefix("named-ssh/") && path.hasSuffix("/identity.pub") {
        let prefix = String(path.dropLast("identity.pub".count))
        let fields = String(decoding: bytes, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        guard fields.count >= 2, let blob = Data(base64Encoded: String(fields[1])),
          blob.starts(with: SSHFrame.field(Data(fields[0].utf8)))
        else { throw Failure("Invalid SSH public key") }
        let fp = KeyManagerCLI.fingerprint(blob)
        let complete = try has(prefix + "identity") && envelope(prefix + "envelope")
        if !complete {
          publicOnly.append(fp)
        } else if fields[0].hasPrefix("sk-") {
          hardware.append(fp)
        } else {
          keys.append(fp)
        }
      } else if path.hasPrefix("enclave/") {
        let key = try JSONDecoder().decode(EnclaveKey.self, from: bytes)
        try require(
          path == "enclave/" + key.name + ".json" && !key.handle.isEmpty && !key.publicBytes.isEmpty
            && Catalog.enclave.contains { $0.id == key.algorithm }, "Invalid hardware key")
        hardware.append(KeyManagerCLI.fingerprint(key.publicBytes))
      }
    }
    var sealedGPGByAccount = [String: GPGRecord]()
    for record in contents.gpgRecords ?? [] {
      try record.validate()
      try require(
        sealedGPGByAccount[record.account] == nil, "Duplicate GPG record in backup")
      sealedGPGByAccount[record.account] = record
    }
    var matchedGPGAccounts = Set<String>()
    if let gpg {
      let grips = GPGKey.keys(gpg)
      for entry in ManagedGPG.parse(gpg, rules: PolicyStore.initial()) {
        let parts = grips.first { $0.fingerprint == entry.fingerprint }?.grips ?? []
        let account = parts.isEmpty ? "" : GPGRecord.accountKey(for: parts)
        if !parts.isEmpty, let record = sealedGPGByAccount[account] {
          try require(
            record.fingerprint.uppercased() == entry.fingerprint.uppercased(),
            "GPG backup record fingerprint mismatch")
          matchedGPGAccounts.insert(account)
          keys.append(entry.fingerprint)
        } else {
          publicOnly.append(entry.fingerprint)
        }
      }
    }
    try require(
      matchedGPGAccounts.count == sealedGPGByAccount.count,
      "Orphan GPG private key record in backup")
    try require(
      !contents.fingerprints.isEmpty
        && (keys + hardware + publicOnly).sorted() == contents.fingerprints.sorted(),
      "Backup fingerprints do not match")
    return BackupReport(privateKeys: keys, publicOnly: publicOnly, deviceBound: hardware)
  }
}

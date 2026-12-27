// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import Security

#if canImport(KeyModel)
  import KeyModel
#endif

/// The archive contains sealed SSH records, device-bound handles and GnuPG files.
/// Grants, automation jobs, sockets, helper links and application settings never travel.
enum LibraryArchive {
  static let maxSize = 128 * 1024 * 1024

  struct Contents: Codable, Equatable {
    let records: [SSHRecord]
    let files: [String: Data]
    let fingerprints: [String]
    var gpgRecords: [GPGRecord]? = nil
  }

  static func accepted(_ path: String) -> Bool {
    if ["metadata.json", "gpg/pubring.kbx", "gpg/trustdb.gpg", "gpg/tofu.db"].contains(path) {
      return true
    }
    return path.wholeMatch(of: /gpg\/openpgp-revocs\.d\/[A-Fa-f0-9]{40,64}\.rev/) != nil
      || path.wholeMatch(of: /ssh-public\/[a-z0-9_][a-z0-9_-]{0,47}\.pub/) != nil
      || path.wholeMatch(of: /ssh-certs\/[a-z0-9_][a-z0-9_-]{0,47}-cert\.pub/) != nil
      || path.wholeMatch(of: /enclave\/[a-z0-9_][a-z0-9_-]{0,47}\.json/) != nil
      || path.wholeMatch(
        of: /named-ssh\/[a-z0-9_][a-z0-9_-]{0,47}\/(identity|identity\.pub|envelope)/) != nil
  }

  static func read(_ file: URL) throws -> Data {
    let fd = open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    try require(fd >= 0, "Cannot read library file")
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? handle.close() }
    var info = stat()
    try require(
      fstat(fd, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_uid == getuid()
        && info.st_nlink == 1 && info.st_size <= maxSize,
      "Unsupported library file")
    let bytes = try handle.read(upToCount: Int(info.st_size) + 1) ?? Data()
    try require(bytes.count == info.st_size, "Library changed during backup")
    return bytes
  }

  static func capture(portable: Bool = false) throws -> Contents {
    let state = try KeyManagerCLI.inventory()
    try require(
      state.warnings.isEmpty && !state.keys.isEmpty, "Resolve library warnings before backup")
    let selected = state.keys.filter { !portable || $0.portableSoftware }
    try require(!selected.isEmpty, "No supported software keys")
    try require(
      !selected.contains { $0.level == "deny" },
      "A blocked key prevents a complete personal backup")
    let records = try SSHKeychain.names().map { try SSHKeychain.read($0) }.filter { record in
      !portable || selected.contains { $0.protection == "ssh" && $0.name == record.identity.name }
    }
    let named = Set(selected.filter { $0.protection == "named" }.map(\.name))
    let imported = Set(records.map { "ssh-public/" + $0.identity.name + ".pub" })
    let hasGPG = selected.contains { $0.provider == .gpg }
    let selectedGPGFprs = Set(selected.filter { $0.provider == .gpg }.map(\.fingerprint))
    let gpgRecords = try GPGKeychain.allRecords().filter {
      !portable || selectedGPGFprs.contains($0.fingerprint)
    }
    let allowedRevocations = Set(
      selected.filter { $0.provider == .gpg && $0.parent == nil }.map {
        "gpg/openpgp-revocs.d/" + $0.fingerprint + ".rev"
      })
    func included(_ path: String) -> Bool {
      guard portable else { return true }
      if path == "metadata.json" || path == "named-ssh" || path == "ssh-public" || path == "ssh-certs" {
        return true
      }
      if path.hasPrefix("named-ssh/") {
        return named.contains(String(path.split(separator: "/")[1]))
      }
      if path.hasPrefix("ssh-public/") { return imported.contains(path) }
      if path.hasPrefix("ssh-certs/") {
        let certName = String(path.dropFirst("ssh-certs/".count))
        guard certName.hasSuffix("-cert.pub") else { return false }
        let keyName = String(certName.dropLast("-cert.pub".count))
        return selected.contains { $0.provider == .ssh && $0.name == keyName }
      }
      if path.hasPrefix("gpg/openpgp-revocs.d/") { return allowedRevocations.contains(path) }
      return hasGPG
        && (path == "gpg"
          || (path.hasPrefix("gpg/") && !["gpg/trustdb.gpg", "gpg/tofu.db"].contains(path)))
    }
    var files = [String: Data]()
    var size = 0
    func collect(_ directory: URL, _ prefix: String) throws {
      try secureDirectory(directory)
      for leaf in try fm.contentsOfDirectory(atPath: directory.path) {
        let relative = prefix + leaf
        guard included(relative) else { continue }
        let url = directory.appendingPathComponent(leaf)
        if [
          "named-ssh", "ssh-public", "ssh-certs", "enclave", "gpg", "gpg/openpgp-revocs.d",
        ].contains(relative)
          || relative.wholeMatch(of: /named-ssh\/[a-z0-9_][a-z0-9_-]{0,47}/) != nil
        {
          try collect(url, relative + "/")
        } else if accepted(relative) {
          let bytes = try read(url)
          size += bytes.count
          try require(size < maxSize / 2, "Library too large")
          files[relative] = bytes
        } else if ["gpg/openpgp-revocs.d/", "enclave/", "named-ssh/", "ssh-certs/"]
          .contains(prefix)
          || relative.hasPrefix("gpg/tofu.db-")
        {
          throw Failure("Unexpected or busy library entry. Close other key operations first.")
        }
      }
    }
    try collect(vault, "")
    if !gpgRecords.isEmpty {
      try require(files["gpg/pubring.kbx"] != nil, "Incomplete GPG library")
    }
    return Contents(
      records: records, files: files, fingerprints: selected.map(\.fingerprint).sorted(),
      gpgRecords: gpgRecords.isEmpty ? nil : gpgRecords)
  }

  // Build a public-only keybox containing one certificate, including the
  // primary for a selected subkey. No secret key material enters this folder.
  static func publicBox(_ key: KeyInfo) throws -> Data {
    let dir = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot prepare public certificate")
    defer { try? fm.removeItem(at: dir) }
    let cert = dir.appendingPathComponent("public.asc")
    try KeyManagerCLI.exported(key).write(to: cert, options: .withoutOverwriting)
    let options = ManagedGPG.supportsIETF ? ["--allow-9980"] : []
    try run(
      GPGTools.path("gpg"),
      [
        "--no-options", "--no-autostart", "--homedir", dir.path,
        "--batch", "--no-tty", "--no-auto-check-trustdb",
      ] + options + ["--import", cert.path], quiet: true)
    return try read(dir.appendingPathComponent("pubring.kbx"))
  }

  static func single(_ selection: KeyInfo, publicBox: Data?) throws -> Contents {
    let keys = try KeyManagerCLI.inventory().keys
    guard
      let item = keys.first(where: {
        $0.id == selection.id && $0.fingerprint == selection.fingerprint
      }),
      item.canExportPrivate
    else { throw Failure("Key changed or disabled") }
    var files = [String: Data]()
    var records = [SSHRecord]()
    var gpgRecords = [GPGRecord]()
    var fingerprints = [item.fingerprint]
    var paths = [String]()
    switch item.protection {
    case "ssh":
      let record = try SSHKeychain.read(item.name)
      try require(record.identity.fingerprint == item.fingerprint, "Identity changed")
      records = [record]
      files["ssh-public/" + item.name + ".pub"] = Data((record.identity.line + "\n").utf8)
    case "named":
      paths = ["identity", "identity.pub", "envelope"].map { "named-ssh/" + item.name + "/" + $0 }
    case "gpg":
      guard let publicBox else { throw Failure("Missing public certificate") }
      let primary = item.parent ?? item.fingerprint
      let entry = try GPGKey.resolve(item.fingerprint)
      guard let sealed = GPGKeychain.find(grips: entry.grips) else {
        throw Failure("GPG private key not found in Apple Keychain")
      }
      gpgRecords = [sealed]
      files["gpg/pubring.kbx"] = publicBox
      fingerprints = keys.filter {
        $0.provider == .gpg && ($0.fingerprint == primary || $0.parent == primary)
      }.map(\.fingerprint).sorted()
    default: throw Failure("Unsupported private export")
    }
    for path in paths {
      try require(accepted(path), "Invalid library entry")
      files[path] = try read(vault.appendingPathComponent(path))
    }
    return Contents(
      records: records, files: files, fingerprints: fingerprints,
      gpgRecords: gpgRecords.isEmpty ? nil : gpgRecords)
  }
  static func restoreContents(_ contents: Contents) throws {
    try require(
      contents.files.keys.allSatisfy(accepted) && !contents.fingerprints.isEmpty,
      "Invalid library contents")
    try secureDirectory(vault)
    try lock("ssh-daemon") {
      try lock("ssh-mutate") {
        try lock("gpg-listener") {
          try lock("gpg-client") {
            try lock("access-policy") { try install(contents) }
          }
        }
      }
    }
  }

  private static func install(_ contents: Contents) throws {
    var present = try fm.contentsOfDirectory(atPath: vault.path)
    #if INTEGRATION_FIXTURE
      present.removeAll {
        $0 == "fixture-approved" || $0 == ".fixture-keychain" || $0 == ".fixture-gpg-keychain"
          || $0 == ".fixture-policy-v2" || $0 == ".fixture-policy-signer"
      }
    #endif
    try require(
      present.allSatisfy { $0.hasSuffix(".lock") || $0 == ".DS_Store" || $0 == "activity" }
        && (try SSHKeychain.names()).isEmpty && (try GPGKeychain.accounts()).isEmpty
        && (try PolicyStore.load()) == PolicyStore.initial(),
      "Restore requires an empty library and stopped services")
    var added = [SSHRecord]()
    var addedGPG = [GPGRecord]()
    var created = [URL]()
    do {
      for path in contents.files.keys.sorted() {
        var directory = vault
        for component in path.split(separator: "/").dropLast() {
          directory.appendPathComponent(String(component), isDirectory: true)
          if !created.contains(directory) {
            try require(mkdir(directory.path, 0o700) == 0, "Cannot create restore directory")
            created.append(directory)
          }
        }
        let dest = vault.appendingPathComponent(path)
        guard let data = contents.files[path] else { throw Failure("Missing archive entry") }
        try data.write(to: dest, options: .withoutOverwriting)
        created.append(dest)
        try require(read(dest) == data, "Restore read-back failed")
      }
      for record in contents.records {
        try record.identity.validate()
        try SSHKeychain.insert(record)
        added.append(record)
      }
      for record in contents.gpgRecords ?? [] {
        try record.validate()
        try GPGKeychain.insert(record)
        addedGPG.append(record)
      }
      let restored = try capture()
      var restoredFiles = restored.files
      // GnuPG creates a new trust database when listing a selective archive.
      // Never import unrelated owner-trust decisions or skip checking archived data.
      if contents.files["gpg/pubring.kbx"] != nil && contents.files["gpg/trustdb.gpg"] == nil {
        restoredFiles.removeValue(forKey: "gpg/trustdb.gpg")
        created.append(gpgHome.appendingPathComponent("trustdb.gpg"))
      }
      try require(
        restored.records == contents.records
          && (restored.gpgRecords ?? []) == (contents.gpgRecords ?? [])
          && restored.fingerprints == contents.fingerprints
          && restoredFiles == contents.files, "Restored identities do not match the backup")
    } catch {
      for record in added where (try? SSHKeychain.read(record.identity.name)) == record {
        #if INTEGRATION_FIXTURE
          try? SSHKeychain.remove(record.identity.name, confirm: record.identity.fingerprint)
        #else
          SecItemDelete(SSHKeychain.query(record.identity.name) as CFDictionary)
        #endif
      }
      for record in addedGPG { GPGKeychain.deleteRaw(account: record.account) }
      for url in created.reversed() {
        if url.hasDirectoryPath { rmdir(url.path) } else { unlink(url.path) }
      }
      throw error
    }
  }
}

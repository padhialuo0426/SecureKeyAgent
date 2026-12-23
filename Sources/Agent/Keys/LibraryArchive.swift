// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import Security

/// The archive contains sealed SSH records, device-bound handles and GnuPG files.
/// Grants, automation jobs, sockets, helper links and application settings never travel.
enum LibraryArchive {
  static let context = Data("SecureKeyAgent/local-library/v1".utf8)
  static let maxSize = 128 * 1024 * 1024

  struct Container: Codable {
    let version: Int
    let protection: Envelope
    let encrypted: Data
  }
  struct Contents: Codable, Equatable {
    let records: [SSHRecord]
    let files: [String: Data]
    let fingerprints: [String]
  }

  static func accepted(_ path: String) -> Bool {
    if [
      "identity", "identity.pub", "SSH.json", "signing.se", "signing.pub",
      "GPG.json", "git-allowed-signers", "gpg/pubring.kbx", "gpg/trustdb.gpg", "gpg/tofu.db",
    ].contains(path) {
      return true
    }
    return path.wholeMatch(of: /gpg\/private-keys-v1\.d\/[A-Fa-f0-9]{40}\.key/) != nil
      || path.wholeMatch(of: /gpg\/openpgp-revocs\.d\/[A-Fa-f0-9]{40,64}\.rev/) != nil
      || path.wholeMatch(of: /ssh-public\/[a-z0-9_][a-z0-9_-]{0,47}\.pub/) != nil
      || path.wholeMatch(of: /enclave\/[a-z0-9_][a-z0-9_-]{0,47}\.json/) != nil
      || path.wholeMatch(
        of: /named-ssh\/[a-z0-9_][a-z0-9_-]{0,47}\/(identity|identity\.pub|envelope)/) != nil
  }

  private static func read(_ file: URL) throws -> Data {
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

  private static func capture() throws -> Contents {
    let state = try KeyManagerCLI.inventory()
    try require(
      state.warnings.isEmpty && !state.keys.isEmpty, "Resolve library warnings before backup")
    try require(
      !state.keys.contains { $0.level == "deny" || $0.protection == "job" },
      "A blocked key or automation job prevents a complete personal backup")
    let records = try SSHKeychain.names().map { try SSHKeychain.read($0) }
    var files = [String: Data]()
    var size = 0
    func collect(_ directory: URL, _ prefix: String) throws {
      try secureDirectory(directory)
      for leaf in try fm.contentsOfDirectory(atPath: directory.path) {
        let relative = prefix + leaf
        let url = directory.appendingPathComponent(leaf)
        if [
          "named-ssh", "ssh-public", "enclave", "gpg", "gpg/private-keys-v1.d",
          "gpg/openpgp-revocs.d",
        ].contains(relative)
          || relative.wholeMatch(of: /named-ssh\/[a-z0-9_][a-z0-9_-]{0,47}/) != nil
        {
          try collect(url, relative + "/")
        } else if accepted(relative) {
          let bytes = try read(url)
          size += bytes.count
          try require(size < maxSize / 2, "Library too large")
          files[relative] = bytes
        } else if ["gpg/private-keys-v1.d/", "gpg/openpgp-revocs.d/", "enclave/", "named-ssh/"]
          .contains(prefix)
          || relative.hasPrefix("gpg/tofu.db-")
        {
          throw Failure("Unexpected or busy library entry. Close other key operations first.")
        }
      }
    }
    try collect(vault, "")
    if files.keys.contains(where: { $0.hasPrefix("gpg/private-keys-v1.d/") }) {
      try require(
        files["GPG.json"] != nil && files["gpg/pubring.kbx"] != nil, "Incomplete GPG library")
    }
    return Contents(
      records: records, files: files, fingerprints: state.keys.map(\.fingerprint).sorted())
  }

  static func save(_ path: String) throws {
    let target = URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath()
    try require(
      !target.path.hasPrefix(vault.resolvingSymlinksInPath().path + "/"),
      "Choose a destination outside the library")
    try lock("gpg-client") {
      let rules = try PolicyStore.load()
      let protection = try Envelope.fileProtection()
      let reason = PromptLanguage.current.text(
        "back up this Mac’s keys", "备份本机密钥", "備份本機金鑰", "この Mac の鍵をバックアップ", "이 Mac의 키 백업")
      let key = try protection.unlockFile(reason: reason + " · " + target.path, binding: context)
      let contents = try capture()
      let encoder = PropertyListEncoder()
      encoder.outputFormat = .binary
      let bytes = try encoder.encode(contents)
      guard let encrypted = try AES.GCM.seal(bytes, using: key, authenticating: context).combined
      else {
        throw Failure("Could not seal backup")
      }
      let archive = try encoder.encode(
        Container(version: 1, protection: protection, encrypted: encrypted))
      try require(
        archive.count <= maxSize && (try capture()) == contents, "Library changed during backup")
      try PolicyStore.check(rules)
      try SSHExport.withDestination(target.path) { _, write in try archive.withUnsafeBytes(write) }
      try require(read(target) == archive, "Backup read-back failed")
    }
  }

  static func restore(_ path: String) throws {
    let archive = try PropertyListDecoder().decode(
      Container.self, from: read(URL(fileURLWithPath: path)))
    try require(
      archive.version == 1 && archive.protection.deviceOwner == true, "Unsupported backup")
    let reason = PromptLanguage.current.text(
      "restore this Mac’s keys without access rules", "恢复本机密钥，不恢复访问规则", "還原本機金鑰，不還原存取政策",
      "アクセス設定を除き鍵を復元", "접근 규칙 없이 키 복원")
    let key = try archive.protection.unlockFile(reason: reason, binding: context)
    let bytes = try AES.GCM.open(
      AES.GCM.SealedBox(combined: archive.encrypted), using: key, authenticating: context)
    let contents = try PropertyListDecoder().decode(Contents.self, from: bytes)
    try require(
      contents.files.keys.allSatisfy(accepted) && !contents.fingerprints.isEmpty,
      "Invalid library contents")
    try secureDirectory(vault)
    try lock("ssh") {
      try lock("gpg-client") {
        try lock("access-policy") { try install(contents) }
      }
    }
  }

  private static func install(_ contents: Contents) throws {
    let present = try fm.contentsOfDirectory(atPath: vault.path)
    try require(
      present.allSatisfy { $0.hasSuffix(".lock") || $0 == ".DS_Store" }
        && (try SSHKeychain.names()).isEmpty && (try PolicyStore.load()) == PolicyStore.initial(),
      "Restore requires an empty library and stopped services")
    var added = [SSHRecord]()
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
      try require(capture() == contents, "Restored identities do not match the backup")
    } catch {
      for record in added where (try? SSHKeychain.read(record.identity.name)) == record {
        SecItemDelete(SSHKeychain.query(record.identity.name) as CFDictionary)
      }
      for url in created.reversed() {
        if url.hasDirectoryPath { rmdir(url.path) } else { unlink(url.path) }
      }
      throw error
    }
  }
}

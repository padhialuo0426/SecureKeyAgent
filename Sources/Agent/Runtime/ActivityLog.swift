// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Fixed-schema, local diagnostic history. No command lines, client input,
/// filenames, usernames, error text or signature/decryption data are logged.
enum ActivityLog {
  typealias Action = ActivityEntry.Action
  static let limit = 512 * 1024
  static var directory: URL { vault.appendingPathComponent("activity", isDirectory: true) }
  static func tag(_ value: String) -> String {
    SHA256.hash(data: Data(value.utf8)).prefix(6).map { String(format: "%02X", $0) }.joined()
  }
  static func action(_ args: [String]) -> Action? {
    let sub = args.dropFirst().first ?? ""
    switch args.first {
    case "_grant": return .policy
    case "_delete": return .delete
    case "_export": return .privateExport
    case "_krl": return .revocationExport
    case "_certificate":
      return sub == "expire" ? .expiry : sub == "revoke" ? .revoke : .revocationExport
    case "_backup":
      if sub == "save" { return args.dropFirst(4).first == "portable" ? .portableBackup : .backup }
      return sub == "restore" ? .restore : .inspect
    case "_rotation": return sub == "retire" ? .retire : .rotateCheck
    case "policy":
      return (sub.isEmpty || sub == "ls" || sub == "list" || (["default", "timeout"].contains(sub) && args.count < 3))
        ? nil : .policy
    case "pub": return .publicExport
    case "lock": return .lock
    case "enclave":
      switch sub {
      case "new": return .create
      case "check", "verify": return .verify
      case "sign": return .deviceSign
      default: return nil
      }
    case "meta": return args.count > 2 ? .metadata : nil
    case "ssh":
      switch sub {
      case "import": return .importKey
      case "new": return .create
      case "rm": return .delete
      case "export": return .privateExport
      case "sign": return .sshFileSign
      case "verify": return .verify
      case "cert": return args.count > 3 && args[3] != "show" ? .sshCert : nil
      case "fido-import": return .fidoImport
      default: return nil
      }
    case "gpg":
      switch sub {
      case "import": return .importKey
      case "import-contact": return .contactImport
      case "remove-contact": return .delete
      case "new", "subkey": return .create
      case "sign-file": return .gpgSign
      case "verify-file": return .verify
      case "encrypt-file": return .gpgEncrypt
      case "decrypt-file": return .gpgDecrypt
      default: return nil
      }
    default: return nil
    }
  }

  static func withLog<T>(_ dir: URL, _ body: (URL, URL) throws -> T) throws -> T {
    try secureDirectory(dir)
    let path = dir.appendingPathComponent("events.lock")
    let fd = open(path.path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
    try require(fd >= 0, "Cannot open activity history")
    defer { close(fd) }
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_nlink == 1 && s.st_uid == getuid()
        && s.st_mode & 0o077 == 0, "Unsafe activity lock")
    for _ in 0..<25 {
      if flock(fd, LOCK_EX | LOCK_NB) == 0 {
        return try body(
          dir.appendingPathComponent("events.jsonl"), dir.appendingPathComponent("previous.jsonl"))
      }
      usleep(2000)
    }
    throw Failure("Activity history busy")
  }

  static func append(_ event: ActivityEntry, in dir: URL) throws {
    var data = try JSONEncoder().encode(event)
    data.append(10)
    try withLog(dir) { current, old in
      var s = stat()
      if lstat(current.path, &s) == 0 {
        try require(
          s.st_mode & S_IFMT == S_IFREG && s.st_uid == getuid() && s.st_nlink == 1
            && s.st_mode & 0o077 == 0, "Unsafe activity history")
        if s.st_size + Int64(data.count) > limit {
          try require(rename(current.path, old.path) == 0, "Cannot rotate activity history")
        }
      }
      let fd = open(
        current.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
      try require(fd >= 0, "Cannot write activity history")
      defer { close(fd) }
      try require(
        fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_uid == getuid()
          && s.st_mode & 0o077 == 0 && s.st_nlink == 1, "Unsafe activity file")
      try require(
        data.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } == data.count,
        "Activity write failed")
    }
  }
  static func read(in dir: URL) throws -> [ActivityEntry] {
    try withLog(dir) { current, old in
      var result = [ActivityEntry]()
      for url in [current, old] where fm.fileExists(atPath: url.path) {
        let bytes = try PolicyFile.read(url, maximum: limit).0
        for line in bytes.split(separator: 10).reversed() {
          result.append(try JSONDecoder().decode(ActivityEntry.self, from: line))
        }
      }
      return result
    }
  }
  static func record(_ action: Action, success: Bool, key: String? = nil) {
    do {
      try secureDirectory(vault)
      try append(
        ActivityEntry(action: action, success: success, keyTag: key.map(tag)), in: directory)
    } catch { warn("Activity history unavailable") }
  }
  static func track<T>(_ action: Action?, key: String? = nil, _ body: () throws -> T) rethrows -> T
  {
    guard let action else { return try body() }
    do {
      let result = try body()
      record(action, success: true, key: key)
      return result
    } catch {
      record(action, success: false, key: key)
      throw error
    }
  }
}

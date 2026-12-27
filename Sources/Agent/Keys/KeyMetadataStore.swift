// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Pure non-secret metadata store (`metadata.json`) indexing optional notes and deployed
/// host/service labels by key fingerprint. Never holds private material or policy rules.
enum KeyMetadataStore {
  static let file = vault.appendingPathComponent("metadata.json")
  static let maxFileBytes = 262_144
  static let maxNoteBytes = 280
  static let maxHostsPerKey = 24
  static let maxHostBytes = 128
  static let maxKeys = 512

  static func sanitizeNote(_ raw: String) throws -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "\r\n", with: " ")
      .replacingOccurrences(of: "\n", with: " ")
      .replacingOccurrences(of: "\r", with: " ")
    try require(trimmed.utf8.count <= maxNoteBytes, "Note must be \(maxNoteBytes) bytes or fewer")
    try require(
      !trimmed.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) },
      "Note cannot contain control characters")
    return trimmed
  }

  static func sanitizeHosts(_ raw: [String]) throws -> [String] {
    var seen = Set<String>()
    var out = [String]()
    for item in raw {
      let host = item.trimmingCharacters(in: .whitespacesAndNewlines)
      if host.isEmpty { continue }
      try require(
        host.utf8.count <= maxHostBytes, "Host label must be \(maxHostBytes) bytes or fewer")
      try require(
        !host.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) },
        "Host label cannot contain control characters")
      let key = host.lowercased()
      if seen.insert(key).inserted {
        out.append(host)
      }
    }
    try require(out.count <= maxHostsPerKey, "At most \(maxHostsPerKey) hosts per key")
    return out
  }

  static func loadAllStrict() throws -> [String: KeyMetadata] {
    guard fm.fileExists(atPath: file.path) else { return [:] }
    let (bytes, _) = try PolicyFile.read(file, maximum: maxFileBytes)
    return try JSONDecoder().decode([String: KeyMetadata].self, from: bytes)
  }

  static func loadAll() -> [String: KeyMetadata] {
    (try? loadAllStrict()) ?? [:]
  }

  private static func saveAll(_ map: [String: KeyMetadata]) throws {
    try secureDirectory(vault)
    let cleaned = map.filter { !$0.value.isEmpty }
    try require(cleaned.count <= maxKeys, "Metadata limit reached")
    if cleaned.isEmpty {
      if fm.fileExists(atPath: file.path) {
        unlink(file.path)
      }
      VaultNotifier.post()
      return
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(cleaned)
    try require(data.count <= maxFileBytes, "Metadata size limit exceeded")
    let staging = vault.appendingPathComponent(".meta-" + UUID().uuidString)
    let fd = open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
    try require(fd >= 0, "Cannot stage metadata")
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { unlink(staging.path) }
    try handle.write(contentsOf: data)
    try require(fsync(fd) == 0, "Cannot flush metadata")
    try handle.close()
    try require(rename(staging.path, file.path) == 0, "Cannot save metadata")
    VaultNotifier.post()
  }

  static func set(fingerprint: String, note: String, hosts: [String]) throws {
    let cleanNote = try sanitizeNote(note)
    let cleanHosts = try sanitizeHosts(hosts)
    try secureDirectory(vault)
    try lock("metadata") {
      var map = try loadAllStrict()
      let entry = KeyMetadata(note: cleanNote, hosts: cleanHosts)
      if entry.isEmpty {
        map.removeValue(forKey: fingerprint)
      } else {
        map[fingerprint] = entry
      }
      try saveAll(map)
    }
  }

  static func remove(fingerprint: String) throws {
    try secureDirectory(vault)
    try lock("metadata") {
      var map = try loadAllStrict()
      guard map.removeValue(forKey: fingerprint) != nil else { return }
      try saveAll(map)
    }
  }

  static func main(_ args: [String]) throws {
    guard let selector = args.first else {
      throw UsageError(
        "Missing key identifier",
        hint: "Usage: skamgr meta <key> [--note <text>] [--add-host <host>] [--rm-host <host>]",
        topic: "meta")
    }
    let inv = try KeyManagerCLI.inventory(live: false)
    let key = try KeySelector.resolve(selector, in: inv.keys)
    let rest = Array(args.dropFirst())
    if rest.isEmpty {
      let current = (try loadAllStrict())[key.fingerprint] ?? KeyMetadata()
      if isatty(STDOUT_FILENO) == 0 {
        try KeyManagerCLI.printJSON(current)
      } else {
        out("Note: " + (current.note.isEmpty ? "—" : current.note))
        out("Hosts: " + (current.hosts.isEmpty ? "—" : current.hosts.joined(separator: ", ")))
      }
      return
    }
    enum EditOp {
      case setNote(String)
      case addHost(String)
      case rmHost(String)
      case setJSON(KeyMetadata)
      case clear
    }
    var ops = [EditOp]()
    var i = 0
    while i < rest.count {
      switch rest[i] {
      case "--note":
        guard i + 1 < rest.count else {
          throw UsageError("Missing value for --note", topic: "meta")
        }
        ops.append(.setNote(try sanitizeNote(rest[i + 1])))
        i += 2
      case "--add-host":
        guard i + 1 < rest.count else {
          throw UsageError("Missing value for --add-host", topic: "meta")
        }
        _ = try sanitizeHosts([rest[i + 1]])
        ops.append(.addHost(rest[i + 1]))
        i += 2
      case "--rm-host":
        guard i + 1 < rest.count else {
          throw UsageError("Missing value for --rm-host", topic: "meta")
        }
        ops.append(.rmHost(rest[i + 1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()))
        i += 2
      case "--set-json":
        guard i + 1 < rest.count, let raw = Data(base64Encoded: rest[i + 1]) else {
          throw UsageError("Invalid --set-json payload", topic: "meta")
        }
        let decoded = try JSONDecoder().decode(KeyMetadata.self, from: raw)
        ops.append(
          .setJSON(
            KeyMetadata(
              note: try sanitizeNote(decoded.note), hosts: try sanitizeHosts(decoded.hosts))))
        i += 2
      case "--clear":
        ops.append(.clear)
        i += 1
      default:
        throw UsageError("Unknown option '\(rest[i])'", topic: "meta")
      }
    }
    try secureDirectory(vault)
    try lock("metadata") {
      var map = try loadAllStrict()
      var current = map[key.fingerprint] ?? KeyMetadata()
      for op in ops {
        switch op {
        case .setNote(let note):
          current.note = note
        case .addHost(let host):
          current.hosts = try sanitizeHosts(current.hosts + [host])
        case .rmHost(let target):
          current.hosts.removeAll { $0.lowercased() == target }
        case .setJSON(let meta):
          current = meta
        case .clear:
          current = KeyMetadata()
        }
      }
      if current.isEmpty {
        map.removeValue(forKey: key.fingerprint)
      } else {
        map[key.fingerprint] = current
      }
      try saveAll(map)
    }
    out("Updated metadata for " + key.name)
  }
}

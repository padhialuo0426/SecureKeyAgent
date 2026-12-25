// SPDX-License-Identifier: Apache-2.0
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum KeySelector {
  static func parseLevel(_ raw: String) -> AccessLevel? {
    switch raw.lowercased() {
    case "l0", "auto": .auto
    case "l1", "session": .session
    case "l2", "always": .always
    case "l3", "deny": .deny
    default: nil
    }
  }

  static func shortFingerprint(_ fp: String) -> String {
    let bare = fp.hasPrefix("SHA256:") ? String(fp.dropFirst(7)) : fp
    if bare.count <= 12 { return bare }
    return "…" + String(bare.suffix(12))
  }

  static func resolve(_ query: String, in keys: [KeyInfo]) throws -> KeyInfo {
    let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
    try require(!trimmed.isEmpty, "Key identifier is required")

    // 1. Exact key ID (e.g. "ssh:id_ecdsa", "named:work", "enclave:hw_ssh", "gpg:<fpr>")
    if let exactID = keys.first(where: { $0.id == trimmed }) {
      return exactID
    }
    // 2. Exact fingerprint (case-insensitive)
    let lower = trimmed.lowercased()
    if let exactFP = keys.first(where: {
      $0.fingerprint.lowercased() == lower
        || ($0.fingerprint.hasPrefix("SHA256:")
          && $0.fingerprint.dropFirst(7).lowercased() == lower)
    }) {
      return exactFP
    }
    // 3. Exact key name
    let nameMatches = keys.filter { $0.name == trimmed }
    if nameMatches.count == 1 { return nameMatches[0] }
    if nameMatches.count > 1 {
      throw ambiguousError(query: trimmed, matches: nameMatches)
    }
    // 4. Case-insensitive unique fingerprint prefix/suffix (>= 6 chars)
    if lower.count >= 6 {
      let fpMatches = keys.filter { key in
        let fp = key.fingerprint.lowercased()
        let bare = fp.hasPrefix("sha256:") ? String(fp.dropFirst(7)) : fp
        return fp.hasPrefix(lower) || bare.hasPrefix(lower) || bare.hasSuffix(lower)
      }
      if fpMatches.count == 1 { return fpMatches[0] }
      if fpMatches.count > 1 {
        throw ambiguousError(query: trimmed, matches: fpMatches)
      }
    }
    throw Failure("Key not found: \(trimmed)\nRun 'skamgr ls' to see available keys.")
  }

  private static func ambiguousError(query: String, matches: [KeyInfo]) -> Failure {
    let list = matches.map { "  \($0.id)  (\($0.algorithm) · \(shortFingerprint($0.fingerprint)))" }
      .joined(separator: "\n")
    return Failure(
      "Multiple keys match '\(query)'. Specify an exact ID or longer fingerprint:\n" + list)
  }
}

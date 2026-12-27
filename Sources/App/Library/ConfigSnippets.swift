// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel

/// Generates copy-ready SSH and Git developer configuration snippets.
enum ConfigSnippets {
  static func authorizedKeysLine(publicKey: String) -> String? {
    publicKey
      .split(whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespaces) }
      .first { !$0.isEmpty }
  }

  static func quoteSSHPath(_ path: String) -> String {
    if path.contains(where: { $0.isWhitespace || $0 == "\"" }) {
      let escaped = path.replacingOccurrences(of: "\"", with: "\\\"")
      return "\"\(escaped)\""
    }
    return path
  }

  static func sshConfigSnippet(
    for key: KeyInfo,
    vaultRelative: String = "~/" + ManagerBuild.mainDirectory
  ) -> String? {
    guard key.provider == .ssh || key.supportsEnclaveSSH else { return nil }
    let hostAlias = key.hosts?.first?.trimmingCharacters(in: .whitespacesAndNewlines)
    let alias = (hostAlias?.isEmpty == false) ? hostAlias! : key.name
    var lines = [
      "Host \(alias)",
      "    IdentityAgent \(quoteSSHPath("\(vaultRelative)/agent.sock"))",
    ]
    if key.provider == .ssh {
      if key.protection == "named" {
        lines.append(
          "    IdentityFile \(quoteSSHPath("\(vaultRelative)/named-ssh/\(key.name)/identity.pub"))")
      }
      if key.sshCertificate != nil {
        lines.append(
          "    CertificateFile \(quoteSSHPath("\(vaultRelative)/ssh-certs/\(key.name)-cert.pub"))")
      }
      if key.protection == "named" {
        lines.append("    IdentitiesOnly yes")
      }
    }
    return lines.joined(separator: "\n")
  }
}

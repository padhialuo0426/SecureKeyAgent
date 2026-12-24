// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel

enum GitConfig {
  static var title: String {
    tr(
      "Copy Git Signing Setup", "复制 Git 签名配置", "複製 Git 簽章設定",
      "Git 署名設定をコピー", "Git 서명 설정 복사")
  }

  static func canConfigureSigning(_ key: KeyInfo) -> Bool {
    guard !key.isRevoked, key.hasPrivateMaterial != false, key.roles.contains("sign") else {
      return false
    }
    return key.provider == .ssh || key.provider == .gpg || key.supportsEnclaveSSH
  }

  static func singleQuote(_ value: String) -> String {
    "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }

  static func commands(
    for key: KeyInfo,
    publicKey: String? = nil,
    gpgProgram: URL = Backend.tool.deletingLastPathComponent().appendingPathComponent("gpg")
  ) -> String? {
    guard canConfigureSigning(key) else { return nil }
    if key.provider == .ssh || key.supportsEnclaveSSH {
      guard
        let line = publicKey?
          .split(whereSeparator: \.isNewline)
          .map({ $0.trimmingCharacters(in: .whitespaces) })
          .first(where: { !$0.isEmpty })
      else { return nil }
      return [
        "git config --global gpg.format ssh",
        "git config --global user.signingkey \(singleQuote("key::" + line))",
        "git config --global commit.gpgsign true",
      ].joined(separator: "\n")
    }
    return [
      "git config --global --unset gpg.format 2>/dev/null || true",
      "git config --global gpg.program \(singleQuote(gpgProgram.path))",
      "git config --global user.signingkey \(singleQuote(key.fingerprint))",
      "git config --global commit.gpgsign true",
    ].joined(separator: "\n")
  }
}

// SPDX-License-Identifier: Apache-2.0
import Foundation

// Language selection affects only our reason, never system buttons or the authorization policy.
enum PromptLanguage: CaseIterable {
  case en, simplified, traditional, ja, ko

  static var current: Self { resolve(Locale.preferredLanguages) }

  static func resolve(_ choices: [String]) -> Self {
    for code in choices {
      let language = Locale.Language(identifier: code)
      switch language.languageCode?.identifier {
      case "en": return .en
      case "ja": return .ja
      case "ko": return .ko
      case "zh": return language.script?.identifier == "Hant" ? .traditional : .simplified
      default: continue
      }
    }
    return .en
  }

  func text(_ en: String, _ cn: String, _ tw: String, _ ja: String, _ ko: String) -> String {
    switch self {
    case .en: return en
    case .simplified: return cn
    case .traditional: return tw
    case .ja: return ja
    case .ko: return ko
    }
  }
}

enum TouchIDPrompt {
  case upgrade(String)
  case confirmUpgrade(String)
  case ssh(String, String)
  case export(String, String, String)
  case legacySSH, gpg, signTest, kemTest
  case file(Int, String)

  func reason(_ lang: PromptLanguage = .current) -> String {
    let text = lang.text
    switch self {
    case .upgrade(let label):
      return text(
        "enable Mac password and Apple Watch approval for ", "允许用 Mac 密码和 Apple Watch 批准操作：",
        "允許以 Mac 密碼和 Apple Watch 核准操作：", "Mac のパスワードと Apple Watch での承認を有効にする：",
        "Mac 암호 및 Apple Watch 승인 허용: ") + label
    case .confirmUpgrade(let label):
      return text(
        "verify new authentication for ", "验证新授权方式：", "驗證新授權方式：", "新しい認証方法を確認：", "새 인증 방법 확인: ")
        + label
    case .ssh(let name, let fingerprint):
      let action = text(
        "sign with the SSH key “\(name)”",
        "使用 SSH 密钥“\(name)”签名",
        "使用 SSH 金鑰「\(name)」簽署",
        "SSH 鍵「\(name)」で署名",
        "SSH 키 ‘\(name)’로 서명")
      return "\(action) (\(fingerprint.prefix(19))…)"
    case .export(let name, let fingerprint, let path):
      let action = text(
        "export the SSH private key “\(name)” to a file",
        "将 SSH 私钥“\(name)”导出到文件",
        "將 SSH 私鑰「\(name)」匯出至檔案",
        "SSH 秘密鍵「\(name)」をファイルに書き出す",
        "SSH 개인 키 ‘\(name)’을 파일로 내보내기")
      return "\(action) (\(fingerprint.prefix(19))…)\n\(path)"
    case .legacySSH:
      return text(
        "unlock the local SSH key", "解锁本地 SSH 密钥", "解鎖本機 SSH 金鑰", "ローカルの SSH 鍵を解除", "로컬 SSH 키 잠금 해제"
      )
    case .gpg:
      return text(
        "unlock the local GPG key", "解锁本地 GPG 密钥", "解鎖本機 GPG 金鑰", "ローカルの GPG 鍵を解除", "로컬 GPG 키 잠금 해제"
      )
    case .signTest:
      return text(
        "test signing with a temporary key", "用临时密钥测试签名", "以暫時金鑰測試簽署", "一時鍵で署名をテスト", "임시 키로 서명 테스트")
        + " · ML-DSA-87"
    case .kemTest:
      return text(
        "test key decapsulation", "用临时密钥测试解封装", "以暫時金鑰測試解封裝", "一時鍵でカプセル化解除をテスト", "임시 키로 역캡슐화 테스트")
        + " · ML-KEM-1024"
    case .file(let size, let tag):
      return text("sign a file", "签署文件", "簽署檔案", "ファイルに署名", "파일 서명")
        + " · ML-DSA-87 · \(size) B · SHA256:\(tag)"
    }
  }
}

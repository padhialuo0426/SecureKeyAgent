// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct KeyContextMenu: View {
  let key: KeyInfo
  let store: Library
  static var deleteTitle: String { tr("Delete Key…", "删除密钥…", "刪除金鑰…", "鍵を削除…", "키 삭제…") }
  var body: some View {
    Button(tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"), systemImage: "doc.on.doc") {
      store.copy(key.fingerprint)
    }
    if key.provider != .enclave || key.supportsEnclaveSSH {
      Button(
        key.supportsEnclaveSSH
          ? tr("Copy SSH Public Key", "复制 SSH 公钥", "複製 SSH 公鑰", "SSH 公開鍵をコピー", "SSH 공개 키 복사")
          : tr("Copy Public Key", "复制公钥", "複製公鑰", "公開鍵をコピー", "공개 키 복사"),
        systemImage: "key.horizontal"
      ) {
        store.copyPublic(key)
      }
    }
    if GitConfig.canConfigureSigning(key) {
      Button(GitConfig.title, systemImage: "chevron.left.forwardslash.chevron.right") {
        store.copyGitConfig(key)
      }
    }
    Button(
      tr("Export Public Key…", "导出公钥…", "匯出公開金鑰…", "公開鍵を書き出す…", "공개 키 내보내기…"),
      systemImage: "square.and.arrow.up"
    ) {
      store.exportKey(key)
    }
    if key.provider == .ssh || key.hardwareBound {
      Button(PrivateExportView.title, systemImage: "key") { store.exporting = key }
        .disabled(!key.canExportPlaintext)
    }
    if key.provider == .ssh {
      Button(Library.krlTitle, systemImage: "key.slash") { store.exportKRL(key) }
    }
    if key.provider == .gpg && !key.isRevoked {
      Divider()
      CertificateActions(key: key, store: store)
    }
    if key.provider == .gpg && key.parent == nil && !key.isRevoked {
      Button(tr("Add Subkey…", "添加子密钥…", "新增子金鑰…", "副鍵を追加…", "하위 키 추가…"), systemImage: "plus") {
        store.draft = Draft(provider: .gpg, parent: key)
      }.disabled(key.level == "deny" || key.hasPrivateMaterial == false)
    }
    if ["named", "enclave"].contains(key.protection) {
      Button(
        tr("Check Key Pair", "验证密钥对", "驗證金鑰組", "鍵ペアを確認", "키 쌍 확인"), systemImage: "checkmark.shield"
      ) {
        store.check(key)
      }.disabled(key.level == "deny" || key.hasPrivateMaterial == false)
    }
    if ["enclave", "native"].contains(key.protection) && key.roles.contains("sign") {
      Button(tr("Sign File…", "签署文件…", "簽署檔案…", "ファイルに署名…", "파일 서명…")) {
        store.file(key, sign: true)
      }.disabled(key.level == "deny" || key.hasPrivateMaterial == false)
      Button(tr("Verify…", "验签…", "驗證簽章…", "署名を検証…", "서명 확인…")) { store.file(key, sign: false) }
    }
    if key.canRotate {
      Button(RotationPlan.title, systemImage: "arrow.triangle.2.circlepath") {
        store.rotation = RotationPlan(old: key)
      }
    }
    if key.policyGroup != nil {
      Divider()
      Menu(tr("Access", "访问策略", "存取政策", "アクセス", "접근 정책"), systemImage: "lock.shield") {
        PolicyActions(key: key, store: store)
      }
    }
    Divider()
    Button(Self.deleteTitle, systemImage: "trash", role: .destructive) {
      store.confirm(.delete, key: key)
    }
  }
}

struct RemoveKeyButtonStyle: ButtonStyle {
  @Environment(\.isEnabled) private var enabled
  @Environment(\.colorSchemeContrast) private var contrast
  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .foregroundStyle(enabled ? Color.removalText : Color.secondary)
      .padding(.horizontal, 12).padding(.vertical, 6)
      .background(Color.red.opacity(configuration.isPressed ? 0.18 : 0.06), in: Capsule())
      .overlay {
        Capsule().strokeBorder(Color.removalText.opacity(contrast == .increased ? 1 : 0.50))
      }
      .contentShape(Capsule())
  }
}

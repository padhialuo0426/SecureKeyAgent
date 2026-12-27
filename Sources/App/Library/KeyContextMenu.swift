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
    if !key.isPublicContact
      && (GitConfig.canConfigureSigning(key) || key.provider == .ssh || key.supportsEnclaveSSH)
    {
      Menu(
        tr("Copy Setup", "复制配置", "複製設定", "設定をコピー", "설정 복사"),
        systemImage: "chevron.left.forwardslash.chevron.right"
      ) {
        if GitConfig.canConfigureSigning(key) {
          Button(GitConfig.title) { store.copyGitConfig(key) }
        }
        if key.provider == .ssh || key.supportsEnclaveSSH {
          Button(tr("Copy authorized_keys Line", "复制 authorized_keys 行", "複製 authorized_keys 行", "authorized_keys 行をコピー", "authorized_keys 줄 복사")) {
            store.copyAuthorizedKeys(key)
          }
          Button(tr("Copy ~/.ssh/config Snippet", "复制 ~/.ssh/config 主机片段", "複製 ~/.ssh/config 片段", "~/.ssh/config スニペットをコピー", "~/.ssh/config 스니펫 복사")) {
            store.copySSHConfigSnippet(key)
          }
        }
      }
    }
    Button(
      tr("Export Public Key…", "导出公钥…", "匯出公開金鑰…", "公開鍵を書き出す…", "공개 키 내보내기…"),
      systemImage: "square.and.arrow.up"
    ) {
      store.exportKey(key)
    }
    Button(
      tr("Notes & Hosts…", "备注与部署主机…", "備註與部署主機…", "メモとホスト…", "메모 및 호스트…"),
      systemImage: "tag"
    ) {
      store.editingMetadata = key
    }

    Divider()
    if key.canSignFiles {
      Button(tr("Sign File…", "签署文件…", "簽署檔案…", "ファイルに署名…", "파일 서명…"), systemImage: "signature") {
        store.signFile(with: key)
      }
    }
    if (key.provider == .gpg && !key.isRevoked) || key.provider == .ssh || key.supportsEnclaveSSH
      || (key.protection == "enclave" && key.roles.contains("sign"))
    {
      Button(tr("Verify File…", "验签文件…", "驗證檔案…", "ファイルを検証…", "파일 검증…"), systemImage: "checkmark.seal") {
        store.verifyFile(with: key)
      }
    }
    if GPGEncryptSheet.canEncrypt(for: key, in: store.keys) {
      Button(tr("Encrypt File…", "加密文件…", "加密檔案…", "ファイルを暗号化…", "파일 암호화…"), systemImage: "lock.doc") {
        store.encryptingRecipient = key
      }
    }
    if key.canDecryptFiles {
      Button(tr("Decrypt File…", "解密文件…", "解密檔案…", "ファイルを復号…", "파일 복호화…"), systemImage: "lock.open") {
        store.gpgDecryptFile()
      }
    }

    if !key.isPublicContact {
      if key.provider == .ssh {
        Button(PrivateExportView.title, systemImage: "key") { store.exporting = key }
          .disabled(!key.canExportPlaintext)
        Button(
          key.sshCertificate == nil
            ? tr("Attach SSH Certificate…", "关联 SSH 证书…", "關聯 SSH 憑證…", "SSH 証明書を関連付け…", "SSH 인증서 연결…")
            : tr("Replace SSH Certificate…", "更换 SSH 证书…", "更換 SSH 憑證…", "SSH 証明書を差し替え…", "SSH 인증서 교체…"),
          systemImage: "checkmark.seal"
        ) {
          store.attachSSHCertificate(for: key)
        }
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
      if ["ssh", "named", "enclave"].contains(key.protection) {
        Button(
          tr("Check Key Pair", "验证密钥对", "驗證金鑰組", "鍵ペアを確認", "키 쌍 확인"), systemImage: "checkmark.shield"
        ) {
          store.check(key)
        }.disabled(key.level == "deny" || key.hasPrivateMaterial == false)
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
    }
    Divider()
    if key.isPublicContact {
      Button(
        tr("Remove Contact Certificate", "移除联系人公钥", "移除聯絡人公鑰", "連絡先証明書を削除", "연락처 인증서 제거"),
        systemImage: "trash", role: .destructive
      ) {
        store.pendingContactRemoval = key
      }
    } else {
      Button(Self.deleteTitle, systemImage: "trash", role: .destructive) {
        store.confirm(.delete, key: key)
      }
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

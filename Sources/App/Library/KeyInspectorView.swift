// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

/// Key detail inspector structured around Apple HIG Layout principles:
/// clear top-to-bottom visual hierarchy, semantic grouped cards, consistent alignment,
/// progressive disclosure, and adaptive `FlowLayout` action rows.
struct Inspector: View {
  let store: Library
  let key: KeyInfo
  @ViewState private var copiedFingerprint = false
  @ViewState private var confirmingRemoveContact = false

  private var isContact: Bool { key.isPublicContact }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: Layout.md) {
        headerCard
        if isContact {
          contactInfoCard
        } else {
          accessAndProtectionCard
        }
        metadataCard
        operationsCard
        dangerFooter
      }
      .frame(maxWidth: Layout.inspectorMaxWidth, alignment: .leading)
      .padding(Layout.lg)
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .frame(maxWidth: .infinity)
  }

  // MARK: - 1. Header & Identity Summary

  private var headerCard: some View {
    VStack(alignment: .leading, spacing: Layout.md) {
      HStack(alignment: .top, spacing: Layout.md) {
        Emblem(provider: key.provider, size: 48)
        VStack(alignment: .leading, spacing: 4) {
          Text(key.name)
            .font(.title2.bold())
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
          Text(key.provider.title + "  ·  " + key.algorithm)
            .foregroundStyle(.secondary)
          statusPills
            .padding(.top, 2)
        }
      }

      if key.provider == .gpg {
        HStack(spacing: Layout.md) {
          TimelineView(.periodic(from: .now, by: 60)) { clock in
            ExpiryLabel(key: key, now: clock.date)
          }
          if let owner = key.parent {
            Button("↳ " + String(owner.suffix(16))) {
              store.search = ""
              store.selected = "gpg:" + owner
            }
            .buttonStyle(.link)
          }
        }
      }

      // Monospaced Fingerprint Box
      VStack(alignment: .leading, spacing: 6) {
        HStack {
          Text(tr("Fingerprint", "指纹", "指紋", "フィンガープリント", "지문"))
            .font(.caption)
            .foregroundStyle(.secondary)
          Spacer()
          Button {
            store.copy(key.fingerprint)
            copiedFingerprint = true
          } label: {
            Label(
              copiedFingerprint
                ? tr("Copied", "已复制", "已複製", "コピー済み", "복사됨")
                : tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"),
              systemImage: copiedFingerprint ? "checkmark" : "doc.on.doc"
            )
            .labelStyle(.iconOnly)
            .foregroundStyle(copiedFingerprint ? Color.green : Color.primary)
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
          .help(tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"))
        }
        Text(key.fingerprint)
          .font(.system(.callout, design: .monospaced))
          .textSelection(.enabled)
          .fixedSize(horizontal: false, vertical: true)
      }
      .padding(12)
      .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
      .task(id: copiedFingerprint) {
        guard copiedFingerprint else { return }
        try? await Task.sleep(for: .seconds(1.5))
        if !Task.isCancelled { copiedFingerprint = false }
      }
    }
  }

  private var statusPills: some View {
    FlowLayout(spacing: 6, rowSpacing: 6) {
      if isContact {
        StatusPill(
          text: tr("Public Contact", "联系人公钥", "聯絡人公鑰", "公開連絡先", "공개 연락처"),
          systemImage: "person.crop.circle",
          tint: .blue
        )
      } else if key.hasPrivateMaterial == false {
        StatusPill(
          text: tr("Public key only", "仅有公钥", "僅有公開金鑰", "公開鍵のみ", "공개 키만 있음"),
          systemImage: "eye",
          tint: .orange
        )
      }
      ForEach(key.roles, id: \.self) { role in
        StatusPill(text: roleName(role), systemImage: "checkmark.seal", tint: .secondary)
      }
      if key.sshCertificate != nil {
        let expired = key.sshCertificate?.isExpired() == true
        StatusPill(
          text: expired
            ? tr("SSH Cert Expired", "SSH 证书已过期", "SSH 憑證已過期", "SSH 証明書期限切れ", "SSH 인증서 만료됨")
            : tr("SSH Certificate", "已关联 SSH 证书", "已關聯 SSH 憑證", "SSH 証明書あり", "SSH 인증서 연결됨"),
          systemImage: "checkmark.shield.fill",
          tint: expired ? Color.removalText : .green
        )
      }
    }
  }

  // MARK: - 2. Access Policy, Storage & SSH Certificate

  private var contactInfoCard: some View {
    InspectorSection(
      tr("Public Certificate", "联系人证书", "聯絡人憑證", "公開証明書", "공개 인증서"),
      systemImage: "person.text.rectangle"
    ) {
      Text(
        tr(
          "Public-only OpenPGP contact certificate. Use it to encrypt files for this recipient or verify signatures from them. No private key is stored.",
          "仅含公钥的 OpenPGP 联系人证书，可用于加密文件发给对方或验证对方签发的文件签名，不包含任何私钥。",
          "僅含公鑰的 OpenPGP 聯絡人憑證，可用於加密檔案給對方或驗證對方簽署，不含私鑰。",
          "公開鍵のみの OpenPGP 連絡先証明書です。相手向けのファイル暗号化や署名検証に使えます。",
          "공개 키만 포함된 OpenPGP 연락처 인증서입니다. 파일 암호화나 서명 검증에 사용할 수 있습니다.")
      )
      .font(.callout)
      .foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var accessAndProtectionCard: some View {
    InspectorSection(
      tr("Access & Protection", "访问策略与保护", "存取政策與保護", "アクセスと保護", "접근 정책 및 보호"),
      systemImage: "lock.shield"
    ) {
      VStack(alignment: .leading, spacing: Layout.sm) {
        PolicyControl(key: key, store: store)

        storageRow

        if key.supportsEnclaveSSH {
          Label(
            tr(
              "Available over SSH agent (ecdsa-sha2-nistp256). Private key never leaves Secure Enclave.",
              "已直接接入 SSH 代理（ecdsa-sha2-nistp256），私钥永不离开安全隔区。",
              "已直接接入 SSH 代理（ecdsa-sha2-nistp256），私鑰永不離開安全隔離區。",
              "SSH エージェント（ecdsa-sha2-nistp256）で利用可能。秘密鍵は Secure Enclave 外に出ません。",
              "SSH 에이전트(ecdsa-sha2-nistp256)에서 사용 가능. 개인 키는 Secure Enclave 밖으로 나가지 않습니다."),
            systemImage: "cpu"
          )
          .font(.callout)
          .foregroundStyle(.secondary)
        }

        if key.provider == .ssh, let cert = key.sshCertificate {
          Divider()
          sshCertificateSummary(cert)
        }
      }
    }
  }

  @ViewBuilder private var storageRow: some View {
    if key.provider == .ssh {
      HStack(spacing: Layout.sm) {
        Label(sshSource(key.protection), systemImage: key.keychainSealed == true ? "key.icloud" : "doc.text")
          .font(.callout)
          .foregroundStyle(.secondary)
        Spacer()
        if key.keychainSealed == false {
          Button(
            tr("Migrate to Keychain", "迁移至钥匙串", "遷移至鑰匙圈", "キーチェーンへ移行", "키체인으로 이전"),
            systemImage: "lock.shield"
          ) {
            store.perform(["ssh", "migrate", key.name])
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        }
      }
    } else if key.provider == .gpg, key.keychainSealed == true {
      Label(
        tr(
          "Keychain · ML-KEM-1024 + AES-256-GCM", "钥匙串 · ML-KEM-1024 + AES-256-GCM",
          "鑰匙圈 · ML-KEM-1024 + AES-256-GCM", "キーチェーン · ML-KEM-1024 + AES-256-GCM",
          "키체인 · ML-KEM-1024 + AES-256-GCM"),
        systemImage: "lock.shield"
      )
      .font(.callout)
      .foregroundStyle(.secondary)
    } else if key.hardwareBound {
      Label(PrivateExportView.unavailable, systemImage: "cpu")
        .font(.callout)
        .foregroundStyle(.secondary)
    }
  }

  private func sshCertificateSummary(_ cert: SSHCertInfo) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Label(
          tr("SSH Certificate", "已关联 SSH 证书", "已關聯 SSH 憑證", "SSH 証明書", "SSH 인증서"),
          systemImage: "checkmark.seal.fill"
        )
        .font(.callout.bold())
        Spacer()
        Button(tr("Replace…", "更换…", "更換…", "差し替え…", "교체…")) {
          store.attachSSHCertificate(for: key)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        Button(tr("Remove", "移除", "移除", "削除", "제거"), role: .destructive) {
          store.removeSSHCertificate(for: key)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
      }
      Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
        if !cert.keyID.isEmpty {
          GridRow {
            Text(tr("Key ID", "证书 ID", "憑證 ID", "Key ID", "키 ID"))
              .font(.caption).foregroundStyle(.secondary)
            Text(cert.keyID).font(.callout.monospaced()).textSelection(.enabled)
          }
        }
        if !cert.principals.isEmpty {
          GridRow {
            Text(tr("Principals", "主体", "主體", "プリンシパル", "주체"))
              .font(.caption).foregroundStyle(.secondary)
            Text(cert.principals.joined(separator: ", ")).font(.callout).textSelection(.enabled)
          }
        }
        if !cert.caFingerprint.isEmpty {
          GridRow {
            Text("CA")
              .font(.caption).foregroundStyle(.secondary)
            Text(cert.caFingerprint).font(.caption.monospaced()).textSelection(.enabled)
          }
        }
        GridRow {
          Text(tr("Valid Until", "有效期至", "有效期至", "有効期限", "만료일"))
            .font(.caption).foregroundStyle(.secondary)
          if cert.validBefore > 0 {
            let end = Date(timeIntervalSince1970: Double(cert.validBefore))
            Text(end, format: .dateTime.year().month().day().hour().minute())
              .font(.callout)
              .foregroundStyle(cert.isExpired() ? Color.removalText : .primary)
          } else {
            Text(tr("Never expires", "永不过期", "永不過期", "無期限", "만료 없음")).font(.callout)
          }
        }
      }
    }
  }

  // MARK: - 3. Notes & Deployed Hosts (Progressive Disclosure)

  private var metadataCard: some View {
    let hasNote = !(key.note ?? "").isEmpty
    let hasHosts = !(key.hosts ?? []).isEmpty
    return Group {
      if hasNote || hasHosts {
        InspectorSection(
          tr("Notes & Deployed Hosts", "备注与部署主机", "備註與部署主機", "メモと配備先ホスト", "메모 및 배포 호스트"),
          systemImage: "tag"
        ) {
          Button(tr("Edit…", "编辑…", "編輯…", "編集…", "편집…")) {
            store.editingMetadata = key
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        } content: {
          VStack(alignment: .leading, spacing: Layout.xs) {
            if let note = key.note, !note.isEmpty {
              Text(note)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            }
            if let hosts = key.hosts, !hosts.isEmpty {
              FlowLayout(spacing: 6, rowSpacing: 6) {
                ForEach(hosts, id: \.self) { host in
                  StatusPill(text: host, systemImage: "server.rack", tint: .slateAccent)
                }
              }
            }
          }
        }
      } else {
        Button {
          store.editingMetadata = key
        } label: {
          Label(
            tr("Add note or deployed hosts…", "添加备注或部署主机清单…", "新增備註或部署主機…", "メモや配備先ホストを追加…", "메모 또는 배포 호스트 추가…"),
            systemImage: "plus.circle"
          )
          .font(.callout)
          .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 4)
      }
    }
  }

  // MARK: - 4. Grouped Operations

  private var operationsCard: some View {
    InspectorSection(
      tr("Actions", "常用操作", "常用操作", "操作", "작업"),
      systemImage: "wrench.and.screwdriver"
    ) {
      VStack(alignment: .leading, spacing: Layout.sm) {
        // Row A: Share & Setup
        FlowLayout(spacing: Layout.sm, rowSpacing: Layout.xs) {
          shareButtons
        }

        // Row B: File Cryptography (Enclave, GPG, SSH, Contacts)
        if showFileCryptoRow {
          Divider()
          FlowLayout(spacing: Layout.sm, rowSpacing: Layout.xs) {
            fileCryptoButtons
          }
        }

        // Row C: Lifecycle & Advanced Maintenance
        if !isContact {
          Divider()
          FlowLayout(spacing: Layout.sm, rowSpacing: Layout.xs) {
            lifecycleButtons
          }
        }
      }
    }
  }

  private var canEncryptWithKey: Bool {
    GPGEncryptSheet.canEncrypt(for: key, in: store.keys)
  }

  private var showFileCryptoRow: Bool {
    key.canSignFiles || canEncryptWithKey || key.canDecryptFiles
      || (key.provider == .gpg && !key.isRevoked)
      || key.provider == .ssh || key.supportsEnclaveSSH
      || (key.protection == "enclave" && key.roles.contains("sign"))
  }

  @ViewBuilder private var shareButtons: some View {
    if key.provider == .ssh || key.provider == .gpg || key.supportsEnclaveSSH {
      Button(
        key.supportsEnclaveSSH
          ? tr("Copy SSH Public Key", "复制 SSH 公钥", "複製 SSH 公鑰", "SSH 公開鍵をコピー", "SSH 공개 키 복사")
          : tr("Copy Public Key", "复制公钥", "複製公開金鑰", "公開鍵をコピー", "공개 키 복사"),
        systemImage: "doc.on.doc"
      ) {
        store.copyPublic(key)
      }
      .buttonStyle(.borderedProminent)
      .tint(.slateAccent)
      .fixedSize()
    }
    Button(
      tr("Export Public Key…", "导出公钥…", "匯出公開金鑰…", "公開鍵を書き出す…", "공개 키 내보내기…"),
      systemImage: "square.and.arrow.up"
    ) {
      store.exportKey(key)
    }
    .buttonStyle(.bordered)
    .fixedSize()

    if !isContact && (GitConfig.canConfigureSigning(key) || key.provider == .ssh || key.supportsEnclaveSSH) {
      Menu(
        tr("Copy Setup", "复制配置", "複製設定", "設定をコピー", "설정 복사"),
        systemImage: "chevron.left.forwardslash.chevron.right"
      ) {
        if GitConfig.canConfigureSigning(key) {
          Button(GitConfig.title, systemImage: "arrow.triangle.branch") {
            store.copyGitConfig(key)
          }
        }
        if key.provider == .ssh || key.supportsEnclaveSSH {
          Button(
            tr("Copy authorized_keys Line", "复制 authorized_keys 行", "複製 authorized_keys 行", "authorized_keys 行をコピー", "authorized_keys 줄 복사"),
            systemImage: "key.horizontal"
          ) {
            store.copyAuthorizedKeys(key)
          }
          Button(
            tr("Copy ~/.ssh/config Snippet", "复制 ~/.ssh/config 主机片段", "複製 ~/.ssh/config 片段", "~/.ssh/config スニペットをコピー", "~/.ssh/config 스니펫 복사"),
            systemImage: "doc.text"
          ) {
            store.copySSHConfigSnippet(key)
          }
        }
      }
      .menuStyle(.button)
      .fixedSize()
    }
  }

  @ViewBuilder private var fileCryptoButtons: some View {
    if key.canSignFiles {
      Button(
        tr("Sign File…", "签署文件…", "簽署檔案…", "ファイルに署名…", "파일 서명…"),
        systemImage: "signature"
      ) {
        store.signFile(with: key)
      }
      .buttonStyle(.bordered)
      .fixedSize()
    }
    if (key.provider == .gpg && !key.isRevoked) || key.provider == .ssh || key.supportsEnclaveSSH
      || (key.protection == "enclave" && key.roles.contains("sign"))
    {
      Button(
        tr("Verify File…", "验签文件…", "驗證檔案…", "ファイルを検証…", "파일 검증…"),
        systemImage: "checkmark.seal"
      ) {
        store.verifyFile(with: key)
      }
      .buttonStyle(.bordered)
      .fixedSize()
    }
    if canEncryptWithKey {
      Button(
        tr("Encrypt File…", "加密文件…", "加密檔案…", "ファイルを暗号化…", "파일 암호화…"),
        systemImage: "lock.doc"
      ) {
        store.encryptingRecipient = key
      }
      .buttonStyle(.bordered)
      .fixedSize()
    }
    if key.canDecryptFiles {
      Button(
        tr("Decrypt File…", "解密文件…", "解密檔案…", "ファイルを復号…", "파일 복호화…"),
        systemImage: "lock.open"
      ) {
        store.gpgDecryptFile()
      }
      .buttonStyle(.bordered)
      .fixedSize()
    }
  }

  @ViewBuilder private var lifecycleButtons: some View {
    if ["ssh", "named", "enclave"].contains(key.protection) {
      Button(
        tr("Check Key Pair", "验证密钥对", "驗證金鑰組", "鍵ペアを確認", "키 쌍 확인"),
        systemImage: "checkmark.shield"
      ) {
        store.check(key)
      }
      .buttonStyle(.bordered)
      .disabled(key.level == "deny" || key.hasPrivateMaterial == false)
      .fixedSize()
    }
    if key.canRotate {
      Button(RotationPlan.title, systemImage: "arrow.triangle.2.circlepath") {
        store.rotation = RotationPlan(old: key)
      }
      .buttonStyle(.bordered)
      .fixedSize()
    }
    if key.provider == .gpg && key.parent == nil && !key.isRevoked {
      Button(
        tr("Add Subkey…", "添加子密钥…", "新增子金鑰…", "副鍵を追加…", "하위 키 추가…"),
        systemImage: "plus"
      ) {
        store.draft = Draft(provider: .gpg, parent: key)
      }
      .buttonStyle(.bordered)
      .disabled(key.level == "deny" || key.hasPrivateMaterial == false)
      .fixedSize()
    }
    if key.provider == .gpg && !key.isRevoked {
      Menu(
        tr("Manage Certificate", "管理证书", "管理憑證", "証明書を管理", "인증서 관리"),
        systemImage: "checkmark.seal"
      ) {
        CertificateActions(key: key, store: store)
      }
      .menuStyle(.button)
      .fixedSize()
    }
    if key.provider == .ssh {
      Menu(
        tr("More", "更多", "更多", "その他", "더 보기"),
        systemImage: "ellipsis.circle"
      ) {
        Button(
          key.sshCertificate == nil
            ? tr("Attach SSH Certificate…", "关联 SSH 证书…", "關聯 SSH 憑證…", "SSH 証明書を関連付け…", "SSH 인증서 연결…")
            : tr("Replace SSH Certificate…", "更换 SSH 证书…", "更換 SSH 憑證…", "SSH 証明書を差し替え…", "SSH 인증서 교체…"),
          systemImage: "checkmark.seal"
        ) {
          store.attachSSHCertificate(for: key)
        }
        if key.sshCertificate != nil {
          Button(
            tr("Remove SSH Certificate", "移除 SSH 证书", "移除 SSH 憑證", "SSH 証明書を削除", "SSH 인증서 제거"),
            systemImage: "xmark.seal", role: .destructive
          ) {
            store.removeSSHCertificate(for: key)
          }
        }
        Divider()
        Button(Library.krlTitle, systemImage: "key.slash") { store.exportKRL(key) }
        Button(PrivateExportView.title, systemImage: "key") { store.exporting = key }
          .disabled(!key.canExportPlaintext)
      }
      .menuStyle(.button)
      .fixedSize()
    }
  }

  // MARK: - 5. Danger Zone

  private var dangerFooter: some View {
    VStack(alignment: .leading, spacing: Layout.sm) {
      Divider()
      if isContact {
        Button(role: .destructive) {
          confirmingRemoveContact = true
        } label: {
          Label(
            tr("Remove Contact Certificate", "移除联系人公钥", "移除聯絡人公鑰", "連絡先証明書を削除", "연락처 인증서 제거"),
            systemImage: "trash"
          )
        }
        .buttonStyle(RemoveKeyButtonStyle())
        .confirmationDialog(
          tr("Remove Contact Certificate?", "移除联系人公钥证书？", "移除聯絡人公鑰憑證？", "連絡先証明書を削除しますか？", "연락처 인증서를 제거하시겠습니까?"),
          isPresented: $confirmingRemoveContact,
          titleVisibility: .visible
        ) {
          Button(
            tr("Remove Contact Certificate", "移除联系人公钥", "移除聯絡人公鑰", "連絡先証明書を削除", "연락처 인증서 제거"),
            role: .destructive
          ) {
            store.removeContact(key)
          }
          Button(tr("Cancel", "取消", "取消", "キャンセル", "취소"), role: .cancel) {}
        } message: {
          Text(
            tr(
              "Remove \"\(key.name)\" from GPG Contacts? You can re-import their public certificate later.",
              "将从 GPG 联系人公钥薄中移除「\(key.name)」，之后随时可以重新导入对方公钥证书。",
              "將從 GPG 聯絡人公鑰薄中移除「\(key.name)」，之後隨時可以重新匯入對方公鑰憑證。",
              "「\(key.name)」を GPG 連絡先から削除します。公開証明書は後で再読み込みできます。",
              "GPG 연락처에서 \"\(key.name)\"을(를) 제거합니다. 나중에 공개 인증서를 다시 가져올 수 있습니다."))
        }
      } else {
        Button(role: .destructive) {
          store.confirm(.delete, key: key)
        } label: {
          Label(KeyContextMenu.deleteTitle, systemImage: "trash")
        }
        .buttonStyle(RemoveKeyButtonStyle())
      }
    }
    .padding(.top, 4)
  }
}

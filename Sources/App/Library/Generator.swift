import KeyModel
// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct Generator: View {
  let store: Library
  let draft: Draft
  @Environment(\.dismiss) var dismiss
  @ViewState private var provider: KeyModel.Provider
  @ViewState private var name = ""
  @ViewState private var choice = ""
  @ViewState private var size = 0
  @ViewState private var usage: String
  @ViewState private var expiry = "1y"
  init(store: Library, draft: Draft) {
    self.store = store
    self.draft = draft
    _provider = State(initialValue: draft.provider)
    let prior = draft.rotating?.roles.joined(separator: ",")
    _usage = State(initialValue: prior ?? (draft.parent == nil ? "cert,sign" : "encr"))
  }
  var algorithms: [Algorithm] {
    store.algorithms(provider).filter { a in
      if let old = draft.rotating, provider == .enclave {
        return Set(old.roles).isSubset(of: a.roles)
      }
      return provider != .gpg
        || (draft.parent == nil || draft.parent?.ietfPrimary == a.ietf)
          && (usage != "cert,encr" || a.id == "rsa")
          && usage.split(separator: ",").allSatisfy { a.roles.contains(String($0)) }
    }
  }
  private var usageOptions: [String] {
    var options =
      draft.parent == nil
      ? ["cert,sign", "cert", "cert,auth", "cert,encr"] : ["encr", "sign", "auth"]
    if !options.contains(usage) { options.insert(usage, at: 0) }
    return options
  }
  private func syncAlgorithmSelection() {
    if !algorithms.contains(where: { $0.id == choice }) {
      choice = algorithms.first?.id ?? ""
    }
    if let current = algorithms.first(where: { $0.id == choice }),
      !current.sizes.isEmpty, !current.sizes.contains(size)
    {
      size = current.sizes.first ?? 0
    } else if spec?.sizes.isEmpty == true {
      size = 0
    }
  }
  var spec: Algorithm? { algorithms.first { $0.id == choice } ?? algorithms.first }
  var bits: Int { spec?.sizes.contains(size) == true ? size : spec?.sizes.first ?? 0 }
  var valid: Bool {
    if draft.parent != nil { return true }
    if provider == .gpg {
      return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !name.hasPrefix("-")
        && name.utf8.count <= 255
    }
    return name.wholeMatch(of: /[a-z0-9_][a-z0-9_-]{0,47}/) != nil
  }
  var note: String {
    if spec == nil {
      return tr(
        "Unavailable on this Mac", "此 Mac 不可用", "此 Mac 無法使用", "この Mac では利用不可", "이 Mac에서 사용 불가")
    }
    if provider == .gpg && spec?.ietf == true {
      return tr(
        "Optional RFC format. GnuPG commands need --allow-9980.",
        "可选 RFC 格式。GnuPG 操作需加 --allow-9980。", "選用 RFC 格式。GnuPG 指令需加 --allow-9980。",
        "RFC 形式です。GnuPG で --allow-9980 が必要です。", "RFC 형식입니다. GnuPG에서 --allow-9980 옵션이 필요합니다.")
    }
    if spec?.external == true {
      return tr(
        "Requires a compatible FIDO authenticator and OpenSSH provider.",
        "需要兼容的 FIDO 安全密钥和 OpenSSH 提供程序。", "需要相容的 FIDO 安全金鑰與 OpenSSH 提供程式。",
        "対応する FIDO デバイスと OpenSSH プロバイダが必要です。", "호환 FIDO 장치와 OpenSSH 공급자가 필요합니다.")
    }
    switch provider {
    case .ssh:
      return tr(
        "Sealed in Apple Keychain with Secure Enclave ML-KEM-1024 + AES-256-GCM. Exportable as OpenSSH, PEM, or PKCS#8.",
        "使用安全隔区 ML-KEM-1024 + AES-256-GCM 密封保存至钥匙串，需要时可导出 OpenSSH、PEM 或 PKCS#8。",
        "使用安全隔離區 ML-KEM-1024 + AES-256-GCM 密封儲存至鑰匙圈，需要時可匯出 OpenSSH、PEM 或 PKCS#8。",
        "Secure Enclave の ML-KEM-1024 + AES-256-GCM でキーチェーンに保護保存されます。OpenSSH / PEM / PKCS#8 で書き出し可能。",
        "Secure Enclave ML-KEM-1024 + AES-256-GCM으로 키체인에 보호 저장됩니다. OpenSSH, PEM, PKCS#8로 내보낼 수 있습니다.")
    case .enclave:
      return tr(
        "Device-bound hardware key. Only the public key can be exported.", "硬件密钥绑定此设备，只能导出公钥。",
        "硬體金鑰綁定此裝置，只能匯出公開金鑰。", "デバイスに紐づく鍵です。公開鍵のみ書き出せます。", "기기에 연결된 하드웨어 키입니다. 공개 키만 내보낼 수 있습니다.")
    case .gpg:
      if let spec {
        switch spec.gpgCompatibility {
        case .standardV4:
          return tr(
            "Sealed in Apple Keychain (ML-KEM-1024 + AES-256-GCM). OpenPGP v4 — broadly compatible including GitHub.",
            "独立使用 ML-KEM-1024 + AES-256-GCM 密封存入钥匙串。标准 OpenPGP v4 格式，广泛兼容（支持 GitHub）。",
            "獨立使用 ML-KEM-1024 + AES-256-GCM 密封儲存至鑰匙圈。標準 OpenPGP v4 格式，廣泛相容（支援 GitHub）。",
            "ML-KEM-1024 + AES-256-GCM でキーチェーンに保護保存。標準 OpenPGP v4（GitHub 対応）。",
            "ML-KEM-1024 + AES-256-GCM으로 키체인에 보호 저장. 표준 OpenPGP v4(GitHub 호환).")
        case .gnupg25PQ:
          return tr(
            "LibrePGP v5 post-quantum hybrid (GnuPG 2.5+). Great for local encryption; GitHub currently rejects v5/ML-KEM subkeys.",
            "LibrePGP v5 后量子混合加密（仅 GnuPG 2.5+ / 本地加密推荐；GitHub 目前不支持含 v5/ML-KEM 子密钥的公钥）。",
            "LibrePGP v5 後量子混合加密（僅 GnuPG 2.5+；GitHub 目前不支援 v5/ML-KEM 子金鑰）。",
            "LibrePGP v5 耐量子ハイブリッド（GnuPG 2.5+ 専用。GitHub では現在未対応）。",
            "LibrePGP v5 양자내성 하이브리드(GnuPG 2.5+ 전용. GitHub은 현재 미지원).")
        case .rfc9580:
          return tr(
            "Optional RFC 9580/9980 v6 format (needs --allow-9980). Not yet supported by GitHub.",
            "可选 RFC 9580/9980 v6 格式（需 --allow-9980；GitHub 暂不支持）。",
            "選用 RFC 9580/9980 v6 格式（需 --allow-9980；GitHub 暫不支援）。",
            "RFC 9580/9980 v6 形式（--allow-9980 が必要。GitHub 未対応）。",
            "RFC 9580/9980 v6 형식(--allow-9980 필요. GitHub 미지원).")
        }
      }
      return tr(
        "Sealed in Apple Keychain (ML-KEM-1024 + AES-256-GCM).",
        "独立密封保存在 Apple 钥匙串中（ML-KEM-1024 + AES-256-GCM）。",
        "獨立密封儲存於 Apple 鑰匙圈中（ML-KEM-1024 + AES-256-GCM）。",
        "Apple キーチェーンに保護保存されます（ML-KEM-1024 + AES-256-GCM）。",
        "Apple 키체인에 보호 저장됩니다(ML-KEM-1024 + AES-256-GCM).")
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 14) {
        Emblem(provider: provider)
        Text(
          draft.parent == nil ? store.newKey : tr("New Subkey", "新建子密钥", "新增子金鑰", "新規副鍵", "새 하위 키")
        ).font(.title2.bold())
      }
      if let parent = draft.parent {
        Text(parent.name + " · " + String(parent.fingerprint.suffix(16)))
          .foregroundStyle(.secondary)
          .lineLimit(1)
          .truncationMode(.middle)
      } else {
        LiquidGlassTabs(
          options: KeyModel.Provider.allCases,
          selection: $provider,
          title: \.title
        )
        .disabled(draft.rotating != nil)
        .opacity(draft.rotating != nil ? 0.55 : 1)
        .onChange(of: provider) {
          name = ""
          choice = ""
          size = 0
          syncAlgorithmSelection()
        }
      }
      Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 12) {
        if draft.parent == nil {
          GridRow {
            fieldLabel(provider == .gpg ? "OpenPGP ID" : tr("Name", "名称", "名稱", "名前", "이름"))
            VStack(alignment: .leading, spacing: 4) {
              TextField(provider == .gpg ? "Alex <alex@example.org>" : "work-laptop", text: $name)
                .textFieldStyle(.roundedBorder)
              Text(
                provider == .gpg
                  ? tr(
                    "Name and email shown on the public certificate.",
                    "公开证书上显示的姓名与邮箱。", "公開憑證上顯示的姓名與電子郵件。",
                    "公開証明書に表示される名前とメール。", "공개 인증서에 표시되는 이름과 이메일.")
                  : "a–z   0–9   _   -     ·     1–48"
              )
              .font(.caption)
              .foregroundStyle(
                provider != .gpg && !name.isEmpty && !valid ? Color.orange : Color.secondary
              )
              .lineLimit(1)
            }
          }
        }
        if provider == .gpg {
          GridRow {
            fieldLabel(tr("Purpose", "用途", "用途", "用途", "용도"))
            Picker(tr("Purpose", "用途", "用途", "用途", "용도"), selection: $usage) {
              ForEach(usageOptions, id: \.self) { use in
                Text(
                  use.split(separator: ",").map { roleName(String($0)) }.joined(separator: " + ")
                ).tag(use)
              }
            }.labelsHidden().disabled(draft.rotating != nil).onChange(of: usage) {
              choice = ""
              size = 0
              syncAlgorithmSelection()
            }
          }
        }
        GridRow {
          fieldLabel(tr("Algorithm", "算法", "演算法", "アルゴリズム", "알고리즘"))
          VStack(alignment: .leading, spacing: 5) {
            Picker(tr("Algorithm", "算法", "演算法", "アルゴリズム", "알고리즘"), selection: $choice) {
              if algorithms.isEmpty { Text("—").tag("") }
              ForEach(algorithms) { a in Text(a.title).tag(a.id) }
            }.labelsHidden()
              .onChange(of: choice) { syncAlgorithmSelection() }
            if provider == .gpg, let spec {
              gpgCompatibilityPill(spec.gpgCompatibility)
            }
          }
        }
        if let spec, !spec.sizes.isEmpty {
          GridRow {
            fieldLabel(tr("Bits", "位数", "位元", "ビット数", "비트"))
            let bitOptions = spec.sizes.map(BitSizeOption.init)
            LiquidGlassTabs(
              options: bitOptions,
              selection: Binding(
                get: { BitSizeOption(value: bits) },
                set: { size = $0.value }
              )
            ) { String($0.value) }
          }
        }
        if provider == .gpg {
          GridRow {
            fieldLabel(tr("Expires", "有效期", "有效期限", "有効期限", "만료"))
            Picker(tr("Expires", "有效期", "有效期限", "有効期限", "만료"), selection: $expiry) {
              Text(tr("1 day", "1 天", "1 天", "1 日", "1일")).tag("1d")
              Text(tr("1 year", "1 年", "1 年", "1 年", "1년")).tag("1y")
              Text(tr("2 years", "2 年", "2 年", "2 年", "2년")).tag("2y")
              Text(tr("5 years", "5 年", "5 年", "5 年", "5년")).tag("5y")
              Text(tr("Never", "永不过期", "永不過期", "無期限", "만료 없음")).tag("0")
            }.labelsHidden()
          }
        } else if let spec {
          GridRow {
            fieldLabel(tr("Purpose", "用途", "用途", "用途", "용도"))
            Text(spec.roles.map(roleName).joined(separator: " · ")).foregroundStyle(.secondary)
          }
        }
      }
      Spacer(minLength: 0)
      Label(note, systemImage: "info.circle")
        .font(.callout).foregroundStyle(Color.secondary)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, minHeight: 38, alignment: .topLeading)
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Generate", "生成", "產生", "作成", "생성")) {
          guard let spec, valid else { return }
          switch provider {
          case .ssh:
            store.create(["ssh", "new", name, spec.id, String(bits)])
          case .enclave: store.create(["enclave", "new", name, spec.id])
          case .gpg:
            store.create([
              "gpg", draft.parent == nil ? "new" : "subkey", draft.parent?.fingerprint ?? name,
              spec.id, String(bits), usage, expiry,
            ])
          }
        }.buttonStyle(.borderedProminent).tint(.slateAccent).keyboardShortcut(.defaultAction)
          .disabled(!valid || spec == nil)
      }
    }
    .padding(24)
    .frame(width: 500, height: draft.parent == nil ? 492 : 440)
    .onAppear { syncAlgorithmSelection() }
  }

  @ViewBuilder private func gpgCompatibilityPill(_ tier: Algorithm.CompatibilityTier) -> some View {
    switch tier {
    case .standardV4:
      StatusPill(
        text: tr("GitHub & OpenPGP v4 Compatible", "广泛兼容 · 支持 GitHub（OpenPGP v4）", "廣泛相容 · 支援 GitHub（OpenPGP v4）", "GitHub・OpenPGP v4 互換", "GitHub · OpenPGP v4 호환"),
        systemImage: "checkmark.seal.fill",
        tint: .green
      )
    case .gnupg25PQ:
      StatusPill(
        text: tr("GnuPG 2.5 PQ · Not for GitHub", "GnuPG 2.5 后量子 · GitHub 暂不支持", "GnuPG 2.5 後量子 · GitHub 不支援", "GnuPG 2.5 耐量子・GitHub 非対応", "GnuPG 2.5 양자내성 · GitHub 미지원"),
        systemImage: "exclamationmark.triangle.fill",
        tint: .orange
      )
    case .rfc9580:
      StatusPill(
        text: tr("RFC 9580 v6 · Experimental", "RFC 9580 v6 · 实验性格式", "RFC 9580 v6 · 實驗性格式", "RFC 9580 v6・実験的", "RFC 9580 v6 · 실험적"),
        systemImage: "flask.fill",
        tint: .purple
      )
    }
  }

  private func fieldLabel(_ text: String) -> some View {
    Text(text)
      .frame(width: 92, alignment: .leading)
  }
}

private struct BitSizeOption: Hashable, Identifiable {
  let value: Int
  var id: Int { value }
}

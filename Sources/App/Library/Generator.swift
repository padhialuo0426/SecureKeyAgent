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
  @ViewState private var sshFormat: KeyInfo.PrivateExportFormat = .openssh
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
  private var supportsNativePEM: Bool {
    provider == .ssh && ["rsa", "ecdsa"].contains(spec?.id ?? "")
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
    if !supportsNativePEM && sshFormat != .openssh {
      sshFormat = .openssh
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
    if spec?.legacy == true {
      return tr(
        "Legacy algorithm. Use only when required for interoperability.", "旧算法，仅建议用于兼容旧系统。",
        "舊演算法，僅建議用於舊系統。", "旧式の方式です。互換性が必要な場合のみ使用してください。", "호환성에만 권장되는 이전 알고리즘입니다.")
    }
    if spec?.external == true {
      return tr(
        "Requires a compatible FIDO authenticator and OpenSSH provider.",
        "需要兼容的 FIDO 安全密钥和 OpenSSH 提供程序。", "需要相容的 FIDO 安全金鑰與 OpenSSH 提供程式。",
        "対応する FIDO デバイスと OpenSSH プロバイダが必要です。", "호환 FIDO 장치와 OpenSSH 공급자가 필요합니다.")
    }
    switch provider {
    case .ssh:
      if sshFormat == .pem {
        return tr(
          "Encrypted PEM file. Confirm twice to set its device-bound passphrase.",
          "以加密 PEM 格式保存。生成时需两次验证以设置设备绑定口令。",
          "以加密 PEM 格式儲存。需驗證兩次以設定裝置綁定密碼。",
          "暗号化された PEM ファイルです。デバイス固有のパスフレーズを 2 回確認します。",
          "암호화된 PEM 파일입니다. 기기 전용 암호를 두 번 확인합니다.")
      }
      if sshFormat == .pkcs8 {
        return tr(
          "Encrypted PKCS#8 PEM file. Confirm twice to set its device-bound passphrase.",
          "以加密 PKCS#8 PEM 格式保存。生成时需两次验证以设置设备绑定口令。",
          "以加密 PKCS#8 PEM 格式儲存。需驗證兩次以設定裝置綁定密碼。",
          "暗号化された PKCS#8 PEM ファイルです。デバイス固有のパスフレーズを 2 回確認します。",
          "암호화된 PKCS#8 PEM 파일입니다. 기기 전용 암호를 두 번 확인합니다.")
      }
      return tr(
        "Encrypted OpenSSH file. Confirm twice to set its device-bound passphrase.",
        "OpenSSH 文件加密保存。生成时需两次验证以设置设备绑定口令。", "OpenSSH 檔案加密儲存。需驗證兩次以設定裝置綁定密碼。",
        "暗号化された OpenSSH ファイルです。デバイス固有のパスフレーズを 2 回確認します。", "암호화된 OpenSSH 파일입니다. 기기 전용 암호를 두 번 확인합니다."
      )
    case .enclave:
      return tr(
        "Device-bound hardware key. Only the public key can be exported.", "硬件密钥绑定此设备，只能导出公钥。",
        "硬體金鑰綁定此裝置，只能匯出公開金鑰。", "デバイスに紐づく鍵です。公開鍵のみ書き出せます。", "기기에 연결된 하드웨어 키입니다. 공개 키만 내보낼 수 있습니다.")
    case .gpg:
      return tr(
        "Software key in the protected keyring. Add encryption subkeys from the primary key.",
        "软件密钥保存在受保护的密钥环中。可从主密钥添加加密子密钥。", "軟體金鑰儲存於受保護的鑰匙圈。可從主金鑰新增加密子金鑰。",
        "保護された鍵束に保存します。主鍵から暗号化副鍵を追加できます。", "보호된 키링에 저장됩니다. 기본 키에 암호화 하위 키를 추가할 수 있습니다.")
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
          Picker(tr("Algorithm", "算法", "演算法", "アルゴリズム", "알고리즘"), selection: $choice) {
            if algorithms.isEmpty { Text("—").tag("") }
            ForEach(algorithms) { a in Text(a.title + (a.legacy ? " ⚠︎" : "")).tag(a.id) }
          }.labelsHidden()
            .onChange(of: choice) { syncAlgorithmSelection() }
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
        if supportsNativePEM {
          GridRow {
            fieldLabel(tr("Format", "格式", "格式", "形式", "형식"))
            LiquidGlassTabs(options: KeyInfo.PrivateExportFormat.allCases, selection: $sshFormat) {
              switch $0 {
              case .openssh: "OpenSSH"
              case .pem: "PEM"
              case .pkcs8: "PKCS#8"
              }
            }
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
      Label(note, systemImage: spec?.legacy == true ? "exclamationmark.triangle" : "info.circle")
        .font(.callout).foregroundStyle(spec?.legacy == true ? Color.orange : Color.secondary)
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
            var args = ["ssh", "new", name, spec.id, String(bits)]
            if sshFormat != .openssh { args += ["--format", sshFormat.rawValue] }
            store.create(args)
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
    .frame(width: 500, height: draft.parent == nil ? 468 : 370)
    .onAppear { syncAlgorithmSelection() }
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

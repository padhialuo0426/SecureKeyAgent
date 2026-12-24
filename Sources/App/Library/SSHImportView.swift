// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct SSHImportView: View {
  enum Kind: String, CaseIterable, Identifiable {
    case ssh, gpg
    var id: String { rawValue }
    var title: String { self == .ssh ? "OpenSSH" : "GnuPG" }
  }

  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var kind: Kind = .ssh
  @ViewState private var name = ""
  @ViewState private var file: URL?
  @ViewState private var passphrase = ""

  static var title: String {
    tr("Import Key…", "导入密钥…", "匯入金鑰…", "鍵を読み込む…", "키 가져오기…")
  }
  private var validSSHName: Bool { name.wholeMatch(of: /[a-z0-9_][a-z0-9_-]{0,47}/) != nil }
  private var canImport: Bool {
    guard file != nil else { return false }
    return kind == .gpg || validSSHName
  }

  static func suggestedName(for url: URL) -> String {
    var base = url.lastPathComponent.lowercased()
    for suffix in [".pem", ".key", ".priv", ".pkcs8", ".ppk", ".txt"] where base.hasSuffix(suffix) {
      base.removeLast(suffix.count)
      break
    }
    var cleaned = ""
    for scalar in base.unicodeScalars {
      if (scalar.value >= 97 && scalar.value <= 122)
        || (scalar.value >= 48 && scalar.value <= 57) || scalar == "_" || scalar == "-"
      {
        cleaned.unicodeScalars.append(scalar)
      } else if !cleaned.isEmpty && !cleaned.hasSuffix("-") {
        cleaned.append("-")
      }
    }
    while cleaned.hasPrefix("-") { cleaned.removeFirst() }
    while cleaned.hasSuffix("-") { cleaned.removeLast() }
    return String(cleaned.prefix(48))
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text(Self.title).font(.title2.bold())
      LiquidGlassTabs(
        options: Kind.allCases,
        selection: $kind,
        title: { $0.title }
      )
      .onChange(of: kind) {
        file = nil
        passphrase = ""
      }
      Text(
        kind == .ssh
          ? tr(
            "Choose an OpenSSH or PEM private key readable only by you. The original stays in place; active SSH services pick it up automatically.",
            "选择仅本人可读的 OpenSSH 或 PEM 私钥文件，不会删除原件。后台 SSH 服务会自动生效，无需重启。",
            "選取僅本人可讀的 OpenSSH 或 PEM 私鑰，不會刪除原檔。背景 SSH 服務會自動生效。",
            "本人のみ読み取れる OpenSSH または PEM 秘密鍵を選択します。元のファイルは残り、SSH サービスに自動反映されます。",
            "본인만 읽을 수 있는 OpenSSH 또는 PEM 개인 키를 선택하세요. 원본은 유지되며 SSH 서비스에 자동 반영됩니다.")
          : tr(
            "Choose an OpenPGP private key (.asc or .gpg) readable only by you. It will be re-protected with your Mac's Secure Enclave passphrase; the original stays in place.",
            "选择仅本人可读的 OpenPGP 私钥文件（.asc 或 .gpg）。导入时将自动换绑为本机安全隔区口令保护，不会删除原件。",
            "選取僅本人可讀的 OpenPGP 私鑰（.asc 或 .gpg）。匯入時會自動以本機安全隔離區密碼重新保護，不會刪除原檔。",
            "本人のみ読み取れる OpenPGP 秘密鍵（.asc / .gpg）を選択します。Secure Enclave 保護で再暗号化され、元のファイルは残ります。",
            "본인만 읽을 수 있는 OpenPGP 개인 키(.asc 또는 .gpg)를 선택하세요. Secure Enclave 암호로 다시 보호되며 원본은 유지됩니다.")
      )
      .fixedSize(horizontal: false, vertical: true)
      .frame(maxWidth: .infinity, minHeight: 54, alignment: .topLeading)
      HStack(spacing: 10) {
        Button(tr("Choose File…", "选择文件…", "選取檔案…", "ファイルを選択…", "파일 선택…"), systemImage: "folder") {
          let panel = NSOpenPanel()
          panel.showsHiddenFiles = true
          panel.canChooseDirectories = false
          panel.resolvesAliases = false
          guard panel.runModal() == .OK, let url = panel.url else { return }
          file = url
          if kind == .ssh && name.isEmpty { name = Self.suggestedName(for: url) }
        }
        if let file {
          Text(file.lastPathComponent)
            .font(.callout.monospaced())
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(file.path)
            .textSelection(.enabled)
        }
      }
      if kind == .ssh {
        VStack(alignment: .leading, spacing: 6) {
          TextField(tr("Name", "名称", "名稱", "名前", "이름"), text: $name)
            .textFieldStyle(.roundedBorder)
          Text("a–z   0–9   _   -     ·     1–48").font(.caption)
            .foregroundStyle(!name.isEmpty && !validSSHName ? Color.orange : Color.secondary)
        }
      }
      SecureField(
        tr(
          "Passphrase (optional · if key is encrypted)",
          "私钥口令（可选，若文件已加密）",
          "私鑰密碼（選填，若檔案已加密）",
          "パスフレーズ（暗号化されている場合のみ）",
          "암호(선택 · 암호화된 키인 경우)"),
        text: $passphrase
      )
      .textFieldStyle(.roundedBorder)
      Spacer(minLength: 0)
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Import", "导入", "匯入", "読み込む", "가져오기")) {
          guard let file, canImport else { return }
          let secret = passphrase
          let selectedKind = kind
          let selectedName = name
          passphrase = ""
          dismiss()
          if selectedKind == .ssh {
            store.importSSH(name: selectedName, path: file.path, passphrase: secret.isEmpty ? nil : secret)
          } else {
            store.importGPG(path: file.path, passphrase: secret.isEmpty ? nil : secret)
          }
        }.buttonStyle(.borderedProminent).tint(.slateAccent).disabled(!canImport)
      }
    }
    .controlSize(.large)
    .padding(24)
    .frame(width: 470, height: 390)
    .onDisappear { passphrase = "" }
  }
}

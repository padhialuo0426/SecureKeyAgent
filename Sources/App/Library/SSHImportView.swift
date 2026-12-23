// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct SSHImportView: View {
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var name = ""
  @ViewState private var file: URL?
  @ViewState private var passphrase = ""
  static var title: String {
    tr("Import SSH Key…", "导入 SSH 密钥…", "匯入 SSH 金鑰…", "SSH 鍵を読み込む…", "SSH 키 가져오기…")
  }
  private var valid: Bool { name.wholeMatch(of: /[a-z0-9_][a-z0-9_-]{0,47}/) != nil }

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
      Text(
        tr(
          "Stop SSH first. Choose an OpenSSH or PEM private key readable only by you. The original stays in place.",
          "请先停用 SSH。选择仅本人可读的 OpenSSH 或 PEM 私钥文件，不会删除原件。",
          "請先停用 SSH。選取僅本人可讀的 OpenSSH 或 PEM 私鑰，不會刪除原檔。",
          "SSH を停止して本人のみ読み取れる OpenSSH または PEM 秘密鍵を選択します。元のファイルは残ります。",
          "SSH를 중지하고 본인만 읽을 수 있는 OpenSSH 또는 PEM 개인 키를 선택하세요. 원본은 유지됩니다.")
      )
      .fixedSize(horizontal: false, vertical: true)
      Button(tr("Choose File…", "选择文件…", "選取檔案…", "ファイルを選択…", "파일 선택…"), systemImage: "folder") {
        let panel = NSOpenPanel()
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.resolvesAliases = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        file = url
        if name.isEmpty { name = Self.suggestedName(for: url) }
      }
      if let file {
        Text(file.path)
          .font(.callout.monospaced())
          .foregroundStyle(.secondary)
          .lineLimit(2)
          .truncationMode(.middle)
          .textSelection(.enabled)
      }
      VStack(alignment: .leading, spacing: 6) {
        TextField(tr("Name", "名称", "名稱", "名前", "이름"), text: $name)
          .textFieldStyle(.roundedBorder)
        Text("a–z   0–9   _   -     ·     1–48").font(.caption)
          .foregroundStyle(!name.isEmpty && !valid ? Color.orange : Color.secondary)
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
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Import", "导入", "匯入", "読み込む", "가져오기")) {
          guard let file, valid else { return }
          let secret = passphrase
          passphrase = ""
          dismiss()
          store.importSSH(name: name, path: file.path, passphrase: secret.isEmpty ? nil : secret)
        }.buttonStyle(.borderedProminent).tint(.slateAccent).disabled(file == nil || !valid)
      }
    }.controlSize(.large).padding(24).frame(width: 460)
      .onDisappear { passphrase = "" }
  }
}

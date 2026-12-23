// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct SSHImportView: View {
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var name = ""
  @ViewState private var file: URL?
  static var title: String {
    tr("Import SSH Key…", "导入 SSH 密钥…", "匯入 SSH 金鑰…", "SSH 鍵を読み込む…", "SSH 키 가져오기…")
  }
  private var valid: Bool { name.wholeMatch(of: /[a-z0-9_][a-z0-9_-]{0,47}/) != nil }
  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text(Self.title).font(.title2.bold())
      Text(
        tr(
          "Stop SSH first. Choose a private OpenSSH file readable only by you. The original stays in place.",
          "请先停用 SSH。选择仅本人可读的 OpenSSH 私钥文件。不会删除原件。",
          "請先停用 SSH。選取僅本人可讀的 OpenSSH 私鑰，不會刪除原檔。",
          "SSH を停止して本人のみ読み取れる OpenSSH 秘密鍵を選択します。元のファイルは残ります。",
          "SSH를 중지하고 본인만 읽을 수 있는 OpenSSH 개인 키를 선택하세요. 원본은 유지됩니다."))
      Button(tr("Choose File…", "选择文件…", "選取檔案…", "ファイルを選択…", "파일 선택…"), systemImage: "folder") {
        let panel = NSOpenPanel()
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.resolvesAliases = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        file = url
        if name.isEmpty { name = url.lastPathComponent.lowercased() }
      }
      if let file { Text(file.path).font(.callout).textSelection(.enabled) }
      TextField(tr("Name", "名称", "名稱", "名前", "이름"), text: $name).textFieldStyle(.roundedBorder)
      Text("a–z   0–9   _   -     ·     1–48").font(.callout)
        .foregroundStyle(!name.isEmpty && !valid ? Color.orange : Color.secondary)
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Import", "导入", "匯入", "読み込む", "가져오기")) {
          guard let file, valid else { return }
          dismiss()
          store.perform(["ssh", "import", name, file.path])
        }.buttonStyle(.borderedProminent).tint(.slateAccent).disabled(file == nil || !valid)
      }
    }.controlSize(.large).padding(24).frame(width: 450)
  }
}

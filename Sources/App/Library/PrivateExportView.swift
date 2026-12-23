// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct PrivateExportView: View {
  let key: KeyInfo
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var input = ""
  static var title: String {
    tr("Export Plaintext Private Key…", "导出明文私钥…", "匯出明文私鑰…", "平文の秘密鍵を書き出す…", "평문 개인 키 내보내기…")
  }
  static var unavailable: String {
    tr(
      "Hardware private keys stay on the device.", "硬件私钥留在设备内，无法导出。",
      "硬體私鑰無法匯出。", "ハードウェアの秘密鍵は書き出せません。", "하드웨어 개인 키는 내보낼 수 없습니다.")
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(Self.title).font(.title2.bold())
      Text(key.name).font(.headline)
      Text(key.fingerprint).monospaced().textSelection(.enabled).fixedSize(
        horizontal: false, vertical: true)
      VStack(alignment: .leading, spacing: 8) {
        Label(
          tr(
            "Anyone with this file can use your key", "拿到文件的人可以直接使用你的密钥",
            "取得檔案即可使用金鑰", "ファイルを持つ人は鍵を使用できます", "파일 소유자는 키를 사용할 수 있습니다"),
          systemImage: "exclamationmark.triangle.fill"
        ).font(.headline)
        Text(
          tr(
            "No password or macOS approval will be required. Choose a private offline location. Do not sync or share this file.",
            "导出的文件不再需要密码或系统认证。请选择离线私有位置，不要同步或分享此文件。",
            "此檔案無需密碼或系統認證。請離線保管，勿同步或分享。", "パスワードも認証も不要になります。共有せずオフラインで保管してください。",
            "암호와 인증이 필요하지 않습니다. 동기화하거나 공유하지 마세요."))
      }.padding(14).background(Color.red.opacity(0.13), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.red) }
      Text(
        tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "入力して確認", "확인 문구 입력") + "  EXPORT PLAINTEXT"
      ).font(.body.monospaced().bold())
      TextField(
        tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
        text: $input
      ).autocorrectionDisabled().textFieldStyle(.roundedBorder)
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Choose destination…", "选择保存位置…", "選擇儲存位置…", "保存先を選択…", "저장 위치 선택…")) {
          let panel = NSSavePanel()
          panel.title = Self.title
          panel.message = tr(
            "Choose a new file name outside the library. Existing files will not be overwritten.",
            "请在密钥库外选择新的文件名，不会覆盖已有文件。", "請在金鑰庫外選擇新檔名，不會覆寫現有檔案。",
            "ライブラリ外の新しいファイル名を選択してください。既存のファイルは上書きしません。",
            "보관함 외부의 새 파일 이름을 선택하세요. 기존 파일은 덮어쓰지 않습니다.")
          panel.nameFieldStringValue = key.name
          guard panel.runModal() == .OK, let url = panel.url else { return }
          guard let args = key.exportArguments(plain: true, confirmation: input, path: url.path)
          else { return }
          dismiss()
          store.perform(args)
        }.buttonStyle(.borderedProminent).tint(.red)
          .disabled(
            key.exportArguments(plain: true, confirmation: input, path: "destination") == nil)
      }.controlSize(.large)
    }.padding(24).frame(width: 484)
  }
}

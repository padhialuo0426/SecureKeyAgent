// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct PrivateExportView: View {
  let key: KeyInfo
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var plain = false
  @ViewState private var input = ""
  static var title: String {
    tr("Export Private Key…", "导出私钥…", "匯出私鑰…", "秘密鍵を書き出す…", "개인 키 내보내기…")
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
      Picker(tr("Format", "导出方式", "匯出方式", "形式", "형식"), selection: $plain) {
        Text(tr("Encrypted database", "加密数据库", "加密資料庫", "暗号化データベース", "암호화 데이터베이스")).tag(false)
        Text(tr("Plaintext private key", "明文私钥", "明文私鑰", "平文の秘密鍵", "평문 개인 키")).tag(true)
          .disabled(!key.canExportPlaintext)
      }.pickerStyle(.segmented).tint(.slateAccent).controlSize(.large).onChange(of: plain) { input = "" }
      if plain {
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
          .overlay(RoundedRectangle(cornerRadius: 12).stroke(.red))
        Text(
          tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "入力して確認", "확인 문구 입력") + "  EXPORT PLAINTEXT"
        ).font(.body.monospaced().bold())
        TextField("EXPORT PLAINTEXT", text: $input).autocorrectionDisabled().textFieldStyle(
          .roundedBorder)
      } else {
        Text(
          tr(
            "Save this key and its protection material in an encrypted .skalibrary file. Restore on this Mac into an empty library. Access rules are excluded.",
            "将所选密钥和保护材料保存为加密的 .skalibrary 文件。仅限本机空库恢复，不含访问规则。",
            "加密儲存所選金鑰及保護材料，限本機空白金鑰庫還原，不含存取政策。",
            "暗号化した .skalibrary はこの Mac の空のライブラリに復元できます。設定は含みません。",
            "암호화된 .skalibrary 파일은 이 Mac의 빈 보관함에서만 복원할 수 있습니다. 정책은 포함되지 않습니다."))
        if key.provider == .gpg {
          Text(
            tr(
              "Includes the public certificate and only this private key. GPG protection is retained.",
              "包含所属公钥证书和当前选中的私钥。保留 GPG 原保护，不支持明文导出。",
              "包含公開憑證和所選私鑰。保留 GPG 保護，不支援明文。", "公開証明書と選択した秘密鍵のみを保存します。平文は利用できません。",
              "공개 인증서와 선택한 개인 키만 저장합니다. 평문은 지원하지 않습니다.")
          ).font(.callout)
        }
      }
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Choose destination…", "选择保存位置…", "選擇儲存位置…", "保存先を選択…", "저장 위치 선택…")) {
          let panel = NSSavePanel()
          panel.title = Self.title
          panel.nameFieldStringValue =
            plain
            ? key.name
            : String(key.fingerprint.suffix(12)).replacingOccurrences(of: "/", with: "-")
              + ".skalibrary"
          guard panel.runModal() == .OK, let url = panel.url else { return }
          guard let args = key.exportArguments(plain: plain, confirmation: input, path: url.path)
          else { return }
          dismiss()
          store.perform(args)
        }.buttonStyle(.borderedProminent).tint(plain ? .red : .slateAccent)
          .disabled(
            key.exportArguments(plain: plain, confirmation: input, path: "destination") == nil)
      }.controlSize(.large)
    }.padding(24).frame(width: 484)
  }
}

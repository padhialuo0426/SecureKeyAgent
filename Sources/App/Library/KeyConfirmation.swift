// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct KeyConfirmation: View {
  @ViewState private var action: KeyAction
  init(action: KeyAction, store: Library) {
    _action = State(initialValue: action)
    self.store = store
  }
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var input = ""

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(action.title, systemImage: action.kind == .delete ? "trash" : "lock.open.fill")
        .font(.title2.bold())
      Text(action.key.name).font(.headline).textSelection(.enabled)
      Text(action.key.algorithm + " · " + action.key.fingerprint)
        .font(.system(.callout, design: .monospaced)).fixedSize(horizontal: false, vertical: true)
      if action.kind != .delete {
        Picker(tr("Duration", "授权期限", "授權期限", "期間", "기간"), selection: $action.kind) {
          Text(tr("Temporary", "临时启用", "暫時啟用", "一時的", "임시")).tag(KeyAction.Kind.temporary)
          Text(tr("Persistent", "永久启用", "永久啟用", "永続", "영구")).tag(KeyAction.Kind.persistent)
        }.pickerStyle(.segmented).tint(.slateAccent).controlSize(.large).onChange(of: action.kind) { input = "" }
      }
      if let message = action.blocked {
        Label(message, systemImage: "info.circle").fixedSize(horizontal: false, vertical: true)
      } else {
        Text(action.warning).fixedSize(horizontal: false, vertical: true)
        if action.kind == .persistent && action.key.provider == .gpg {
          Label(
            tr(
              "GPG keys share an unlock secret. The agent limits this grant to the selected key. Only enable it on a trusted Mac.",
              "GPG 密钥共用解锁材料。代理只对选中的密钥使用这项授权，请仅在可信的 Mac 上启用。",
              "GPG 金鑰共用解鎖材料。代理僅對所選金鑰使用授權。", "GPG の解除情報は共通です。信頼できる Mac でのみ許可してください。",
              "GPG는 잠금 해제 정보를 공유합니다. 신뢰하는 Mac에서만 활성화하세요."), systemImage: "exclamationmark.triangle"
          )
          .fixedSize(horizontal: false, vertical: true)
        }
        if !action.children.isEmpty {
          ScrollView {
            ForEach(action.children, id: \.self) { fp in
              Text(fp).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            }
          }.frame(maxHeight: 110)
        }
        Text(
          tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "入力して確認", "확인 문구 입력") + "  "
            + action.challenge
        )
        .font(.body.monospaced().bold())
        TextField(
          tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
          text: $input
        ).textFieldStyle(.roundedBorder)
          .autocorrectionDisabled().controlSize(.large)
      }
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(action.title, role: action.kind == .delete ? .destructive : nil) {
          guard let args = action.arguments(input) else { return }
          dismiss()
          store.confirmAction(action, args: args)
        }.buttonStyle(.borderedProminent).tint(action.kind == .delete ? .red : .slateAccent)
          .disabled(action.arguments(input) == nil)
      }.controlSize(.large)
    }.padding(24).frame(width: 480)
  }
}

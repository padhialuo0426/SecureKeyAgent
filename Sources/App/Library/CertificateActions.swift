// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct CertificateReview: Identifiable {
  let id = UUID()
  let operation: CertificateOperation
  let key: KeyInfo
  let children: [String]

  init(_ operation: CertificateOperation, key: KeyInfo, keys: [KeyInfo]) {
    self.operation = operation
    self.key = key
    let primary = key.parent ?? key.fingerprint
    children = keys.filter { $0.parent == primary }.map(\.fingerprint).sorted()
  }
  var title: String {
    switch operation {
    case .revoke:
      key.parent == nil
        ? tr("Revoke Certificate…", "吊销整张证书…", "撤銷整張憑證…", "証明書を失効…", "인증서 폐기…")
        : tr("Revoke Subkey…", "吊销此子密钥…", "撤銷此子金鑰…", "副鍵を失効…", "하위 키 폐기…")
    case .expire: tr("Change Expiration…", "更改有效期…", "變更有效期…", "有効期限を変更…", "만료일 변경…")
    case .export:
      tr("Export Revocation Certificate…", "导出吊销证书…", "匯出撤銷憑證…", "失効証明書を書き出す…", "폐기 인증서 내보내기…")
    }
  }
  var warning: String {
    switch operation {
    case .export:
      tr(
        "Anyone with this file can revoke the entire certificate. Store it offline. Export leaves your key unchanged.",
        "拿到这个文件的人可以吊销整张证书。请离线保管。导出不会立即吊销密钥。", "取得檔案者可撤銷整張憑證。請離線保管，匯出不會撤銷。",
        "このファイルで証明書全体を失効できます。オフラインで保管してください。", "누구나 이 파일로 인증서를 폐기할 수 있습니다. 오프라인으로 보관하세요.")
    case .revoke:
      tr(
        "Revocation is permanent. Private material stays available for historical decryption. Temporary GPG approvals end. Share the updated public certificate with recipients.",
        "吊销不可撤回。保留私钥以便解密历史文件，并结束 GPG 临时授权。请将更新后的公钥证书分发给使用者。",
        "撤銷無法復原。保留私鑰以解密舊檔，結束 GPG 暫時授權。請分發更新的公鑰憑證。",
        "失効は取り消せません。過去の復号用に秘密鍵を保持し、一時承認を終了します。更新した公開鍵を共有してください。",
        "폐기는 취소할 수 없습니다. 복호화용 개인 키는 유지되며 임시 승인은 종료됩니다. 갱신된 공개 키를 공유하세요.")
    case .expire:
      tr(
        "The new period starts today. Only this key changes. Share the updated public certificate.",
        "新有效期从今天算起，仅修改选中的密钥。完成后请分发更新的公钥证书。", "新期限從今天起算，僅變更此金鑰。請分發新憑證。",
        "本日からの期間です。対象の鍵だけを変更します。更新後の公開鍵を共有してください。", "오늘부터 선택한 키의 유효기간만 변경합니다. 갱신된 공개 키를 공유하세요.")
    }
  }
  var challenge: String { operation.challenge(key.fingerprint) }
  func arguments(value: String, input: String) -> [String]? {
    guard input == challenge, !value.isEmpty else { return nil }
    return [
      "_certificate", operation.rawValue, key.fingerprint, key.parent ?? key.fingerprint, value,
      input,
    ] + children
  }
}

struct CertificateActions: View {
  let key: KeyInfo
  let store: Library
  var body: some View {
    ForEach([CertificateOperation.expire, .export, .revoke], id: \.rawValue) { operation in
      if operation != .export || key.parent == nil {
        let request = CertificateReview(operation, key: key, keys: store.keys)
        Button(
          request.title,
          systemImage: operation == .expire
            ? "calendar" : operation == .export ? "square.and.arrow.up" : "xmark.seal",
          role: operation == .revoke ? .destructive : nil
        ) {
          store.certificateReview = request
        }.disabled(!operation.available(for: key, in: store.keys))
      }
    }
  }
}

struct CertificateSheet: View {
  let request: CertificateReview
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var input = ""
  @ViewState private var period = "1y"
  @ViewState private var reason = "0"
  private var revoke: Bool { request.operation == .revoke }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(request.title, systemImage: revoke ? "xmark.seal.fill" : "checkmark.seal").font(
        .title2.bold())
      Text(request.key.name).font(.headline).textSelection(.enabled)
      Text(request.key.fingerprint).font(.body.monospaced()).textSelection(.enabled)
      if request.operation == .expire {
        Picker(tr("New period", "新有效期", "新有效期", "期間", "기간"), selection: $period) {
          ForEach(CertificateOperation.expirationChoices, id: \.self) { code in
            Text(Self.periodLabel(code)).tag(code)
          }
        }
      } else if revoke {
        if request.key.parent == nil && !request.children.isEmpty {
          Text(tr("Also revokes these subkeys", "以下子密钥也将失效", "以下子金鑰也會失效", "失効する副鍵", "함께 폐기할 하위 키"))
            .font(.headline)
          ScrollView {
            ForEach(request.children, id: \.self) {
              Text($0).font(.callout.monospaced()).textSelection(.enabled)
            }
          }.frame(maxHeight: 90)
        }
        Picker(tr("Public reason", "公开吊销原因", "公開撤銷原因", "公開する理由", "공개 사유"), selection: $reason) {
          Text(tr("Unspecified", "不指定", "不指定", "指定なし", "미지정")).tag("0")
          Text(tr("Superseded", "已被新密钥替代", "已被新金鑰取代", "更新済み", "교체됨")).tag("1")
          Text(tr("Compromised", "密钥泄露", "金鑰外洩", "漏えい", "유출됨")).tag("2")
          Text(tr("Retired", "停止使用", "停止使用", "使用終了", "사용 중지")).tag("3")
        }.onChange(of: reason) { input = "" }
      }
      Text(request.warning).fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(revoke ? Color.removalText : Color.primary)
      if !request.challenge.isEmpty {
        Text(
          tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "入力して確認", "입력하여 확인") + "  "
            + request.challenge
        ).font(.body.monospaced().bold())
        TextField(
          tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
          text: $input
        ).autocorrectionDisabled().textFieldStyle(.roundedBorder)
      }
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(
          revoke
            ? tr("Revoke", "确认吊销", "確認撤銷", "失効", "폐기") : tr("Continue", "继续", "繼續", "続ける", "계속"),
          role: revoke ? .destructive : nil
        ) { submit() }
        .disabled(input != request.challenge).buttonStyle(.borderedProminent).tint(
          revoke ? .red : .slateAccent)
      }
    }.controlSize(.large).padding(24).frame(width: 540)
  }
  private func submit() {
    var value = revoke ? reason : period
    if request.operation == .export {
      let panel = NSSavePanel()
      panel.title = request.title
      panel.message = tr(
        "Choose a new file name outside the library. Existing files will not be overwritten.",
        "请在密钥库外选择新的文件名，不会覆盖已有文件。", "請在金鑰庫外選擇新檔名，不會覆寫現有檔案。",
        "ライブラリ外の新しいファイル名を選択してください。既存のファイルは上書きしません。",
        "보관함 외부의 새 파일 이름을 선택하세요. 기존 파일은 덮어쓰지 않습니다.")
      panel.nameFieldStringValue = String(request.key.fingerprint.suffix(16)) + "-revocation.asc"
      guard panel.runModal() == .OK, let url = panel.url else { return }
      value = url.path
    }
    guard let args = request.arguments(value: value, input: input) else { return }
    dismiss()
    store.perform(args)
  }
  static func periodLabel(_ value: String) -> String {
    guard let count = Int(value.dropLast()) else {
      return tr("No expiry", "永不过期", "永不過期", "無期限", "만료 없음")
    }
    let days = count * (value.last == "m" ? 30 : 365)
    return String(days) + tr(" days", " 天", " 天", " 日", "일")
  }
}

// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct RotationPlan: Identifiable {
  let id = UUID()
  let old: KeyInfo
  var selected: String = ""
  static var title: String { tr("Rotate Key…", "轮换密钥…", "輪替金鑰…", "鍵をローテーション…", "키 교체…") }
  var challenge: String { "RETIRE " + old.fingerprint.suffix(8) }
  func arguments(_ next: KeyInfo, retire: Bool, input: String) -> [String]? {
    guard old.acceptsReplacement(next), !retire || (old.provider != .gpg && input == challenge)
    else { return nil }
    return [
      "_rotation", retire ? "retire" : "check", old.id, old.fingerprint, next.id, next.fingerprint,
      retire ? input : "",
    ]
  }
}

struct RotationSheet: View {
  let plan: RotationPlan
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var selected: String
  @ViewState private var checked: String?
  @ViewState private var metadataOnly = false
  @ViewState private var deployed = false
  @ViewState private var input = ""
  @ViewState private var working = false
  @ViewState private var errorText = ""

  init(plan: RotationPlan, store: Library) {
    self.plan = plan
    self.store = store
    _selected = State(initialValue: plan.selected)
  }
  private var old: KeyInfo { plan.old }
  private var candidates: [KeyInfo] { store.keys.filter { old.acceptsReplacement($0) } }
  private var replacement: KeyInfo? { candidates.first { $0.id == selected } }
  private var primary: KeyInfo? { store.keys.first { $0.fingerprint == old.parent } }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 15) {
        Label(RotationPlan.title, systemImage: "arrow.triangle.2.circlepath").font(.title2.bold())
        Text(old.provider.title + " · " + old.name).font(.headline)
        fingerprint(old)
        Divider()
        Text(tr("1. Choose a replacement", "1. 选择替代密钥", "1. 選擇替代金鑰", "1. 新しい鍵を選択", "1. 대체 키 선택"))
          .font(.headline)
        HStack {
          Picker(RotationPlan.title, selection: $selected) {
            Text(tr("Select a compatible key", "选择用途匹配的密钥", "選擇用途相符的金鑰", "互換性のある鍵", "호환 키 선택")).tag(
              "")
            ForEach(candidates) { item in
              Text(item.name + " · " + item.fingerprint.suffix(12)).tag(item.id)
            }
          }.labelsHidden().onChange(of: selected) { resetCheck() }
          Button(store.newKey, systemImage: "plus") {
            store.nextDraft = Draft(provider: old.provider, parent: primary, rotating: old)
            dismiss()
          }.disabled(old.parent != nil && (primary?.canRotate != true))
        }
      if let next = replacement {
        fingerprint(next)
        HStack {
          Button(
            tr("Check locally", "本机验证", "本機驗證", "ローカルで確認", "로컬 확인"), systemImage: "checkmark.shield"
          ) { check(next) }
          if working {
            ProgressView().controlSize(.small)
          } else if checked == next.fingerprint {
            Label(
              metadataOnly
                ? tr("Metadata only", "仅核对了密钥信息", "僅核對金鑰資訊", "情報のみ", "메타데이터만")
                : tr("Local check passed", "本机验证通过", "本機驗證通過", "確認済み", "확인됨"),
              systemImage: "checkmark.circle.fill"
            )
            .foregroundStyle(metadataOnly ? Color.orange : Color.green)
          }
        }
        if checked == next.fingerprint {
          Divider()
          Text(tr("2. Deploy and test", "2. 部署并实际验证", "2. 部署及實測", "2. 配布して確認", "2. 배포 및 테스트")).font(
            .headline)
          Button(tr("Export new public key…", "导出新公钥…", "匯出新公鑰…", "新しい公開鍵を書き出す…", "새 공개 키 내보내기…")) {
            store.exportKey(next)
          }
          if let hosts = old.hosts, !hosts.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
              Text(tr("Recorded deployment targets for the old key:", "旧密钥已登记的部署主机 / 平台清单：", "舊金鑰已登記的部署主機 / 平台：", "旧鍵の登録済み配備先：", "기존 키에 등록된 배포 대상:"))
                .font(.callout.bold())
              FlowLayout(spacing: 6, rowSpacing: 6) {
                ForEach(hosts, id: \.self) { host in
                  StatusPill(text: host, systemImage: "server.rack", tint: .slateAccent)
                }
              }
            }
            .padding(10)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
          }
          Text(
            tr(
              "Install the public key wherever needed and test a new connection or operation. Keep the original until all uses are verified.",
              "在所有使用处部署新公钥，实际测试新的连接或操作。在全部验证完成前保留旧密钥。", "部署新公鑰並測試新連線或操作。完成驗證前請保留舊金鑰。",
              "公開鍵を配布し、新しい接続や操作を確認してください。", "모든 사용처에서 새 공개 키를 설치하고 테스트하세요.")
          ).fixedSize(horizontal: false, vertical: true)
          Toggle(
            tr(
              "I verified all uses of the new key", "我已验证新密钥的所有使用场景", "已驗證所有用途", "すべての用途を確認しました",
              "모든 용도를 확인했습니다"), isOn: $deployed)
          if deployed {
            Divider()
            if old.provider == .gpg {
              Text(
                tr(
                  "3. Review the old certificate before revocation.", "3. 复核旧证书再决定是否吊销。",
                  "3. 撤銷前請核對舊憑證。", "3. 失効前に旧証明書を確認。", "3. 폐기 전에 기존 인증서를 확인하세요.")
              ).font(.headline)
            } else {
              Text(
                tr(
                  "3. Block only the old key locally (L3). Keep its files.",
                  "3. 仅在本机将旧密钥设为 L3，保留密钥文件。", "3. 舊金鑰在本機改成 L3，保留檔案。", "3. 旧鍵は削除せず L3 に変更。",
                  "3. 기존 키를 삭제하지 않고 L3으로 변경합니다.")
              ).font(.headline)
              Text(plan.challenge).font(.body.monospaced().bold())
              TextField(
                tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
                text: $input
              ).textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
            }
          }
        }
      }
      if !errorText.isEmpty {
        Text(errorText).foregroundStyle(Color.removalText).textSelection(.enabled)
      }
      HStack {
        Button(tr("Close", "关闭", "關閉", "閉じる", "닫기")) { dismiss() }.keyboardShortcut(.cancelAction)
        Spacer()
        if let next = replacement, checked == next.fingerprint, deployed {
          if old.provider == .gpg {
            Button(tr("Review revocation…", "复核吊销…", "檢查撤銷…", "失効の確認…", "폐기 검토…")) {
              store.nextCertificateReview = CertificateReview(.revoke, key: old, keys: store.keys)
              dismiss()
            }.disabled(!CertificateOperation.revoke.available(for: old, in: store.keys))
          } else {
            Button(tr("Retire old key", "停用旧密钥", "停用舊金鑰", "旧鍵を停止", "기존 키 중지"), role: .destructive) {
              guard let args = plan.arguments(next, retire: true, input: input) else { return }
              dismiss()
              store.selected = next.id
              store.perform(args)
            }.disabled(input != plan.challenge)
          }
        }
      }
      }.padding(22)
    }.buttonStyle(.bordered).disabled(working || store.busy).interactiveDismissDisabled(
      working || store.busy
    )
    .frame(width: 540).frame(maxHeight: 640)
  }
  private func fingerprint(_ key: KeyInfo) -> some View {
    Text(key.fingerprint).font(.callout.monospaced()).textSelection(.enabled).fixedSize(
      horizontal: false, vertical: true)
  }
  private func resetCheck() {
    checked = nil
    metadataOnly = false
    deployed = false
    input = ""
    errorText = ""
  }
  private func check(_ next: KeyInfo) {
    guard let args = plan.arguments(next, retire: false, input: "") else { return }
    resetCheck()
    working = true
    Task {
      defer { working = false }
      do {
        let result = String(decoding: try await Backend.call(args), as: UTF8.self)
          .trimmingCharacters(in: .newlines)
        guard ["metadata", "pair", "sign"].contains(result) else {
          throw RequestError("Unexpected verification response")
        }
        metadataOnly = result == "metadata"
        checked = next.fingerprint
      } catch { errorText = error.localizedDescription }
    }
  }
}

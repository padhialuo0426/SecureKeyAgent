// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

extension ActivityEntry.Action {
  var title: String {
    switch self {
    case .sshSign: tr("SSH signature", "SSH 签名", "SSH 簽名", "SSH 署名", "SSH 서명")
    case .gpgSign: tr("GPG signature", "GPG 签名", "GPG 簽名", "GPG 署名", "GPG 서명")
    case .gpgDecrypt: tr("GPG decryption", "GPG 解密", "GPG 解密", "GPG 復号", "GPG 복호화")
    case .deviceSign: tr("Hardware signature", "硬件签名", "硬體簽名", "ハードウェア署名", "하드웨어 서명")
    case .create: tr("Generate key", "生成密钥", "建立金鑰", "鍵の作成", "키 생성")
    case .verify: tr("Verify key or file", "验证密钥或文件", "驗證金鑰或檔案", "検証", "확인")
    case .importKey: tr("Import SSH", "导入 SSH", "匯入 SSH", "SSH 読み込み", "SSH 가져오기")
    case .publicExport: tr("Read public key", "读取公钥", "讀取公鑰", "公開鍵の読込", "공개 키 읽기")
    case .privateExport: tr("Private export", "导出私钥", "匯出私鑰", "秘密鍵の書き出し", "개인 키 내보내기")
    case .delete: tr("Delete key", "删除密钥", "刪除金鑰", "鍵を削除", "키 삭제")
    case .policy: tr("Access policy", "访问策略变更", "存取政策變更", "アクセス設定", "접근 정책")
    case .lock: tr("End approvals", "撤销临时授权", "撤銷暫時授權", "承認の終了", "승인 종료")
    case .revoke: tr("Revoke certificate or subkey", "吊销证书或子密钥", "撤銷憑證或子金鑰", "失効", "폐기")
    case .expiry: tr("Change expiration", "更改有效期", "變更有效期", "有効期限の変更", "만료 변경")
    case .revocationExport:
      tr("Export revocation data", "导出吊销材料", "匯出撤銷資料", "失効情報の書き出し", "폐기 정보 내보내기")
    case .backup: tr("Local backup", "同机备份", "本機備份", "ローカルバックアップ", "로컬 백업")
    case .restore: tr("Local restore", "同机恢复", "本機還原", "ローカル復元", "로컬 복원")
    case .inspect: tr("Check backup", "检查备份", "檢查備份", "バックアップの確認", "백업 확인")
    case .portableBackup: tr("Portable backup", "跨设备备份", "跨裝置備份", "移行用バックアップ", "이동식 백업")
    case .portableRestore: tr("Portable restore", "跨设备恢复", "跨裝置還原", "移行用復元", "이동식 복원")
    case .portableCheck: tr("Check portable backup", "检查跨设备备份", "檢查跨裝置備份", "移行用の確認", "이동식 백업 확인")
    case .rotateCheck: tr("Check replacement", "轮换验证", "輪替驗證", "新しい鍵の確認", "교체 확인")
    case .retire: tr("Retire original key", "停用旧密钥", "停用舊金鑰", "旧鍵の停止", "기존 키 중지")
    }
  }
}

struct ActivityView: View {
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var events: [ActivityEntry] = []
  @ViewState private var failuresOnly = false
  @ViewState private var search = ""
  @ViewState private var loading = false
  @ViewState private var problem: String?
  static var title: String { tr("Activity Log", "操作审计", "操作稽核", "操作履歴", "작업 기록") }
  private var rows: [ActivityEntry] {
    events.filter {
      (!failuresOnly || !$0.success)
        && (search.isEmpty || $0.action.title.localizedStandardContains(search)
          || subject($0).localizedStandardContains(search))
    }
  }
  private func subject(_ event: ActivityEntry) -> String {
    guard let tag = event.keyTag else { return "" }
    if let key = store.keys.first(where: { $0.activityTag == tag }) {
      return key.name + " · " + key.fingerprint.suffix(12)
    }
    return tag
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Label(Self.title, systemImage: "clock.arrow.circlepath").font(.title2.bold())
      HStack {
        TextField(
          tr("Operation, key or identifier", "操作、密钥或标识", "操作、金鑰或識別碼", "操作・鍵・識別子", "작업, 키, 식별자"),
          text: $search
        ).textFieldStyle(.roundedBorder)
        Toggle(tr("Failures only", "仅失败", "僅失敗", "失敗のみ", "실패만"), isOn: $failuresOnly)
      }
      List(rows) { item in
        HStack(spacing: 12) {
          Image(systemName: item.success ? "checkmark.circle.fill" : "xmark.circle.fill")
            .foregroundStyle(item.success ? Color.green : Color.removalText)
            .accessibilityLabel(
              item.success
                ? tr("Success", "成功", "成功", "成功", "성공") : tr("Failed", "失败", "失敗", "失敗", "실패"))
          VStack(alignment: .leading) {
            Text(item.action.title).font(.headline)
            if item.keyTag != nil {
              Text(subject(item)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                .truncationMode(.middle)
            }
          }
          Spacer()
          Text(item.time, format: .dateTime.year().month().day().hour().minute().second())
            .monospacedDigit().foregroundStyle(.secondary)
        }.padding(.vertical, 5)
      }.listStyle(.inset)
        .overlay {
          if loading && events.isEmpty {
            ProgressView()
          } else if let problem, events.isEmpty {
            Text(problem).foregroundStyle(Color.removalText)
          } else if rows.isEmpty {
            ContentUnavailableView(
              tr("No matching events", "暂无匹配记录", "暫無符合紀錄", "履歴なし", "기록 없음"), systemImage: "clock")
          }
        }
      if let problem, !events.isEmpty {
        Text(problem).font(.callout).foregroundStyle(Color.removalText)
      }
      Text(
        tr(
          "Local history only · Up to 1 MiB. Names are matched from the current library.",
          "仅在本机保留最近约 1 MiB 记录。密钥名从当前清单匹配。", "僅限本機，最多 1 MiB，名稱來自目前清單。",
          "ローカルのみ、最大 1 MiB。名前は現在の一覧から取得。", "로컬 기록만 최대 1 MiB. 현재 목록에서 이름을 표시합니다.")
      ).font(.callout).foregroundStyle(.secondary)
      HStack {
        Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) { Task { await load() } }.disabled(
          loading)
        if loading && !events.isEmpty { ProgressView().controlSize(.small) }
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }.frame(width: 630, height: 490).padding(22).task { await load() }
  }
  private func load() async {
    guard !loading else { return }
    loading = true
    defer { loading = false }
    do {
      events = try await store.activityEntries()
      problem = nil
    } catch {
      events = []
      problem = error.localizedDescription
    }
  }
}

// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

extension ActivityEntry.Action {
  enum Category: String, CaseIterable, Identifiable {
    case all, crypto, policy, lifecycle, backup
    var id: String { rawValue }
    var title: String {
      switch self {
      case .all: tr("All", "全部", "全部", "すべて", "전체")
      case .crypto: tr("Sign & Crypto", "签名与加解密", "簽署與加解密", "署名・暗号", "서명·암호화")
      case .policy: tr("Policy", "访问策略", "存取政策", "ポリシー", "정책")
      case .lifecycle: tr("Keys", "密钥管理", "金鑰管理", "鍵管理", "키 관리")
      case .backup: tr("Backup", "备份恢复", "備份還原", "バックアップ", "백업")
      }
    }
  }

  var category: Category {
    switch self {
    case .sshSign, .gpgSign, .gpgDecrypt, .gpgEncrypt, .sshFileSign, .deviceSign, .verify:
      return .crypto
    case .policy, .lock:
      return .policy
    case .backup, .restore, .inspect, .portableBackup:
      return .backup
    default:
      return .lifecycle
    }
  }

  var title: String {
    switch self {
    case .sshSign: tr("SSH signature", "SSH 签名", "SSH 簽名", "SSH 署名", "SSH 서명")
    case .gpgSign: tr("GPG signature", "GPG 签名", "GPG 簽名", "GPG 署名", "GPG 서명")
    case .gpgDecrypt: tr("GPG decryption", "GPG 解密", "GPG 解密", "GPG 復号", "GPG 복호화")
    case .gpgEncrypt: tr("GPG encryption", "GPG 加密", "GPG 加密", "GPG 暗号化", "GPG 암호화")
    case .sshFileSign: tr("SSH file signature", "SSH 文件签名", "SSH 檔案簽名", "SSH ファイル署名", "SSH 파일 서명")
    case .sshCert: tr("SSH certificate", "SSH 证书变更", "SSH 憑證變更", "SSH 証明書", "SSH 인증서")
    case .metadata: tr("Key metadata", "备注与主机更新", "備註與主機更新", "メタデータ更新", "메타데이터 업데이트")
    case .contactImport: tr("Import GPG contact", "导入联系人公钥", "匯入聯絡人公鑰", "連絡先公開鍵読込", "연락처 공개 키 가져오기")
    case .fidoImport: tr("Import FIDO2 keys", "导入 FIDO2 常驻密钥", "匯入 FIDO2 常駐金鑰", "FIDO2 鍵読込", "FIDO2 키 가져오기")
    case .deviceSign: tr("Hardware signature", "硬件签名", "硬體簽名", "ハードウェア署名", "하드웨어 서명")
    case .create: tr("Generate key", "生成密钥", "建立金鑰", "鍵の作成", "키 생성")
    case .verify: tr("Verify key or file", "验证密钥或文件", "驗證金鑰或檔案", "検証", "확인")
    case .importKey: tr("Import key", "导入密钥", "匯入金鑰", "鍵の読み込み", "키 가져오기")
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
    case .rotateCheck: tr("Check replacement", "轮换验证", "輪替驗證", "新しい鍵の確認", "교체 확인")
    case .retire: tr("Retire original key", "停用旧密钥", "停用舊金鑰", "旧鍵の停止", "기존 키 중지")
    }
  }
}

enum ActivityExport {
  /// Escape a CSV cell, flatten line breaks, and neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab).
  static func csvCell(_ raw: String) -> String {
    var safe = raw
      .replacingOccurrences(of: "\r\n", with: " ")
      .replacingOccurrences(of: "\r", with: " ")
      .replacingOccurrences(of: "\n", with: " ")
    let formulaPrefixes: Set<Character> = ["=", "+", "-", "@", "\t"]
    let first = safe.first
    let trimmedFirst = safe.trimmingCharacters(in: .whitespacesAndNewlines).first
    if (first.map { formulaPrefixes.contains($0) } == true)
      || (trimmedFirst.map { formulaPrefixes.contains($0) } == true)
    {
      safe = "'" + safe
    }
    let escaped = safe.replacingOccurrences(of: "\"", with: "\"\"")
    return "\"\(escaped)\""
  }

  static func csv(entries: [ActivityEntry], resolveSubject: (ActivityEntry) -> String) -> Data {
    let iso = ISO8601DateFormatter()
    var lines = ["timestamp,action,outcome,key"]
    for item in entries {
      let cols = [
        iso.string(from: item.time),
        item.action.rawValue,
        item.success ? "success" : "failed",
        resolveSubject(item),
      ].map(csvCell)
      lines.append(cols.joined(separator: ","))
    }
    return Data((lines.joined(separator: "\n") + "\n").utf8)
  }

  static func json(entries: [ActivityEntry]) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    encoder.dateEncodingStrategy = .iso8601
    return try encoder.encode(entries)
  }
}

struct ActivityView: View {
  enum OutcomeFilter: String, CaseIterable, Identifiable {
    case all, succeeded, failed
    var id: String { rawValue }
    var title: String {
      switch self {
      case .all: tr("All", "全部", "全部", "すべて", "전체")
      case .succeeded: tr("Success", "仅成功", "僅成功", "成功のみ", "성공만")
      case .failed: tr("Failed", "仅失败", "僅失敗", "失敗のみ", "실패만")
      }
    }
  }

  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var events: [ActivityEntry] = []
  @ViewState private var outcome: OutcomeFilter = .all
  @ViewState private var category: ActivityEntry.Action.Category = .all
  @ViewState private var selectedKeyTag = ""
  @ViewState private var search = ""
  @ViewState private var loading = false
  @ViewState private var problem: String?
  @ViewState private var exportedNotice: String?

  static var title: String { tr("Activity Log", "操作审计", "操作稽核", "操作履歴", "작업 기록") }

  private var taggedKeys: [KeyInfo] {
    store.ownKeys.filter { $0.activityTag != nil }
  }

  private var rows: [ActivityEntry] {
    events.filter { item in
      let matchesOutcome =
        outcome == .all || (outcome == .succeeded && item.success)
        || (outcome == .failed && !item.success)
      let matchesCategory = category == .all || item.action.category == category
      let matchesKey = selectedKeyTag.isEmpty || item.keyTag == selectedKeyTag
      let matchesSearch =
        search.isEmpty || item.action.title.localizedStandardContains(search)
        || subject(item).localizedStandardContains(search)
      return matchesOutcome && matchesCategory && matchesKey && matchesSearch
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
    VStack(alignment: .leading, spacing: Layout.md) {
      HStack {
        Label(Self.title, systemImage: "clock.arrow.circlepath").font(.title2.bold())
        Spacer()
        Text("\(rows.count) / \(events.count)")
          .font(.callout.monospacedDigit())
          .foregroundStyle(.secondary)
      }

      VStack(alignment: .leading, spacing: Layout.xs) {
        HStack(spacing: Layout.sm) {
          TextField(
            tr("Search operation, key, or tag", "搜索操作、密钥或标识", "搜尋操作、金鑰或識別碼", "操作・鍵・識別子で検索", "작업, 키, 식별자 검색"),
            text: $search
          )
          .textFieldStyle(.roundedBorder)

          Picker(tr("Category", "分类", "分類", "分類", "분류"), selection: $category) {
            ForEach(ActivityEntry.Action.Category.allCases) { c in
              Text(c.title).tag(c)
            }
          }
          .labelsHidden()
          .frame(width: 132)

          if !taggedKeys.isEmpty {
            Picker(tr("Key", "密钥", "金鑰", "鍵", "키"), selection: $selectedKeyTag) {
              Text(tr("All Keys", "全部密钥", "全部金鑰", "すべての鍵", "모든 키")).tag("")
              ForEach(taggedKeys) { k in
                Text(k.parent == nil ? k.name : "↳ \(k.name) · \(k.algorithm)")
                  .tag(k.activityTag ?? "")
              }
            }
            .labelsHidden()
            .frame(width: 138)
          }
        }

        LiquidGlassTabs(
          options: OutcomeFilter.allCases,
          selection: $outcome,
          title: \.title
        )
        .frame(maxWidth: 260)
      }

      List(rows) { item in
        HStack(spacing: 12) {
          Image(systemName: item.success ? "checkmark.circle.fill" : "xmark.circle.fill")
            .foregroundStyle(item.success ? Color.green : Color.removalText)
            .accessibilityLabel(
              item.success
                ? tr("Success", "成功", "成功", "成功", "성공") : tr("Failed", "失败", "失敗", "失敗", "실패"))
          VStack(alignment: .leading, spacing: 2) {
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
      }
      .listStyle(.inset)
      .clipShape(RoundedRectangle(cornerRadius: 8))
      .overlay {
        RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary)
      }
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
      if let exportedNotice {
        Label(exportedNotice, systemImage: "checkmark.circle.fill")
          .font(.callout)
          .foregroundStyle(.green)
      }

      Text(
        tr(
          "Local history only · Up to 1 MiB. Export applies active filters.",
          "仅在本机保留最近约 1 MiB 记录，导出仅包含当前筛选结果。", "僅限本機，最多 1 MiB，匯出套用目前篩選。",
          "ローカルのみ最大 1 MiB。書き出しは現在の絞り込みを反映します。", "로컬 기록만 최대 1 MiB. 내보내기는 현재 필터를 반영합니다.")
      ).font(.callout).foregroundStyle(.secondary)

      HStack {
        Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) { Task { await load() } }
          .disabled(loading)
        Menu(tr("Export…", "导出审计日志…", "匯出稽核日誌…", "書き出し…", "내보내기…"), systemImage: "square.and.arrow.up") {
          Button(tr("Export CSV…", "导出为 CSV…", "匯出為 CSV…", "CSV で書き出す…", "CSV로 내보내기…")) {
            exportAudit(format: "csv")
          }
          Button(tr("Export JSON…", "导出为 JSON…", "匯出為 JSON…", "JSON で書き出す…", "JSON으로 내보내기…")) {
            exportAudit(format: "json")
          }
        }
        .menuStyle(.button)
        .fixedSize()
        .disabled(rows.isEmpty)

        if loading && !events.isEmpty { ProgressView().controlSize(.small) }
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }
    .frame(width: 680, height: 540)
    .padding(Layout.lg)
    .task { await load() }
  }

  private func exportAudit(format: String) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "securekeyagent-audit." + format
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let data: Data
      if format == "csv" {
        data = ActivityExport.csv(entries: rows, resolveSubject: subject)
      } else {
        data = try ActivityExport.json(entries: rows)
      }
      try data.write(to: url, options: .atomic)
      exportedNotice = tr(
        "Exported \(rows.count) events to \(url.lastPathComponent)",
        "已导出 \(rows.count) 条记录到 \(url.lastPathComponent)",
        "已匯出 \(rows.count) 筆紀錄至 \(url.lastPathComponent)",
        "\(rows.count) 件を \(url.lastPathComponent) に書き出しました",
        "\(rows.count)개 항목을 \(url.lastPathComponent)에 내보냈습니다")
      problem = nil
    } catch {
      problem = error.localizedDescription
    }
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

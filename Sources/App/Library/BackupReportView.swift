// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct InspectionResult: Identifiable {
  let id = UUID()
  let file: URL
  let report: BackupReport
  let missing: [String]
  let portable: Bool
  init(file: URL, report: BackupReport, keys: [KeyInfo], portable: Bool = false) {
    self.portable = portable
    self.file = file
    self.report = report
    let present = Set(report.privateKeys + report.deviceBound)
    missing = keys.filter {
      (!portable || $0.portableSoftware) && $0.hasPrivateMaterial != false
        && !present.contains($0.fingerprint)
    }
    .map(\.fingerprint).sorted()
  }
}

struct BackupReportView: View {
  let result: InspectionResult
  @Environment(\.dismiss) private var dismiss
  static var title: String { tr("Check Backup…", "检查备份…", "檢查備份…", "バックアップを確認…", "백업 확인…") }
  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Label(
        tr("Backup integrity verified", "备份完整性验证通过", "備份完整性驗證通過", "整合性を確認しました", "무결성 확인 완료"),
        systemImage: "checkmark.shield.fill"
      ).font(.title2.bold())
      Text(result.file.lastPathComponent).foregroundStyle(.secondary).lineLimit(1).truncationMode(
        .middle)
      Text(
        result.portable
          ? tr(
            "Portable software keys only. Policies, hardware and login services are excluded. No restore was performed.",
            "仅含可迁移的软件密钥，不含访问策略、硬件密钥和登录服务。本次仅检查，未恢复。",
            "僅限軟體金鑰，排除政策、硬體及服務。未還原。", "ソフトウェア鍵のみ。設定やハードウェアは含まれません。復元していません。",
            "소프트웨어 키만 포함합니다. 정책과 하드웨어는 제외되며 복원하지 않았습니다.")
          : tr(
            "For this Mac only. Policies and services are excluded. This checks stored material without restoring or using keys.",
            "仅限原 Mac，不含访问策略和服务设置。本次核对归档内容和指纹，没有恢复或调用私钥。",
            "僅限原 Mac，不含存取政策及服務設定。本次只核對內容與指紋，未還原或使用私鑰。",
            "この Mac 専用。設定は含まれません。復元や秘密鍵の使用は行いません。",
            "이 Mac 전용입니다. 설정은 제외되며 키를 복원하거나 사용하지 않습니다.")
      ).fixedSize(horizontal: false, vertical: true)
      List {
        entries(
          tr("Encrypted private material", "包含加密私钥材料", "包含加密私鑰資料", "暗号化秘密鍵", "암호화 개인 키"),
          result.report.privateKeys)
        entries(
          tr("Device or token required", "需要原设备或令牌", "需要原裝置或權杖", "デバイスが必要", "기기 필요"),
          result.report.deviceBound)
        entries(
          tr("Public only or incomplete", "只有公钥或材料不全", "僅公鑰或資料不全", "公開鍵のみ・不完全", "공개 키만 있거나 불완전함"),
          result.report.publicOnly)
        entries(
          tr(
            "Current private keys absent from backup", "当前清单中未备份的私钥", "目前未備份的私鑰", "未収録の秘密鍵",
            "백업에 없는 현재 개인 키"), result.missing)
      }.listStyle(.inset)
      HStack {
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }.frame(width: 610, height: 445).padding(22)
  }
  private struct FingerprintRow: Identifiable {
    let id: String
    let value: String
  }

  private func entries(_ name: String, _ values: [String]) -> some View {
    Section(name + " · " + String(values.count)) {
      ForEach(
        values.enumerated().map { FingerprintRow(id: name + String($0.offset), value: $0.element) }
      ) { row in
        Text(verbatim: row.value).font(.system(.callout, design: .monospaced)).textSelection(
          .enabled)
      }
    }
  }
}

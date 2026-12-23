import KeyModel
// SPDX-License-Identifier: Apache-2.0
import SwiftUI

enum BackupMode: String, CaseIterable, Identifiable {
  case save, inspect, restore
  var id: String { rawValue }
  var name: String {
    switch self {
    case .save: tr("Back Up", "创建备份", "建立備份", "バックアップ", "백업")
    case .inspect: tr("Check", "检查备份", "檢查備份", "確認", "확인")
    case .restore: tr("Restore", "恢复备份", "還原備份", "復元", "복원")
    }
  }
  func challenge(portable: Bool) -> String {
    switch self {
    case .save: portable ? "EXPORT PORTABLE" : ""
    case .inspect: ""
    case .restore: "RESTORE BACKUP"
    }
  }
  func ready(password: String, repeatValue: String, confirmation: String, portable: Bool = true)
    -> Bool
  {
    password.count >= 16 && password.utf8.count <= 1024 && !password.allSatisfy(\.isWhitespace)
      && (self != .save || password.utf8.elementsEqual(repeatValue.utf8))
      && confirmation == challenge(portable: portable)
  }
}

struct BackupSheet: View {
  static var title: String { tr("Backup and Restore", "备份与恢复", "備份與還原", "バックアップと復元", "백업 및 복원") }
  let store: Library
  @ViewState private var mode: BackupMode = .save
  @ViewState private var portable = false
  @ViewState private var selection = ""
  private var selected: KeyInfo? { store.keys.first { $0.id == selection && $0.canExportPrivate } }
  private var scope: [KeyInfo] {
    if let selected { return [selected] }
    return store.keys.filter { !portable || $0.portableSoftware }
  }
  private var challenge: String { mode.challenge(portable: portable) }
  @Environment(\.dismiss) private var dismiss
  @ViewState private var password = ""
  @ViewState private var again = ""
  @ViewState private var confirmation = ""
  private var block: String? {
    if mode == .restore && !store.keys.isEmpty {
      return tr(
        "Restore requires an empty library.", "恢复需要空密钥库。", "還原需要空白金鑰庫。", "空のライブラリが必要です。",
        "빈 보관함이 필요합니다.")
    }
    guard mode == .save else { return nil }
    if (!selection.isEmpty && selected == nil)
      || !scope.contains(where: { $0.hasPrivateMaterial != false })
    {
      return tr("No eligible entries.", "当前范围没有可备份的密钥。", "沒有可備份的金鑰。", "対象なし。", "대상 키가 없습니다.")
    }
    if scope.contains(where: { $0.level == "deny" || $0.protection == "job" })
      || store.inventory?.warnings.isEmpty == false
    {
      return tr(
        "Review blocked keys, jobs and library warnings.", "请检查所选范围内的 L3 密钥、自动化任务和密钥库警告。",
        "請檢查 L3、工作及警告。", "鍵と警告を確認してください。", "차단된 키와 경고를 확인하세요.")
    }
    return nil
  }
  private func reset() {
    password = ""
    again = ""
    confirmation = ""
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 13) {
      Label(Self.title, systemImage: "externaldrive.badge.timemachine").font(.title2.bold())
      Picker(Self.title, selection: $mode) {
        ForEach(BackupMode.allCases) { Text($0.name).tag($0) }
      }.pickerStyle(.segmented).labelsHidden().onChange(of: mode) { reset() }
      if mode == .save {
        Picker(tr("Scope", "备份范围", "備份範圍", "対象", "범위"), selection: $selection) {
          Text(tr("Entire library", "整个密钥库", "整個金鑰庫", "ライブラリ全体", "전체 보관함")).tag("")
          ForEach(store.keys.filter(\.canExportPrivate)) { item in
            Text(item.name + " · " + item.fingerprint.suffix(12)).tag(item.id)
          }
        }.onChange(of: selection) { confirmation = "" }
        Picker(tr("Restore on", "恢复场景", "還原位置", "復元先", "복원 위치"), selection: $portable) {
          Text(tr("This Mac only", "仅限本机", "僅限本機", "この Mac のみ", "이 Mac에서만")).tag(false)
          Text(tr("Another Mac", "跨设备", "跨裝置", "別の Mac", "다른 Mac")).tag(true)
        }.pickerStyle(.segmented).onChange(of: portable) { reset() }
        let supported = scope.filter { $0.hasPrivateMaterial != false }
        Text(
          tr("Included entries", "备份条目", "備份項目", "対象の秘密鍵", "포함된 개인 키") + " · "
            + String(supported.count)
        ).font(.headline)
        ScrollView {
          VStack(alignment: .leading, spacing: 6) {
            ForEach(supported) { key in
              Text(key.name + " · " + key.fingerprint.suffix(12)).lineLimit(1).truncationMode(
                .middle)
            }
          }.frame(maxWidth: .infinity, alignment: .leading)
        }.frame(maxHeight: 95)
        if portable {
          Label(
            tr(
              "Anyone with the file and password can restore these keys. Keep a unique password separately. It cannot be reset.",
              "持有文件和口令的人可在其他 Mac 上恢复私钥。请单独保管独立的强口令，遗失后无法重置。", "持有檔案和密碼者可還原私鑰，密碼無法重設。",
              "ファイルとパスワードで復元できます。パスワードの再設定はできません。", "파일과 암호로 키를 복원할 수 있습니다. 암호는 재설정할 수 없습니다."),
            systemImage: "exclamationmark.triangle.fill"
          ).foregroundStyle(Color.removalText)
          Text(
            tr(
              "Software keys only. Hardware, FIDO and jobs excluded.",
              "仅包含软件密钥，排除安全隔区、FIDO 和自动化任务。", "僅含軟體金鑰，排除硬體及工作。", "ソフトウェア鍵のみ。", "소프트웨어 키만 포함합니다.")
          ).font(.callout)
        } else {
          Text(
            tr(
              "Requires the original Mac and your recovery password. Hardware keys stay on the device.",
              "恢复需要原 Mac 和独立口令。硬件私钥不会离开设备。", "還原需原 Mac 和密碼。硬體私鑰保留於裝置。", "元の Mac とパスワードが必要です。",
              "원래 Mac 및 암호가 필요합니다."))
        }
      } else if mode == .restore {
        Text(
          tr(
            "Stop both services. Requires an empty library and default policies. Check the backup first.",
            "先检查备份并停用两项服务。目标库必须为空且没有已保存的策略。", "先檢查備份並停用服務，目標須為空白庫與預設政策。",
            "両サービスを停止し、空のライブラリに復元します。", "두 서비스를 중지하세요. 빈 보관함 및 기본 정책이 필요합니다."))
      }
      if mode != .save {
        Text(
          tr(
            "The archive identifies the restore scope. Only Argon2id v1 is supported.",
            "自动识别归档的恢复场景。仅支持 Argon2id 首版归档。", "自動識別，僅支援 Argon2id v1。", "Argon2id v1 のみ対応。",
            "Argon2id v1만 지원합니다."))
      }
      Label("Argon2id · 2 GiB · AES-256-GCM", systemImage: "lock.shield").font(.callout)
        .foregroundStyle(.secondary)
      if let block {
        Text(block).foregroundStyle(Color.removalText)
      } else {
        SecureField(
          tr(
            "Recovery password · 16+ characters", "恢复口令，至少 16 个字符", "復原密碼，至少 16 個字元",
            "復元パスワード（16文字以上）", "복구 암호 · 16자 이상"), text: $password)
        if mode == .save {
          SecureField(tr("Repeat password", "再次输入恢复口令", "再次輸入密碼", "確認入力", "암호 확인"), text: $again)
        }
        if !challenge.isEmpty {
          Text(
            tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "確認入力", "입력하여 확인") + "  " + challenge
          ).font(.body.monospaced().bold())
          TextField(
            tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
            text: $confirmation
          ).autocorrectionDisabled()
        }
      }
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Choose File…", "选择文件…", "選擇檔案…", "ファイルを選択…", "파일 선택…")) { choose() }
          .buttonStyle(.borderedProminent).tint(.slateAccent)
          .disabled(
            block != nil
              || !mode.ready(
                password: password, repeatValue: again, confirmation: confirmation,
                portable: portable)
          )
      }
    }.textFieldStyle(.roundedBorder).controlSize(.large).fixedSize(
      horizontal: false, vertical: true
    ).frame(width: 510).padding(24)
      .onDisappear {
        password = ""
        again = ""
        confirmation = ""
      }
  }
  private func choose() {
    let panel: NSSavePanel = mode == .save ? NSSavePanel() : NSOpenPanel()
    if mode == .save {
      panel.nameFieldStringValue = "SecureKeyAgent.skalibrary"
      panel.message = tr(
        "Choose a new file name outside the library. Existing files will not be overwritten.",
        "请在密钥库外选择新的文件名，不会覆盖已有文件。", "請在金鑰庫外選擇新檔名，不會覆寫現有檔案。",
        "ライブラリ外の新しいファイル名を選択してください。既存のファイルは上書きしません。",
        "보관함 외부의 새 파일 이름을 선택하세요. 기존 파일은 덮어쓰지 않습니다.")
    }
    panel.title = mode.name
    guard panel.runModal() == .OK, let url = panel.url else { return }
    store.backup(
      mode, file: url, password: password, confirmation: confirmation, portable: portable,
      selected: selected)
    dismiss()
  }
}

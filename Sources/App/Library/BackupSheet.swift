// SPDX-License-Identifier: Apache-2.0
import KeyModel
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

private enum RestoreTarget: String, CaseIterable, Identifiable {
  case thisMac, anotherMac
  var id: String { rawValue }
  var isPortable: Bool { self == .anotherMac }
  var title: String {
    switch self {
    case .thisMac: tr("This Mac only", "仅限本机", "僅限本機", "この Mac のみ", "이 Mac에서만")
    case .anotherMac: tr("Another Mac", "跨设备", "跨裝置", "別の Mac", "다른 Mac")
    }
  }
}

struct LiquidGlassTabs<Option: Hashable & Identifiable>: View {
  let options: [Option]
  @Binding var selection: Option
  var tint: Color? = nil
  let title: (Option) -> String
  @ViewState private var hovered: Option?

  var body: some View {
    GlassEffectContainer(spacing: 4) {
      HStack(spacing: 4) {
        ForEach(options) { option in
          let active = selection == option
          let glass: Glass =
            if active {
              if let tint {
                .regular.tint(tint).interactive()
              } else {
                .regular.interactive()
              }
            } else {
              .identity
            }
          Button {
            withAnimation(.snappy(duration: 0.22)) {
              selection = option
            }
          } label: {
            Text(title(option))
              .font(.callout.weight(active ? .semibold : .medium))
              .lineLimit(1)
              .minimumScaleFactor(0.85)
              .foregroundStyle(
                active
                  ? (tint != nil ? Color.white : Color.primary)
                  : Color.secondary.opacity(hovered == option ? 1 : 0.85)
              )
              .frame(maxWidth: .infinity)
              .padding(.horizontal, 12)
              .padding(.vertical, 6)
              .contentShape(Capsule())
          }
          .buttonStyle(.plain)
          .onHover { isHovering in
            hovered = isHovering ? option : (hovered == option ? nil : hovered)
          }
          .background {
            if !active && hovered == option {
              Capsule().fill(.primary.opacity(0.06))
            }
          }
          .glassEffect(glass, in: .capsule)
        }
      }
      .padding(3)
      .background(.quaternary.opacity(0.28), in: Capsule())
      .overlay { Capsule().strokeBorder(.primary.opacity(0.08)) }
    }
  }
}

struct BackupSheet: View {
  static var title: String { tr("Backup and Restore", "备份与恢复", "備份與還原", "バックアップと復元", "백업 및 복원") }
  let store: Library
  @ViewState private var mode: BackupMode = .save
  @ViewState private var target: RestoreTarget = .thisMac
  @ViewState private var selection = ""
  private var portable: Bool { target.isPortable }
  private var selected: KeyInfo? { store.keys.first { $0.id == selection && $0.canExportPrivate } }
  private var scope: [KeyInfo] {
    if let selected { return [selected] }
    return store.keys.filter { !portable || $0.portableSoftware }
  }
  private var challenge: String { mode.challenge(portable: portable) }
  @Environment(\.dismiss) private var dismiss
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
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
    if scope.contains(where: { $0.level == "deny" })
      || store.inventory?.warnings.isEmpty == false
    {
      return tr(
        "Review blocked keys and library warnings.", "请检查所选范围内的 L3 密钥和密钥库警告。",
        "請檢查 L3 與金鑰庫警告。", "拒否中の鍵と警告を確認してください。", "차단된 키와 경고를 확인하세요.")
    }
    return nil
  }
  private func reset() {
    password = ""
    again = ""
    confirmation = ""
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(Self.title, systemImage: "externaldrive.badge.timemachine").font(.title2.bold())
      LiquidGlassTabs(options: BackupMode.allCases, selection: $mode) { $0.name }
        .onChange(of: mode) { reset() }
      ScrollView {
        VStack(alignment: .leading, spacing: 14) {
          if mode == .save {
        Picker(tr("Scope", "备份范围", "備份範圍", "対象", "범위"), selection: $selection) {
          Text(tr("Entire library", "整个密钥库", "整個金鑰庫", "ライブラリ全体", "전체 보관함")).tag("")
          ForEach(store.keys.filter(\.canExportPrivate)) { item in
            Text(item.name + " · " + item.fingerprint.suffix(12)).tag(item.id)
          }
        }.onChange(of: selection) { confirmation = "" }
        HStack(spacing: 12) {
          Text(tr("Restore on", "恢复场景", "還原位置", "復元先", "복원 위치"))
            .foregroundStyle(.secondary)
          LiquidGlassTabs(
            options: RestoreTarget.allCases,
            selection: $target,
            tint: portable ? .red : nil
          ) { $0.title }
          .onChange(of: target) { reset() }
        }
        let supported = scope.filter { $0.hasPrivateMaterial != false }
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 6) {
            Text(tr("Included entries", "备份条目", "備份項目", "対象の秘密鍵", "포함된 개인 키"))
              .font(.subheadline.weight(.semibold))
              .foregroundStyle(.secondary)
            Text(String(supported.count))
              .font(.caption.monospacedDigit().weight(.medium))
              .foregroundStyle(.secondary)
              .padding(.horizontal, 7)
              .padding(.vertical, 2)
              .background(.quaternary.opacity(0.6), in: Capsule())
          }
          ScrollView {
            if supported.isEmpty {
              Text(tr("No eligible entries", "没有可备份的密钥", "沒有可備份的金鑰", "対象なし", "대상 키가 없습니다"))
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, minHeight: 56, alignment: .center)
            } else {
              VStack(alignment: .leading, spacing: 7) {
                ForEach(supported) { key in
                  HStack(spacing: 8) {
                    Emblem(provider: key.provider, size: 20)
                    Text(key.name)
                      .lineLimit(1)
                      .truncationMode(.tail)
                    Spacer(minLength: 8)
                    Text(key.fingerprint.suffix(12))
                      .font(.caption.monospaced())
                      .foregroundStyle(.secondary)
                  }
                }
              }
              .frame(maxWidth: .infinity, alignment: .leading)
            }
          }
          .frame(minHeight: 72, maxHeight: 138)
          .padding(10)
          .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
          .overlay {
            RoundedRectangle(cornerRadius: 10).strokeBorder(.quaternary)
          }
        }
        if portable {
          VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
              Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
              Text(
                tr(
                  "Anyone with this file and password can restore these keys",
                  "持有备份文件和口令的人可在其他 Mac 上恢复私钥",
                  "持有檔案和密碼者可在其他 Mac 還原私鑰",
                  "ファイルとパスワードで別の Mac に復元できます",
                  "파일과 암호가 있으면 다른 Mac에서 키를 복원할 수 있습니다")
              )
              .font(.headline)
            }
            Text(
              tr(
                "Keep a unique password separately — it cannot be reset. Software keys only; hardware, FIDO and jobs are excluded.",
                "请单独保管强口令，遗失后无法找回。仅包含软件密钥，不包含安全隔区、FIDO 和自动化任务。",
                "請單獨保管密碼，遺失後無法重設。僅含軟體金鑰，排除硬體、FIDO 及工作。",
                "パスワードは別に保管してください（再設定不可）。ソフトウェア鍵のみ対象です。",
                "암호는 별도로 보관하세요(재설정 불가). 소프트웨어 키만 포함됩니다.")
            )
            .font(.callout)
            .fixedSize(horizontal: false, vertical: true)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(12)
          .background(
            Color.red.opacity(scheme == .dark ? 0.14 : 0.10), in: RoundedRectangle(cornerRadius: 12)
          )
          .overlay {
            RoundedRectangle(cornerRadius: 12)
              .strokeBorder(Color.red.opacity(contrast == .increased ? 1 : 0.8))
          }
        } else {
          Text(
            tr(
              "Requires the original Mac and your recovery password. Hardware keys stay on the device.",
              "恢复需要原 Mac 和独立口令。硬件私钥不会离开设备。", "還原需原 Mac 和密碼。硬體私鑰保留於裝置。", "元の Mac とパスワードが必要です。",
              "원래 Mac 및 암호가 필요합니다.")
          )
          .font(.callout)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
        }
      } else if mode == .restore {
        Text(
          tr(
            "Stop both services before restoring. Requires an empty library and default policies. Check the backup first.",
            "恢复前请先检查备份并停用两项后台服务。目标密钥库必须为空且没有已保存的策略。",
            "還原前請先檢查備份並停用服務，目標須為空白庫與預設政策。",
            "復元前に両サービスを停止してください。空のライブラリと既定ポリシーが必要です。",
            "복원 전에 두 서비스를 중지하세요. 빈 보관함 및 기본 정책이 필요합니다.")
        )
        .fixedSize(horizontal: false, vertical: true)
      }
      if mode != .save {
        Text(
          tr(
            "The archive automatically identifies whether it is for this Mac or another Mac.",
            "系统会自动识别备份属于仅限本机还是跨设备归档。",
            "系統會自動識別備份屬於僅限本機或跨裝置歸檔。",
            "アーカイブから復元先の種類を自動で判別します。",
            "아카이브에서 복원 대상을 자동으로 식별합니다.")
        )
        .font(.callout)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      }
      if let block {
        HStack(alignment: .top, spacing: 8) {
          Image(systemName: "exclamationmark.circle.fill")
            .foregroundStyle(Color.removalText)
            .padding(.top, 2)
          Text(block)
            .foregroundStyle(Color.removalText)
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
      } else {
        SecureField(
          tr(
            "Recovery password · 16+ characters", "恢复口令，至少 16 个字符", "復原密碼，至少 16 個字元",
            "復元パスワード（16文字以上）", "복구 암호 · 16자 이상"), text: $password)
        if mode == .save {
          SecureField(tr("Repeat password", "再次输入恢复口令", "再次輸入密碼", "確認入力", "암호 확인"), text: $again)
        }
        if !challenge.isEmpty {
          VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
              Text(tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "確認入力", "입력하여 확인"))
                .font(.callout)
                .foregroundStyle(.secondary)
              Text(challenge)
                .font(.callout.monospaced().bold())
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
            }
            TextField(
              tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
              text: $confirmation
            ).autocorrectionDisabled()
          }
        }
      }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(tr("Choose File…", "选择文件…", "選擇檔案…", "ファイルを選択…", "파일 선택…")) { choose() }
          .buttonStyle(.borderedProminent).tint(portable && mode == .save ? .red : .slateAccent)
          .disabled(
            block != nil
              || !mode.ready(
                password: password, repeatValue: again, confirmation: confirmation,
                portable: portable)
          )
      }
    }
    .textFieldStyle(.roundedBorder)
    .controlSize(.large)
    .frame(width: 510, height: 540)
    .padding(24)
    .animation(.easeInOut(duration: 0.16), value: mode)
    .animation(.easeInOut(duration: 0.16), value: target)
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

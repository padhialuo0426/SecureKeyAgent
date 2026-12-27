// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import ServiceManagement
import SwiftUI

struct SettingsView: View {
  let store: Library
  @Bindable var navigation: SettingsNavigation
  let monitor: ServiceStatusMonitor
  @Bindable var updates: UpdateCenter

  var body: some View {
    TabView(selection: $navigation.selectedTab) {
      GeneralSettingsTab(store: store)
        .tabItem { Label(SettingsTab.general.title, systemImage: SettingsTab.general.icon) }
        .tag(SettingsTab.general)

      if ManagerBuild.production {
        ServicesSettingsTab(store: store, monitor: monitor)
          .tabItem { Label(SettingsTab.services.title, systemImage: SettingsTab.services.icon) }
          .tag(SettingsTab.services)
      }

      ShellSettingsTab(store: store)
        .tabItem { Label(SettingsTab.shell.title, systemImage: SettingsTab.shell.icon) }
        .tag(SettingsTab.shell)

      SecuritySettingsTab(store: store)
        .tabItem { Label(SettingsTab.security.title, systemImage: SettingsTab.security.icon) }
        .tag(SettingsTab.security)

      if ManagerBuild.production {
        UpdatesSettingsTab(center: updates, navigation: navigation)
          .tabItem { Label(SettingsTab.updates.title, systemImage: SettingsTab.updates.icon) }
          .tag(SettingsTab.updates)
      }
    }
    .frame(width: 580)
  }
}

private struct GeneralSettingsTab: View {
  let store: Library
  @AppStorage("showMenuBarExtra") private var showMenuBarExtra = true
  @AppStorage(ManagerLanguage.preferenceKey) private var appLanguage = AppLanguageOption.system.rawValue
  @AppStorage(ExpiryMonitor.enabledKey) private var expiryNotifications = false
  @AppStorage(ExpiryMonitor.leadDaysKey) private var expiryLeadDays = 30

  var body: some View {
    Form {
      Section {
        Toggle(
          tr("Show in Menu Bar", "在菜单栏显示图标", "在選單列顯示圖示", "メニューバーに表示", "메뉴 막대에 표시"),
          isOn: $showMenuBarExtra
        )
        Text(
          tr(
            "Display quick access to service status, public keys, and temporary approvals in the macOS menu bar.",
            "在 macOS 顶部菜单栏快速查看服务状态、复制公钥或撤销临时授权。",
            "在 macOS 頂部選單列快速檢視服務狀態、複製公鑰或撤銷暫時授權。",
            "macOS メニューバーからサービス状態の確認、公開鍵のコピー、一時承認の終了を行えます。",
            "macOS 메뉴 막대에서 서비스 상태 확인, 공개 키 복사 및 임시 승인 취소를 빠르게 수행합니다.")
        )
        .font(.callout)
        .foregroundStyle(.secondary)
      }

      Section {
        Toggle(
          tr("Expiry Reminders (Notifications)", "密钥与证书到期系统通知", "金鑰與憑證到期通知", "有効期限の通知", "만료 알림"),
          isOn: $expiryNotifications
        )
        .onChange(of: expiryNotifications) {
          if expiryNotifications {
            store.expiryMonitor.requestAuthorizationIfNeeded()
          }
          store.expiryMonitor.update(from: store.keys)
        }
        Picker(
          tr("Remind Before Expiry", "提前提醒天数", "提前提醒天數", "事前通知日数", "사전 알림 기간"),
          selection: $expiryLeadDays
        ) {
          ForEach(ExpiryMonitor.leadDayChoices, id: \.self) { days in
            Text(tr("\(days) days", "\(days) 天", "\(days) 天", "\(days) 日前", "\(days)일 전")).tag(days)
          }
        }
        .onChange(of: expiryLeadDays) {
          store.expiryMonitor.update(from: store.keys)
        }
        Text(
          tr(
            "Alerts you before OpenPGP keys or attached SSH certificates expire.",
            "在 OpenPGP 密钥或关联的 SSH 证书临近过期时发出提醒。",
            "在 OpenPGP 金鑰或關聯 SSH 憑證即將過期時提醒。",
            "OpenPGP 鍵や SSH 証明書の期限切れ前に通知します。",
            "OpenPGP 키 또는 연결된 SSH 인증서 만료 전에 알림을 보냅니다.")
        )
        .font(.callout)
        .foregroundStyle(.secondary)
      }

      Section {
        Picker(
          tr("Language", "界面语言", "介面語言", "表示言語", "언어"),
          selection: $appLanguage
        ) {
          ForEach(AppLanguageOption.allCases) { option in
            Text(option.title).tag(option.rawValue)
          }
        }
        Text(
          tr(
            "Applies immediately to SecureKeyAgent windows. System authentication sheets still follow macOS.",
            "立即应用于 SecureKeyAgent 窗口；系统身份验证弹窗仍遵循 macOS 语言。",
            "立即套用於 SecureKeyAgent 視窗；系統驗證對話框仍遵循 macOS 語言。",
            "SecureKeyAgent のウインドウに即時反映されます。システム認証ダイアログは macOS に従います。",
            "SecureKeyAgent 창에 즉시 적용됩니다. 시스템 인증 창은 macOS 설정을 따릅니다.")
        )
        .font(.callout)
        .foregroundStyle(.secondary)
      }
    }
    .formStyle(.grouped)
    .frame(height: 420)
  }
}

private struct ServicesSettingsTab: View {
  let store: Library
  let monitor: ServiceStatusMonitor

  var body: some View {
    ScrollView {
      ServicesPanel(store: store, monitor: monitor)
        .padding(20)
    }
    .frame(height: 460)
  }
}

private struct ShellSettingsTab: View {
  let store: Library
  @ViewState private var selectedShell = ShellKind.detectCurrent()
  @ViewState private var status: ShellStatus?
  @ViewState private var showPreview = false
  @ViewState private var copiedEnv = false
  @ViewState private var copiedVault = false
  @ViewState private var feedback: String?
  @ViewState private var problem: String?

  private var helpersFolder: URL { Backend.tool.deletingLastPathComponent() }
  private var vaultDirectory: URL {
    ManagerBuild.directory(home: .homeDirectory, binary: Backend.tool)
  }
  private var vaultDisplayPath: String {
    ManagerBuild.production ? "~/" + ManagerBuild.mainDirectory : vaultDirectory.path
  }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        HStack {
          LiquidGlassTabs(
            options: ShellKind.allCases,
            selection: $selectedShell,
            title: \.displayName
          )
          .frame(maxWidth: 260)
          Spacer()
          Button(tr("Recheck", "重新检测", "重新偵測", "再確認", "다시 확인")) {
            reloadStatus()
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        }

        GroupBox {
          VStack(alignment: .leading, spacing: 10) {
            HStack {
              Label(
                tr("Environment Variables", "环境变量集成", "環境變數整合", "環境変数", "환경 변수 통합"),
                systemImage: "terminal"
              )
              .font(.headline)
              Spacer()
              if let status {
                stateBadge(status.state)
              }
            }
            Text(
              tr(
                "Adds PATH (skamgr & bundled gpg), SSH_AUTH_SOCK, and GNUPGHOME in a managed block inside ~/\(selectedShell.envRelativePath).",
                "在 ~/\(selectedShell.envRelativePath) 中以独立托管块写入 PATH（含 skamgr 与内置 gpg）、SSH_AUTH_SOCK 和 GNUPGHOME。",
                "在 ~/\(selectedShell.envRelativePath) 中以獨立託管區塊寫入 PATH（含 skamgr 與內建 gpg）、SSH_AUTH_SOCK 與 GNUPGHOME。",
                "~/\(selectedShell.envRelativePath) の管理ブロックに PATH（skamgr・同梱 gpg）、SSH_AUTH_SOCK、GNUPGHOME を設定します。",
                "~/\(selectedShell.envRelativePath)의 관리 블록에 PATH(skamgr 및 내장 gpg), SSH_AUTH_SOCK, GNUPGHOME을 설정합니다.")
            )
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            if let status {
              if case .symlinkBlocked(let target) = status.state {
                Label(
                  tr(
                    "Symlink detected (→ \(target)). Automatic write is disabled to protect your dotfiles.",
                    "检测到符号链接（→ \(target)）。为保护你的 dotfiles，已禁止自动写入，请手动复制配置。",
                    "偵測到符號連結（→ \(target)）。為保護你的 dotfiles，已停用自動寫入，請手動複製設定。",
                    "シンボリックリンク（→ \(target)）を検出しました。dotfiles 保護のため自動書き込みを無効にしています。",
                    "심볼릭 링크(→ \(target))가 감지되었습니다. dotfiles 보호를 위해 자동 쓰기가 비활성화되었습니다."),
                  systemImage: "exclamationmark.triangle.fill"
                )
                .font(.callout)
                .foregroundStyle(.orange)
              } else if status.state == .unwritable {
                Label(
                  tr(
                    "File is not writable. Check permissions or copy the configuration manually.",
                    "文件不可写，请检查权限或手动复制配置。",
                    "檔案不可寫入，請檢查權限或手動複製設定。",
                    "ファイルに書き込めません。アクセス権を確認するか手動で設定してください。",
                    "파일에 쓸 수 없습니다. 권한을 확인하거나 수동으로 설정하세요."),
                  systemImage: "exclamationmark.triangle.fill"
                )
                .font(.callout)
                .foregroundStyle(.orange)
              }

              if !status.manualConflicts.isEmpty {
                let vars = status.manualConflicts.joined(separator: ", ")
                Label(
                  tr(
                    "Manual definition found outside managed block: \(vars). Later lines in your shell profile may override it.",
                    "检测到托管块之外存在手动定义：\(vars)。若位于文件后半段，可能会覆盖此处配置。",
                    "偵測到託管區塊外存在手動定義：\(vars)。若位於檔案後半段，可能會覆蓋此設定。",
                    "管理ブロック外に手動定義が見つかりました（\(vars)）。後続行で上書きされる可能性があります。",
                    "관리 블록 외부에 수동 정의가 있습니다(\(vars)). 파일 뒤쪽 설정에 의해 덮어쓰일 수 있습니다."),
                  systemImage: "info.circle"
                )
                .font(.callout)
                .foregroundStyle(.orange)
              }
            }

            DisclosureGroup(
              tr("Preview managed block", "预览写入内容", "預覽寫入內容", "書き込む内容をプレビュー", "작성할 내용 미리보기"),
              isExpanded: $showPreview
            ) {
              Text(ShellIntegration.envBlock(shell: selectedShell, helpersFolder: helpersFolder))
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                .padding(.top, 4)
            }
            .font(.callout)

            HStack(spacing: 8) {
              if let state = status?.state {
                switch state {
                case .notConfigured:
                  Button(
                    tr("Configure Shell", "一键配置终端", "一鍵設定終端", "シェルを設定", "터미널 자동 설정")
                  ) {
                    applyEnvInstall()
                  }
                  .buttonStyle(.borderedProminent)
                  .tint(.slateAccent)
                case .outdated:
                  Button(
                    tr("Update Configuration", "更新配置", "更新設定", "設定を更新", "설정 업데이트")
                  ) {
                    applyEnvInstall()
                  }
                  .buttonStyle(.borderedProminent)
                  .tint(.slateAccent)
                  Button(tr("Remove", "移除配置", "移除設定", "削除", "제거")) {
                    applyEnvRemove()
                  }
                  .buttonStyle(.bordered)
                case .configured:
                  Button(tr("Remove", "移除配置", "移除設定", "削除", "제거")) {
                    applyEnvRemove()
                  }
                  .buttonStyle(.bordered)
                case .symlinkBlocked, .unwritable:
                  EmptyView()
                }
              }
              Button(
                copiedEnv
                  ? tr("Copied", "已复制", "已複製", "コピー済み", "복사됨")
                  : tr("Copy Setup", "复制配置", "複製設定", "設定をコピー", "설정 복사")
              ) {
                store.copy(ShellIntegration.envBlock(shell: selectedShell, helpersFolder: helpersFolder))
                copiedEnv = true
              }
              .buttonStyle(.bordered)
              Spacer()
              if let feedback {
                Text(feedback)
                  .font(.callout)
                  .foregroundStyle(.secondary)
              }
            }
          }
          .padding(8)
          .frame(maxWidth: .infinity, alignment: .leading)
        }

        if selectedShell == .zsh, let compState = status?.completionState {
          GroupBox {
            VStack(alignment: .leading, spacing: 8) {
              HStack {
                Label(
                  tr("Zsh Command Completion", "Zsh 命令自动补全", "Zsh 命令自動補全", "Zsh コマンド補完", "Zsh 명령 자동 완성"),
                  systemImage: "text.badge.checkmark"
                )
                .font(.headline)
                Spacer()
                stateBadge(compState)
              }
              Text(
                tr(
                  "Adds skamgr tab-completion inside a managed block in ~/.zshrc.",
                  "在 ~/.zshrc 中以独立托管块开启 skamgr 命令 Tab 补全。",
                  "在 ~/.zshrc 中以獨立託管區塊開啟 skamgr 命令 Tab 補全。",
                  "~/.zshrc の管理ブロックに skamgr のタブ補完を追加します。",
                  "~/.zshrc의 관리 블록에 skamgr 탭 자동 완성을 추가합니다.")
              )
              .font(.callout)
              .foregroundStyle(.secondary)
              HStack(spacing: 8) {
                switch compState {
                case .notConfigured:
                  Button(tr("Enable Completion", "开启补全", "開啟補全", "補完を有効化", "자동 완성 활성화")) {
                    applyCompletion(enable: true)
                  }
                  .buttonStyle(.bordered)
                case .outdated:
                  Button(tr("Update", "更新", "更新", "更新", "업데이트")) {
                    applyCompletion(enable: true)
                  }
                  .buttonStyle(.bordered)
                  Button(tr("Remove", "移除", "移除", "削除", "제거")) {
                    applyCompletion(enable: false)
                  }
                  .buttonStyle(.bordered)
                case .configured:
                  Button(tr("Remove", "移除", "移除", "削除", "제거")) {
                    applyCompletion(enable: false)
                  }
                  .buttonStyle(.bordered)
                case .symlinkBlocked(let target):
                  Text(
                    tr(
                      "~/.zshrc is a symlink (→ \(target)).",
                      "~/.zshrc 是符号链接（→ \(target)），跳过自动写入。",
                      "~/.zshrc 是符號連結（→ \(target)），略過自動寫入。",
                      "~/.zshrc はシンボリックリンク（→ \(target)）のため自動変更しません。",
                      "~/.zshrc는 심볼릭 링크(→ \(target))이므로 수정하지 않습니다.")
                  )
                  .font(.callout)
                  .foregroundStyle(.orange)
                case .unwritable:
                  Text(
                    tr(
                      "~/.zshrc is not writable.", "~/.zshrc 不可写。", "~/.zshrc 不可寫入。",
                      "~/.zshrc に書き込めません。", "~/.zshrc에 쓸 수 없습니다.")
                  )
                  .font(.callout)
                  .foregroundStyle(.orange)
                }
              }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
          }
        }

        GroupBox {
          VStack(alignment: .leading, spacing: 8) {
            Label(
              tr("Key Library Location", "密钥库位置", "金鑰庫位置", "鍵ライブラリの場所", "키 보관함 위치"),
              systemImage: "folder"
            )
            .font(.headline)
            HStack(spacing: 8) {
              Text(vaultDisplayPath)
                .font(.system(.callout, design: .monospaced))
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
              Spacer(minLength: 4)
              Button {
                store.copy(vaultDirectory.path)
                copiedVault = true
              } label: {
                Image(systemName: copiedVault ? "checkmark" : "doc.on.doc")
                  .foregroundStyle(copiedVault ? Color.green : Color.secondary)
              }
              .buttonStyle(.borderless)
              .help(tr("Copy path", "复制路径", "複製路徑", "パスをコピー", "경로 복사"))
              Button(tr("Show in Finder", "在访达中显示", "在 Finder 顯示", "Finder で表示", "Finder에서 보기")) {
                NSWorkspace.shared.activateFileViewerSelecting([vaultDirectory])
              }
              .buttonStyle(.bordered)
              .controlSize(.small)
            }
          }
          .padding(8)
          .frame(maxWidth: .infinity, alignment: .leading)
        }
      }
      .padding(20)
    }
    .frame(height: 460)
    .onAppear { reloadStatus() }
    .onChange(of: selectedShell) {
      feedback = nil
      reloadStatus()
    }
    .task(id: copiedEnv) {
      guard copiedEnv else { return }
      try? await Task.sleep(for: .seconds(2))
      if !Task.isCancelled { copiedEnv = false }
    }
    .task(id: copiedVault) {
      guard copiedVault else { return }
      try? await Task.sleep(for: .seconds(1.5))
      if !Task.isCancelled { copiedVault = false }
    }
    .alert(
      "SecureKeyAgent",
      isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })
    ) {
      Button("OK") { problem = nil }
    } message: {
      Text(problem ?? "")
    }
  }

  @ViewBuilder private func stateBadge(_ state: ShellStatus.State) -> some View {
    switch state {
    case .configured:
      Label(tr("Configured", "已配置", "已設定", "設定済み", "설정됨"), systemImage: "checkmark.circle.fill")
        .font(.callout)
        .foregroundStyle(.green)
    case .outdated:
      Label(tr("Needs Update", "需要更新", "需要更新", "更新が必要", "업데이트 필요"), systemImage: "exclamationmark.circle.fill")
        .font(.callout)
        .foregroundStyle(.orange)
    case .notConfigured:
      Label(tr("Not Configured", "未配置", "未設定", "未設定", "미설정"), systemImage: "circle")
        .font(.callout)
        .foregroundStyle(.secondary)
    case .symlinkBlocked:
      Label(tr("Symlink Protected", "软链已保护", "軟連結已保護", "リンク保護中", "링크 보호됨"), systemImage: "link")
        .font(.callout)
        .foregroundStyle(.orange)
    case .unwritable:
      Label(tr("Read-only", "不可写", "不可寫入", "書き込み不可", "읽기 전용"), systemImage: "lock")
        .font(.callout)
        .foregroundStyle(.orange)
    }
  }

  private func reloadStatus() {
    status = ShellIntegration.inspect(shell: selectedShell, helpersFolder: helpersFolder)
  }

  private func applyEnvInstall() {
    do {
      try ShellIntegration.installEnv(shell: selectedShell, helpersFolder: helpersFolder)
      reloadStatus()
      feedback = tr(
        "Saved. Open a new terminal tab to apply.", "已写入，新开终端标签页即生效。", "已寫入，新開終端分頁即生效。",
        "保存しました。新しい端末タブで反映されます。", "저장됨. 새 터미널 탭을 열면 적용됩니다.")
    } catch {
      problem = error.localizedDescription
    }
  }

  private func applyEnvRemove() {
    do {
      try ShellIntegration.removeEnv(shell: selectedShell)
      reloadStatus()
      feedback = tr("Removed.", "已移除配置。", "已移除設定。", "削除しました。", "제거되었습니다.")
    } catch {
      problem = error.localizedDescription
    }
  }

  private func applyCompletion(enable: Bool) {
    do {
      if enable {
        try ShellIntegration.installCompletion(shell: selectedShell)
      } else {
        try ShellIntegration.removeCompletion(shell: selectedShell)
      }
      reloadStatus()
    } catch {
      problem = error.localizedDescription
    }
  }
}

private struct SecuritySettingsTab: View {
  let store: Library
  @ViewState private var defaultLevel = "session"
  @ViewState private var sshMinutes = 10
  @ViewState private var gpgMinutes = 10
  @ViewState private var syncing = false
  @ViewState private var health: SecurityHealth?
  @ViewState private var migrating = false
  @ViewState private var migrationNotice: String?

  private let timeoutOptions = [1, 2, 5, 10, 30]

  var body: some View {
    Form {
      if let health {
        Section(
          tr("Security & Post-Quantum Storage", "安全与后量子存储", "安全與後量子儲存", "セキュリティと耐量子保護", "보안 및 양자 내성 저장소")
        ) {
          LabeledContent(tr("Code Signature", "代码签名", "程式碼簽章", "コード署名", "코드 서명")) {
            Text(health.signerSummary + (health.hardenedRuntime ? " · Hardened Runtime" : ""))
              .foregroundStyle(.secondary)
          }
          if let sip = health.sipEnabled {
            LabeledContent("macOS SIP") {
              Label(
                sip
                  ? tr("Enabled", "已开启", "已開啟", "有効", "활성화됨")
                  : tr("Disabled", "未开启", "未開啟", "無効", "비활성화됨"),
                systemImage: sip ? "checkmark.shield.fill" : "exclamationmark.triangle.fill"
              )
              .foregroundStyle(sip ? Color.green : Color.orange)
            }
          }
          LabeledContent(tr("Keychain Vault", "钥匙串后量子托管", "鑰匙圈後量子託管", "キーチェーン保護", "키체인 양자 내성 보관")) {
            Text(
              "SSH \(health.keychainSSHCount) · GPG \(health.keychainGPGCount) · Enclave \(health.enclaveCount)"
            )
            .foregroundStyle(.secondary)
          }
          if health.hasLegacyDiskKeys {
            VStack(alignment: .leading, spacing: 8) {
              Text(
                tr(
                  "Legacy on-disk SSH keys detected (\(health.legacyDiskSSHCount)). Migrate to Apple Keychain (ML-KEM-1024 + AES-256-GCM) without changing fingerprints.",
                  "检测到旧版磁盘 SSH 私钥（\(health.legacyDiskSSHCount) 把）。可无损迁移至 Apple 钥匙串（ML-KEM-1024 + AES-256-GCM），指纹与公钥不变。",
                  "偵測到舊版磁碟 SSH 私鑰（\(health.legacyDiskSSHCount) 把）。可無損遷移至 Apple 鑰匙圈（ML-KEM-1024 + AES-256-GCM），指紋與公鑰不變。",
                  "旧形式のディスク SSH 秘密鍵があります（\(health.legacyDiskSSHCount) 件）。指紋を変えずにキーチェーンへ移行できます。",
                  "이전 디스크 SSH 개인 키가 있습니다(\(health.legacyDiskSSHCount)개). 지문 변경 없이 키체인으로 마이그레이션할 수 있습니다.")
              )
              .font(.callout)
              .foregroundStyle(.secondary)
              HStack(spacing: 10) {
                Button(tr("Migrate Legacy SSH", "迁移旧 SSH 私钥", "遷移舊 SSH 私鑰", "旧 SSH 鍵を移行", "이전 SSH 키 마이그레이션")) {
                  runMigration(["ssh", "migrate", "--all"])
                }
                .buttonStyle(.borderedProminent)
                .tint(.slateAccent)
                .disabled(migrating || store.busy)
                if migrating { ProgressView().controlSize(.small) }
              }
            }
          }
          if let notice = migrationNotice {
            Text(notice)
              .font(.callout)
              .foregroundStyle(.secondary)
          }
        }
      }

      if store.inventory != nil {
        Section {
          Picker(
            tr("Default Access Policy", "默认访问策略", "預設存取政策", "既定のアクセス方針", "기본 접근 정책"),
            selection: $defaultLevel
          ) {
            ForEach(["session", "always", "deny"], id: \.self) { level in
              Text(policyName(level)).tag(level)
            }
          }
          .disabled(store.busy)
          .onChange(of: defaultLevel) {
            guard !syncing, let current = store.inventory?.defaultLevel, defaultLevel != current else {
              return
            }
            store.perform(["policy", "default", defaultLevel])
          }

          Text(
            tr(
              "Applies to keys without an explicit per-key rule. Unattended (L0) can only be enabled on individual keys.",
              "适用于尚未单独配置策略的密钥。高风险的无人值守（L0）仅允许针对单把密钥单独开启。",
              "適用於尚未單獨設定政策的金鑰。高風險的無人值守（L0）僅允許針對單把金鑰單獨開啟。",
              "個別の設定がない鍵に適用されます。無人利用（L0）は個々の鍵でのみ有効化できます。",
              "개별 정책이 없는 키에 적용됩니다. 무인 사용(L0)은 개별 키에서만 활성화할 수 있습니다.")
          )
          .font(.callout)
          .foregroundStyle(.secondary)
        }

        Section(
          tr("Temporary Approval Duration (L1)", "L1 临时授权有效期", "L1 暫時授權有效期限", "一時承認の有効時間（L1）", "L1 임시 승인 유효 시간")
        ) {
          Picker("SSH", selection: $sshMinutes) {
            ForEach(timeoutOptions, id: \.self) { value in
              Text(minutesLabel(value)).tag(value)
            }
          }
          .disabled(store.busy)
          .onChange(of: sshMinutes) {
            guard !syncing, let current = store.inventory?.sshMinutes, sshMinutes != current else {
              return
            }
            store.perform(["policy", "timeout", String(sshMinutes), "--ssh"])
          }

          Picker("GnuPG", selection: $gpgMinutes) {
            ForEach(timeoutOptions, id: \.self) { value in
              Text(minutesLabel(value)).tag(value)
            }
          }
          .disabled(store.busy)
          .onChange(of: gpgMinutes) {
            guard !syncing, let current = store.inventory?.gpgMinutes, gpgMinutes != current else {
              return
            }
            store.perform(["policy", "timeout", String(gpgMinutes), "--gpg"])
          }
        }
      } else {
        Section {
          HStack(spacing: 10) {
            if store.busy {
              ProgressView().controlSize(.small)
            }
            Text(
              tr(
                "Loading key library policies…", "正在加载密钥库策略…", "正在載入金鑰庫政策…",
                "鍵ライブラリのポリシーを読み込み中…", "키 보관함 정책을 불러오는 중…")
            )
            .foregroundStyle(.secondary)
            Spacer()
            Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) {
              store.refresh()
            }
            .disabled(store.busy)
          }
        }
      }
    }
    .formStyle(.grouped)
    .frame(height: 430)
    .onAppear {
      syncFromInventory()
      if store.inventory == nil && !store.busy { store.refresh() }
      loadHealth()
    }
    .onChange(of: store.inventory?.defaultLevel) { syncFromInventory() }
    .onChange(of: store.inventory?.sshMinutes) { syncFromInventory() }
    .onChange(of: store.inventory?.gpgMinutes) { syncFromInventory() }
    .onChange(of: store.keys.count) { loadHealth() }
  }

  private func loadHealth() {
    Task {
      guard let data = try? await Backend.call(["doctor", "--json"]),
        let decoded = try? JSONDecoder().decode(SecurityHealth.self, from: data)
      else { return }
      health = decoded
    }
  }

  private func runMigration(_ args: [String]) {
    guard !migrating else { return }
    migrating = true
    migrationNotice = nil
    Task {
      defer { migrating = false }
      do {
        let data = try await Backend.call(args)
        let msg = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        if !msg.isEmpty { migrationNotice = msg }
        store.refresh()
        loadHealth()
      } catch {
        migrationNotice = error.localizedDescription
      }
    }
  }

  private func syncFromInventory() {
    guard let inventory = store.inventory else { return }
    syncing = true
    defaultLevel = inventory.defaultLevel
    sshMinutes = inventory.sshMinutes
    gpgMinutes = inventory.gpgMinutes
    syncing = false
  }

  private func minutesLabel(_ value: Int) -> String {
    tr(
      value == 1 ? "1 minute" : "\(value) minutes",
      "\(value) 分钟", "\(value) 分鐘", "\(value) 分", "\(value)분")
  }
}

private struct UpdatesSettingsTab: View {
  @Bindable var center: UpdateCenter
  @Bindable var navigation: SettingsNavigation
  @Environment(\.scenePhase) private var phase
  @Environment(\.appearsActive) private var activeWindow

  static var checkTitle: String {
    tr("Check for Updates…", "检查更新…", "檢查更新…", "アップデートを確認…", "업데이트 확인…")
  }

  private var countdownActive: Bool {
    phase == .active && activeWindow && navigation.selectedTab == .updates && center.countdown != nil
  }

  var body: some View {
    Form {
      Section {
        Toggle(
          tr(
            "Check GitHub for updates daily", "每天自动检查 GitHub 更新", "每天自動檢查 GitHub 更新",
            "毎日 GitHub で更新を確認", "매일 GitHub 업데이트 확인"),
          isOn: $center.automatic
        )
        .disabled(center.busy)

        Toggle(
          tr("Automatically install updates", "自动安装更新", "自動安裝更新", "更新を自動インストール", "업데이트 자동 설치"),
          isOn: $center.automaticInstall
        )
        .disabled(!center.automatic || center.busy)

        Text(
          center.automaticInstall
            ? tr(
              "A 60-second countdown runs while this tab is active. Switch away or close Settings to postpone.",
              "此标签页在前台时倒计时 60 秒后自动安装并重启，切换标签或关闭设置可推迟。",
              "此分頁在前景時倒數 60 秒後自動安裝並重啟，切換分頁或關閉設定可延後。",
              "このタブがアクティブな間に60秒後に再起動します。閉じると延期します。",
              "이 탭이 활성화된 동안 60초 후 설치됩니다. 닫으면 연기됩니다.")
            : tr(
              "You decide when to download and install new releases.",
              "检测到新版本后，由你决定何时下载并安装。",
              "偵測到新版本後，由你決定何時下載並安裝。",
              "新しいバージョンのインストール時期を自分で選べます。",
              "새 버전 다운로드 및 설치 시점을 직접 선택합니다.")
        )
        .font(.callout)
        .foregroundStyle(.secondary)
      }

      Section {
        LabeledContent(tr("Current Version", "当前版本", "目前版本", "現在のバージョン", "현재 버전")) {
          Text("SecureKeyAgent " + AboutView.release)
            .foregroundStyle(.secondary)
        }
        if let last = center.lastCheck {
          LabeledContent(tr("Last checked", "上次检查", "上次檢查", "前回の確認", "마지막 확인")) {
            Text(last, format: .dateTime.year().month().day().hour().minute())
              .foregroundStyle(.secondary)
          }
        }
        if let skipped = center.skipped, center.available == nil {
          LabeledContent(tr("Skipped", "已跳过版本", "已略過版本", "スキップ済み", "건너뛴 버전")) {
            Text(skipped).foregroundStyle(.secondary)
          }
        }
      }

      Section {
        if center.restoring {
          HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(
              tr("Restoring background services…", "正在恢复后台服务…", "正在還原背景服務…", "サービスを復元中…", "서비스 복원 중…"))
          }
        } else if center.installing {
          HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(
              tr(
                "Downloading, verifying and restarting…", "正在下载、验证并重新启动…", "正在下載、驗證並重新啟動…",
                "ダウンロード、検証、再起動中…", "다운로드 및 확인 후 재시작 중…"))
          }
        } else if center.checking {
          HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(
              tr(
                "Checking GitHub Releases…", "正在检查 GitHub 正式版本…", "正在檢查 GitHub 正式版本…",
                "GitHub を確認中…", "GitHub 확인 중…"))
          }
        } else if let update = center.available {
          VStack(alignment: .leading, spacing: 6) {
            Text(
              "SecureKeyAgent \(update.version.description) · \(Int64(update.size).formatted(.byteCount(style: .file)))"
            )
            .font(.headline)
            Text(
              tr(
                "Finish signing and decryption first. Enabled services restart automatically. Temporary approvals will end.",
                "请先结束签名和解密。更新后会自动恢复已启用的服务，临时授权将失效。",
                "請先完成簽署與解密。更新後自動還原已啟用的服務，暫時授權會失效。",
                "署名と復号を先に終了してください。有効なサービスは再起動し、一時承認は終了します。",
                "서명과 복호화를 먼저 마치세요. 활성 서비스는 재시작되고 임시 승인은 종료됩니다.")
            )
            .font(.callout)
            .foregroundStyle(.secondary)
          }
          if !center.busy && center.recoveryCopy == nil {
            HStack {
              Button(tr("Skip This Version", "跳过此版本", "略過此版本", "このバージョンをスキップ", "이 버전 건너뛰기")) {
                center.postpone(skip: true)
              }
              Button(tr("Remind Me Later", "稍后提醒", "稍後提醒", "後で通知", "나중에 알림")) {
                center.postpone(skip: false)
              }
              Spacer()
              if let remaining = center.countdown {
                Text(
                  tr("Restart in ", "重启倒计时 ", "重新啟動倒數 ", "再起動まで ", "재시작까지 ")
                    + String(remaining) + " s"
                )
                .monospacedDigit()
                .foregroundStyle(.secondary)
              }
            }
          }
        }

        if let path = center.recoveryCopy {
          Button(
            tr(
              "Show previous app in Finder", "在访达中显示旧版应用", "在 Finder 顯示舊版", "Finderで表示", "Finder에서 보기"
            )
          ) {
            NSWorkspace.shared.activateFileViewerSelecting([path])
          }
        }

        if !center.message.isEmpty {
          Text(center.message)
            .font(.callout)
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
        }

        if center.needsApproval {
          VStack(alignment: .leading, spacing: 8) {
            Label(
              tr(
                "macOS approval is required for background services.", "后台服务需要 macOS 批准。",
                "背景服務需要 macOS 核准。", "サービスには macOS の許可が必要です。", "백그라운드 서비스에 macOS 승인이 필요합니다."),
              systemImage: "lock.shield"
            )
            Button(tr("Open Login Items", "打开登录项设置", "打開登入項目設定", "ログイン項目", "로그인 항목")) {
              SMAppService.openSystemSettingsLoginItems()
            }
          }
        }

        if !center.serviceMessage.isEmpty {
          VStack(alignment: .leading, spacing: 8) {
            Text(center.serviceMessage)
              .font(.callout)
              .textSelection(.enabled)
            Button(tr("Retry services", "重试后台服务", "重試背景服務", "再試行", "다시 시도")) {
              Task { await center.retryServices() }
            }
            .disabled(center.busy)
          }
        }

        HStack {
          Link(
            tr("Release notes", "版本说明", "版本說明", "リリースノート", "릴리스 노트"),
            destination: center.available?.releasePage
              ?? GitHubRelease.website.appendingPathComponent("releases/latest")
          )
          Spacer()
          Button(Self.checkTitle) {
            Task { await center.check(manual: true) }
          }
          if center.available != nil {
            Button(tr("Update and Restart", "更新并重启", "更新並重新啟動", "更新して再起動", "업데이트 후 재시작")) {
              Task { await center.install() }
            }
            .buttonStyle(.borderedProminent)
            .tint(.slateAccent)
            .disabled(!center.failures.isEmpty || center.recoveryCopy != nil)
          }
        }
        .disabled(center.busy || center.checking)
      }
    }
    .formStyle(.grouped)
    .frame(height: 430)
    .onDisappear { center.countdown = nil }
    .onChange(of: navigation.selectedTab) {
      if navigation.selectedTab != .updates { center.countdown = nil }
    }
    .task(id: countdownActive) {
      guard countdownActive else { return }
      while center.countdown != nil && !Task.isCancelled {
        do { try await Task.sleep(for: .seconds(1)) } catch { return }
        guard !Task.isCancelled else { return }
        if center.tick() {
          Task { await center.install() }
          return
        }
      }
    }
    .onChange(of: phase, initial: true) {
      if phase == .active, center.needsApproval, !center.busy {
        Task { await center.refreshApproval() }
      }
    }
  }
}

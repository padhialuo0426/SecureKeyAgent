// SPDX-License-Identifier: Apache-2.0
import KeyModel
import ServiceManagement
import SwiftUI

extension AgentState {
  var title: String {
    switch self {
    case .off: tr("Off", "未启用", "未啟用", "オフ", "꺼짐")
    case .approval: tr("Needs macOS approval", "等待系统批准", "等待系統核准", "承認が必要", "승인 필요")
    case .starting:
      tr("Registered · not ready", "已注册 · 尚未就绪", "已註冊 · 尚未就緒", "登録済み・準備中", "등록됨 · 대기 중")
    case .running: tr("Running", "运行中", "執行中", "実行中", "실행 중")
    case .occupied: tr("Socket in use", "套接字已占用", "通訊端已佔用", "使用中", "사용 중")
    }
  }
}

extension ServiceDiagnostic {
  var registrationTitle: String {
    switch registration {
    case .enabled: tr("Registered", "已注册", "已註冊", "登録済み", "등록됨")
    case .requiresApproval: AgentState.approval.title
    case .notFound: tr("Service definition missing", "找不到服务定义", "找不到服務定義", "定義なし", "서비스 정의 없음")
    default: tr("Not registered", "未注册", "未註冊", "未登録", "등록 안 됨")
    }
  }
  var connectionTitle: String {
    switch socket {
    case "running": tr("Current helper connected", "当前版本已连接", "目前版本已連線", "現行版に接続", "현재 버전 연결됨")
    case "other": AgentState.occupied.title
    case "idle": tr("Disconnected", "未连接", "未連線", "未接続", "연결 안 됨")
    default: tr("Connection failed", "连接失败", "連線失敗", "接続失敗", "연결 실패")
    }
  }
}

struct ServicesView: View {
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @Environment(\.scenePhase) private var phase
  @ViewState private var controller = ServiceController()
  @ViewState private var diagnostics = [BackgroundAgent: ServiceDiagnostic]()
  private var states: [BackgroundAgent: AgentState] { diagnostics.mapValues(\.state) }
  @ViewState private var source = "all"
  @ViewState private var busy = false
  @ViewState private var problem: String?
  @ViewState private var copied = false
  @ViewState private var copiedEndpoint: BackgroundAgent?

  static var title: String {
    tr("Background Services", "后台服务", "背景服務", "バックグラウンドサービス", "백그라운드 서비스")
  }
  private var choices: [KeyInfo] {
    store.keys.filter { ["named", "local"].contains($0.protection) }
  }
  private var hasImported: Bool { store.keys.contains { $0.protection == "ssh" } }
  private var selectedExists: Bool {
    source == "all" || (source == "imported" ? hasImported : choices.contains { $0.id == source })
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(Self.title).font(.title2.bold())
      Text(
        tr(
          "Services start at login and keep running after the window closes.",
          "在登录时启动，退出应用后继续运行。", "登入時啟動，退出應用程式後繼續執行。",
          "ログイン時に起動し、アプリ終了後も動作します。", "로그인 시 시작하며 앱 종료 후에도 계속 실행됩니다.")
      )
      .foregroundStyle(.secondary)
      ForEach(BackgroundAgent.allCases) { agent in
        GroupBox {
          VStack(alignment: .leading, spacing: 10) {
            HStack {
              Label(
                agent.rawValue.uppercased(), systemImage: agent == .ssh ? "terminal" : "envelope"
              )
              .font(.headline)
              Spacer()
              if let state = states[agent] {
                Label(
                  state.title, systemImage: state == .running ? "checkmark.circle.fill" : "circle"
                )
                .foregroundStyle(state == .running ? Color.green : Color.secondary)
              }
            }
            if let report = diagnostics[agent] {
              HStack {
                Text(report.registrationTitle + " · " + report.connectionTitle)
                Spacer()
                Text(report.checkedAt, format: .dateTime.hour().minute().second())
                  .monospacedDigit().help(tr("Last checked", "上次检查", "上次檢查", "前回の確認", "마지막 확인"))
              }.font(.callout).foregroundStyle(.secondary)
            }
            if agent == .ssh {
              Picker(tr("Identities", "提供密钥", "提供金鑰", "鍵", "키"), selection: $source) {
                Text(
                  tr(
                    "All SSH & Secure Enclave keys", "全部 SSH 与安全隔区密钥", "全部 SSH 與安全隔離區金鑰",
                    "すべての SSH・Secure Enclave 鍵", "모든 SSH 및 Secure Enclave 키")
                ).tag("all")
                Text(tr("Imported keys only", "仅已导入的密钥", "僅已匯入的金鑰", "読み込み済みのみ", "가져온 키만"))
                  .tag("imported")
                ForEach(choices) { key in Text(key.name + " · " + key.algorithm).tag(key.id) }
              }
              .disabled(states[agent] != .off)
              if states[agent] == .running && source == "all" {
                Text(
                  tr(
                    "New, imported, and deleted SSH keys take effect automatically.",
                    "新增、导入或删除 SSH 密钥会自动生效，无需重启服务。",
                    "新增、匯入或刪除 SSH 金鑰會自動生效，無需重啟服務。",
                    "追加・読み込み・削除した SSH 鍵は自動的に反映されます。",
                    "추가·가져오기·삭제한 SSH 키는 자동으로 반영됩니다.")
                ).font(.callout).foregroundStyle(.secondary)
              } else if states[agent] == .running {
                Text(
                  tr(
                    "Disable SSH before changing identities.", "切换密钥来源前请先停用 SSH。", "切換金鑰前請先停用 SSH。",
                    "鍵の切り替え前に SSH を無効にします。", "키를 변경하기 전에 SSH를 비활성화하세요.")
                ).font(.callout)
              }
              if !selectedExists {
                Text(
                  tr(
                    "Create an SSH key first or choose an existing one.",
                    "请先创建 SSH 密钥，或选择已有密钥。", "請先建立或選擇 SSH 金鑰。",
                    "SSH 鍵を作成または選択します。", "SSH 키를 만들거나 선택하세요.")
                ).foregroundStyle(.secondary)
              }
            }
            endpointRow(for: agent)
            if let state = states[agent] {
              HStack {
                switch state {
                case .off:
                  Button(tr("Enable", "启用", "啟用", "有効にする", "활성화")) {
                    change(agent, enable: true)
                  }.buttonStyle(.borderedProminent).tint(.slateAccent).disabled(
                    agent == .ssh && !selectedExists)
                case .approval:
                  Button(tr("Open Login Items", "打开登录项设置", "打開登入項目設定", "ログイン項目", "로그인 항목")) {
                    SMAppService.openSystemSettingsLoginItems()
                  }
                case .occupied:
                  Text(
                    tr(
                      "Stop the other agent first.", "请先停止占用该路径的其他代理。", "請先停止其他代理。",
                      "他のエージェントを停止してください。", "다른 에이전트를 중지하세요."))
                case .running: EmptyView()
                case .starting:
                  Button(tr("Repair", "修复", "修復", "修復", "복구")) { repair(agent) }
                    .buttonStyle(.borderedProminent).tint(.slateAccent)
                }
                if diagnostics[agent]?.registration == .enabled || state == .approval {
                  Button(tr("Disable", "停用", "停用", "無効にする", "비활성화")) {
                    change(agent, enable: false)
                  }
                }
                Spacer()
                Button(tr("Recheck", "复查", "複查", "再確認", "다시 확인")) { refresh(agent) }
                  .accessibilityLabel(
                    agent.rawValue.uppercased() + " " + tr("Recheck", "复查", "複查", "再確認", "다시 확인"))
              }
            }
          }.padding(8).frame(maxWidth: .infinity, alignment: .leading)
        }
      }
      HStack {
        Button(
          copied
            ? tr("Copied", "已复制", "已複製", "コピー済み", "복사됨")
            : tr("Copy terminal setup", "复制终端配置", "複製終端設定", "端末設定をコピー", "터미널 설정 복사")
        ) {
          store.copy(Self.setup(for: Backend.tool.deletingLastPathComponent()))
          copied = true
        }
        Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) { refresh() }
        if busy { ProgressView().controlSize(.small) }
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }
    .buttonStyle(.bordered)
    .padding(24).frame(width: 540).disabled(busy).interactiveDismissDisabled(busy)
    .onAppear { refresh() }
    .onChange(of: phase) { if phase == .active { refresh() } }
    .task(id: copied) {
      guard copied else { return }
      try? await Task.sleep(for: .seconds(2))
      if !Task.isCancelled { copied = false }
    }
    .task(id: copiedEndpoint) {
      guard copiedEndpoint != nil else { return }
      try? await Task.sleep(for: .seconds(1.5))
      if !Task.isCancelled { copiedEndpoint = nil }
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

  static func setup(for folder: URL) -> String {
    let escaped = folder.path.replacingOccurrences(of: "'", with: "'\\''")
    return """
      export PATH='\(escaped)':"$PATH"
      export SSH_AUTH_SOCK="$HOME/\(ManagerBuild.mainDirectory)/agent.sock"
      export GNUPGHOME="$HOME/\(ManagerBuild.mainDirectory)/gpg"
      """
  }

  private func repair(_ agent: BackgroundAgent) {
    guard !busy else { return }
    busy = true
    Task {
      do { try await controller.repair(agent) } catch { problem = error.localizedDescription }
      busy = false
      refresh(agent)
    }
  }

  @ViewBuilder private func endpointRow(for agent: BackgroundAgent) -> some View {
    let variable = agent == .ssh ? "SSH_AUTH_SOCK" : "GNUPGHOME"
    let displayPath =
      agent == .ssh
      ? "~/" + ManagerBuild.mainDirectory + "/agent.sock"
      : "~/" + ManagerBuild.mainDirectory + "/gpg"
    let fullPath =
      agent == .ssh
      ? "$HOME/" + ManagerBuild.mainDirectory + "/agent.sock"
      : "$HOME/" + ManagerBuild.mainDirectory + "/gpg"
    let isCopied = copiedEndpoint == agent
    HStack(spacing: 8) {
      Text(variable)
        .font(.caption.monospaced().weight(.semibold))
        .foregroundStyle(.secondary)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 5))
      Text(displayPath)
        .font(.system(.callout, design: .monospaced))
        .lineLimit(1)
        .truncationMode(.middle)
        .textSelection(.enabled)
      Spacer(minLength: 4)
      Button {
        store.copy("export \(variable)=\"\(fullPath)\"")
        copiedEndpoint = agent
      } label: {
        Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
          .foregroundStyle(isCopied ? Color.green : Color.secondary)
      }
      .buttonStyle(.borderless)
      .controlSize(.small)
      .help(
        agent == .ssh
          ? tr("Copy SSH_AUTH_SOCK export", "复制 SSH_AUTH_SOCK 配置", "複製 SSH_AUTH_SOCK 設定", "SSH_AUTH_SOCK をコピー", "SSH_AUTH_SOCK 복사")
          : tr(
            "Copy GNUPGHOME export (GnuPG uses gpg/S.gpg-agent inside this directory)",
            "复制 GNUPGHOME 配置（GnuPG 固定使用此目录下的 S.gpg-agent）",
            "複製 GNUPGHOME 設定（GnuPG 固定使用此目錄下的 S.gpg-agent）",
            "GNUPGHOME をコピー（GnuPG は内部の S.gpg-agent を使用）",
            "GNUPGHOME 복사 (GnuPG는 내부 S.gpg-agent 사용)"))
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 6)
    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
  }

  private func refresh(_ only: BackgroundAgent? = nil) {
    guard !busy else { return }
    busy = true
    Task {
      defer { busy = false }
      let agents = BackgroundAgent.allCases.filter { only == nil || only == $0 }
      async let selectionResult: Result<String, Error>? = {
        guard only != .gpg else { return nil }
        do { return .success(try await controller.selection()) } catch { return .failure(error) }
      }()
      let reports = await withTaskGroup(
        of: (BackgroundAgent, Result<ServiceDiagnostic, Error>).self
      ) { group in
        for agent in agents {
          group.addTask {
            do { return (agent, .success(try await controller.diagnose(agent))) } catch {
              return (agent, .failure(error))
            }
          }
        }
        var collected = [BackgroundAgent: Result<ServiceDiagnostic, Error>]()
        for await (agent, outcome) in group { collected[agent] = outcome }
        return collected
      }
      for agent in agents {
        switch reports[agent] {
        case .success(let report):
          diagnostics[agent] = report
          if report.state == .running { UpdateCenter.shared.resolved(agent) }
        case .failure(let error):
          diagnostics[agent] = nil
          problem = agent.rawValue.uppercased() + " · " + error.localizedDescription
        case nil: break
        }
      }
      if let selectionOutcome = await selectionResult {
        switch selectionOutcome {
        case .success(let saved):
          let validTags = Set(["all", "imported"] + choices.map(\.id))
          if !validTags.contains(saved) {
            source = "all"
          } else {
            source = saved
          }
        case .failure(let error):
          problem = error.localizedDescription
        }
      }
    }
  }

  private func change(_ agent: BackgroundAgent, enable: Bool) {
    guard !busy else { return }
    busy = true
    Task {
      do {
        if enable {
          try await controller.enable(agent, source: source)
        } else {
          try await controller.disable(agent)
          UpdateCenter.shared.resolved(agent)
        }
      } catch { problem = error.localizedDescription }
      busy = false
      refresh()
    }
  }
}

// SPDX-License-Identifier: Apache-2.0
import KeyModel
import ServiceManagement
import SwiftUI

struct UpdateView: View {
  static var title: String { tr("Software Update", "软件更新", "軟體更新", "ソフトウェアアップデート", "소프트웨어 업데이트") }
  static var check: String { tr("Check for Updates…", "检查更新…", "檢查更新…", "アップデートを確認…", "업데이트 확인…") }
  @Environment(\.dismiss) private var dismiss
  @Environment(\.scenePhase) private var phase
  @Environment(\.appearsActive) private var activeWindow
  @Bindable var center: UpdateCenter
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 12) {
        BundledAppIcon(size: 58)
        VStack(alignment: .leading, spacing: 4) {
          Text(Self.title).font(.title2.bold())
          Text("SecureKeyAgent " + AboutView.release).font(.headline)
        }
        Spacer()
        if center.checking || center.busy { ProgressView().controlSize(.small) }
      }
      Toggle(
        tr(
          "Check GitHub for updates daily", "每天自动检查 GitHub 更新", "每天自動檢查 GitHub 更新",
          "毎日 GitHub で更新を確認", "매일 GitHub 업데이트 확인"), isOn: $center.automatic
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
            "A 60-second countdown runs while this window is active. Close it to postpone.",
            "此窗口在前台时倒计时 60 秒，随后安装并重启。关闭窗口可推迟。", "視窗在前景時倒數 60 秒後安裝並重啟，關閉可延後。",
            "このウインドウがアクティブな間に60秒後に再起動します。閉じると延期します。", "이 창이 활성화된 동안 60초 후 설치됩니다. 닫으면 연기합니다.")
          : tr(
            "You decide when to install.", "检查到新版后，由你决定是否安装。", "發現新版後，由你決定是否安裝。",
            "インストールする時期を選べます。", "설치 시점을 직접 선택합니다.")
      )
      .font(.callout).foregroundStyle(.secondary)
      if let skipped = center.skipped, center.available == nil {
        Text(tr("Skipped", "已跳过", "已略過", "スキップ済み", "건너뜀") + " · " + skipped).font(.callout)
      }
      if let last = center.lastCheck {
        LabeledContent(tr("Last checked", "上次检查", "上次檢查", "前回の確認", "마지막 확인")) {
          Text(last, format: .dateTime.year().month().day().hour().minute())
        }.font(.callout).foregroundStyle(.secondary)
      }
      Divider()
      if center.restoring {
        Text(
          tr("Restoring background services…", "正在恢复后台服务…", "正在還原背景服務…", "サービスを復元中…", "서비스 복원 중…"))
      } else if center.installing {
        Text(
          tr(
            "Downloading, verifying and restarting…", "正在下载、验证并重新启动…", "正在下載、驗證並重新啟動…",
            "ダウンロード、検証、再起動中…", "다운로드 및 확인 후 재시작 중…"))
      } else if center.checking {
        Text(
          tr(
            "Checking GitHub Releases…", "正在检查 GitHub 正式版本…", "正在檢查 GitHub 正式版本…", "GitHub を確認中…",
            "GitHub 확인 중…"))
      } else if let update = center.available {
        Text(
          "SecureKeyAgent \(update.version.description) · \(ByteCountFormatter.string(fromByteCount: Int64(update.size), countStyle: .file))"
        )
        .font(.headline)
        Text(
          tr(
            "Finish signing and decryption first. Enabled services restart automatically. Temporary approvals will end.",
            "请先结束签名和解密。更新后会自动恢复已启用的服务，临时授权将失效。",
            "請先完成簽署與解密。更新後自動還原已啟用的服務，暫時授權會失效。",
            "署名と復号を先に終了してください。有効なサービスは再起動し、一時承認は終了します。",
            "서명과 복호화를 먼저 마치세요. 활성 서비스는 재시작되고 임시 승인은 종료됩니다."))
      }
      if center.available != nil && !center.busy && !center.checking && center.recoveryCopy == nil {
        HStack {
          Button(tr("Skip This Version", "跳过此版本", "略過此版本", "このバージョンをスキップ", "이 버전 건너뛰기")) {
            center.postpone(skip: true)
            dismiss()
          }
          Button(tr("Remind Me Later", "稍后提醒", "稍後提醒", "後で通知", "나중에 알림")) {
            center.postpone(skip: false)
            dismiss()
          }
          Spacer()
          if let remaining = center.countdown {
            Text(
              tr("Restart in ", "重启倒计时 ", "重新啟動倒數 ", "再起動まで ", "재시작까지 ") + String(remaining) + " s"
            ).monospacedDigit()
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
      if !center.message.isEmpty { Text(center.message).textSelection(.enabled) }
      if center.needsApproval {
        Label(
          tr(
            "macOS approval is required for background services.", "后台服务需要 macOS 批准。",
            "背景服務需要 macOS 核准。",
            "サービスには macOS の許可が必要です。", "백그라운드 서비스에 macOS 승인이 필요합니다."), systemImage: "lock.shield")
        Button(tr("Open Login Items", "打开登录项设置", "打開登入項目設定", "ログイン項目", "로그인 항목")) {
          SMAppService.openSystemSettingsLoginItems()
        }
      }
      if !center.serviceMessage.isEmpty {
        Text(center.serviceMessage).textSelection(.enabled)
        Button(tr("Retry services", "重试后台服务", "重試背景服務", "再試行", "다시 시도")) {
          Task { await center.retryServices() }
        }.disabled(center.busy)
      }
      HStack {
        Link(
          tr("Release notes", "版本说明", "版本說明", "リリースノート", "릴리스 노트"),
          destination: center.available?.releasePage
            ?? GitHubRelease.website.appendingPathComponent("releases/latest"))
        Spacer()
        Button(Self.check) { Task { await center.check(manual: true) } }
        if center.available != nil {
          Button(tr("Update and Restart", "更新并重启", "更新並重新啟動", "更新して再起動", "업데이트 후 재시작")) {
            Task { await center.install() }
          }.buttonStyle(.borderedProminent).tint(.slateAccent)
            .disabled(!center.failures.isEmpty || center.recoveryCopy != nil)
        }
      }.disabled(center.busy || center.checking)
    }
    .fixedSize(horizontal: false, vertical: true)
    .frame(width: 465).padding(24)
    .interactiveDismissDisabled(center.busy)
    .onDisappear { center.countdown = nil }
    .task(id: phase == .active && activeWindow && center.countdown != nil) {
      guard phase == .active, activeWindow else { return }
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

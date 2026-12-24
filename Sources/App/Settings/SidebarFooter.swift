// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct SidebarFooter: View {
  let settingsNav: SettingsNavigation
  let serviceMonitor: ServiceStatusMonitor
  var showServiceStatus: Bool = ManagerBuild.production
  let openAbout: () -> Void
  let openSettings: () -> Void

  @ViewState private var hoveringVersion = false
  @ViewState private var hoveringSettings = false
  @ViewState private var hoveringServices = false

  var serviceStatusTooltip: String {
    let summary = BackgroundAgent.allCases.map { agent in
      let status = serviceMonitor.state(for: agent)?.title
        ?? tr("Checking…", "检查中…", "檢查中…", "確認中…", "확인 중…")
      return "\(agent.rawValue.uppercased()): \(status)"
    }.joined(separator: "  ·  ")
    return summary + " — "
      + tr(
        "Click to manage background services", "点击管理后台服务", "點擊管理背景服務",
        "クリックしてサービスを管理", "클릭하여 백그라운드 서비스 관리")
  }

  func openServicesSettings() {
    settingsNav.open(.services)
    openSettings()
  }

  var body: some View {
    VStack(spacing: 4) {
      if showServiceStatus {
        Button {
          openServicesSettings()
        } label: {
          HStack(spacing: 10) {
            ForEach(BackgroundAgent.allCases) { agent in
              let state = serviceMonitor.state(for: agent)
              HStack(spacing: 5) {
                Circle()
                  .fill(state?.indicatorColor ?? Color.secondary.opacity(0.35))
                  .frame(width: 7, height: 7)
                Text(agent.rawValue.uppercased())
                  .font(.caption.weight(.medium))
                  .foregroundStyle(.secondary)
              }
            }
            Spacer(minLength: 4)
            Image(systemName: "chevron.right")
              .font(.caption2)
              .foregroundStyle(.tertiary)
          }
          .padding(.horizontal, 10)
          .padding(.vertical, 6)
          .background(
            .primary.opacity(hoveringServices ? 0.08 : 0.04),
            in: RoundedRectangle(cornerRadius: 8)
          )
          .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { hoveringServices = $0 }
        .help(serviceStatusTooltip)
        .accessibilityLabel(serviceStatusTooltip)
      }

      HStack(spacing: 4) {
        Button("SecureKeyAgent " + AboutView.release) { openAbout() }
          .buttonStyle(.plain)
          .font(.callout)
          .foregroundStyle(.secondary)
          .lineLimit(1)
          .padding(.horizontal, 8)
          .padding(.vertical, 6)
          .background(
            .primary.opacity(hoveringVersion ? 0.08 : 0),
            in: RoundedRectangle(cornerRadius: 8)
          )
          .onHover { hoveringVersion = $0 }
          .help(AboutView.title)
          .accessibilityHint(AboutView.title)

        Spacer(minLength: 0)

        Button {
          openSettings()
        } label: {
          Label(
            tr("Settings", "设置", "設定", "設定", "설정"),
            systemImage: "gearshape"
          )
          .labelStyle(.iconOnly)
          .font(.system(size: 13.5, weight: .medium))
          .foregroundStyle(.secondary)
          .frame(width: 28, height: 28)
          .background(
            .primary.opacity(hoveringSettings ? 0.08 : 0),
            in: RoundedRectangle(cornerRadius: 8)
          )
          .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { hoveringSettings = $0 }
        .help(tr("Settings…", "设置…", "設定…", "設定…", "설정…"))
      }
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
  }
}

// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

enum ExpiryStatus: Equatable {
  case never, current, soon, expired

  static func status(
    _ seconds: Int?, now: Date, leadDays: Int = 30, calendar: Calendar = .autoupdatingCurrent
  ) -> Self {
    guard let seconds, seconds > 0 else { return .never }
    let date = Date(timeIntervalSince1970: Double(seconds))
    if date <= now { return .expired }
    let days = calendar.dateComponents(
      [.day], from: calendar.startOfDay(for: now), to: calendar.startOfDay(for: date)
    ).day
    return (days ?? Int.max) <= max(1, leadDays) ? .soon : .current
  }
  var warning: Bool { self == .expired || self == .soon }
  func title(leadDays: Int) -> String {
    switch self {
    case .never: tr("No expiry", "永不过期", "永不過期", "無期限", "만료 없음")
    case .expired: tr("Expired", "已过期", "已過期", "期限切れ", "만료됨")
    case .soon:
      tr(
        "Expires within \(leadDays) days", "\(leadDays) 天内到期", "\(leadDays) 天內到期",
        "\(leadDays)日以内に期限切れ", "\(leadDays)일 이내 만료")
    case .current: tr("Expires", "到期时间", "到期時間", "有効期限", "만료일")
    }
  }
  var title: String { title(leadDays: ExpiryMonitor.leadDays()) }
}

struct ExpiryLabel: View {
  static var revoked: String { tr("Revoked", "已吊销", "已撤銷", "失効済み", "폐기됨") }
  let key: KeyInfo
  let now: Date
  var leadDays: Int = ExpiryMonitor.leadDays()

  private var expirySeconds: Int? {
    if key.provider == .gpg { return key.expires }
    if let validBefore = key.sshCertificate?.validBefore, validBefore > 0 { return validBefore }
    return nil
  }

  private var kindLabel: String {
    if key.provider == .gpg {
      return key.parent == nil
        ? tr("Primary", "主密钥", "主金鑰", "主鍵", "기본 키")
        : tr("Subkey", "子密钥", "子金鑰", "副鍵", "하위 키")
    }
    return tr("SSH Certificate", "SSH 证书", "SSH 憑證", "SSH 証明書", "SSH 인증서")
  }

  var body: some View {
    let seconds = expirySeconds
    let status = ExpiryStatus.status(seconds, now: now, leadDays: leadDays)
    let date = seconds.flatMap {
      $0 > 0
        ? Date(timeIntervalSince1970: Double($0)).formatted(date: .abbreviated, time: .shortened)
        : nil
    }
    if key.isRevoked {
      Label(kindLabel + " · " + Self.revoked, systemImage: "xmark.seal.fill").foregroundStyle(
        Color.removalText)
    } else {
      Text([kindLabel, status.title(leadDays: leadDays), date].compactMap { $0 }.joined(separator: " · "))
        .foregroundStyle(
          status == .expired ? Color.removalText : status == .soon ? Color.orange : Color.secondary)
    }
  }
}

enum OverviewTab: String, CaseIterable, Identifiable {
  case access, expiry
  var id: String { rawValue }
  var title: String {
    switch self {
    case .access: tr("Active access", "授权概览", "授權概覽", "認証の概要", "승인 현황")
    case .expiry: tr("Key & Cert Expiry", "密钥与证书到期", "金鑰與憑證到期", "鍵・証明書の有効期限", "키·인증서 만료")
    }
  }
}

struct LibraryStatusOverlay: View {
  let store: Library

  var body: some View {
    let hasContent = store.busy || !store.notice.isEmpty
    if hasContent {
      GlassEffectContainer(spacing: 8) {
        HStack(alignment: .center, spacing: 8) {
          if store.busy {
            HStack(spacing: 6) {
              ProgressView().controlSize(.small)
              Text(
                store.busyMessage.isEmpty
                  ? tr("Working…", "正在处理…", "處理中…", "処理中…", "처리 중…") : store.busyMessage
              )
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .glassEffect(.regular, in: .capsule)
          } else if !store.notice.isEmpty {
            Label(store.notice, systemImage: "checkmark.circle.fill")
              .font(.callout.weight(.medium))
              .foregroundStyle(.green)
              .padding(.horizontal, 12)
              .padding(.vertical, 6)
              .glassEffect(.regular, in: .capsule)
              .transition(.opacity.combined(with: .scale(scale: 0.96)))
          }
        }
      }
      .padding(.trailing, 18)
      .padding(.bottom, 16)
      .animation(.easeInOut(duration: 0.18), value: store.notice)
    }
  }
}

struct LibraryOverview: View {
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
  @Environment(\.dismiss) private var dismiss
  @Environment(\.openSettings) private var openSettings
  @AppStorage(ExpiryMonitor.leadDaysKey) private var leadDays = 30
  let store: Library
  let settingsNav: SettingsNavigation
  @ViewState var tab: OverviewTab
  @ViewState private var showWarnings = false

  init(
    store: Library,
    settingsNav: SettingsNavigation = SettingsNavigation(),
    tab: OverviewTab
  ) {
    self.store = store
    self.settingsNav = settingsNav
    _tab = State(initialValue: tab)
  }

  static func active(_ keys: [KeyInfo], at now: Date) -> [KeyInfo] {
    keys.filter { key in
      !key.isPublicContact
        && (key.level == "auto" || key.sessions?.contains(where: { $0.expires > now }) == true)
    }
  }

  private func expirySeconds(for key: KeyInfo) -> Int? {
    if key.provider == .gpg {
      return key.expires.flatMap { $0 > 0 ? $0 : nil }
    }
    if let validBefore = key.sshCertificate?.validBefore, validBefore > 0 {
      return validBefore
    }
    return nil
  }

  var body: some View {
    TimelineView(.periodic(from: .now, by: tab == .access ? 15 : 60)) { clock in
      let now = clock.date
      let effectiveLeadDays = max(1, leadDays)
      let ownKeys = store.ownKeys
      let activeKeys = Self.active(ownKeys, at: now)
      let trackedExpiryKeys = ownKeys
        .filter { $0.provider == .gpg || $0.sshCertificate != nil }
        .sorted { a, b in
          (expirySeconds(for: a) ?? .max) < (expirySeconds(for: b) ?? .max)
        }
      let l0Count = ownKeys.filter { $0.level == "auto" }.count
      let sessionCount = ownKeys.reduce(0) { sum, key in
        sum + (key.sessions?.filter { $0.expires > now }.count ?? 0)
      }
      let hasTemporary = sessionCount > 0 || ownKeys.contains { $0.temporaryGrant == true }
      let warnings = store.inventory?.warnings ?? []

      VStack(alignment: .leading, spacing: 14) {
        HStack(alignment: .center, spacing: 10) {
          Image(systemName: tab == .access ? "lock.shield.fill" : "calendar.badge.clock")
            .font(.title2)
            .foregroundStyle(Color.slateAccent)
          VStack(alignment: .leading, spacing: 2) {
            Text(tab.title).font(.title3.bold())
            Text(
              tab == .access
                ? tr(
                  "Live L0 unattended keys and active L1 temporary sessions.",
                  "当前处于无人值守（L0）或活跃临时会话（L1）的密钥状态。",
                  "目前處於無人值守（L0）或活躍暫時工作階段（L1）的金鑰狀態。",
                  "現在有効な無人利用（L0）鍵と一時承認（L1）セッションの一覧。",
                  "현재 무인 사용(L0) 키 및 활성 임시 승인(L1) 세션 현황.")
                : tr(
                  "Expiration timeline across OpenPGP keys and attached SSH certificates.",
                  "所有 OpenPGP 密钥及已关联 SSH 证书的有效期和吊销状态。",
                  "所有 OpenPGP 金鑰及已關聯 SSH 憑證的有效期限與撤銷狀態。",
                  "OpenPGP 鍵と関連付けられた SSH 証明書の有効期限および失効状態。",
                  "OpenPGP 키와 연결된 SSH 인증서의 만료 일정 및 폐기 상태.")
            )
            .font(.callout)
            .foregroundStyle(.secondary)
          }
          Spacer()
        }

        LiquidGlassTabs(options: OverviewTab.allCases, selection: $tab, title: \.title)

        summaryStrip(
          now: now,
          leadDays: effectiveLeadDays,
          totalOwnCount: ownKeys.count,
          l0Count: l0Count,
          sessionCount: sessionCount,
          trackedKeys: trackedExpiryKeys
        )

        Group {
          if tab == .access {
            if activeKeys.isEmpty {
              VStack(spacing: 10) {
                Image(systemName: "checkmark.shield.fill")
                  .font(.system(size: 34))
                  .foregroundStyle(.green)
                Text(
                  tr(
                    "All keys require approval", "所有密钥均受控", "所有金鑰皆受控",
                    "すべての鍵は承認が必要です", "모든 키가 승인 보호 중")
                )
                .font(.headline)
                Text(
                  tr(
                    "No unattended (L0) keys or active L1 temporary sessions right now. Keys will ask for approval when used.",
                    "当前没有无人值守（L0）密钥或活跃的 L1 临时会话，使用时将按策略请求 Touch ID 或密码验证。",
                    "目前沒有無人值守（L0）金鑰或活躍的 L1 暫時工作階段，使用時將按政策請求驗證。",
                    "無人利用（L0）や有効な L1 一時承認はありません。使用時はポリシーに従い承認を求めます。",
                    "현재 무인 사용(L0) 키나 활성 L1 임시 세션이 없습니다. 사용 시 정책에 따라 승인을 요청합니다.")
                )
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
              }
              .frame(maxWidth: .infinity, maxHeight: .infinity)
              .padding(24)
            } else {
              List(activeKeys) { key in
                keyRow(key, now: now, leadDays: effectiveLeadDays)
              }
              .listStyle(.inset)
            }
          } else {
            if trackedExpiryKeys.isEmpty {
              ContentUnavailableView(
                tr(
                  "No Tracked Expirations", "暂无到期监控项目", "暫無到期監控項目",
                  "期限監視対象の鍵・証明書がありません", "만료 추적 항목 없음"),
                systemImage: "calendar.badge.clock",
                description: Text(
                  tr(
                    "Create or import an OpenPGP key, or attach an SSH certificate to track expiration dates here.",
                    "新建或导入 OpenPGP 密钥，或为 SSH 密钥关联证书后，可在此统一查看过期时间。",
                    "建立或匯入 OpenPGP 金鑰，或為 SSH 金鑰關聯憑證後，可在此統一檢視到期時間。",
                    "OpenPGP 鍵の作成・読み込み、または SSH 証明書の関連付けを行うと、ここで有効期限を一覧できます。",
                    "OpenPGP 키를 생성·가져오거나 SSH 인증서를 연결하면 여기서 만료일을 확인할 수 있습니다.")))
            } else {
              List(trackedExpiryKeys) { key in
                keyRow(key, now: now, leadDays: effectiveLeadDays)
              }
              .listStyle(.inset)
            }
          }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.background.opacity(0.6), in: RoundedRectangle(cornerRadius: 10))
        .overlay {
          RoundedRectangle(cornerRadius: 10).strokeBorder(.quaternary)
        }
        .clipShape(RoundedRectangle(cornerRadius: 10))

        if !warnings.isEmpty {
          DisclosureGroup(isExpanded: $showWarnings) {
            VStack(alignment: .leading, spacing: 4) {
              ForEach(warnings, id: \.self) { warning in
                Text("• " + warning)
                  .font(.caption)
                  .foregroundStyle(.secondary)
                  .textSelection(.enabled)
              }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 4)
          } label: {
            Label(
              tr(
                "\(warnings.count) library note(s) during scan",
                "扫描密钥库时发现 \(warnings.count) 条提醒",
                "掃描金鑰庫時發現 \(warnings.count) 則提醒",
                "スキャン時の注意事項（\(warnings.count) 件）",
                "보관함 스캔 알림 \(warnings.count)건"),
              systemImage: "exclamationmark.triangle.fill"
            )
            .font(.callout)
            .foregroundStyle(.orange)
          }
          .padding(.horizontal, 10)
          .padding(.vertical, 6)
          .background(.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
        }

        HStack(spacing: 8) {
          Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) { store.refresh() }
          if tab == .access && hasTemporary {
            Button(
              tr("Revoke All Temporary", "撤销全部临时授权", "撤銷全部暫時授權", "一時承認をすべて終了", "임시 승인 모두 취소")
            ) {
              store.lockAll()
            }
          }
          if store.busy { ProgressView().controlSize(.small) }
          Spacer()
          Button(tr("Security Settings…", "安全策略设置…", "安全政策設定…", "セキュリティ設定…", "보안 설정…")) {
            dismiss()
            settingsNav.open(.security)
            openSettings()
          }
          Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }
            .keyboardShortcut(.cancelAction)
        }
      }
      .buttonStyle(.bordered)
      .padding(20)
      .frame(width: 620, height: 480)
      .disabled(store.busy)
      .interactiveDismissDisabled(store.busy)
    }
    .onAppear { store.refresh() }
  }

  @ViewBuilder private func summaryStrip(
    now: Date,
    leadDays: Int,
    totalOwnCount: Int,
    l0Count: Int,
    sessionCount: Int,
    trackedKeys: [KeyInfo]
  ) -> some View {
    if tab == .access {
      let defaultPolicy = store.inventory.map { policyName($0.defaultLevel) } ?? "—"
      let timeoutDetail = store.inventory.map { "SSH \($0.sshMinutes)m · GPG \($0.gpgMinutes)m" } ?? ""
      HStack(spacing: 10) {
        OverviewMetricCard(
          title: tr("Default Policy", "默认策略", "預設政策", "既定ポリシー", "기본 정책"),
          value: defaultPolicy,
          subtitle: timeoutDetail,
          accent: .secondary
        )
        OverviewMetricCard(
          title: tr("L0 Unattended", "L0 无人值守", "L0 無人值守", "L0 無人利用", "L0 무인 사용"),
          value: "\(l0Count)",
          subtitle: tr("Total keys: \(totalOwnCount)", "总密钥数：\(totalOwnCount)", "總金鑰數：\(totalOwnCount)", "全鍵数: \(totalOwnCount)", "전체 키: \(totalOwnCount)"),
          accent: l0Count > 0 ? Color.unattended(scheme: scheme, contrast: contrast) : .green
        )
        OverviewMetricCard(
          title: tr("L1 Active Sessions", "L1 活跃会话", "L1 活躍工作階段", "L1 有効セッション", "L1 활성 세션"),
          value: "\(sessionCount)",
          subtitle: sessionCount > 0
            ? tr("Temporary approvals active", "临时授权生效中", "暫時授權生效中", "一時承認が有効", "임시 승인 활성")
            : tr("No active sessions", "当前无活跃会话", "目前無活躍工作階段", "有効なセッションなし", "활성 세션 없음"),
          accent: sessionCount > 0 ? .slateAccent : .secondary
        )
      }
    } else {
      let warningCount = trackedKeys.filter {
        !$0.isRevoked && ExpiryStatus.status(expirySeconds(for: $0), now: now, leadDays: leadDays).warning
      }.count
      let revokedCount = trackedKeys.filter(\.isRevoked).count
      let healthyCount = max(0, trackedKeys.count - warningCount - revokedCount)
      HStack(spacing: 10) {
        OverviewMetricCard(
          title: tr("Valid", "正常有效", "正常有效", "有効", "유효"),
          value: "\(healthyCount)",
          subtitle: tr("Keys & certificates", "密钥与证书", "金鑰與憑證", "鍵と証明書", "키 및 인증서"),
          accent: .green
        )
        OverviewMetricCard(
          title: tr("Expiring / Expired", "临期 / 已过期", "即將到期 / 已過期", "期限間近・切れ", "만료 임박 / 만료"),
          value: "\(warningCount)",
          subtitle: tr(
            "Within \(leadDays) days", "\(leadDays) 天内到期或已过期", "\(leadDays) 天內到期或已過期",
            "\(leadDays) 日以内または期限切れ", "\(leadDays)일 이내 또는 만료"),
          accent: warningCount > 0 ? .orange : .secondary
        )
        OverviewMetricCard(
          title: ExpiryLabel.revoked,
          value: "\(revokedCount)",
          subtitle: tr("Permanently revoked", "已永久吊销", "已永久撤銷", "失効済み", "영구 폐기됨"),
          accent: revokedCount > 0 ? Color.removalText : .secondary
        )
      }
    }
  }

  @ViewBuilder private func keyRow(_ key: KeyInfo, now: Date, leadDays: Int) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Emblem(provider: key.provider, size: 24)
        Text(key.name).font(.headline).lineLimit(1)
        Spacer()
        Button(tr("Details", "详情", "詳細資訊", "詳細", "상세 정보"), systemImage: "arrow.up.right") {
          store.focusOwnKey(provider: key.provider, id: key.id)
          dismiss()
        }
        .controlSize(.small)
      }
      Text(
        key.provider.title + " · " + key.roles.map(roleName).joined(separator: " / ")
          + " · " + key.fingerprint.suffix(16)
      ).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
      if tab == .expiry {
        ExpiryLabel(key: key, now: now, leadDays: leadDays)
      } else {
        access(key, now: now)
      }
    }.padding(.vertical, 6)
  }

  @ViewBuilder private func access(_ key: KeyInfo, now: Date) -> some View {
    let temporary = key.temporaryGrant == true
    let sessions = (key.sessions ?? []).filter { $0.expires > now }.sorted {
      $0.expires < $1.expires
    }
    if key.level == "auto" {
      let until =
        key.provider == .enclave
        ? tr(
          "Until app quit or revocation", "退出应用或撤销时结束", "退出或撤銷時結束", "終了または取消まで", "앱 종료 또는 취소 시까지")
        : tr(
          "Until service restart or revocation", "重启服务或撤销时结束", "重啟服務或撤銷時結束", "再起動または取消まで",
          "재시작 또는 취소 시까지")
      Label(
        "L0 · "
          + (temporary
            ? until
            : tr(
              "Persistent until policy change", "永久授权，直到更改策略", "永久授權，直到變更策略", "変更まで永続", "정책 변경까지 유지"
            )),
        systemImage: "lock.open.fill"
      ).foregroundStyle(Color.unattended(scheme: scheme, contrast: contrast))
      if !temporary, key.policyGroup != nil {
        Button(
          tr(
            "Require approval every time (L2)", "改为每次验证（L2）", "改為每次驗證（L2）", "毎回確認 (L2)",
            "항상 승인 (L2)")
        ) {
          store.perform(["policy", key.id, "always"])
        }
        .controlSize(.small)
      }
    }
    ForEach(sessions, id: \.self) { entry in
      let operation =
        entry.purpose == "decrypt" ? tr("Decryption", "解密", "解密", "復号", "복호화") : roleName("sign")
      Text(
        "L1 · " + operation + " · " + tr("Until ", "截至 ", "截至 ", "期限 ", "만료 ")
          + entry.expires.formatted(date: .abbreviated, time: .standard)
      ).monospacedDigit()
    }
    if temporary || !sessions.isEmpty {
      let scope = key.provider == .ssh ? "SSH" : key.provider.title
      Button(
        tr(
          "Revoke all temporary approvals · ", "撤销全部临时授权 · ", "撤銷全部臨時授權 · ", "すべての一時承認を取り消す · ",
          "모든 임시 승인 취소 · ") + scope
      ) {
        if key.provider == .enclave {
          store.lockHardware()
        } else {
          store.perform(["lock", key.provider.rawValue])
        }
      }
      .controlSize(.small)
    }
  }
}

private struct OverviewMetricCard: View {
  let title: String
  let value: String
  let subtitle: String
  let accent: Color

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(title)
        .font(.caption)
        .foregroundStyle(.secondary)
      Text(value)
        .font(.headline)
        .foregroundStyle(accent)
        .lineLimit(1)
        .minimumScaleFactor(0.85)
      Text(subtitle)
        .font(.caption2)
        .foregroundStyle(.tertiary)
        .lineLimit(1)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 11)
    .padding(.vertical, 8)
    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
    .overlay {
      RoundedRectangle(cornerRadius: 9).strokeBorder(.primary.opacity(0.06))
    }
  }
}

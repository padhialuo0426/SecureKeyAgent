// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

enum ExpiryStatus: Equatable {
  case never, current, soon, expired

  static func status(_ seconds: Int?, now: Date, calendar: Calendar = .autoupdatingCurrent) -> Self
  {
    guard let seconds, seconds > 0 else { return .never }
    let date = Date(timeIntervalSince1970: Double(seconds))
    if date <= now { return .expired }
    let days = calendar.dateComponents(
      [.day], from: calendar.startOfDay(for: now), to: calendar.startOfDay(for: date)
    ).day
    return (days ?? Int.max) <= 30 ? .soon : .current
  }
  var warning: Bool { self == .expired || self == .soon }
  var title: String {
    switch self {
    case .never: tr("No expiry", "永不过期", "永不過期", "無期限", "만료 없음")
    case .expired: tr("Expired", "已过期", "已過期", "期限切れ", "만료됨")
    case .soon: tr("Expires within 30 days", "30 天内到期", "30 天內到期", "30日以内に期限切れ", "30일 이내 만료")
    case .current: tr("Expires", "到期时间", "到期時間", "有効期限", "만료일")
    }
  }
}

struct ExpiryLabel: View {
  static var revoked: String { tr("Revoked", "已吊销", "已撤銷", "失効済み", "폐기됨") }
  let key: KeyInfo
  let now: Date
  var body: some View {
    let status = ExpiryStatus.status(key.expires, now: now)
    let kind =
      key.parent == nil
      ? tr("Primary", "主密钥", "主金鑰", "主鍵", "기본 키") : tr("Subkey", "子密钥", "子金鑰", "副鍵", "하위 키")
    let date = key.expires.flatMap {
      $0 > 0
        ? Date(timeIntervalSince1970: Double($0)).formatted(date: .abbreviated, time: .shortened)
        : nil
    }
    if key.isRevoked {
      Label(kind + " · " + Self.revoked, systemImage: "xmark.seal.fill").foregroundStyle(
        Color.removalText)
    } else {
      Text([kind, status.title, date].compactMap { $0 }.joined(separator: " · "))
        .foregroundStyle(
          status == .expired ? Color.removalText : status == .soon ? Color.orange : Color.secondary)
    }
  }
}

enum OverviewTab: String, Identifiable {
  case access, expiry
  var id: String { rawValue }
  var title: String {
    switch self {
    case .access: tr("Active access", "授权概览", "授權概覽", "認証の概要", "승인 현황")
    case .expiry: tr("OpenPGP expiry", "OpenPGP 到期提醒", "OpenPGP 到期提醒", "OpenPGP 有効期限", "OpenPGP 만료")
    }
  }
}

struct LibraryStatusOverlay: View {
  let store: Library

  var body: some View {
    TimelineView(.periodic(from: .now, by: 60)) { timeline in
      let expiryCount = store.keys.filter {
        $0.provider == .gpg && !$0.isRevoked
          && ExpiryStatus.status($0.expires, now: timeline.date).warning
      }.count
      let warnings = store.inventory?.warnings ?? []
      let hasContent =
        expiryCount > 0 || store.busy || !store.notice.isEmpty || !warnings.isEmpty
      if hasContent {
        GlassEffectContainer(spacing: 8) {
          HStack(alignment: .center, spacing: 8) {
            if expiryCount > 0 {
              Button {
                store.overview = .expiry
              } label: {
                Label(
                  OverviewTab.expiry.title + " · " + String(expiryCount),
                  systemImage: "calendar.badge.exclamationmark"
                )
                .font(.callout.weight(.medium))
                .foregroundStyle(.orange)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
              }
              .buttonStyle(.plain)
              .glassEffect(.regular.interactive(), in: .capsule)
            }
            if !warnings.isEmpty {
              Button {
                store.problem = warnings.joined(separator: "\n")
              } label: {
                Label(
                  tr("Library warnings", "密钥库警告", "金鑰庫警告", "警告", "경고"),
                  systemImage: "exclamationmark.triangle.fill"
                )
                .font(.callout.weight(.medium))
                .foregroundStyle(.orange)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
              }
              .buttonStyle(.plain)
              .glassEffect(.regular.interactive(), in: .capsule)
            }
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
}

struct LibraryOverview: View {
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
  let store: Library
  @ViewState var tab: OverviewTab
  @Environment(\.dismiss) private var dismiss

  static func active(_ keys: [KeyInfo], at now: Date) -> [KeyInfo] {
    keys.filter { key in
      key.level == "auto" || key.sessions?.contains(where: { $0.expires > now }) == true
    }
  }
  var body: some View {
    VStack(spacing: 14) {
      Picker("", selection: $tab) {
        Text(OverviewTab.access.title).tag(OverviewTab.access)
        Text(OverviewTab.expiry.title).tag(OverviewTab.expiry)
      }.labelsHidden().pickerStyle(.segmented)
      TimelineView(.periodic(from: .now, by: tab == .access ? 15 : 60)) { clock in
        let keys =
          tab == .access
          ? Self.active(store.keys, at: clock.date)
          : store.keys.filter { $0.provider == .gpg }.sorted { a, b in
            (a.expires.flatMap { $0 > 0 ? $0 : nil } ?? .max)
              < (b.expires.flatMap { $0 > 0 ? $0 : nil } ?? .max)
          }
        if keys.isEmpty {
          ContentUnavailableView(
            tr("No matching keys", "没有符合条件的密钥", "沒有符合條件的金鑰", "該当する鍵なし", "해당 키 없음"),
            systemImage: "key")
        } else {
          List(keys) { key in
            VStack(alignment: .leading, spacing: 6) {
              HStack {
                Text(key.name).font(.headline).lineLimit(1)
                Spacer()
                Button(tr("Details", "详情", "詳細資訊", "詳細", "상세 정보"), systemImage: "arrow.up.right") {
                  store.search = ""
                  store.filter = key.provider
                  store.selected = key.id
                  dismiss()
                }
              }
              Text(
                key.provider.title + " · " + key.roles.map(roleName).joined(separator: " / ")
                  + " · " + key.fingerprint.suffix(16)
              ).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
              if tab == .expiry {
                ExpiryLabel(key: key, now: clock.date)
              } else {
                access(key, now: clock.date)
              }
            }.padding(.vertical, 6)
          }.listStyle(.inset)
        }
      }
      if store.inventory?.warnings.isEmpty == false {
        Text(
          tr(
            "Some entries could not be checked. Review library warnings.", "部分条目无法检查，请查看密钥库警告。",
            "部分項目無法檢查，請查看警告。", "一部の項目を確認できません。", "일부 항목을 확인하지 못했습니다.")
        ).foregroundStyle(.orange)
      }
      HStack {
        Button(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침")) { store.refresh() }
        if store.busy { ProgressView().controlSize(.small) }
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }.buttonStyle(.bordered).padding(20).frame(width: 625, height: 485).disabled(store.busy)
      .interactiveDismissDisabled(store.busy)
      .onAppear { store.refresh() }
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
      if !temporary, let group = key.policyGroup, group != "job", let name = key.policyName {
        Button(
          tr(
            "Require approval every time (L2)", "改为每次验证（L2）", "改為每次驗證（L2）", "毎回確認 (L2)",
            "항상 승인 (L2)")
        ) {
          store.perform(["policy", "set", group, name, "always"])
        }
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
          store.perform([key.provider.rawValue, "lock"])
        }
      }
    }
  }
}

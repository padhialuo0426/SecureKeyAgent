// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct PolicyControl: View {
  let key: KeyInfo
  let store: Library
  var body: some View {
    if key.policyGroup != nil {
      VStack(alignment: .leading, spacing: 7) {
        if key.level == "auto" {
          Menu(policyName("auto")) {
            PolicyActions(key: key, store: store)
          }
          .menuStyle(.button)
          .menuIndicator(.hidden)
          .buttonStyle(UnattendedMenuStyle(persistent: key.temporaryGrant != true))
          .fixedSize()
          .accessibilityLabel(policyName("auto"))
          if key.provider == .enclave {
            Text(
              key.temporaryGrant == true
                ? tr(
                  "Temporary · until the app closes", "临时 · 退出应用时结束", "暫時 · 結束應用程式即失效", "アプリ終了時まで",
                  "앱 종료 시까지")
                : tr(
                  "Persistent policy · macOS may require approval", "永久策略 · macOS 仍可要求认证",
                  "永久政策 · 系統仍可要求認證", "永続設定 · OS の承認が必要な場合あり", "영구 정책 · macOS 인증이 필요할 수 있음")
            )
            .font(.callout)
          } else {
            Text(
              key.temporaryGrant == true
                ? tr(
                  "Temporary · until revoked or restarted", "临时 · 撤销或重启后结束", "暫時 · 撤銷或重新啟動後結束",
                  "一時的 · 取り消しまたは再起動まで", "임시 · 해제 또는 재시작까지")
                : tr(
                  "Persistent · stays active after restart", "永久 · 重启后仍然生效", "永久 · 重新啟動後仍有效",
                  "永続 · 再起動後も有効", "영구 · 재시작 후에도 유지")
            )
            .font(.callout)
          }
        } else {
          Menu {
            PolicyActions(key: key, store: store)
          } label: {
            Label(policyName(key.level), systemImage: "lock.shield")
              .foregroundStyle(.primary).labelStyle(.titleAndIcon)
          }
          .menuStyle(.button).buttonStyle(.bordered).controlSize(.large)
          .fixedSize().foregroundStyle(.primary)
        }
        if key.level == "deny" {
          Text(
            tr(
              "Private operations are blocked. Change the policy to use this key.",
              "当前禁止私钥操作，修改访问策略后可用。", "目前禁止私鑰操作，變更存取政策後可用。",
              "秘密鍵操作は禁止されています。ポリシーを変更してください。", "키 사용이 차단되었습니다. 정책을 변경하세요.")
          ).font(.callout)
        }
      }
    }
  }
}

struct PolicyActions: View {
  let key: KeyInfo
  let store: Library
  var body: some View {
    if let group = key.policyGroup, key.policyName != nil {
      Button(policyName("auto") + "…", systemImage: "lock.open.fill") {
        store.confirm(.temporary, key: key)
      }.disabled(key.isRevoked)
      let levels =
        group == "job"
        ? ["deny"] : (key.supportsSession ? ["session", "always", "deny"] : ["always", "deny"])
      ForEach(levels, id: \.self) { level in
        Button {
          store.perform(["policy", key.id, level])
        } label: {
          if key.level == level {
            Label(policyName(level), systemImage: "checkmark")
          } else {
            Text(policyName(level))
          }
        }
      }
      if group != "job" {
        Divider()
        Button(tr("Inherit default", "继承默认策略", "繼承預設政策", "既定値を継承", "기본값 상속")) {
          store.perform(["policy", key.id, "--reset"])
        }
      }
    }
  }
}

extension Color {
  static func unattended(scheme: ColorScheme, contrast: ColorSchemeContrast) -> Color {
    if scheme == .dark {
      return contrast == .increased
        ? Color(red: 1, green: 0.91, blue: 0.51) : Color(red: 1, green: 0.82, blue: 0.29)
    }
    return contrast == .increased
      ? Color(red: 0.35, green: 0.22, blue: 0) : Color(red: 0.47, green: 0.32, blue: 0)
  }

}

// Style the menu button itself so macOS cannot replace the warning colors
// with the standard bordered menu's foreground and disclosure indicator.
private struct UnattendedMenuStyle: ButtonStyle {
  let persistent: Bool
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
  @Environment(\.isEnabled) private var enabled

  private var accent: Color {
    if persistent {
      return scheme == .dark
        ? Color(red: 1.0, green: 0.36, blue: 0.34)
        : Color(red: 0.85, green: 0.14, blue: 0.14)
    }
    return scheme == .dark
      ? Color(red: 1.0, green: 0.80, blue: 0.12)
      : Color(red: 0.78, green: 0.50, blue: 0.0)
  }

  private var fill: Color {
    if persistent {
      return Color.red.opacity(scheme == .dark ? 0.22 : 0.12)
    }
    return scheme == .dark
      ? Color(red: 0.25, green: 0.21, blue: 0.11)
      : Color(red: 1, green: 0.95, blue: 0.81)
  }

  func makeBody(configuration: Configuration) -> some View {
    HStack(spacing: 7) {
      Image(systemName: "lock.open.fill")
      Text(policyName("auto"))
      Image(systemName: "chevron.down").font(.caption.weight(.semibold))
    }
    .font(.body.weight(.medium))
    .foregroundStyle(enabled ? accent : Color.secondary)
    .padding(.horizontal, 12).padding(.vertical, 6)
    .background(enabled ? fill : Color.secondary.opacity(0.12), in: Capsule())
    .overlay {
      Capsule().strokeBorder(
        accent.opacity(contrast == .increased || configuration.isPressed ? 1 : 0.45))
    }
    .scaleEffect(configuration.isPressed ? 0.98 : 1)
    .contentShape(Capsule())
  }
}

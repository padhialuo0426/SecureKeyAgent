// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct PolicyControl: View {
  let key: KeyInfo
  let apply: ([String]) -> Void

  var body: some View {
    if let group = key.policyGroup, let name = key.policyName {
      if group == "job" {
        if key.level == "auto" {
          UnattendedLabel()
        } else {
          Label(policyName(key.level), systemImage: "lock.shield")
        }
      } else if key.level == "auto" {
        Menu {
          actions(group, name)
        } label: {
          UnattendedLabel(interactive: true)
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
      } else {
        Menu {
          actions(group, name)
        } label: {
          Label(policyName(key.level), systemImage: "lock.shield")
        }.fixedSize()
      }
    }
  }

  @ViewBuilder private func actions(_ group: String, _ name: String) -> some View {
    let levels =
      ["ssh", "gpg"].contains(group) ? ["session", "always", "deny"] : ["always", "deny"]
    ForEach(levels, id: \.self) { level in
      Button(policyName(level)) { apply(["policy", "set", group, name, level]) }
    }
    Button(tr("Inherit default", "继承默认策略", "繼承預設政策", "既定値を継承", "기본값 상속")) {
      apply(["policy", "reset", group, name])
    }
  }
}

struct UnattendedLabel: View {
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
  var interactive = false
  private var gold: Color {
    if scheme == .dark {
      return contrast == .increased
        ? Color(red: 1, green: 0.91, blue: 0.51) : Color(red: 1, green: 0.82, blue: 0.29)
    }
    return contrast == .increased
      ? Color(red: 0.35, green: 0.22, blue: 0) : Color(red: 0.47, green: 0.32, blue: 0)
  }

  var body: some View {
    HStack(spacing: 6) {
      Label(policyName("auto"), systemImage: "lock.open.fill").labelStyle(.titleAndIcon)
      if interactive {
        Image(systemName: "chevron.down").font(.caption.weight(.semibold)).accessibilityHidden(true)
      }
    }
    .font(.body.weight(.medium))
    .foregroundStyle(gold)
    .padding(.horizontal, 10).padding(.vertical, 4)
    .background(Color.yellow.opacity(scheme == .dark ? 0.09 : 0.15), in: Capsule())
    .contentShape(Capsule())
  }
}

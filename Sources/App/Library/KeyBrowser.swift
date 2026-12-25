// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

enum ColumnLayout {
  static let sidebarKey = "sidebarColumnWidth"
  static let contentKey = "contentColumnWidth"
  static let sidebarRange: ClosedRange<CGFloat> = 185...260
  static let contentRange: ClosedRange<CGFloat> = 215...440
  static let defaultSidebar: CGFloat = 204
  static let defaultContent: CGFloat = 272

  static func load(
    _ key: String, default fallback: CGFloat, range: ClosedRange<CGFloat>,
    defaults: UserDefaults = .standard
  ) -> CGFloat {
    guard defaults.object(forKey: key) != nil else { return fallback }
    let stored = CGFloat(defaults.double(forKey: key))
    guard stored.isFinite else { return fallback }
    return min(max(stored, range.lowerBound), range.upperBound)
  }

  static func save(
    _ width: CGFloat, forKey key: String, range: ClosedRange<CGFloat>,
    defaults: UserDefaults = .standard
  ) {
    guard width.isFinite, width >= range.lowerBound - 1, width <= range.upperBound + 1 else {
      return
    }
    let clamped = min(max(width.rounded(), range.lowerBound), range.upperBound)
    if defaults.object(forKey: key) == nil
      || abs(CGFloat(defaults.double(forKey: key)) - clamped) >= 1
    {
      defaults.set(Double(clamped), forKey: key)
    }
  }
}

struct KeyBrowser: View {
  @Bindable var store: Library
  let defaults: UserDefaults
  @ViewState private var restored = false
  @ViewState private var initialContentWidth: CGFloat

  init(store: Library, defaults: UserDefaults = .standard) {
    self.store = store
    self.defaults = defaults
    _initialContentWidth = State(
      initialValue: ColumnLayout.load(
        ColumnLayout.contentKey, default: ColumnLayout.defaultContent,
        range: ColumnLayout.contentRange, defaults: defaults))
  }

  var body: some View {
    HSplitView {
      KeyListColumn(store: store)
        .frame(
          minWidth: ColumnLayout.contentRange.lowerBound,
          idealWidth: initialContentWidth,
          maxWidth: ColumnLayout.contentRange.upperBound
        )
        .background {
          SplitWidthRestorer(targetWidth: initialContentWidth) {
            restored = true
          }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
          guard restored else { return }
          ColumnLayout.save(
            width, forKey: ColumnLayout.contentKey, range: ColumnLayout.contentRange,
            defaults: defaults)
        }
      KeyDetailColumn(store: store)
        .frame(minWidth: 360, maxWidth: .infinity)
    }
  }
}

private struct SplitWidthRestorer: NSViewRepresentable {
  let targetWidth: CGFloat
  let onRestored: @MainActor () -> Void

  func makeCoordinator() -> Coordinator { Coordinator(targetWidth: targetWidth, onRestored: onRestored) }

  func makeNSView(context: Context) -> RestorerView {
    let view = RestorerView()
    view.onAttach = { [weak coordinator = context.coordinator] attached in
      coordinator?.applyIfNeeded(from: attached)
    }
    return view
  }

  func updateNSView(_ nsView: RestorerView, context: Context) {
    context.coordinator.applyIfNeeded(from: nsView)
  }

  @MainActor
  final class Coordinator {
    let targetWidth: CGFloat
    let onRestored: @MainActor () -> Void
    private var didApply = false

    init(targetWidth: CGFloat, onRestored: @escaping @MainActor () -> Void) {
      self.targetWidth = targetWidth
      self.onRestored = onRestored
    }

    func applyIfNeeded(from view: NSView) {
      guard !didApply, view.window != nil else { return }
      var current: NSView? = view.superview
      while let candidate = current {
        if let split = candidate as? NSSplitView, split.arrangedSubviews.count == 2 {
          didApply = true
          let width = targetWidth
          let notify = onRestored
          DispatchQueue.main.async {
            let leadingInset = split.arrangedSubviews[0].safeAreaInsets.left
            let target = leadingInset + width
            let current = split.arrangedSubviews[0].frame.width
            if abs(current - target) >= 1 {
              NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0
                split.setPosition(target, ofDividerAt: 0)
                split.layoutSubtreeIfNeeded()
              }
            }
            notify()
          }
          return
        }
        current = candidate.superview
      }
    }
  }

  final class RestorerView: NSView {
    var onAttach: ((NSView) -> Void)?
    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      if window != nil { onAttach?(self) }
    }
  }
}

struct KeyListColumn: View {
  @Bindable var store: Library
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast

  var body: some View {
    List(selection: $store.selected) {
      ForEach(store.visible) { key in
        KeyRow(key: key, scheme: scheme, contrast: contrast)
          .tag(key.id)
          .listRowInsets(EdgeInsets(top: 4, leading: 10, bottom: 4, trailing: 10))
          .contextMenu { KeyContextMenu(key: key, store: store) }
      }
    }
    .listStyle(.inset)
    .environment(\.defaultMinListRowHeight, 48)
    .onChange(of: store.visible.map(\.id)) {
      if let selected = store.selected, !store.visible.contains(where: { $0.id == selected }) {
        store.selected = nil
      }
    }
  }
}

struct KeyDetailColumn: View {
  let store: Library

  var body: some View {
    // Keep the split pane's view identity stable across selection and empty states.
    VStack(spacing: 0) {
      if let key = store.current {
        Inspector(store: store, key: key).id(key.id)
      } else {
        NoSelectionView(store: store)
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }
}

private struct NoSelectionView: View {
  let store: Library

  private var summary: String {
    let visible = store.visible
    let count = visible.count
    let unattended = visible.filter { $0.level == "auto" }.count
    let countText = tr(
      count == 1 ? "1 key in this view" : "\(count) keys in this view",
      "当前视图共 \(count) 把密钥", "目前檢視共 \(count) 把金鑰", "現在の表示：\(count) 件の鍵", "현재 보기 키 \(count)개")
    guard unattended > 0 else { return countText }
    return countText + " · "
      + tr(
        "\(unattended) unattended (L0)", "\(unattended) 把处于无人值守（L0）", "\(unattended) 把為無人值守（L0）",
        "\(unattended) 件が無人利用 (L0)", "무인 사용(L0) \(unattended)개")
  }

  var body: some View {
    ContentUnavailableView {
      Label(
        tr("No Key Selected", "未选择密钥", "未選擇金鑰", "鍵が選択されていません", "선택된 키 없음"),
        systemImage: "key.viewfinder"
      )
    } description: {
      VStack(spacing: 6) {
        Text(
          tr(
            "Select a key from the list to view its fingerprint, access policy and actions.",
            "从左侧列表选择一把密钥，即可查看指纹、访问策略和导出操作。",
            "從左側清單選擇一把金鑰，即可檢視指紋、存取政策與匯出操作。",
            "左のリストから鍵を選択すると、指紋、アクセス設定、操作を確認できます。",
            "왼쪽 목록에서 키를 선택하면 지문, 접근 정책 및 내보내기 옵션을 확인할 수 있습니다."))
        Text(summary)
          .font(.callout)
          .foregroundStyle(.tertiary)
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }
}

enum KeyPolicyIndicator: Equatable {
  case l0Temporary
  case l0Persistent
  case protected(String)
  case blocked

  static func forKey(_ key: KeyInfo) -> Self {
    switch key.level {
    case "auto":
      return key.temporaryGrant == true ? .l0Temporary : .l0Persistent
    case "deny":
      return .blocked
    default:
      return .protected(key.level)
    }
  }

  var symbolName: String {
    switch self {
    case .l0Temporary, .l0Persistent: "lock.open.fill"
    case .protected: "lock.shield.fill"
    case .blocked: "lock.fill"
    }
  }

  var helpText: String {
    switch self {
    case .l0Temporary:
      policyName("auto") + " · " + tr("Temporary", "临时", "暫時", "一時的", "임시")
    case .l0Persistent:
      policyName("auto") + " · " + tr("Persistent", "永久", "永久", "永続", "영구")
    case .protected(let level):
      policyName(level)
    case .blocked:
      policyName("deny")
    }
  }

  func color(scheme: ColorScheme, contrast: ColorSchemeContrast) -> Color {
    let dark = scheme == .dark
    switch self {
    case .l0Temporary:
      return dark
        ? Color(red: 1.0, green: 0.80, blue: 0.10)
        : Color(red: 0.85, green: 0.55, blue: 0.0)
    case .l0Persistent:
      return dark
        ? Color(red: 1.0, green: 0.30, blue: 0.28)
        : Color(red: 0.88, green: 0.14, blue: 0.14)
    case .protected:
      return dark
        ? Color(red: 0.24, green: 0.84, blue: 0.48)
        : Color(red: 0.10, green: 0.64, blue: 0.32)
    case .blocked:
      return dark
        ? Color(red: 0.62, green: 0.64, blue: 0.68)
        : Color(red: 0.45, green: 0.47, blue: 0.52)
    }
  }
}

private struct KeyRow: View {
  let key: KeyInfo
  let scheme: ColorScheme
  let contrast: ColorSchemeContrast

  private var expiryStatus: ExpiryStatus {
    guard key.provider == .gpg, !key.isRevoked else { return .never }
    return ExpiryStatus.status(key.expires, now: .now)
  }

  private var subtitle: String {
    if key.provider == .gpg {
      let roles = key.roles.map(roleName).joined(separator: " · ")
      let base = (key.parent == nil ? "" : "↳ ") + key.algorithm
      return roles.isEmpty ? base : base + " · " + roles
    }
    return key.algorithm
  }

  var body: some View {
    let indicator = KeyPolicyIndicator.forKey(key)
    HStack(spacing: 10) {
      Emblem(provider: key.provider, size: 30)
        .overlay(alignment: .bottomTrailing) {
          if key.isRevoked {
            Image(systemName: "xmark.seal.fill")
              .symbolRenderingMode(.palette)
              .foregroundStyle(.white, Color.red)
              .accessibilityLabel(ExpiryLabel.revoked)
          }
        }
      VStack(alignment: .leading, spacing: 2) {
        Text(key.name).fontWeight(.medium).lineLimit(1)
        Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
      }
      .fixedSize(horizontal: false, vertical: true)
      .layoutPriority(1)
      Spacer(minLength: 4)
      HStack(spacing: 5) {
        if expiryStatus.warning {
          Image(systemName: "calendar.badge.exclamationmark")
            .font(.caption)
            .foregroundStyle(expiryStatus == .expired ? Color.removalText : Color.orange)
            .help(expiryStatus.title)
            .accessibilityLabel(expiryStatus.title)
        }
        Image(systemName: indicator.symbolName)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(indicator.color(scheme: scheme, contrast: contrast))
          .help(indicator.helpText)
          .accessibilityLabel(indicator.helpText)
      }
      .fixedSize()
    }
    .frame(minHeight: 38, alignment: .center)
    .padding(.leading, key.parent == nil ? 0 : 12)
    .padding(.vertical, 4)
    .contentShape(.rect)
    .help(key.name + " · " + key.algorithm)
  }
}

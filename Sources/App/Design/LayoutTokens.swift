// SPDX-License-Identifier: Apache-2.0
import SwiftUI

/// Centralized Apple HIG Layout design tokens for consistent visual hierarchy,
/// grouping, alignment, spacing, and resizable-window proportions.
enum Layout {
  static let xs: CGFloat = 6
  static let sm: CGFloat = 10
  static let md: CGFloat = 14
  static let lg: CGFloat = 20
  static let xl: CGFloat = 24
  static let cardPadding: CGFloat = 14
  static let cardRadius: CGFloat = 12
  static let inspectorMaxWidth: CGFloat = 680
}

/// Semantic grouped section card following Apple HIG Layout grouping & spacing guidelines.
struct InspectorSection<HeaderAccessory: View, Content: View>: View {
  let title: String
  let systemImage: String?
  @ViewBuilder let accessory: () -> HeaderAccessory
  @ViewBuilder let content: () -> Content

  init(
    _ title: String,
    systemImage: String? = nil,
    @ViewBuilder accessory: @escaping () -> HeaderAccessory = { EmptyView() },
    @ViewBuilder content: @escaping () -> Content
  ) {
    self.title = title
    self.systemImage = systemImage
    self.accessory = accessory
    self.content = content
  }

  var body: some View {
    VStack(alignment: .leading, spacing: Layout.sm) {
      HStack(alignment: .firstTextBaseline, spacing: Layout.xs) {
        if let systemImage {
          Label(title, systemImage: systemImage)
            .font(.subheadline.bold())
            .foregroundStyle(.secondary)
        } else {
          Text(title)
            .font(.subheadline.bold())
            .foregroundStyle(.secondary)
        }
        Spacer(minLength: Layout.xs)
        accessory()
      }
      content()
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(Layout.cardPadding)
    .background(.quaternary.opacity(0.32), in: RoundedRectangle(cornerRadius: Layout.cardRadius))
    .overlay {
      RoundedRectangle(cornerRadius: Layout.cardRadius)
        .strokeBorder(.quaternary.opacity(0.7))
    }
  }
}

/// Compact semantic capsule badge for metadata, compatibility, expiry, and storage states.
struct StatusPill: View {
  let text: String
  let systemImage: String
  var tint: Color = .secondary

  var body: some View {
    Label(text, systemImage: systemImage)
      .font(.caption)
      .lineLimit(1)
      .foregroundStyle(tint)
      .padding(.horizontal, 8)
      .padding(.vertical, 3)
      .background(tint.opacity(0.12), in: Capsule())
      .overlay {
        Capsule().strokeBorder(tint.opacity(0.25))
      }
  }
}

/// Adaptive horizontal flow layout that wraps badges/host chips cleanly across window resizes.
struct FlowLayout: SwiftUI.Layout {
  var spacing: CGFloat = 6
  var rowSpacing: CGFloat = 6

  func sizeThatFits(
    proposal: ProposedViewSize, subviews: Subviews, cache: inout ()
  ) -> CGSize {
    let maxWidth = proposal.width ?? .infinity
    let childProposal = ProposedViewSize(width: maxWidth.isFinite ? maxWidth : nil, height: nil)
    var x: CGFloat = 0
    var y: CGFloat = 0
    var rowHeight: CGFloat = 0
    var usedWidth: CGFloat = 0

    for subview in subviews {
      let size = subview.sizeThatFits(childProposal)
      let width = maxWidth.isFinite ? min(size.width, maxWidth) : size.width
      if x > 0 && x + width > maxWidth {
        x = 0
        y += rowHeight + rowSpacing
        rowHeight = 0
      }
      x += width + spacing
      usedWidth = max(usedWidth, x - spacing)
      rowHeight = max(rowHeight, size.height)
    }
    return CGSize(width: min(usedWidth, maxWidth), height: y + rowHeight)
  }

  func placeSubviews(
    in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()
  ) {
    let childProposal = ProposedViewSize(width: bounds.width, height: nil)
    var x = bounds.minX
    var y = bounds.minY
    var rowHeight: CGFloat = 0

    for subview in subviews {
      let size = subview.sizeThatFits(childProposal)
      let width = min(size.width, bounds.width)
      if x > bounds.minX && x + width > bounds.maxX {
        x = bounds.minX
        y += rowHeight + rowSpacing
        rowHeight = 0
      }
      subview.place(
        at: CGPoint(x: x, y: y),
        proposal: ProposedViewSize(width: width, height: size.height))
      x += width + spacing
      rowHeight = max(rowHeight, size.height)
    }
  }
}

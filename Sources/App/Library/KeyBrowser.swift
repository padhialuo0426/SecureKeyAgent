// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct KeyBrowser: View {
  @Bindable var store: Library

  var body: some View {
    HSplitView {
      List(selection: $store.selected) {
        ForEach(store.visible) { k in
          HStack(spacing: 10) {
            Emblem(provider: k.provider, size: 32)
              .overlay(alignment: .bottomTrailing) {
                if k.isRevoked {
                  Image(systemName: "xmark.seal.fill").symbolRenderingMode(.palette)
                    .foregroundStyle(.white, Color.red).accessibilityLabel(ExpiryLabel.revoked)
                }
              }
            VStack(alignment: .leading, spacing: 3) {
              Text(k.name).fontWeight(.medium).lineLimit(1)
              Text((k.parent == nil ? "" : "↳ ") + k.algorithm).font(.caption)
                .foregroundStyle(.secondary).lineLimit(2)
            }
          }.padding(.vertical, 6).contentShape(Rectangle()).tag(k.id)
            .help(k.name + " · " + k.algorithm)
            .contextMenu { KeyContextMenu(key: k, store: store) }
        }
      }.listStyle(.inset).frame(minWidth: 190, idealWidth: 265, maxWidth: .infinity)
        .onChange(of: store.visible.map(\.id), initial: true) {
          if let current = store.current, store.selected != current.id {
            store.selected = current.id
          }
        }
      // Keep the split pane stable. Only the inspector resets when the selection changes.
      VStack(spacing: 0) {
        if let key = store.current { Inspector(store: store, key: key).id(key.id) }
      }.frame(minWidth: 335, idealWidth: 500, maxWidth: .infinity)
    }
  }
}

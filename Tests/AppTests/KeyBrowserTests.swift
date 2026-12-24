// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI
import Testing

@testable import KeyManager

@MainActor
@Test func keySelectionKeepsTheDraggedDividerAndPersistsColumnWidth() async throws {
  _ = NSApplication.shared
  let suite = "test.columns." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }

  let keys = [
    KeyInfo(
      "ssh:work", .ssh, "work", "Ed25519", "SHA256:sample", ["sign"], "ssh", "auto",
      policyGroup: "ssh", policyName: "work"),
    KeyInfo(
      "gpg:demo", .gpg, "Example <demo@example.invalid>", "Brainpool P-512",
      String(repeating: "A", count: 64), ["cert", "sign"], "gpg", "session",
      policyGroup: "gpg", policyName: "demo"),
    KeyInfo(
      "named:test", .ssh, "test", "RSA", "SHA256:example", ["sign"], "named", "always",
      policyGroup: "named", policyName: "test"),
  ]
  func makeStore() -> Library {
    let store = Library()
    store.inventory = Inventory(
      keys: keys, algorithms: [:], warnings: [], sshMinutes: 10,
      gpgMinutes: 10, defaultLevel: "session")
    return store
  }
  func layout(_ view: NSView) async throws {
    view.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(80))
    view.layoutSubtreeIfNeeded()
  }
  func innerSplitView(in view: NSView) -> NSSplitView? {
    var all = [NSSplitView]()
    func walk(_ current: NSView) {
      if let split = current as? NSSplitView { all.append(split) }
      for child in current.subviews { walk(child) }
    }
    walk(view)
    return all.last
  }

  let store = makeStore()
  let host = NSHostingView(rootView: LibraryView(store: store, defaults: defaults))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1040, height: 680),
    styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
    defer: false)
  window.toolbar = NSToolbar(identifier: "test-toolbar")
  window.toolbarStyle = .unified
  window.isReleasedWhenClosed = false
  window.contentView = host

  try await layout(host)
  try await layout(host)
  let split = try #require(innerSplitView(in: host))
  try #require(split.arrangedSubviews.count == 2)

  // Inner divider must stay strictly below the top toolbar safe area.
  let splitInWindow = split.convert(split.bounds, to: nil)
  #expect(splitInWindow.maxY <= window.contentLayoutRect.maxY + 0.5)

  let targetWidth: CGFloat = 340
  let leadingInset = split.arrangedSubviews[0].safeAreaInsets.left
  split.setPosition(leadingInset + targetWidth, ofDividerAt: 0)
  try await layout(host)
  let dragged = split.arrangedSubviews[0].frame.width - leadingInset
  try #require(abs(dragged - targetWidth) <= 2)

  // Selecting keys or clearing selection must never shift the dragged divider.
  for id in [keys[1].id, keys[2].id, nil, keys[0].id] {
    store.selected = id
    try await layout(host)
    #expect(store.current?.id == id)
    let currentWidth = split.arrangedSubviews[0].frame.width - split.arrangedSubviews[0].safeAreaInsets.left
    #expect(abs(currentWidth - dragged) <= 2)
  }
  window.close()

  // Reopen in a fresh window and verify the dragged width is restored automatically.
  let reopenedHost = NSHostingView(rootView: LibraryView(store: makeStore(), defaults: defaults))
  let reopenedWindow = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1040, height: 680),
    styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
    defer: false)
  reopenedWindow.toolbar = NSToolbar(identifier: "test-toolbar-2")
  reopenedWindow.toolbarStyle = .unified
  reopenedWindow.isReleasedWhenClosed = false
  reopenedWindow.contentView = reopenedHost
  defer { reopenedWindow.close() }

  try await layout(reopenedHost)
  let reopenedSplit = try #require(innerSplitView(in: reopenedHost))
  let reopenedWidth =
    reopenedSplit.arrangedSubviews[0].frame.width
    - reopenedSplit.arrangedSubviews[0].safeAreaInsets.left
  #expect(abs(reopenedWidth - dragged) <= 2)
}

// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI
import Testing

@testable import KeyManager

@MainActor
@Test func keySelectionKeepsTheDraggedDivider() async throws {
  _ = NSApplication.shared
  let store = Library()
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
  store.inventory = Inventory(
    keys: keys, algorithms: [:], warnings: [], sshMinutes: 10,
    gpgMinutes: 10, defaultLevel: "session")
  let host = NSHostingView(rootView: KeyBrowser(store: store))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 860, height: 600),
    styleMask: [.titled, .resizable], backing: .buffered, defer: false)
  window.isReleasedWhenClosed = false
  window.contentView = host
  defer { window.close() }

  func layout() async throws {
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(40))
    host.layoutSubtreeIfNeeded()
  }
  func splitView(in view: NSView) -> NSSplitView? {
    if let split = view as? NSSplitView { return split }
    for child in view.subviews {
      if let split = splitView(in: child) { return split }
    }
    return nil
  }
  try await layout()
  let split = try #require(splitView(in: host))
  try #require(split.arrangedSubviews.count == 2)
  for (width, position) in [(860, 315), (760, 250), (980, 435)] {
    window.setContentSize(NSSize(width: width, height: 600))
    try await layout()
    split.setPosition(CGFloat(position), ofDividerAt: 0)
    try await layout()
    let before = split.arrangedSubviews[0].frame.width
    try #require(abs(before - CGFloat(position)) <= 1)
    for key in [keys[1], keys[2], keys[0]] {
      store.selected = key.id
      try await layout()
      #expect(store.current?.id == key.id)
      #expect(splitView(in: host) === split)
      #expect(abs(split.arrangedSubviews[0].frame.width - before) <= 1)
    }
  }
}

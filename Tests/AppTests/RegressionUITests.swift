// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI
import Testing

@testable import KeyManager

@MainActor
private func findSubviews<T: NSView>(of type: T.Type, in root: NSView) -> [T] {
  var result: [T] = []
  func walk(_ view: NSView) {
    if let match = view as? T { result.append(match) }
    for child in view.subviews { walk(child) }
  }
  walk(root)
  return result
}

@MainActor
private func makeSampleKeys() -> [KeyInfo] {
  let primaryFP = String(repeating: "A", count: 40)
  let signFP = String(repeating: "B", count: 40)
  let encFP = String(repeating: "C", count: 64)
  return [
    KeyInfo(
      "ssh:id_ecdsa", .ssh, "id_ecdsa", "ECDSA P-521", "SHA256:ecdsa12345678",
      ["sign", "auth"], "ssh", "auto", policyGroup: "ssh", policyName: "id_ecdsa"),
    KeyInfo(
      "ssh:id_mldsa44", .ssh, "id_mldsa44_ed25519", "ML-DSA-44 + Ed25519",
      "SHA256:mldsa12345678", ["sign", "auth"], "ssh", "auto",
      policyGroup: "ssh", policyName: "id_mldsa44"),
    KeyInfo(
      "gpg:" + primaryFP, .gpg, "Alex Chen <alex@acme.dev>", "Brainpool P-512", primaryFP,
      ["cert"], "gpg", "session", expires: Int(Date().addingTimeInterval(86400 * 180).timeIntervalSince1970),
      policyGroup: "gpg", policyName: primaryFP),
    KeyInfo(
      "gpg:" + signFP, .gpg, "Alex Chen <alex@acme.dev>", "Brainpool P-512", signFP,
      ["sign"], "gpg", "session", parent: primaryFP,
      expires: Int(Date().addingTimeInterval(86400 * 180).timeIntervalSince1970),
      policyGroup: "gpg", policyName: signFP),
    KeyInfo(
      "gpg:" + encFP, .gpg, "Alex Chen <alex@acme.dev>", "ML-KEM-1024 + Brainpool P-512", encFP,
      ["encr"], "gpg", "session", parent: primaryFP,
      expires: Int(Date().addingTimeInterval(86400 * 180).timeIntervalSince1970),
      policyGroup: "gpg", policyName: encFP),
    KeyInfo(
      "enclave:hw_ssh", .enclave, "hw_ssh", "P-256 · ECDSA", "SHA256:enclave12345",
      ["sign"], "enclave", "always", policyGroup: "enclave", policyName: "hw_ssh"),
  ]
}

@MainActor
@Test func keyListRowsNeverSquishBelowMinimumHeight() async throws {
  _ = NSApplication.shared
  let suite = "test.rowheight." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }

  let keys = makeSampleKeys()
  let store = Library()
  store.inventory = Inventory(
    keys: keys, algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")

  let host = NSHostingView(rootView: LibraryView(store: store, defaults: defaults))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1040, height: 690),
    styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
    defer: false)
  window.toolbar = NSToolbar(identifier: "test-rowheight-toolbar")
  window.toolbarStyle = .unified
  window.isReleasedWhenClosed = false
  window.contentView = host
  defer { window.close() }

  func settle() async throws {
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(100))
    host.layoutSubtreeIfNeeded()
  }

  try await settle()

  // Find the key list NSTableView (the one displaying all 6 sample keys, not the sidebar).
  let tables = findSubviews(of: NSTableView.self, in: host)
  let keyTable = try #require(tables.first { $0.numberOfRows == keys.count })

  // Verify every single row has full height (>= 44pt), never squished to macOS's 22pt default.
  for row in 0..<keyTable.numberOfRows {
    let rect = keyTable.rect(ofRow: row)
    #expect(rect.height >= 44, "Row \(row) squished to \(rect.height)pt")
  }

  // Trigger selection changes, deselection, and inventory refresh; verify row heights stay intact.
  store.selected = keys[0].id
  try await settle()
  store.selected = nil
  try await settle()
  store.inventory = Inventory(
    keys: keys, algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")
  try await settle()

  for row in 0..<keyTable.numberOfRows {
    let rect = keyTable.rect(ofRow: row)
    #expect(rect.height >= 44, "Row \(row) squished after reload to \(rect.height)pt")
  }
}

@MainActor
@Test func toolbarSearchItemIsConfiguredAgainstCollapse() async throws {
  _ = NSApplication.shared
  let suite = "test.searchbar." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }

  let store = Library()
  store.inventory = Inventory(
    keys: makeSampleKeys(), algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")

  let host = NSHostingView(rootView: LibraryView(store: store, defaults: defaults))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1040, height: 690),
    styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
    defer: false)
  window.isReleasedWhenClosed = false
  window.contentView = host
  window.makeKeyAndOrderFront(nil)
  defer { window.close() }

  host.layoutSubtreeIfNeeded()
  try await Task.sleep(for: .milliseconds(150))
  host.layoutSubtreeIfNeeded()

  let searchItem = try #require(
    window.toolbar?.items.compactMap { $0 as? NSSearchToolbarItem }.first)
  #expect(searchItem.visibilityPriority.rawValue >= NSToolbarItem.VisibilityPriority.high.rawValue)
  #expect(searchItem.preferredWidthForSearchField >= 200)
  #expect(searchItem.searchField.contentCompressionResistancePriority(for: .horizontal) == .required)
}

@MainActor
@Test func filteringAndSearchingAcrossProvidersKeepSelectionConsistent() {
  let store = Library()
  let keys = makeSampleKeys()
  store.inventory = Inventory(
    keys: keys, algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")

  // Cross-provider post-quantum search finds both SSH ML-DSA and GPG ML-KEM.
  store.search = "ML-"
  #expect(store.visible.count == 2)
  #expect(Set(store.visible.map(\.provider)) == [.ssh, .gpg])

  // Filtering by Enclave returns only Enclave keys.
  store.search = ""
  store.filter = .enclave
  #expect(store.visible.count == 1)
  #expect(store.visible.first?.supportsEnclaveSSH == true)

  // Selecting a key that matches the active filter resolves store.current.
  store.selected = store.visible.first?.id
  #expect(store.current?.id == "enclave:hw_ssh")

  // Switching filter hides the previous selection from store.current.
  store.filter = .ssh
  #expect(store.current == nil)
}

@MainActor
@Test func l0WarningSeverityAndConfirmationContracts() {
  let keys = makeSampleKeys()
  let sshKey = keys[0]
  let enclaveKey = keys[5]

  let tempSSH = KeyAction(.temporary, key: sshKey, keys: keys)
  #expect(tempSSH.severity == .caution)
  #expect(tempSSH.challenge == "AUTO TEMPORARY")

  let persistSSH = KeyAction(.persistent, key: sshKey, keys: keys)
  #expect(persistSSH.severity == .danger)
  #expect(persistSSH.challenge == "AUTO PERSISTENT")

  let persistEnclave = KeyAction(.persistent, key: enclaveKey, keys: keys)
  #expect(persistEnclave.severity == .caution)
  #expect(persistEnclave.challenge == "AUTO PERSISTENT")

  let deleteSSH = KeyAction(.delete, key: sshKey, keys: keys)
  #expect(deleteSSH.severity == .danger)
  #expect(deleteSSH.challenge == String(sshKey.fingerprint.suffix(8)))
  #expect(deleteSSH.blocked == nil)
}

@MainActor
@Test func importViewKindsAndFilenameNormalization() {
  #expect(SSHImportView.Kind.allCases == [.ssh, .gpg, .contact, .fido])
  #expect(SSHImportView.suggestedName(for: URL(filePath: "/tmp/deploy_prod.pkcs8")) == "deploy_prod")
  #expect(SSHImportView.suggestedName(for: URL(filePath: "/tmp/---My Key!@#.pem")) == "my-key")
  #expect(
    SSHImportView.suggestedName(
      for: URL(filePath: "/tmp/" + String(repeating: "a", count: 80) + ".pem")
    ).count == 48)
}

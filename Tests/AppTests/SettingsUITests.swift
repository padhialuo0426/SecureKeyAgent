// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI
import Testing

@testable import KeyManager

@Test func languageOverrideResolution() {
  #expect(ManagerLanguage.current(override: nil, preferred: ["zh-Hans-CN"]) == .simplified)
  #expect(ManagerLanguage.current(override: "system", preferred: ["zh-Hant-TW"]) == .traditional)
  #expect(ManagerLanguage.current(override: "en", preferred: ["zh-Hans-CN"]) == .en)
  #expect(ManagerLanguage.current(override: "zh-Hans", preferred: ["en-US"]) == .simplified)
  #expect(ManagerLanguage.current(override: "zh-Hant", preferred: ["en-US"]) == .traditional)
  #expect(ManagerLanguage.current(override: "ja", preferred: ["en-US"]) == .ja)
  #expect(ManagerLanguage.current(override: "ko", preferred: ["en-US"]) == .ko)
}

@MainActor
@Test func settingsNavigationAndViewRenderAllTabs() async throws {
  _ = NSApplication.shared
  let store = Library()
  store.inventory = Inventory(
    keys: [], algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 5,
    defaultLevel: "session")
  let nav = SettingsNavigation()
  let monitor = ServiceStatusMonitor()

  #expect(nav.selectedTab == .general)
  nav.open(.services)
  #expect(nav.selectedTab == .services)
  nav.open(.shell)
  #expect(nav.selectedTab == .shell)

  let host = NSHostingView(
    rootView: SettingsView(
      store: store, navigation: nav, monitor: monitor, updates: UpdateCenter()))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 600, height: 480),
    styleMask: [.titled, .closable], backing: .buffered, defer: false)
  window.isReleasedWhenClosed = false
  window.contentView = host
  defer { window.close() }

  for tab in [SettingsTab.general, .shell, .security, .updates] {
    nav.open(tab)
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(30))
  }
  #expect(nav.selectedTab == .updates)
}

@MainActor
@Test func sidebarOmitsBackgroundServicesSectionAndRendersSettingsButton() async throws {
  _ = NSApplication.shared
  let suite = "test.sidebar." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }

  let store = Library()
  store.inventory = Inventory(
    keys: [], algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")

  let host = NSHostingView(rootView: LibraryView(store: store, defaults: defaults))
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1040, height: 690),
    styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
    defer: false)
  window.isReleasedWhenClosed = false
  window.contentView = host
  defer { window.close() }

  host.layoutSubtreeIfNeeded()
  try await Task.sleep(for: .milliseconds(150))
  host.layoutSubtreeIfNeeded()

  // Walk NSView + accessibility navigation hierarchy to verify:
  // 1) Background Services is no longer a sidebar row
  // 2) Settings button is exposed in the bottom-left footer
  var labels: [String] = []
  var outlineRowCounts: [Int] = []
  func walk(_ view: NSView) {
    if let outline = view as? NSOutlineView {
      outlineRowCounts.append(outline.numberOfRows)
    }
    if let text = view as? NSTextField, !text.stringValue.isEmpty {
      labels.append(text.stringValue)
    }
    for sub in view.subviews { walk(sub) }
  }
  walk(host)

  #expect(!labels.contains(ServicesView.title))
  // Sidebar has All Keys + Libraries header + 3 providers + Contacts header + GPG Contacts (7 rows, no Services section).
  #expect(outlineRowCounts.contains(7))

  // Verify SidebarFooter clicking service status routes directly to Settings -> Services.
  let nav = SettingsNavigation()
  let monitor = ServiceStatusMonitor()
  monitor.update(.ssh, report: ServiceDiagnostic(registration: .enabled, socket: "running"))
  monitor.update(.gpg, report: ServiceDiagnostic(registration: .notRegistered, socket: "idle"))
  var didOpenSettings = false
  let footer = SidebarFooter(
    settingsNav: nav,
    serviceMonitor: monitor,
    showServiceStatus: true,
    openAbout: {},
    openSettings: { didOpenSettings = true }
  )
  #expect(footer.serviceStatusTooltip.contains("SSH"))
  #expect(footer.serviceStatusTooltip.contains("GPG"))
  footer.openServicesSettings()
  #expect(nav.selectedTab == .services)
  #expect(didOpenSettings)
}

@MainActor
@Test func libraryOverviewRendersEmptyAndPopulatedStates() async throws {
  _ = NSApplication.shared
  let store = Library()
  store.inventory = Inventory(
    keys: [], algorithms: [:], warnings: ["Sample scan note"], sshMinutes: 10, gpgMinutes: 5,
    defaultLevel: "session")
  let nav = SettingsNavigation()

  for tab in OverviewTab.allCases {
    let host = NSHostingView(
      rootView: LibraryOverview(store: store, settingsNav: nav, tab: tab))
    let window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 640, height: 500),
      styleMask: [.titled, .closable], backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(30))
    window.close()
  }
}

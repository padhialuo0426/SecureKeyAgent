import KeyModel
// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct AboutCommands: Commands {
  let settingsNav: SettingsNavigation
  @Environment(\.openWindow) private var openWindow
  @Environment(\.openSettings) private var openSettings
  var body: some Commands {
    CommandGroup(replacing: .appInfo) {
      Button(AboutView.title) { openWindow(id: "about") }
      if ManagerBuild.production {
        Button(AboutView.checkForUpdatesTitle) {
          settingsNav.open(.updates)
          openSettings()
          Task { await UpdateCenter.shared.check(manual: true) }
        }
      }
    }
  }
}

/// Read the compiled artwork directly. The system app icon can still point
/// to a previous release after an in-place upgrade.
struct BundledAppIcon: View {
  let size: CGFloat

  static func load(from bundle: Bundle) -> NSImage? {
    guard let url = bundle.url(forResource: "Keys", withExtension: "icns") else { return nil }
    return NSImage(contentsOf: url)
  }

  private static let artwork = load(from: .main)

  var body: some View {
    Group {
      if let image = Self.artwork {
        Image(nsImage: image).resizable().scaledToFit()
      } else {
        Image(systemName: "key.fill").resizable().scaledToFit().foregroundStyle(.secondary)
      }
    }
    .frame(width: size, height: size)
    .accessibilityHidden(true)
  }
}

struct AboutView: View {
  static var title: String {
    tr(
      "About SecureKeyAgent", "关于 SecureKeyAgent", "關於 SecureKeyAgent",
      "SecureKeyAgent について", "SecureKeyAgent 정보")
  }
  static var checkForUpdatesTitle: String {
    tr("Check for Updates…", "检查更新…", "檢查更新…", "アップデートを確認…", "업데이트 확인…")
  }
  static let repository = GitHubRelease.website
  let settingsNav: SettingsNavigation
  @Environment(\.openSettings) private var openSettings
  @ViewState private var showingLicense = false

  init(settingsNav: SettingsNavigation = SettingsNavigation()) {
    self.settingsNav = settingsNav
  }
  static let release =
    Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Dev"
  private var version: String {
    let info = Bundle.main.infoDictionary ?? [:]
    let release = Self.release
    let build = info["CFBundleVersion"] as? String ?? "–"
    return tr("Version", "版本", "版本", "バージョン", "버전") + " \(release) (\(build))"
  }

  var body: some View {
    VStack(spacing: 12) {
      BundledAppIcon(size: 96)
      Text("SecureKeyAgent").font(.largeTitle.bold())
      Text(version).foregroundStyle(.secondary).textSelection(.enabled)
      Text(
        tr(
          "SSH, OpenPGP and Secure Enclave key management for macOS",
          "在 Mac 上管理 SSH、OpenPGP 和安全隔区密钥", "在 Mac 管理 SSH、OpenPGP 和安全隔離區金鑰",
          "Mac で SSH、OpenPGP、Secure Enclave の鍵を管理", "Mac용 SSH, OpenPGP 및 Secure Enclave 키 관리")
      )
      .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
      if ManagerBuild.production {
        Button(Self.checkForUpdatesTitle, systemImage: "arrow.down.circle") {
          settingsNav.open(.updates)
          openSettings()
          Task { await UpdateCenter.shared.check(manual: true) }
        }.buttonStyle(.bordered)
      }
      Divider().padding(.vertical, 4)
      Link(destination: Self.repository) {
        Label("GitHub · padhialuo0426/SecureKeyAgent", systemImage: "arrow.up.right.square")
      }
      .buttonStyle(.bordered).controlSize(.large)
      Button {
        showingLicense = true
      } label: {
        Label("Apache License 2.0", systemImage: "doc.text")
      }.buttonStyle(.bordered)
      Text("© 2026 Padhia Luo").foregroundStyle(.secondary)
    }
    .frame(width: 382).padding(24)
    .sheet(isPresented: $showingLicense) { LicenseView() }
  }
}

private struct LicenseView: View {
  @Environment(\.dismiss) private var dismiss
  private let license: String? = Bundle.main.url(forResource: "LICENSE", withExtension: "txt")
    .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text("Apache License 2.0").font(.title2.bold())
      if let license {
        ScrollView {
          Text(verbatim: license).textSelection(.enabled)
            .font(.system(.body, design: .monospaced)).frame(
              maxWidth: .infinity, alignment: .leading)
        }
      } else {
        Link(
          "Apache License 2.0 ↗",
          destination: AboutView.repository.appendingPathComponent("blob/main/LICENSE"))
      }
      HStack {
        if let directory = Bundle.main.resourceURL?.appendingPathComponent("ThirdParty"),
          FileManager.default.fileExists(atPath: directory.path)
        {
          Button(tr("Third-party licenses", "第三方许可证", "第三方授權條款", "第三者ライセンス", "타사 라이선스")) {
            NSWorkspace.shared.open(directory)
          }
        }
        Spacer()
        Button(tr("Done", "完成", "完成", "完了", "완료")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }.padding(20).frame(width: 660, height: 500)
  }
}

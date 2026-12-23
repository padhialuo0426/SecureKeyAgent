// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct AboutCommands: Commands {
  @Environment(\.openWindow) private var openWindow
  var body: some Commands {
    CommandGroup(replacing: .appInfo) {
      Button(AboutView.title) { openWindow(id: "about") }
    }
  }
}

struct AboutView: View {
  static var title: String {
    tr(
      "About SecureKeyAgent", "关于 SecureKeyAgent", "關於 SecureKeyAgent",
      "SecureKeyAgent について", "SecureKeyAgent 정보")
  }
  static let repository = URL(string: "https://github.com/padhialuo0426/SecureKeyAgent")!
  @ViewState private var showingLicense = false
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
      Image(nsImage: NSApplication.shared.applicationIconImage)
        .resizable().frame(width: 96, height: 96).accessibilityHidden(true)
      Text("SecureKeyAgent").font(.largeTitle.bold())
      Text(version).foregroundStyle(.secondary).textSelection(.enabled)
      Text(
        tr(
          "SSH, OpenPGP and Secure Enclave key management for macOS",
          "在 Mac 上管理 SSH、OpenPGP 和安全隔区密钥", "在 Mac 管理 SSH、OpenPGP 和安全隔離區金鑰",
          "Mac で SSH、OpenPGP、Secure Enclave の鍵を管理", "Mac용 SSH, OpenPGP 및 Secure Enclave 키 관리")
      )
      .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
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

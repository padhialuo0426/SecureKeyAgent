// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

@main struct KeyManagerApp: App {
  @Environment(\.openSettings) private var openSettings
  @AppStorage("showMenuBarExtra") private var showMenuBarExtra = true
  @AppStorage(ManagerLanguage.preferenceKey) private var appLanguage = AppLanguageOption.system.rawValue
  @ViewState private var store = Library()
  @ViewState private var settingsNav = SettingsNavigation()
  @ViewState private var serviceMonitor = ServiceStatusMonitor()
  private let updates = UpdateCenter.shared
  var body: some Scene {
    Window("SecureKeyAgent", id: "library") {
      LibraryAccess(store: store, settingsNav: settingsNav, serviceMonitor: serviceMonitor)
        .id(appLanguage)
        .frame(minWidth: 880, minHeight: 560)
        .disabled(updates.busy)
        .onChange(of: updates.showWindow, initial: true) {
          if updates.showWindow {
            settingsNav.open(.updates)
            openSettings()
            updates.showWindow = false
          }
        }
        .onAppear {
          updates.start()
          NSApp.setActivationPolicy(.regular)
          NSApp.activate()
        }
    }.defaultSize(width: 1040, height: 690)
      .commands {
        AboutCommands(settingsNav: settingsNav)
        CommandGroup(after: .toolbar) {
          Toggle(
            tr("Show in Menu Bar", "在菜单栏显示", "在選單列顯示", "メニューバーに表示", "메뉴 막대에 표시"),
            isOn: $showMenuBarExtra
          )
        }
      }
    Settings {
      SettingsView(
        store: store, navigation: settingsNav, monitor: serviceMonitor, updates: updates
      )
      .id(appLanguage)
    }
    MenuBarExtra(
      "SecureKeyAgent",
      systemImage: store.keys.contains(where: { $0.level == "auto" }) ? "lock.open.fill" : "key.fill",
      isInserted: $showMenuBarExtra
    ) {
      MenuBarContent(
        store: store, monitor: serviceMonitor, showMenuBarExtra: $showMenuBarExtra
      )
      .id(appLanguage)
    }
    .menuBarExtraStyle(.menu)
    Window(AboutView.title, id: "about") { AboutView(settingsNav: settingsNav).id(appLanguage) }
      .windowResizability(.contentSize)
      .restorationBehavior(.disabled)
  }
}

struct Emblem: View {
  let provider: KeyModel.Provider
  var size: CGFloat = 42
  var body: some View {
    Image(systemName: provider.icon).font(.system(size: size * 0.46, weight: .medium))
      .foregroundStyle(.white).frame(width: size, height: size)
      .background(provider.color.gradient, in: RoundedRectangle(cornerRadius: size * 0.25))
  }
}

struct LibraryView: View {
  private let defaults: UserDefaults
  @ViewState private var store: Library
  private let settingsNav: SettingsNavigation
  private let serviceMonitor: ServiceStatusMonitor
  @ViewState private var sidebarSelection = "all"
  @ViewState private var columnVisibility: NavigationSplitViewVisibility = .all
  @ViewState private var initialSidebarWidth: CGFloat
  @ViewState private var vaultObserver: VaultChangeObserver?
  @Environment(\.openWindow) private var openWindow
  @Environment(\.openSettings) private var openSettings
  @Environment(\.scenePhase) private var scenePhase

  init(
    store: Library = Library(),
    settingsNav: SettingsNavigation = SettingsNavigation(),
    serviceMonitor: ServiceStatusMonitor = ServiceStatusMonitor(),
    defaults: UserDefaults = .standard
  ) {
    self.defaults = defaults
    self.settingsNav = settingsNav
    self.serviceMonitor = serviceMonitor
    _store = State(initialValue: store)
    _initialSidebarWidth = State(
      initialValue: ColumnLayout.load(
        ColumnLayout.sidebarKey, default: ColumnLayout.defaultSidebar,
        range: ColumnLayout.sidebarRange, defaults: defaults))
  }

  private var all: String { tr("All Keys", "所有密钥", "所有金鑰", "すべての鍵", "모든 키") }

  private var columnSubtitle: String {
    guard store.inventory != nil else { return "" }
    let count = store.visible.count
    return tr(
      count == 1 ? "1 key" : "\(count) keys", "\(count) 把密钥", "\(count) 把金鑰", "\(count) 件の鍵",
      "키 \(count)개")
  }

  var body: some View {
    @Bindable var model = store
    NavigationSplitView(columnVisibility: $columnVisibility) {
      List(selection: $sidebarSelection) {
        Label(all, systemImage: "key.fill").badge(store.keys.count).tag("all")
        Section(tr("Libraries", "密钥库", "金鑰庫", "ライブラリ", "라이브러리")) {
          ForEach(KeyModel.Provider.allCases) { p in
            Label {
              Text(p.title)
            } icon: {
              Image(systemName: p.icon).foregroundStyle(p.color)
            }
            .badge(store.keys.filter { $0.provider == p }.count).tag(p.rawValue)
          }
        }
      }
      .listStyle(.sidebar)
      .safeAreaBar(edge: .bottom) {
        SidebarFooter(
          settingsNav: settingsNav,
          serviceMonitor: serviceMonitor,
          openAbout: { openWindow(id: "about") },
          openSettings: { openSettings() }
        )
      }
      .onChange(of: sidebarSelection) {
        let next = KeyModel.Provider(rawValue: sidebarSelection)
        guard store.filter != next else { return }
        store.filter = next
        store.selected = nil
        store.search = ""
      }
      .onChange(of: store.filter) {
        let expected = store.filter?.rawValue ?? "all"
        if sidebarSelection != expected { sidebarSelection = expected }
      }
      .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
        ColumnLayout.save(
          width, forKey: ColumnLayout.sidebarKey, range: ColumnLayout.sidebarRange,
          defaults: defaults)
      }
      .navigationSplitViewColumnWidth(
        min: ColumnLayout.sidebarRange.lowerBound,
        ideal: initialSidebarWidth,
        max: ColumnLayout.sidebarRange.upperBound
      )
    } detail: {
      VStack(spacing: 0) {
        Divider()
        if store.inventory == nil {
          if store.busy {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
          } else {
            ContentUnavailableView("SecureKeyAgent", systemImage: "exclamationmark.triangle")
              .frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        } else if store.visible.isEmpty {
          if store.search.isEmpty {
            WelcomeView(store: store)
          } else {
            ContentUnavailableView.search(text: store.search)
              .frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        } else {
          KeyBrowser(store: store, defaults: defaults)
        }
      }
      .navigationTitle(store.filter?.title ?? all)
      .navigationSubtitle(columnSubtitle)
      .overlay(alignment: .bottomTrailing) {
        LibraryStatusOverlay(store: store)
      }
      .toolbar {
          ToolbarItemGroup(placement: .primaryAction) {
            Button(BackupSheet.title, systemImage: "externaldrive.badge.timemachine") {
              store.showBackup = true
            }
            .help(BackupSheet.title)
            .disabled(store.inventory == nil)

            Button(SSHImportView.title, systemImage: "square.and.arrow.down") {
              store.importing = true
            }
            .help(SSHImportView.title)
            .disabled(store.inventory == nil)

            Button(ActivityView.title, systemImage: "clock.arrow.circlepath") {
              store.activity = true
            }
            .help(ActivityView.title)
            .disabled(store.inventory == nil)
          }

          ToolbarSpacer(.fixed)

          ToolbarItem(placement: .primaryAction) {
            AccessMenu(store: store, settingsNav: settingsNav, inventory: store.inventory)
              .disabled(store.inventory == nil)
          }

          ToolbarSpacer(.fixed)

          ToolbarItem(placement: .primaryAction) {
            Button(
              tr("Refresh", "刷新", "重新整理", "更新", "새로 고침"),
              systemImage: "arrow.clockwise"
            ) {
              store.refresh()
            }
            .help(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침"))
            .keyboardShortcut("r")
          }

          ToolbarSpacer(.fixed)

          ToolbarItem(placement: .primaryAction) {
            Button(store.newKey, systemImage: "plus") {
              store.draft = Draft(provider: store.filter ?? .ssh)
            }
            .help(store.newKey)
            .keyboardShortcut("n")
            .disabled(store.inventory == nil)
            .buttonStyle(.borderedProminent)
            .tint(.slateAccent)
          }
        }
      .searchable(
        text: $model.search,
        placement: .toolbar,
        prompt: tr("Name, algorithm, fingerprint", "名称、算法、指纹", "名稱、演算法、指紋", "名前、方式、指紋", "이름, 알고리즘, 지문")
      )
      .searchPresentationToolbarBehavior(.avoidHidingContent)
      .background { ToolbarSearchStabilizer() }
    }
    .navigationSplitViewStyle(.balanced)
    .onKeyPress(.escape) {
      guard store.selected != nil else { return .ignored }
      store.selected = nil
      return .handled
    }
    .disabled(store.busy)
    .onAppear {
      UpdateCenter.shared.library = store
      if store.inventory == nil { store.refresh() }
      serviceMonitor.refresh()
      if vaultObserver == nil {
        let observer = VaultChangeObserver { [store, serviceMonitor] in
          store.refreshSilently()
          serviceMonitor.refresh()
        }
        observer.start()
        vaultObserver = observer
      }
    }
    .onDisappear {
      vaultObserver?.stop()
      vaultObserver = nil
    }
    .onChange(of: scenePhase) {
      if scenePhase == .active {
        store.refreshSilently()
        serviceMonitor.refresh()
      }
    }
    .onChange(of: UpdateCenter.shared.restoring) {
      if !UpdateCenter.shared.restoring {
        store.refresh()
        serviceMonitor.refresh()
      }
    }
    .sheet(item: $model.rotation, onDismiss: store.presentQueuedSheet) {
      RotationSheet(plan: $0, store: store)
    }
    .sheet(isPresented: $model.showBackup) { BackupSheet(store: store) }
    .sheet(isPresented: $model.activity) { ActivityView(store: store) }
    .sheet(item: $model.certificateReview) { CertificateSheet(request: $0, store: store) }
    .sheet(item: $model.overview) { LibraryOverview(store: store, settingsNav: settingsNav, tab: $0) }
    .sheet(item: $model.inspection) { BackupReportView(result: $0) }
    .sheet(isPresented: $model.importing) { SSHImportView(store: store) }
    .sheet(item: $model.exporting) { PrivateExportView(key: $0, store: store) }
    .sheet(item: $model.pending) { KeyConfirmation(action: $0, store: store) }
    .sheet(item: $model.draft) { draft in Generator(store: store, draft: draft) }
    .alert(
      "SecureKeyAgent",
      isPresented: Binding(get: { store.problem != nil }, set: { if !$0 { store.problem = nil } })
    ) {
      Button("OK") { store.problem = nil }
    } message: {
      Text(store.problem ?? "")
    }
  }
}

private struct ToolbarSearchStabilizer: NSViewRepresentable {
  func makeNSView(context: Context) -> StabilizerView { StabilizerView() }
  func updateNSView(_ nsView: StabilizerView, context: Context) { nsView.stabilize() }

  final class StabilizerView: NSView {
    private weak var configuredField: NSSearchField?

    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      guard window != nil else { return }
      DispatchQueue.main.async { [weak self] in self?.stabilize() }
    }

    func stabilize() {
      guard let toolbar = window?.toolbar,
        let searchItem = toolbar.items.compactMap({ $0 as? NSSearchToolbarItem }).first
      else { return }
      let field = searchItem.searchField
      guard configuredField !== field else { return }
      configuredField = field
      searchItem.preferredWidthForSearchField = 220
      if searchItem.visibilityPriority.rawValue < NSToolbarItem.VisibilityPriority.high.rawValue {
        searchItem.visibilityPriority = .high
      }
      field.setContentCompressionResistancePriority(.required, for: .horizontal)
      let minWidth = field.widthAnchor.constraint(greaterThanOrEqualToConstant: 180)
      minWidth.priority = .defaultHigh
      minWidth.isActive = true
    }
  }
}

private struct WelcomeView: View {
  let store: Library

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        Image(systemName: "key.viewfinder").font(.system(size: 42, weight: .medium))
          .foregroundStyle(Color.slateAccent.gradient)
        Text(tr("Create your first key", "生成第一把密钥", "產生第一把金鑰", "最初の鍵を作成", "첫 번째 키 만들기"))
          .font(.largeTitle.bold())
        Text(
          ManagerBuild.production
            ? tr(
              "New keys will be stored in the local library.", "新密钥将保存在本机正式库。", "新金鑰將儲存在本機正式庫。",
              "鍵はこの Mac に保存されます。", "새 키는 로컬 보관함에 저장됩니다.")
            : tr(
              "This preview uses a separate library. Your installed agents and keys stay unchanged.",
              "预览版使用独立密钥库，不会改动现有代理和密钥。", "預覽版使用獨立金鑰庫，不會變更現有代理程式與金鑰。",
              "専用ライブラリを使います。既存の鍵とエージェントには影響しません。", "별도 라이브러리를 사용합니다. 기존 키와 에이전트는 그대로 유지됩니다.")
        ).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(
          .bottom, 12)
        ForEach(KeyModel.Provider.allCases.filter { store.filter == nil || store.filter == $0 }) {
          p in
          let available = !store.algorithms(p).isEmpty
          Button {
            store.draft = Draft(provider: p)
          } label: {
            HStack(spacing: 15) {
              Emblem(provider: p)
              VStack(alignment: .leading, spacing: 4) {
                Text(p.title).font(.headline)
                Text(available ? p.summary : tr("Unavailable", "不可用", "無法使用", "利用不可", "사용 불가"))
                  .foregroundStyle(.secondary)
              }
              Spacer()
              Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }.padding(16).background(.background, in: RoundedRectangle(cornerRadius: 15))
              .overlay { RoundedRectangle(cornerRadius: 15).strokeBorder(.quaternary) }
              .contentShape(.rect)
          }.buttonStyle(.plain).disabled(!available)
        }
      }.frame(maxWidth: 510, alignment: .leading).padding(40).frame(maxWidth: .infinity)
    }
  }
}

struct Inspector: View {
  let store: Library
  let key: KeyInfo
  @ViewState private var copiedFingerprint = false

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        HStack(spacing: 14) {
          Emblem(provider: key.provider, size: 48)
          VStack(alignment: .leading, spacing: 3) {
            Text(key.name).font(.title2.bold()).textSelection(.enabled)
            Text(key.provider.title + "  ·  " + key.algorithm).foregroundStyle(.secondary)
          }
        }
        Divider()
        Text(key.roles.map(roleName).joined(separator: "  ·  ")).font(.headline)
        if key.provider == .gpg {
          TimelineView(.periodic(from: .now, by: 60)) { clock in
            ExpiryLabel(key: key, now: clock.date)
          }
          if let owner = key.parent {
            Button("↳ " + String(owner.suffix(16))) {
              store.search = ""
              store.selected = "gpg:" + owner
            }.buttonStyle(.link)
          }
        }
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(tr("Fingerprint", "指纹", "指紋", "フィンガープリント", "지문"))
              .font(.caption).foregroundStyle(.secondary)
            Spacer()
            Button {
              store.copy(key.fingerprint)
              copiedFingerprint = true
            } label: {
              Label(
                copiedFingerprint
                  ? tr("Copied", "已复制", "已複製", "コピー済み", "복사됨")
                  : tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"),
                systemImage: copiedFingerprint ? "checkmark" : "doc.on.doc"
              )
              .labelStyle(.iconOnly)
              .foregroundStyle(copiedFingerprint ? Color.green : Color.primary)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help(tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"))
          }
          Text(key.fingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
        .task(id: copiedFingerprint) {
          guard copiedFingerprint else { return }
          try? await Task.sleep(for: .seconds(1.5))
          if !Task.isCancelled { copiedFingerprint = false }
        }
        if key.provider == .ssh {
          Text(sshSource(key.protection)).foregroundStyle(.secondary)
          if key.keychainSealed == false {
            Button(
              tr(
                "Migrate to Keychain (ML-KEM-1024 + AES-256-GCM)",
                "无损迁移至钥匙串（ML-KEM-1024 + AES-256-GCM）",
                "無損遷移至鑰匙圈（ML-KEM-1024 + AES-256-GCM）",
                "キーチェーンへ移行（ML-KEM-1024 + AES-256-GCM）",
                "키체인으로 마이그레이션 (ML-KEM-1024 + AES-256-GCM)"),
              systemImage: "lock.shield"
            ) {
              store.perform(["ssh", "migrate", key.name])
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
          }
        } else if key.provider == .gpg, key.keychainSealed == true {
          Text(
            tr(
              "Keychain · ML-KEM-1024 + AES-256-GCM", "钥匙串 · ML-KEM-1024 + AES-256-GCM",
              "鑰匙圈 · ML-KEM-1024 + AES-256-GCM", "キーチェーン · ML-KEM-1024 + AES-256-GCM",
              "키체인 · ML-KEM-1024 + AES-256-GCM")
          )
          .font(.callout)
          .foregroundStyle(.secondary)
        }
        PolicyControl(key: key, store: store)
        if key.canRotate {
          Button(RotationPlan.title, systemImage: "arrow.triangle.2.circlepath") {
            store.rotation = RotationPlan(old: key)
          }.buttonStyle(.bordered)
        }
        Divider()
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 10) { exportButtons }
          VStack(alignment: .leading, spacing: 8) { exportButtons }
        }
        if key.hasPrivateMaterial == false {
          Text(tr("Public key only", "仅有公钥", "僅有公開金鑰", "公開鍵のみ", "공개 키만 있음")).font(.callout)
        }
        if key.hardwareBound {
          Label(PrivateExportView.unavailable, systemImage: "info.circle").font(.callout)
            .foregroundStyle(.secondary)
        }
        if key.supportsEnclaveSSH {
          Label(
            tr(
              "Available over SSH agent (ecdsa-sha2-nistp256). Private key never leaves Secure Enclave.",
              "已直接接入 SSH 代理（ecdsa-sha2-nistp256），私钥永不离开安全隔区。",
              "已直接接入 SSH 代理（ecdsa-sha2-nistp256），私鑰永不離開安全隔離區。",
              "SSH エージェント（ecdsa-sha2-nistp256）で利用可能。秘密鍵は Secure Enclave 外に出ません。",
              "SSH 에이전트(ecdsa-sha2-nistp256)에서 사용 가능. 개인 키는 Secure Enclave 밖으로 나가지 않습니다."),
            systemImage: "cpu"
          )
          .font(.callout)
          .foregroundStyle(.secondary)
        }
        if GitConfig.canConfigureSigning(key) {
          Button(GitConfig.title, systemImage: "chevron.left.forwardslash.chevron.right") {
            store.copyGitConfig(key)
          }.buttonStyle(.bordered)
        }
        if key.provider == .ssh {
          Button(Library.krlTitle, systemImage: "key.slash") { store.exportKRL(key) }
            .buttonStyle(.bordered)
        }
        if key.provider == .gpg && !key.isRevoked {
          Menu(
            tr("Manage Certificate", "管理证书", "管理憑證", "証明書を管理", "인증서 관리"),
            systemImage: "checkmark.seal"
          ) {
            CertificateActions(key: key, store: store)
          }.menuStyle(.button).fixedSize()
        }
        if key.provider == .gpg && key.parent == nil && !key.isRevoked {
          Button(tr("Add Subkey…", "添加子密钥…", "新增子金鑰…", "副鍵を追加…", "하위 키 추가…")) {
            store.draft = Draft(provider: .gpg, parent: key)
          }.buttonStyle(.bordered).disabled(key.level == "deny" || key.hasPrivateMaterial == false)
        }
        if ["ssh", "named", "enclave"].contains(key.protection) {
          Button(tr("Check Key Pair", "验证密钥对", "驗證金鑰組", "鍵ペアを確認", "키 쌍 확인")) {
            store.check(key)
          }.buttonStyle(.bordered).disabled(key.level == "deny" || key.hasPrivateMaterial == false)
        }
        if key.protection == "enclave" && key.roles.contains("sign") {
          HStack(spacing: 10) {
            Button(tr("Sign File…", "签署文件…", "簽署檔案…", "ファイルに署名…", "파일 서명…")) {
              store.file(key, sign: true)
            }.buttonStyle(.bordered).disabled(key.level == "deny" || key.hasPrivateMaterial == false)
            Button(tr("Verify…", "验签…", "驗證簽章…", "署名を検証…", "서명 확인…")) {
              store.file(key, sign: false)
            }.buttonStyle(.bordered)
          }
        }
        Divider()
        Button(role: .destructive) {
          store.confirm(.delete, key: key)
        } label: {
          Label(KeyContextMenu.deleteTitle, systemImage: "trash")
        }.buttonStyle(RemoveKeyButtonStyle())
      }.frame(maxWidth: .infinity, alignment: .leading).padding(22)
    }.frame(maxWidth: .infinity)
  }

  @ViewBuilder private var exportButtons: some View {
    if key.provider == .ssh || key.provider == .gpg || key.supportsEnclaveSSH {
      Button(
        key.supportsEnclaveSSH
          ? tr("Copy SSH Public Key", "复制 SSH 公钥", "複製 SSH 公鑰", "SSH 公開鍵をコピー", "SSH 공개 키 복사")
          : tr("Copy Public Key", "复制公钥", "複製公開金鑰", "公開鍵をコピー", "공개 키 복사"),
        systemImage: "doc.on.doc"
      ) {
        store.copyPublic(key)
      }.buttonStyle(.borderedProminent).tint(.slateAccent).fixedSize()
    }
    Button(tr("Export Public Key…", "导出公钥…", "匯出公開金鑰…", "公開鍵を書き出す…", "공개 키 내보내기…")) {
      store.exportKey(key)
    }
    .buttonStyle(.bordered)
    .fixedSize()
    if key.provider == .ssh || key.hardwareBound {
      Button(PrivateExportView.title) { store.exporting = key }
        .buttonStyle(.bordered).disabled(!key.canExportPlaintext).fixedSize()
    }
  }
}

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
      systemImage: store.ownKeys.contains(where: { $0.level == "auto" })
        ? "lock.open.fill"
        : (store.expiryMonitor.urgentCount > 0 ? "calendar.badge.exclamationmark" : "key.fill"),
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
  private var contactsTitle: String {
    tr("GPG Contacts", "GPG 联系人公钥", "GPG 聯絡人公鑰", "GPG 連絡先", "GPG 연락처")
  }

  private var columnTitle: String {
    if store.showingContacts { return contactsTitle }
    return store.filter?.title ?? all
  }

  private var columnSubtitle: String {
    guard store.inventory != nil else { return "" }
    let count = store.visible.count
    if store.showingContacts {
      return tr(
        count == 1 ? "1 public certificate" : "\(count) public certificates",
        "\(count) 份联系人证书", "\(count) 份聯絡人憑證", "\(count) 件の公開証明書", "공개 인증서 \(count)개")
    }
    return tr(
      count == 1 ? "1 key" : "\(count) keys", "\(count) 把密钥", "\(count) 把金鑰", "\(count) 件の鍵",
      "키 \(count)개")
  }

  var body: some View {
    @Bindable var model = store
    NavigationSplitView(columnVisibility: $columnVisibility) {
      List(selection: $sidebarSelection) {
        Label(all, systemImage: "key.fill").badge(store.ownKeys.count).tag("all")
        Section(tr("Libraries", "密钥库", "金鑰庫", "ライブラリ", "라이브러리")) {
          ForEach(KeyModel.Provider.allCases) { p in
            Label {
              Text(p.title)
            } icon: {
              Image(systemName: p.icon).foregroundStyle(p.color)
            }
            .badge(store.ownKeys.filter { $0.provider == p }.count).tag(p.rawValue)
          }
        }
        Section(tr("Contacts", "联系人", "聯絡人", "連絡先", "연락처")) {
          Label {
            Text(contactsTitle)
          } icon: {
            Image(systemName: "person.crop.circle").foregroundStyle(.blue)
          }
          .badge(store.contactKeys.filter { $0.parent == nil }.count)
          .tag("contacts")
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
        if sidebarSelection == "contacts" {
          guard !store.showingContacts else { return }
          store.showingContacts = true
          store.filter = nil
          store.selected = nil
          store.search = ""
        } else {
          let next = KeyModel.Provider(rawValue: sidebarSelection)
          guard store.showingContacts || store.filter != next else { return }
          store.showingContacts = false
          store.filter = next
          store.selected = nil
          store.search = ""
        }
      }
      .onChange(of: store.filter) {
        guard !store.showingContacts else { return }
        let expected = store.filter?.rawValue ?? "all"
        if sidebarSelection != expected { sidebarSelection = expected }
      }
      .onChange(of: store.showingContacts) {
        let expected = store.showingContacts ? "contacts" : (store.filter?.rawValue ?? "all")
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
        if store.expiryMonitor.hasWarnings && !store.showingContacts {
          ExpiryWarningBar(items: store.expiryMonitor.items) {
            store.overview = .expiry
          }
          Divider()
        }
        if store.inventory == nil {
          if store.busy {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
          } else {
            ContentUnavailableView("SecureKeyAgent", systemImage: "exclamationmark.triangle")
              .frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        } else if store.visible.isEmpty {
          if store.search.isEmpty {
            if store.showingContacts {
              ContactsEmptyView(store: store)
            } else {
              WelcomeView(store: store)
            }
          } else {
            ContentUnavailableView.search(text: store.search)
              .frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        } else {
          KeyBrowser(store: store, defaults: defaults)
        }
      }
      .navigationTitle(columnTitle)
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
              if store.showingContacts {
                store.importKind = .contact
              } else if store.filter == .gpg {
                store.importKind = .gpg
              } else {
                store.importKind = .ssh
              }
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
      .alert(
        tr("Signature Verified", "验签通过", "驗證成功", "署名を検証しました", "서명 확인됨"),
        isPresented: Binding(
          get: { store.verificationResult != nil },
          set: { if !$0 { store.verificationResult = nil } })
      ) {
        if let result = store.verificationResult {
          Button(tr("Copy", "复制", "複製", "コピー", "복사")) {
            store.copy(result)
            store.verificationResult = nil
          }
        }
        Button("OK") { store.verificationResult = nil }
      } message: {
        Text(store.verificationResult ?? "")
      }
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
    .sheet(item: $model.importKind) { SSHImportView(store: store, initialKind: $0) }
    .sheet(item: $model.exporting) { PrivateExportView(key: $0, store: store) }
    .sheet(item: $model.editingMetadata) { KeyMetadataSheet(key: $0, store: store) }
    .sheet(item: $model.encryptingRecipient) { GPGEncryptSheet(initialRecipient: $0, store: store) }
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

private struct ExpiryWarningBar: View {
  let items: [ExpiringKeyItem]
  let onReview: () -> Void

  private var urgent: Bool { items.contains { $0.severity >= .urgent } }

  var body: some View {
    HStack(spacing: Layout.sm) {
      Image(systemName: "calendar.badge.exclamationmark")
        .foregroundStyle(urgent ? Color.removalText : Color.orange)
      Text(
        items.count == 1
          ? tr(
            "\(items[0].key.name) (\(items[0].kind)) is expiring or expired.",
            "\(items[0].key.name)（\(items[0].kind)）即将到期或已过期。",
            "\(items[0].key.name)（\(items[0].kind)）即將到期或已過期。",
            "\(items[0].key.name)（\(items[0].kind)）の有効期限が間近または期限切れです。",
            "\(items[0].key.name)(\(items[0].kind))가 만료되었거나 곧 만료됩니다.")
          : tr(
            "\(items.count) keys or certificates are expiring soon or expired.",
            "有 \(items.count) 把密钥或证书即将到期或已过期。",
            "有 \(items.count) 把金鑰或憑證即將到期或已過期。",
            "\(items.count) 件の鍵または証明書の有効期限が間近または期限切れです。",
            "키 또는 인증서 \(items.count)개가 만료되었거나 곧 만료됩니다.")
      )
      .font(.callout)
      .lineLimit(1)
      Spacer(minLength: Layout.sm)
      Button(tr("Review", "查看", "檢視", "確認", "확인"), action: onReview)
        .buttonStyle(.bordered)
        .controlSize(.small)
    }
    .padding(.horizontal, Layout.md)
    .padding(.vertical, 8)
    .background((urgent ? Color.red : Color.orange).opacity(0.08))
  }
}

private struct ContactsEmptyView: View {
  let store: Library

  var body: some View {
    ContentUnavailableView {
      Label(
        tr("No GPG Contacts", "暂无 GPG 联系人公钥", "暫無 GPG 聯絡人公鑰", "GPG 連絡先なし", "GPG 연락처 없음"),
        systemImage: "person.crop.circle.badge.plus"
      )
    } description: {
      Text(
        tr(
          "Import someone's OpenPGP public certificate (.asc or .gpg) to encrypt files for them or verify their detached signatures.",
          "导入他人的 OpenPGP 公钥证书（.asc 或 .gpg），即可在 GUI 里给对方加密文件或验证对方签发的文件签名。",
          "匯入他人的 OpenPGP 公鑰憑證（.asc 或 .gpg），即可加密檔案或驗證簽署。",
          "相手の OpenPGP 公開鍵（.asc / .gpg）を読み込むと、暗号化や署名検証が行えます。",
          "상대방의 OpenPGP 공개 인증서(.asc 또는 .gpg)를 가져오면 파일 암호화 및 서명 검증이 가능합니다."))
    } actions: {
      Button(
        tr("Import Public Certificate…", "导入联系人公钥…", "匯入聯絡人公鑰…", "公開証明書を読み込む…", "공개 인증서 가져오기…"),
        systemImage: "square.and.arrow.down"
      ) {
        store.importKind = .contact
      }
      .buttonStyle(.borderedProminent)
      .tint(.slateAccent)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }
}

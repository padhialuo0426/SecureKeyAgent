import KeyModel
// SPDX-License-Identifier: Apache-2.0
import SwiftUI

@main struct KeyManagerApp: App {
  var body: some Scene {
    Window("SecureKeyAgent", id: "library") {
      LibraryAccess().frame(minWidth: 860, minHeight: 555)
        .tint(.slateAccent)
        .onAppear {
          NSApp.setActivationPolicy(.regular)
          NSApp.activate(ignoringOtherApps: true)
        }
    }.defaultSize(width: 1010, height: 680)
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
  @ViewState private var store = Library()
  @ViewState private var services = false
  var all: String { tr("All Keys", "所有密钥", "所有金鑰", "すべての鍵", "모든 키") }
  var libraryName: String {
    if ManagerBuild.production {
      return tr("Local key library", "本机密钥库", "本機金鑰庫", "ローカルの鍵", "로컬 키 보관함")
    }
    return tr("Isolated preview", "独立预览版", "獨立預覽版", "独立プレビュー", "격리된 미리보기")
  }
  var body: some View {
    @Bindable var model = store
    NavigationSplitView {
      VStack(spacing: 0) {
        List(
          selection: Binding(
            get: { store.filter?.rawValue ?? "all" },
            set: {
              store.filter = KeyModel.Provider(rawValue: $0)
              store.selected = nil
              store.search = ""
            })
        ) {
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
        }.listStyle(.sidebar)
        if ManagerBuild.production {
          Button(ServicesView.title, systemImage: "gearshape.2") { services = true }
            .buttonStyle(.borderless).padding(.bottom, 12)
        }
        Label(libraryName, systemImage: "lock.shield").font(.callout).foregroundStyle(.secondary)
          .padding(.bottom, 18)
      }.navigationSplitViewColumnWidth(min: 185, ideal: 204, max: 260)
    } detail: {
      VStack(spacing: 0) {
        if store.inventory == nil {
          if store.busy {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
          } else {
            ContentUnavailableView("SecureKeyAgent", systemImage: "exclamationmark.triangle")
          }
        } else if store.visible.isEmpty {
          if store.search.isEmpty {
            welcome
          } else {
            ContentUnavailableView.search(text: store.search)
          }
        } else {
          HStack(spacing: 0) {
            List(selection: Binding(get: { store.current?.id }, set: { store.selected = $0 })) {
              ForEach(store.visible) { k in
                HStack(spacing: 10) {
                  Emblem(provider: k.provider, size: 32)
                  VStack(alignment: .leading, spacing: 3) {
                    Text(k.name).fontWeight(.medium).lineLimit(1)
                    Text((k.parent == nil ? "" : "↳ ") + k.algorithm).font(.caption)
                      .foregroundStyle(.secondary).lineLimit(2)
                  }
                }.padding(.vertical, 6).tag(k.id)
              }
            }.listStyle(.inset).frame(minWidth: 195, idealWidth: 240, maxWidth: 260)
            Divider()
            if let key = store.current { Inspector(store: store, key: key).id(key.id) }
          }
        }
        Divider()
        HStack {
          if store.busy {
            ProgressView().controlSize(.small)
            Text(tr("Working…", "正在处理…", "處理中…", "処理中…", "처리 중…"))
          } else if !store.notice.isEmpty {
            Label(store.notice, systemImage: "checkmark.circle").foregroundStyle(.green)
          } else {
            Text("SecureKeyAgent · " + libraryName)
          }
          Spacer()
          if let warnings = store.inventory?.warnings, !warnings.isEmpty {
            Button {
              store.problem = warnings.joined(separator: "\n")
            } label: {
              Label(
                tr("Library warnings", "密钥库警告", "金鑰庫警告", "警告", "경고"),
                systemImage: "exclamationmark.triangle.fill"
              ).foregroundStyle(.orange)
            }.buttonStyle(.plain)
          }
        }.font(.caption).foregroundStyle(.secondary).padding(.horizontal, 18).frame(height: 32)
      }
      .navigationTitle(store.filter?.title ?? all)
      .searchable(
        text: $model.search,
        prompt: tr(
          "Name, algorithm, fingerprint", "名称、算法、指纹", "名稱、演算法、指紋", "名前、方式、指紋", "이름, 알고리즘, 지문")
      )
      .toolbar {
        if let inventory = store.inventory {
          BackupMenu(store: store)
          AccessMenu(store: store, inventory: inventory)
        }
        Button {
          store.refresh()
        } label: {
          Label(tr("Refresh", "刷新", "重新整理", "更新", "새로 고침"), systemImage: "arrow.clockwise")
        }.keyboardShortcut("r")
        Button {
          store.draft = Draft(provider: store.filter ?? .ssh)
        } label: {
          Label(store.newKey, systemImage: "plus")
        }.keyboardShortcut("n").disabled(store.inventory == nil)
      }
    }
    .disabled(store.busy)
    .onAppear { store.refresh() }
    .sheet(isPresented: $services, onDismiss: store.refresh) { ServicesView(store: store) }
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
  var welcome: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        Image(systemName: "key.viewfinder").font(.system(size: 42, weight: .medium))
          .foregroundStyle(Color.slateAccent.gradient)
        Text(tr("Create your first key", "生成第一把密钥", "產生第一把金鑰", "最初の鍵を作成", "첫 번째 키 만들기")).font(
          .largeTitle.bold())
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
              .overlay(RoundedRectangle(cornerRadius: 15).stroke(.quaternary))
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
  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 17) {
        Emblem(provider: key.provider, size: 52)
        Text(key.name).font(.title.bold()).textSelection(.enabled)
        Text(key.provider.title + "  ·  " + key.algorithm).foregroundStyle(.secondary)
        Divider()
        Text(key.roles.map(roleName).joined(separator: "  ·  ")).font(.headline)
        if key.provider == .gpg {
          Text(
            (key.parent == nil
              ? tr("Primary key", "主密钥", "主金鑰", "主鍵", "기본 키")
              : tr("Subkey", "子密钥", "子金鑰", "副鍵", "하위 키")) + "  ·  "
              + (key.expires.map {
                Date(timeIntervalSince1970: Double($0)).formatted(
                  date: .abbreviated, time: .omitted)
              } ?? tr("No expiry", "永不过期", "永不過期", "無期限", "만료 없음"))
          ).foregroundStyle(.secondary)
          if let owner = key.parent {
            Button("↳ " + String(owner.suffix(16))) {
              store.search = ""
              store.selected = "gpg:" + owner
            }.buttonStyle(.link)
          }
        }
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(tr("Fingerprint", "指纹", "指紋", "フィンガープリント", "지문")).font(.caption).foregroundStyle(
              .secondary)
            Spacer()
            Button {
              store.copy(key.fingerprint)
            } label: {
              Label(
                tr("Copy fingerprint", "复制指纹", "複製指紋", "指紋をコピー", "지문 복사"), systemImage: "doc.on.doc"
              )
              .labelStyle(.iconOnly)
            }.buttonStyle(.plain)
          }
          Text(key.fingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
        }.padding(12).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
        if key.provider == .ssh {
          Text(sshSource(key.protection)).foregroundStyle(.secondary)
        }
        PolicyControl(key: key, apply: store.perform)
        Divider()
        Button(tr("Export Public Key…", "导出公钥…", "匯出公開金鑰…", "公開鍵を書き出す…", "공개 키 내보내기…")) {
          store.exportKey(key)
        }.buttonStyle(.borderedProminent)
        if key.provider == .gpg && key.parent == nil {
          Button(tr("Add Subkey…", "添加子密钥…", "新增子金鑰…", "副鍵を追加…", "하위 키 추가…")) {
            store.draft = Draft(provider: .gpg, parent: key)
          }.disabled(key.level == "deny")
        }
        if ["named", "enclave"].contains(key.protection) {
          Button(tr("Check Key Pair", "验证密钥对", "驗證金鑰組", "鍵ペアを確認", "키 쌍 확인")) {
            store.perform(["keys", "check", key.id])
          }.disabled(key.level == "deny")
        }
        if ["enclave", "native"].contains(key.protection) && key.roles.contains("sign") {
          HStack {
            Button(tr("Sign File…", "签署文件…", "簽署檔案…", "ファイルに署名…", "파일 서명…")) {
              store.file(key, sign: true)
            }.disabled(key.level == "deny")
            Button(tr("Verify…", "验签…", "驗證簽章…", "署名を検証…", "서명 확인…")) {
              store.file(key, sign: false)
            }
          }
        }
      }.frame(maxWidth: .infinity, alignment: .leading).padding(26)
    }.frame(maxWidth: .infinity)
  }
}

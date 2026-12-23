// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct LibraryAccess: View {
  let store: Library
  // This only remembers the welcome screen. It grants no Keychain or signing access.
  @AppStorage("openedMainLibrary") private var opened = false

  init(store: Library = Library()) {
    self.store = store
  }

  var body: some View {
    if ManagerBuild.production && !opened {
      VStack(spacing: 18) {
        Image(systemName: "key.viewfinder").font(.largeTitle).foregroundStyle(.tint)
          .accessibilityHidden(true)
        Text(tr("Manage your key library", "管理本机密钥库", "管理本機金鑰庫", "この Mac の鍵を管理", "이 Mac의 키 관리"))
          .font(.largeTitle.bold())
        Text(
          tr(
            "Manage SSH, GnuPG and Secure Enclave keys on this Mac. Enable each background service when you need it.",
            "在这台 Mac 上管理 SSH、GnuPG 和安全隔区密钥。进入密钥库后可以按需启用后台服务。",
            "在此 Mac 管理 SSH、GnuPG 和安全隔離區金鑰。進入金鑰庫後可按需啟用背景服務。",
            "この Mac の SSH、GnuPG、Secure Enclave 鍵を管理します。必要なサービスを個別に有効にできます。",
            "이 Mac의 SSH, GnuPG 및 Secure Enclave 키를 관리합니다. 필요한 백그라운드 서비스를 켜세요.")
        )
        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
        Text("~/" + ManagerBuild.mainDirectory).monospaced().textSelection(.enabled)
        Text(
          tr(
            "macOS may ask for Keychain access. No private keys are copied.",
            "macOS 可能会请求钥匙串访问权限。打开密钥库不会复制私钥。",
            "macOS 可能要求鑰匙圈存取權。打開金鑰庫不會複製私鑰。",
            "キーチェーンへのアクセスを求められる場合があります。秘密鍵はコピーしません。",
            "키체인 접근 권한을 요청할 수 있습니다. 개인 키를 복사하지 않습니다.")
        )
        .foregroundStyle(.secondary).multilineTextAlignment(.center)
        Button(tr("Open Library", "打开密钥库", "打開金鑰庫", "ライブラリを開く", "보관함 열기")) {
          opened = true
        }.buttonStyle(.borderedProminent).tint(.slateAccent).controlSize(.large).keyboardShortcut(
          .defaultAction)
      }.frame(maxWidth: 440).padding(32).frame(maxWidth: .infinity, maxHeight: .infinity)
    } else {
      LibraryView(store: store)
    }
  }
}

struct AccessMenu: View {
  let store: Library
  let inventory: Inventory?

  var body: some View {
    Menu {
      Button(OverviewTab.access.title, systemImage: "lock.shield") { store.overview = .access }
      Button(OverviewTab.expiry.title, systemImage: "calendar") { store.overview = .expiry }
      if let inventory {
        Divider()
        Menu(
          tr("Default", "默认策略", "預設政策", "既定", "기본 정책") + " · "
            + policyName(inventory.defaultLevel)
        ) {
          ForEach(["session", "always", "deny"], id: \.self) { level in
            Button(policyName(level)) { store.perform(["policy", "default", level]) }
              .disabled(level == inventory.defaultLevel)
          }
        }
        ForEach(["ssh", "gpg"], id: \.self) { group in
          let minutes = group == "ssh" ? inventory.sshMinutes : inventory.gpgMinutes
          Menu(group.uppercased() + " · L1 · " + String(minutes) + " min") {
            ForEach([1, 2, 5, 10, 30], id: \.self) { value in
              Button(String(value) + " min") { store.perform([group, "timeout", String(value)]) }
                .disabled(minutes == value)
            }
          }
        }
      }
      Divider()
      Button(
        tr(
          "Revoke temporary SSH approvals", "撤销 SSH 临时授权", "撤銷 SSH 暫時授權", "SSH の一時承認を取り消す",
          "SSH 임시 승인 취소")
      ) {
        store.perform(["ssh", "lock"])
      }
      Button(
        tr(
          "Revoke temporary GPG approvals", "撤销 GPG 临时授权", "撤銷 GPG 暫時授權", "GPG の一時承認を取り消す",
          "GPG 임시 승인 취소")
      ) {
        store.perform(["gpg", "lock"])
      }
      Button(tr("End hardware approvals", "结束硬件密钥授权", "結束硬體金鑰授權", "ハードウェア鍵の承認を終了", "하드웨어 키 승인 종료"))
      {
        store.lockHardware()
      }
    } label: {
      Label(tr("Access", "访问策略", "存取政策", "アクセス", "접근 정책"), systemImage: "lock.shield")
    }
    .help(tr("Access", "访问策略", "存取政策", "アクセス", "접근 정책"))
  }
}

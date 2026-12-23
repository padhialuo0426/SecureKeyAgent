// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

struct MenuBarContent: View {
  let store: Library
  @Binding var showMenuBarExtra: Bool
  @Environment(\.openWindow) private var openWindow
  @ViewState private var sshState: AgentState?
  @ViewState private var gpgState: AgentState?
  @ViewState private var controller = ServiceController()

  private var copyableKeys: [KeyInfo] {
    store.keys.filter { $0.provider == .ssh || $0.provider == .gpg || $0.supportsEnclaveSSH }
  }
  private var activeSessions: Int {
    store.keys.reduce(0) { $0 + ($1.sessions?.count ?? 0) }
  }
  private var unattendedCount: Int {
    store.keys.filter { $0.level == "auto" }.count
  }

  var body: some View {
    Group {
      if ManagerBuild.production {
        statusRow(label: "SSH", state: sshState)
        statusRow(label: "GPG", state: gpgState)
        if activeSessions > 0 || unattendedCount > 0 {
          Text(summaryLine)
        }
        Divider()
      }
      Button(
        tr("Open SecureKeyAgent", "打开 SecureKeyAgent", "打開 SecureKeyAgent", "SecureKeyAgent を開く", "SecureKeyAgent 열기"),
        systemImage: "key.viewfinder"
      ) {
        openWindow(id: "library")
        NSApp.activate()
      }
      if !copyableKeys.isEmpty {
        Menu(
          tr("Copy Public Key", "复制公钥", "複製公開金鑰", "公開鍵をコピー", "공개 키 복사"),
          systemImage: "doc.on.doc"
        ) {
          ForEach(copyableKeys) { key in
            Button(key.name + " · " + key.algorithm) {
              store.copyPublic(key)
            }
          }
        }
      }
      Button(
        tr("Lock All Temporary Approvals", "撤销全部临时授权", "撤銷全部暫時授權", "一時承認をすべて終了", "모든 임시 승인 종료"),
        systemImage: "lock.fill"
      ) {
        store.lockAll()
      }
      Button(
        tr("Refresh", "刷新", "重新整理", "更新", "새로 고침"),
        systemImage: "arrow.clockwise"
      ) {
        store.refresh()
        refreshServices()
      }
      Divider()
      Toggle(
        tr("Show in Menu Bar", "在菜单栏显示", "在選單列顯示", "メニューバーに表示", "메뉴 막대에 표시"),
        isOn: $showMenuBarExtra
      )
      Divider()
      Button(
        tr("Quit SecureKeyAgent", "退出 SecureKeyAgent", "結束 SecureKeyAgent", "SecureKeyAgent を終了", "SecureKeyAgent 종료")
      ) {
        NSApp.terminate(nil)
      }
      .keyboardShortcut("q")
    }
    .onAppear {
      if store.inventory == nil { store.refresh() }
      refreshServices()
    }
  }

  private var summaryLine: String {
    var parts: [String] = []
    if activeSessions > 0 {
      parts.append(
        tr(
          "L1 active: \(activeSessions)", "L1 活跃会话：\(activeSessions)", "L1 活躍工作階段：\(activeSessions)",
          "L1 有効：\(activeSessions)", "L1 활성: \(activeSessions)"))
    }
    if unattendedCount > 0 {
      parts.append(
        tr(
          "L0 unattended: \(unattendedCount)", "L0 无人值守：\(unattendedCount)", "L0 無人值守：\(unattendedCount)",
          "L0 無人：\(unattendedCount)", "L0 무인: \(unattendedCount)"))
    }
    return parts.joined(separator: "  ·  ")
  }

  @ViewBuilder private func statusRow(label: String, state: AgentState?) -> some View {
    let text = state?.title ?? tr("Checking…", "检查中…", "檢查中…", "確認中…", "확인 중…")
    let icon = state == .running ? "checkmark.circle.fill" : "circle"
    Label("\(label) · \(text)", systemImage: icon)
  }

  private func refreshServices() {
    guard ManagerBuild.production else { return }
    Task {
      async let ssh = try? controller.diagnose(.ssh).state
      async let gpg = try? controller.diagnose(.gpg).state
      sshState = await ssh
      gpgState = await gpg
    }
  }
}

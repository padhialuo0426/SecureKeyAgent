// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

struct MenuBarContent: View {
  let store: Library
  let monitor: ServiceStatusMonitor
  @Binding var showMenuBarExtra: Bool
  @Environment(\.openWindow) private var openWindow

  private var copyableKeys: [KeyInfo] {
    store.ownKeys.filter { $0.provider == .ssh || $0.provider == .gpg || $0.supportsEnclaveSSH }
  }
  private var activeSessions: Int {
    store.ownKeys.reduce(0) { $0 + ($1.sessions?.count ?? 0) }
  }
  private var unattendedCount: Int {
    store.ownKeys.filter { $0.level == "auto" }.count
  }

  var body: some View {
    Group {
      if ManagerBuild.production {
        statusRow(label: "SSH", state: monitor.state(for: .ssh))
        statusRow(label: "GPG", state: monitor.state(for: .gpg))
        if activeSessions > 0 || unattendedCount > 0 {
          Text(summaryLine)
        }
        if store.expiryMonitor.hasWarnings {
          Button(
            tr(
              "Expiring soon: \(store.expiryMonitor.items.count)",
              "即将到期 / 已过期：\(store.expiryMonitor.items.count) 项",
              "即將到期 / 已過期：\(store.expiryMonitor.items.count) 項",
              "期限間近 / 期限切れ：\(store.expiryMonitor.items.count) 件",
              "만료 임박 / 만료됨: \(store.expiryMonitor.items.count)개"),
            systemImage: "calendar.badge.exclamationmark"
          ) {
            store.overview = .expiry
            openWindow(id: "library")
            NSApp.activate()
          }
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
        monitor.refresh()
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
      monitor.refresh()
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
}

// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct BackupMenu: View {
  let store: Library
  private var backup: String {
    tr("Back Up Library…", "备份密钥库…", "備份金鑰庫…", "ライブラリをバックアップ…", "보관함 백업…")
  }
  private var restore: String { tr("Restore Library…", "恢复密钥库…", "還原金鑰庫…", "ライブラリを復元…", "보관함 복원…") }
  private var note: String {
    tr(
      "Encrypted for this Mac only. Access rules and service settings are excluded. Restore requires an empty library and stopped services.",
      "备份经加密，仅限本机恢复，不含访问规则和服务设置。恢复前须停用服务，且密钥库必须为空。",
      "備份經加密，限本機還原，不含存取政策與服務設定。還原需要空白金鑰庫並停用服務。",
      "この Mac 専用の暗号化バックアップです。ポリシーとサービス設定は含みません。復元前にサービスを停止し、空のライブラリを使用してください。",
      "이 Mac에서만 복원할 수 있습니다. 정책과 서비스 설정은 제외됩니다. 빈 보관함과 중지된 서비스가 필요합니다.")
  }

  var body: some View {
    Menu {
      Button(SSHImportView.title, systemImage: "square.and.arrow.down") { store.importing = true }
      Divider()
      Button(backup, action: save).disabled(store.keys.isEmpty)
      Button(restore, action: load).disabled(!store.keys.isEmpty)
    } label: {
      Label(
        tr("Library Backup", "密钥库备份", "金鑰庫備份", "バックアップ", "보관함 백업"),
        systemImage: "externaldrive.badge.timemachine")
    }
    .help(note)
  }

  private func save() {
    let panel = NSSavePanel()
    panel.title = backup
    panel.message = note
    panel.nameFieldStringValue = "SecureKeyAgent.skalibrary"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    store.perform(["_library", "backup", url.path])
  }
  private func load() {
    let panel = NSOpenPanel()
    panel.title = restore
    panel.message = note
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    store.perform(["_library", "restore", url.path])
  }
}

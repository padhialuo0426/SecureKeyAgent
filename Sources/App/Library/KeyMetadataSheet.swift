// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct KeyMetadataSheet: View {
  let key: KeyInfo
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var note: String
  @ViewState private var hosts: [String]
  @ViewState private var newHost = ""

  private static let presets = ["GitHub", "GitLab", "Production", "Bastion"]

  init(key: KeyInfo, store: Library) {
    self.key = key
    self.store = store
    _note = State(initialValue: key.note ?? "")
    _hosts = State(initialValue: key.hosts ?? [])
  }

  private var noteBytes: Int { note.trimmingCharacters(in: .whitespacesAndNewlines).utf8.count }
  private var valid: Bool { noteBytes <= 280 && hosts.count <= 24 }

  var body: some View {
    VStack(alignment: .leading, spacing: Layout.md) {
      HStack(spacing: Layout.sm) {
        Emblem(provider: key.provider, size: 38)
        VStack(alignment: .leading, spacing: 2) {
          Text(tr("Notes & Deployed Hosts", "备注与部署主机", "備註與部署主機", "メモと配備先ホスト", "메모 및 배포 호스트"))
            .font(.title3.bold())
          Text(key.name + " · " + String(key.fingerprint.suffix(12)))
            .font(.callout)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
      }

      Divider()

      ScrollView {
        VStack(alignment: .leading, spacing: Layout.md) {
          VStack(alignment: .leading, spacing: Layout.xs) {
            HStack {
              Text(tr("Note", "备注", "備註", "メモ", "메모")).font(.headline)
              Spacer()
              Text("\(noteBytes) / 280")
                .font(.caption.monospacedDigit())
                .foregroundStyle(noteBytes > 280 ? Color.removalText : .secondary)
            }
            TextField(
              tr(
                "Purpose, owner, or recovery note…", "用途说明、所属环境或备注…",
                "用途說明、所屬環境或備註…", "用途やメモ…", "용도 또는 메모…"),
              text: $note
            )
            .textFieldStyle(.roundedBorder)
          }

          VStack(alignment: .leading, spacing: Layout.xs) {
            Text(tr("Deployed Hosts / Platforms", "已部署的主机 / 平台", "已部署的主機 / 平台", "配備先ホスト・サービス", "배포된 호스트 / 플랫폼"))
              .font(.headline)
            HStack(spacing: Layout.xs) {
              TextField(
                tr("e.g. github.com, prod-bastion", "例如 github.com、prod-bastion", "例如 github.com、prod-bastion", "例: github.com, prod-bastion", "예: github.com, prod-bastion"),
                text: $newHost
              )
              .textFieldStyle(.roundedBorder)
              .onSubmit { appendHost(newHost) }
              Button(tr("Add", "添加", "新增", "追加", "추가")) {
                appendHost(newHost)
              }
              .buttonStyle(.bordered)
              .disabled(newHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || hosts.count >= 24)
            }

            if !hosts.isEmpty {
              FlowLayout(spacing: 6, rowSpacing: 6) {
                ForEach(hosts, id: \.self) { host in
                  HStack(spacing: 4) {
                    Text(host)
                      .font(.callout)
                      .lineLimit(1)
                      .truncationMode(.middle)
                    Button {
                      hosts.removeAll { $0 == host }
                    } label: {
                      Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(tr("Remove \(host)", "移除 \(host)", "移除 \(host)", "\(host) を削除", "\(host) 제거"))
                  }
                  .padding(.horizontal, 9)
                  .padding(.vertical, 4)
                  .background(.quaternary.opacity(0.6), in: Capsule())
                }
              }
              .padding(.top, 4)
            }

            FlowLayout(spacing: 6, rowSpacing: 6) {
              ForEach(Self.presets.filter { preset in
                !hosts.contains { $0.caseInsensitiveCompare(preset) == .orderedSame }
              }, id: \.self) { preset in
                Button("+ " + preset) { appendHost(preset) }
                  .buttonStyle(.bordered)
                  .controlSize(.small)
              }
            }
            .padding(.top, 2)
          }

          Text(
            tr(
              "Stored as local non-secret metadata and included in encrypted backups. Shown during key rotation so you never miss a server.",
              "以纯元数据保存在本地并随加密备份同步；轮换密钥时会自动列出这份清单方便逐一替换公钥。",
              "以純中繼資料儲存於本機並隨加密備份同步；輪替金鑰時會自動列出清單方便逐一更新。",
              "非機密メタデータとして保存され暗号化バックアップに含まれます。鍵のローテーション時に配布先一覧として表示されます。",
              "비비밀 메타데이터로 로컬에 저장되며 암호화 백업에 포함됩니다. 키 교체 시 배포 목록으로 표시됩니다.")
          )
          .font(.callout)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }

      Divider()

      HStack {
        if !(key.note ?? "").isEmpty || !(key.hosts ?? []).isEmpty {
          Button(tr("Clear", "清空", "清除", "クリア", "지우기")) {
            note = ""
            hosts = []
          }
          .buttonStyle(.bordered)
        }
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }
          .keyboardShortcut(.cancelAction)
        Button(tr("Save", "保存", "儲存", "保存", "저장")) {
          if !newHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            appendHost(newHost)
          }
          let payload = KeyMetadata(note: note, hosts: hosts)
          dismiss()
          store.saveMetadata(payload, for: key)
        }
        .buttonStyle(.borderedProminent)
        .tint(.slateAccent)
        .keyboardShortcut(.defaultAction)
        .disabled(!valid)
      }
    }
    .padding(Layout.xl)
    .frame(width: 480, height: 420)
  }

  private func appendHost(_ raw: String) {
    let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !clean.isEmpty, clean.utf8.count <= 128, hosts.count < 24 else { return }
    if !hosts.contains(where: { $0.caseInsensitiveCompare(clean) == .orderedSame }) {
      hosts.append(clean)
    }
    newHost = ""
  }
}

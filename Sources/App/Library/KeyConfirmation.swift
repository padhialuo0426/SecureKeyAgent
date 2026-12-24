// SPDX-License-Identifier: Apache-2.0
import SwiftUI

struct KeyConfirmation: View {
  @ViewState private var action: KeyAction
  init(action: KeyAction, store: Library) {
    _action = State(initialValue: action)
    self.store = store
  }
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @Environment(\.colorScheme) private var scheme
  @Environment(\.colorSchemeContrast) private var contrast
  @ViewState private var input = ""

  private var warningTint: Color {
    action.severity == .danger ? .red : .orange
  }

  private var headerIconColor: Color {
    action.severity == .danger ? .red : Color.unattended(scheme: scheme, contrast: contrast)
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 10) {
        Image(systemName: action.kind == .delete ? "trash.fill" : "lock.open.fill")
          .font(.title2.weight(.semibold))
          .foregroundStyle(headerIconColor)
        Text(action.title)
          .font(.title2.bold())
      }

      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 10) {
          Emblem(provider: action.key.provider, size: 32)
          VStack(alignment: .leading, spacing: 2) {
            Text(action.key.name).font(.headline).lineLimit(1).textSelection(.enabled)
            Text(action.key.provider.title + " · " + action.key.algorithm)
              .font(.callout)
              .foregroundStyle(.secondary)
          }
        }
        Text(action.key.fingerprint)
          .font(.system(.caption, design: .monospaced))
          .foregroundStyle(.secondary)
          .textSelection(.enabled)
          .fixedSize(horizontal: false, vertical: true)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(12)
      .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))

      if action.kind != .delete {
        HStack(spacing: 12) {
          Text(tr("Duration", "授权期限", "授權期限", "期間", "기간"))
            .foregroundStyle(.secondary)
          LiquidGlassTabs(
            options: L0DurationOption.allCases,
            selection: Binding(
              get: { action.kind == .persistent ? .persistent : .temporary },
              set: { action.kind = ($0 == .persistent ? .persistent : .temporary) }
            ),
            tint: action.severity == .danger ? .red : nil
          ) { $0.title }
          .onChange(of: action.kind) { input = "" }
        }
      }

      if let message = action.blocked {
        HStack(alignment: .top, spacing: 10) {
          Image(systemName: "info.circle.fill")
            .foregroundStyle(.secondary)
            .padding(.top, 2)
          Text(message)
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.quaternary) }
      } else {
        VStack(alignment: .leading, spacing: 8) {
          HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(warningTint)
            Text(action.warningHeadline)
          }
          .font(.headline)
          Text(action.warning)
            .fixedSize(horizontal: false, vertical: true)
          if action.kind == .persistent && action.key.provider == .gpg {
            Divider()
            HStack(alignment: .top, spacing: 8) {
              Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(warningTint)
                .padding(.top, 2)
              Text(
                tr(
                  "GPG keys share an unlock secret. The agent limits this grant to the selected key. Only enable it on a trusted Mac.",
                  "GPG 密钥共用解锁材料。代理只对选中的密钥使用这项授权，请仅在可信的 Mac 上启用。",
                  "GPG 金鑰共用解鎖材料。代理僅對所選金鑰使用授權。", "GPG の解除情報は共通です。信頼できる Mac でのみ許可してください。",
                  "GPG는 잠금 해제 정보를 공유합니다. 신뢰하는 Mac에서만 활성화하세요.")
              )
              .font(.callout)
              .fixedSize(horizontal: false, vertical: true)
            }
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(
          warningTint.opacity(scheme == .dark ? 0.14 : 0.11), in: RoundedRectangle(cornerRadius: 12)
        )
        .overlay {
          RoundedRectangle(cornerRadius: 12)
            .strokeBorder(warningTint.opacity(contrast == .increased ? 1 : 0.85))
        }

        if !action.children.isEmpty {
          ScrollView {
            VStack(alignment: .leading, spacing: 4) {
              ForEach(action.children, id: \.self) { fp in
                Text(fp).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
              }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
          }
          .frame(maxHeight: 100)
          .padding(10)
          .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
        }

        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            Text(tr("Type to confirm", "输入以下内容确认", "輸入以下內容確認", "入力して確認", "확인 문구 입력"))
              .font(.callout)
              .foregroundStyle(.secondary)
            Text(action.challenge)
              .font(.callout.monospaced().bold())
              .padding(.horizontal, 8)
              .padding(.vertical, 3)
              .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
          }
          TextField(
            tr("Enter confirmation phrase", "在此输入确认文字", "在此輸入確認文字", "確認語句を入力", "확인 문구 입력"),
            text: $input
          )
          .textFieldStyle(.roundedBorder)
          .autocorrectionDisabled()
          .controlSize(.large)
        }
      }

      Spacer(minLength: 0)

      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }
          .keyboardShortcut(.cancelAction)
        Button(action.confirmTitle, role: action.kind == .delete ? .destructive : nil) {
          guard let args = action.arguments(input) else { return }
          dismiss()
          store.confirmAction(action, args: args)
        }
        .buttonStyle(.borderedProminent)
        .tint(warningTint)
        .disabled(action.arguments(input) == nil)
      }
      .controlSize(.large)
    }
    .padding(24)
    .frame(width: 484, height: action.kind == .delete ? nil : 476)
    .animation(.easeInOut(duration: 0.16), value: action.kind)
  }
}

private enum L0DurationOption: String, CaseIterable, Identifiable {
  case temporary, persistent
  var id: String { rawValue }
  var title: String {
    switch self {
    case .temporary: tr("Temporary", "临时启用", "暫時啟用", "一時的", "임시")
    case .persistent: tr("Persistent", "永久启用", "永久啟用", "永続", "영구")
    }
  }
}

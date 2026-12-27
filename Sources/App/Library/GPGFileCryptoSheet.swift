// SPDX-License-Identifier: Apache-2.0
import AppKit
import KeyModel
import SwiftUI

struct GPGEncryptSheet: View {
  let initialRecipient: KeyInfo
  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var selectedRecipients: Set<String>
  @ViewState private var sourceFile: URL?
  @ViewState private var armor = true

  static func isUsableEncryptionKey(_ key: KeyInfo, now: Date = .now) -> Bool {
    guard key.provider == .gpg, !key.isRevoked, key.roles.contains("encr") else { return false }
    let exp = key.expires ?? 0
    return exp == 0 || Double(exp) > now.timeIntervalSince1970
  }

  static func canEncrypt(for key: KeyInfo, in keys: [KeyInfo], now: Date = .now) -> Bool {
    if isUsableEncryptionKey(key, now: now) { return true }
    let exp = key.expires ?? 0
    guard key.provider == .gpg, !key.isRevoked, key.parent == nil,
      exp == 0 || Double(exp) > now.timeIntervalSince1970
    else { return false }
    return keys.contains { $0.parent == key.fingerprint && isUsableEncryptionKey($0, now: now) }
  }

  static func eligibleRecipients(from keys: [KeyInfo], now: Date = .now) -> [KeyInfo] {
    keys.filter { isUsableEncryptionKey($0, now: now) }
  }

  init(initialRecipient: KeyInfo, store: Library) {
    self.initialRecipient = initialRecipient
    self.store = store
    let eligible = Self.eligibleRecipients(from: store.keys)
    let initial: Set<String>
    if eligible.contains(where: { $0.fingerprint == initialRecipient.fingerprint }) {
      initial = [initialRecipient.fingerprint]
    } else if let subkey = eligible.first(where: { $0.parent == initialRecipient.fingerprint }) {
      initial = [subkey.fingerprint]
    } else {
      initial = []
    }
    _selectedRecipients = State(initialValue: initial)
  }

  private var eligibleRecipients: [KeyInfo] {
    Self.eligibleRecipients(from: store.keys)
  }

  private func recipientBinding(for fingerprint: String) -> Binding<Bool> {
    Binding(
      get: { selectedRecipients.contains(fingerprint) },
      set: { checked in
        if checked {
          selectedRecipients.insert(fingerprint)
        } else {
          selectedRecipients.remove(fingerprint)
        }
      }
    )
  }

  var body: some View {
    let recipients = eligibleRecipients
    VStack(alignment: .leading, spacing: Layout.md) {
      HStack(spacing: Layout.sm) {
        Emblem(provider: .gpg, size: 38)
        VStack(alignment: .leading, spacing: 2) {
          Text(tr("Encrypt File with OpenPGP", "使用 OpenPGP 加密文件", "使用 OpenPGP 加密檔案", "OpenPGP でファイルを暗号化", "OpenPGP로 파일 암호화"))
            .font(.title3.bold())
          Text(tr("AES-256 · SHA-512 · Select one or more recipients", "AES-256 · SHA-512 · 可选一个或多个收件人公钥", "AES-256 · SHA-512 · 可選一個或多個收件人公鑰", "AES-256 · SHA-512 · 1 つ以上の受信者鍵を選択", "AES-256 · SHA-512 · 하나 이상의 수신자 키 선택"))
            .font(.callout)
            .foregroundStyle(.secondary)
        }
      }

      Divider()

      HStack(spacing: Layout.sm) {
        Button(tr("Choose File…", "选择要加密的文件…", "選取要加密的檔案…", "ファイルを選択…", "파일 선택…"), systemImage: "doc") {
          let panel = NSOpenPanel()
          panel.canChooseDirectories = false
          panel.resolvesAliases = false
          if panel.runModal() == .OK, let url = panel.url {
            sourceFile = url
          }
        }
        .buttonStyle(.bordered)
        if let sourceFile {
          Text(sourceFile.lastPathComponent)
            .font(.callout.monospaced())
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.middle)
        }
      }

      VStack(alignment: .leading, spacing: Layout.xs) {
        Text(tr("Recipients", "收件人公钥", "收件人公鑰", "受信者", "수신자")).font(.headline)
        if recipients.isEmpty {
          ContentUnavailableView(
            tr(
              "No Usable Encryption Keys", "没有可用的加密密钥", "沒有可用的加密金鑰",
              "利用可能な暗号化鍵がありません", "사용 가능한 암호화 키 없음"),
            systemImage: "lock.slash",
            description: Text(
              tr(
                "No non-expired, non-revoked OpenPGP encryption key or contact certificate is available.",
                "当前没有未过期且未吊销的 OpenPGP 加密密钥或联系人公钥证书。",
                "目前沒有未過期且未撤銷的 OpenPGP 加密金鑰或聯絡人公鑰憑證。",
                "有効期限内で失効していない OpenPGP 暗号化鍵または連絡先証明書がありません。",
                "만료되지 않고 폐기되지 않은 OpenPGP 암호화 키나 연락처 인증서가 없습니다."))
          )
          .frame(minHeight: 150, maxHeight: .infinity)
          .background(.quaternary.opacity(0.2), in: RoundedRectangle(cornerRadius: 8))
          .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary) }
        } else {
          List {
            ForEach(recipients) { recipient in
              Toggle(isOn: recipientBinding(for: recipient.fingerprint)) {
                VStack(alignment: .leading, spacing: 2) {
                  HStack(spacing: 6) {
                    Text(recipient.name).lineLimit(1)
                    if recipient.isPublicContact {
                      StatusPill(
                        text: tr("Contact", "联系人", "聯絡人", "連絡先", "연락처"),
                        systemImage: "person.crop.circle",
                        tint: .blue
                      )
                    }
                  }
                  Text(recipient.algorithm + " · " + String(recipient.fingerprint.suffix(16)))
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                }
              }
            }
          }
          .listStyle(.inset)
          .frame(minHeight: 150)
          .clipShape(RoundedRectangle(cornerRadius: 8))
          .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary) }
        }
      }

      Toggle(
        tr("ASCII armored output (.asc)", "输出 ASCII 文本格式（.asc）", "輸出 ASCII 文字格式（.asc）", "ASCII 形式 (.asc) で出力", "ASCII 텍스트 형식 (.asc) 출력"),
        isOn: $armor
      )

      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }
          .keyboardShortcut(.cancelAction)
        Button(tr("Encrypt…", "选择保存位置并加密…", "選取儲存位置並加密…", "暗号化して保存…", "암호화하여 저장…")) {
          guard let sourceFile, !selectedRecipients.isEmpty else { return }
          let save = NSSavePanel()
          save.nameFieldStringValue = sourceFile.lastPathComponent + (armor ? ".asc" : ".gpg")
          guard save.runModal() == .OK, let dest = save.url else { return }
          let recipients = Array(selectedRecipients).sorted()
          let useArmor = armor
          dismiss()
          store.gpgEncryptFile(
            recipients: recipients, source: sourceFile.path, destination: dest.path, armor: useArmor)
        }
        .buttonStyle(.borderedProminent)
        .tint(.slateAccent)
        .disabled(sourceFile == nil || selectedRecipients.isEmpty)
      }
    }
    .padding(Layout.xl)
    .frame(width: 520, height: 460)
  }
}

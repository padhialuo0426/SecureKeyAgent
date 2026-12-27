// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct SSHImportView: View {
  enum Kind: String, CaseIterable, Identifiable {
    case ssh, gpg, contact, fido
    var id: String { rawValue }
    var title: String {
      switch self {
      case .ssh: "OpenSSH"
      case .gpg: "GnuPG"
      case .contact: tr("GPG Contact", "联系人公钥", "聯絡人公鑰", "GPG 連絡先", "GPG 연락처")
      case .fido: "FIDO2"
      }
    }
  }

  let store: Library
  @Environment(\.dismiss) private var dismiss
  @ViewState private var kind: Kind
  @ViewState private var name = ""
  @ViewState private var fidoPrefix = "fido"
  @ViewState private var file: URL?
  @ViewState private var passphrase = ""

  init(store: Library, initialKind: Kind = .ssh) {
    self.store = store
    _kind = State(initialValue: initialKind)
  }

  static var title: String {
    tr("Import Key…", "导入密钥…", "匯入金鑰…", "鍵を読み込む…", "키 가져오기…")
  }
  private var validSSHName: Bool { name.wholeMatch(of: /[a-z0-9_][a-z0-9_-]{0,47}/) != nil }
  private var canImport: Bool {
    switch kind {
    case .ssh: return file != nil && validSSHName
    case .gpg, .contact: return file != nil
    case .fido: return true
    }
  }

  static func suggestedName(for url: URL) -> String {
    var base = url.lastPathComponent.lowercased()
    for suffix in [".pem", ".key", ".priv", ".pkcs8", ".ppk", ".txt"] where base.hasSuffix(suffix) {
      base.removeLast(suffix.count)
      break
    }
    var cleaned = ""
    for scalar in base.unicodeScalars {
      if (scalar.value >= 97 && scalar.value <= 122)
        || (scalar.value >= 48 && scalar.value <= 57) || scalar == "_" || scalar == "-"
      {
        cleaned.unicodeScalars.append(scalar)
      } else if !cleaned.isEmpty && !cleaned.hasSuffix("-") {
        cleaned.append("-")
      }
    }
    while cleaned.hasPrefix("-") { cleaned.removeFirst() }
    while cleaned.hasSuffix("-") { cleaned.removeLast() }
    return String(cleaned.prefix(48))
  }

  private var descriptionText: String {
    switch kind {
    case .ssh:
      return tr(
        "Choose an OpenSSH or PEM private key readable only by you. The original stays in place; active SSH services pick it up automatically.",
        "选择仅本人可读的 OpenSSH 或 PEM 私钥文件，不会删除原件。后台 SSH 服务会自动生效，无需重启。",
        "選取僅本人可讀的 OpenSSH 或 PEM 私鑰，不會刪除原檔。背景 SSH 服務會自動生效。",
        "本人のみ読み取れる OpenSSH または PEM 秘密鍵を選択します。元のファイルは残り、SSH サービスに自動反映されます。",
        "본인만 읽을 수 있는 OpenSSH 또는 PEM 개인 키를 선택하세요. 원본은 유지되며 SSH 서비스에 자동 반영됩니다.")
    case .gpg:
      return tr(
        "Choose an OpenPGP private key (.asc or .gpg) readable only by you. Each primary and subkey is sealed individually in Apple Keychain with ML-KEM-1024 + AES-256-GCM.",
        "选择仅本人可读的 OpenPGP 私钥文件（.asc 或 .gpg）。每把主密钥和子密钥都将独立使用 ML-KEM-1024 + AES-256-GCM 密封存入 Apple 钥匙串，不留磁盘私钥。",
        "選取僅本人可讀的 OpenPGP 私鑰（.asc 或 .gpg），將獨立密封存入 Apple 鑰匙圈。",
        "本人のみ読み取れる OpenPGP 秘密鍵（.asc / .gpg）を選択します。Apple キーチェーンに保護保存されます。",
        "본인만 읽을 수 있는 OpenPGP 개인 키(.asc 또는 .gpg)를 선택하세요. Apple 키체인에 보호 저장됩니다.")
    case .contact:
      return tr(
        "Import someone's OpenPGP public certificate (.asc or .gpg) into GPG Contacts to verify their signatures or encrypt files to them. Private keys are refused here.",
        "导入他人的 OpenPGP 公钥证书（.asc 或 .gpg）到联系人公钥薄，用于验证对方签名或加密文件给对方。此处会拒绝含私钥的文件。",
        "匯入他人的 OpenPGP 公鑰憑證（.asc 或 .gpg）至聯絡人公鑰薄，用於驗證簽署或加密檔案。",
        "相手の OpenPGP 公開証明書（.asc / .gpg）を連絡先として読み込みます。秘密鍵は拒否されます。",
        "상대방의 OpenPGP 공개 인증서(.asc 또는 .gpg)를 연락처로 가져옵니다. 개인 키는 거부됩니다.")
    case .fido:
      return tr(
        "Insert your FIDO2 hardware security key (e.g. YubiKey) and click Scan & Import. SecureKeyAgent discovers resident -sk SSH handles via ssh-keygen -K and seals them locally.",
        "插入你的 FIDO2 硬件安全密钥（如 YubiKey）后点击「扫描并导入」。应用会通过 ssh-keygen -K 发现设备上的常驻 -sk 密钥句柄并受安全隔区保护托管。",
        "插入 FIDO2 硬體安全金鑰（如 YubiKey）後點擊「掃描並匯入」，將自動發現常駐 -sk 金鑰句柄。",
        "FIDO2 セキュリティキーを接続して「スキャンして読み込む」をクリックすると、常駐 -sk 鍵ハンドルを検出して取り込みます。",
        "FIDO2 보안 키를 연결한 뒤 스캔 및 가져오기를 클릭하면 상주 -sk 키 핸들을 검색해 가져옵니다.")
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text(Self.title).font(.title2.bold())
      LiquidGlassTabs(
        options: Kind.allCases,
        selection: $kind,
        title: { $0.title }
      )
      .onChange(of: kind) {
        file = nil
        passphrase = ""
      }
      Text(descriptionText)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, minHeight: 70, alignment: .topLeading)

      if kind == .fido {
        VStack(alignment: .leading, spacing: 6) {
          Text(tr("Key Name Prefix", "导入名称前缀", "匯入名稱前綴", "鍵名の接頭辞", "키 이름 접두사"))
            .font(.callout.bold())
          TextField("fido", text: $fidoPrefix)
            .textFieldStyle(.roundedBorder)
          Text(
            tr(
              "Existing resident keys with matching fingerprints are skipped automatically.",
              "已导入过的同指纹常驻密钥会自动跳过，不会重复创建。",
              "已匯入過的同指紋常駐金鑰會自動略過。",
              "既に読み込み済みの同一指紋の鍵は自動的にスキップされます。",
              "이미 가져온 동일한 지문의 상주 키는 자동으로 건너뜁니다.")
          )
          .font(.caption)
          .foregroundStyle(.secondary)
        }
      } else {
        HStack(spacing: 10) {
          Button(tr("Choose File…", "选择文件…", "選取檔案…", "ファイルを選択…", "파일 선택…"), systemImage: "folder") {
            let panel = NSOpenPanel()
            panel.showsHiddenFiles = true
            panel.canChooseDirectories = false
            panel.resolvesAliases = false
            guard panel.runModal() == .OK, let url = panel.url else { return }
            file = url
            if kind == .ssh && name.isEmpty { name = Self.suggestedName(for: url) }
          }
          if let file {
            Text(file.lastPathComponent)
              .font(.callout.monospaced())
              .foregroundStyle(.secondary)
              .lineLimit(1)
              .truncationMode(.middle)
              .help(file.path)
              .textSelection(.enabled)
          }
        }
        if kind == .ssh {
          VStack(alignment: .leading, spacing: 6) {
            TextField(tr("Name", "名称", "名稱", "名前", "이름"), text: $name)
              .textFieldStyle(.roundedBorder)
            Text("a–z   0–9   _   -     ·     1–48").font(.caption)
              .foregroundStyle(!name.isEmpty && !validSSHName ? Color.orange : Color.secondary)
          }
        }
        if kind == .ssh || kind == .gpg {
          SecureField(
            tr(
              "Passphrase (optional · if key is encrypted)",
              "私钥口令（可选，若文件已加密）",
              "私鑰密碼（選填，若檔案已加密）",
              "パスフレーズ（暗号化されている場合のみ）",
              "암호(선택 · 암호화된 키인 경우)"),
            text: $passphrase
          )
          .textFieldStyle(.roundedBorder)
        }
      }
      Spacer(minLength: 0)
      HStack {
        Spacer()
        Button(tr("Cancel", "取消", "取消", "キャンセル", "취소")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        Button(
          kind == .fido
            ? tr("Scan & Import", "扫描并导入", "掃描並匯入", "スキャンして読み込む", "스캔 및 가져오기")
            : tr("Import", "导入", "匯入", "読み込む", "가져오기")
        ) {
          let selectedKind = kind
          let secret = passphrase
          let selectedName = name
          let selectedFile = file
          let prefix = fidoPrefix
          passphrase = ""
          dismiss()
          switch selectedKind {
          case .ssh:
            guard let selectedFile else { return }
            store.importSSH(name: selectedName, path: selectedFile.path, passphrase: secret.isEmpty ? nil : secret)
          case .gpg:
            guard let selectedFile else { return }
            store.importGPG(path: selectedFile.path, passphrase: secret.isEmpty ? nil : secret)
          case .contact:
            guard let selectedFile else { return }
            store.importGPGContact(path: selectedFile.path)
          case .fido:
            store.importFidoResidentKeys(prefix: prefix)
          }
        }.buttonStyle(.borderedProminent).tint(.slateAccent).keyboardShortcut(.defaultAction)
          .disabled(!canImport)
      }
    }
    .controlSize(.large)
    .padding(24)
    .frame(width: 520, height: 410)
    .onDisappear { passphrase = "" }
  }
}

// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Security
import SwiftUI

func tr(_ en: String, _ cn: String, _ tw: String, _ ja: String, _ ko: String) -> String {
  ManagerLanguage.current.text(en, cn, tw, ja, ko)
}
func roleName(_ role: String) -> String {
  switch role {
  case "sign": tr("Signing", "签名", "簽章", "署名", "서명")
  case "cert": tr("Certification", "认证", "認證", "証明", "인증서 발급")
  case "encr": tr("Encryption", "加密", "加密", "暗号化", "암호화")
  case "auth": tr("Authentication", "身份验证", "身分驗證", "認証", "인증")
  case "kem": tr("Key encapsulation", "密钥封装", "金鑰封裝", "鍵カプセル化", "키 캡슐화")
  case "agree": tr("Key agreement", "密钥协商", "金鑰協議", "鍵共有", "키 합의")
  default: role
  }
}
func sshSource(_ group: String) -> String {
  switch group {
  case "ssh":
    tr(
      "Keychain · ML-KEM-1024 + AES-256-GCM", "钥匙串 · ML-KEM-1024 + AES-256-GCM",
      "鑰匙圈 · ML-KEM-1024 + AES-256-GCM", "キーチェーン · ML-KEM-1024 + AES-256-GCM",
      "키체인 · ML-KEM-1024 + AES-256-GCM")
  default:
    tr("Named SSH key", "命名 SSH 密钥", "具名 SSH 金鑰", "名前付き SSH 鍵", "명명된 SSH 키")
  }
}
func policyName(_ level: String) -> String {
  switch level {
  case "session": "L1 · " + tr("Terminal session", "终端会话", "終端機工作階段", "端末セッション", "터미널 세션")
  case "always": "L2 · " + tr("Ask every time", "每次验证", "每次驗證", "毎回確認", "항상 확인")
  case "deny": "L3 · " + tr("Blocked", "禁止使用", "禁止使用", "使用禁止", "사용 차단")
  case "auto": "L0 · " + tr("Unattended", "无人值守", "無人值守", "無人利用", "무인 사용")
  default: level
  }
}
extension Color {
  static let removalText = Color(
    nsColor: NSColor(name: nil) { appearance in
      appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
        ? NSColor(srgbRed: 1, green: 0.64, blue: 0.60, alpha: 1)
        : NSColor(srgbRed: 0.65, green: 0.08, blue: 0.06, alpha: 1)
    })
  static let slateAccent = Color(
    nsColor: NSColor(name: nil) { appearance in
      let dark = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
      return dark
        ? NSColor(srgbRed: 0.22, green: 0.47, blue: 0.63, alpha: 1)
        : NSColor(srgbRed: 0.14, green: 0.40, blue: 0.58, alpha: 1)
    })
}
extension KeyModel.Provider {
  var icon: String {
    switch self {
    case .ssh: "terminal.fill"
    case .gpg: "envelope.fill"
    case .enclave: "cpu.fill"
    }
  }
  var color: Color {
    switch self {
    case .ssh: .slateAccent
    case .gpg: .purple
    case .enclave: .teal
    }
  }
  var summary: String {
    switch self {
    case .ssh:
      tr("SSH authentication and signing", "SSH 身份验证与签名", "SSH 身分驗證與簽章", "SSH 認証と署名", "SSH 인증 및 서명")
    case .gpg:
      tr(
        "OpenPGP identities and subkeys", "OpenPGP 身份和子密钥", "OpenPGP 身分與子金鑰", "OpenPGP ID と副鍵",
        "OpenPGP ID 및 하위 키")
    case .enclave:
      tr(
        "Hardware signing, agreement and KEM", "硬件签名、密钥协商与封装", "硬體簽章、金鑰協議與封裝", "ハードウェア署名、鍵共有と KEM",
        "하드웨어 서명, 키 합의 및 KEM")
    }
  }
}

struct RequestError: LocalizedError {
  let errorDescription: String?
  init(_ text: String) { errorDescription = text }
}
enum Backend {
  static var tool: URL {
    let bundle = Bundle.main.bundleURL
    return bundle.pathExtension == "app"
      ? bundle.appendingPathComponent("Contents/Helpers/" + ManagerBuild.helper)
      : bundle.appendingPathComponent("SecureKeyAgent")
  }
  static func checkedTool() throws -> URL {
    let url = tool
    guard url.resolvingSymlinksInPath().path == url.path
    else { throw RequestError("Invalid manager helper") }
    if ManagerBuild.production {
      var app: SecStaticCode?
      var running: SecCode?
      var runningStatic: SecStaticCode?
      var diskInfo: CFDictionary?
      var selfInfo: CFDictionary?
      let flags = SecCSFlags(rawValue: 0)
      guard Bundle.main.bundleIdentifier == ManagerBuild.identifier,
        SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, flags, &app) == errSecSuccess,
        let app,
        SecStaticCodeCheckValidity(app, SecCSFlags(rawValue: kSecCSCheckNestedCode), nil)
          == errSecSuccess,
        SecCodeCopySelf(flags, &running) == errSecSuccess, let running,
        SecCodeCopyStaticCode(running, flags, &runningStatic) == errSecSuccess, let runningStatic,
        SecCodeCopySigningInformation(app, flags, &diskInfo) == errSecSuccess,
        SecCodeCopySigningInformation(runningStatic, flags, &selfInfo) == errSecSuccess,
        let diskHash = (diskInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
        let selfHash = (selfInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
        !diskHash.isEmpty, diskHash == selfHash
      else { throw RequestError("Cannot verify SecureKeyAgent.app and its helper") }
    }
    return url
  }
  static func call(_ args: [String]) async throws -> Data {
    try await send(args, password: nil)
  }
  static func send(_ args: [String], password: String?) async throws -> Data {
    try await Task.detached(priority: .userInitiated) {
      let url = try checkedTool()
      let process = Process()
      let output = Pipe()
      let errors = Pipe()
      process.executableURL = url
      process.arguments = args
      let input = password == nil ? nil : Pipe()
      if let input {
        process.standardInput = input
      } else {
        process.standardInput = FileHandle.nullDevice
      }
      process.standardOutput = output
      process.standardError = errors
      process.environment = [
        "PATH": ManagerBuild.production ? "/usr/bin:/bin" : "/usr/bin:/bin:/opt/homebrew/bin",
        "HOME": NSHomeDirectory(),
      ]
      if let input, let password {
        // The passphrase is bounded well below the pipe capacity. Close the
        // writer before starting the helper so early rejection cannot SIGPIPE.
        guard password.utf8.count <= 1024 else { throw RequestError("Password too long") }
        var bytes = Data(password.utf8)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        try input.fileHandleForWriting.write(contentsOf: bytes)
        try input.fileHandleForWriting.close()
      }
      try process.run()
      let log = Task.detached { errors.fileHandleForReading.readDataToEndOfFile() }
      let result = output.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      let diagnostic = await log.value
      guard process.terminationReason == .exit, process.terminationStatus == 0 else {
        let message = String(decoding: diagnostic.suffix(1400), as: UTF8.self)
        throw RequestError(
          message.isEmpty ? "SecureKeyAgent exited (\(process.terminationStatus))" : message)
      }
      return result
    }.value
  }
}

struct Draft: Identifiable {
  let id = UUID()
  var provider: KeyModel.Provider
  var parent: KeyInfo?
  var rotating: KeyInfo?
}
@MainActor @Observable final class Library {
  private let call: @Sendable ([String]) async throws -> Data
  init(call: @escaping @Sendable ([String]) async throws -> Data = Backend.call) {
    self.call = call
  }
  var inventory: Inventory?
  var selected: String?
  var filter: KeyModel.Provider?
  var showingContacts = false
  var search = ""
  var draft: Draft?
  private let hardware = DeviceSessions()
  var pending: KeyAction?
  var exporting: KeyInfo?
  var editingMetadata: KeyInfo?
  var encryptingRecipient: KeyInfo?
  var pendingContactRemoval: KeyInfo?
  var rotation: RotationPlan?
  var importKind: SSHImportView.Kind?
  var showBackup = false
  var activity = false
  let expiryMonitor = ExpiryMonitor()
  func activityEntries() async throws -> [ActivityEntry] {
    let data = try await call(["_activity"])
    return try JSONDecoder().decode([ActivityEntry].self, from: data)
  }
  func backup(
    _ mode: BackupMode, file: URL, password: String, confirmation: String, portable: Bool,
    selected: KeyInfo?
  ) {
    let status = tr(
      "Processing encrypted backup…", "正在处理加密备份…", "正在處理加密備份…", "暗号化バックアップを処理中…",
      "암호화된 백업 처리 중…")
    run(status: status) {
      var args = ["_backup", mode.rawValue, file.path, confirmation]
      if mode == .save {
        args.append(portable ? "portable" : "local")
        if let selected { args += [selected.id, selected.fingerprint] }
      }
      let result = try await Backend.send(args, password: password)
      if mode == .inspect {
        let report = try JSONDecoder().decode(BackupReport.self, from: result)
        self.inspection = InspectionResult(
          file: file, report: report, keys: self.keys, portable: report.portable == true)
      } else {
        if mode == .restore { try await self.reloadAfterChange() }
        self.notice =
          mode == .save
          ? tr("Encrypted backup saved", "加密备份已保存", "加密備份已儲存", "暗号化バックアップを保存しました", "암호화 백업 저장됨")
          : tr(
            "Restored. Check fingerprints and set access policies.", "已恢复，请核对指纹并设置访问策略。",
            "已還原，請核對指紋和存取政策。", "復元しました。指紋と設定を確認してください。", "복원됨. 지문과 정책을 확인하세요.")
      }
    }
  }
  var certificateReview: CertificateReview?
  var nextDraft: Draft?
  var nextCertificateReview: CertificateReview?
  var overview: OverviewTab?
  var inspection: InspectionResult?
  func presentQueuedSheet() {
    if let queued = nextDraft {
      nextDraft = nil
      draft = queued
    } else if let queued = nextCertificateReview {
      nextCertificateReview = nil
      certificateReview = queued
    }
  }
  func confirm(_ kind: KeyAction.Kind, key: KeyInfo) {
    guard !busy else { return }
    selected = key.id
    pending = KeyAction(kind, key: key, keys: keys)
  }
  var busy = false
  var busyMessage = ""
  var problem: String?
  var verificationResult: String?
  var notice = "" {
    didSet {
      noticeTask?.cancel()
      guard !notice.isEmpty else { return }
      let expected = notice
      noticeTask = Task {
        try? await Task.sleep(for: .seconds(3))
        if !Task.isCancelled && self.notice == expected { self.notice = "" }
      }
    }
  }
  @ObservationIgnored private var noticeTask: Task<Void, Never>?
  var keys: [KeyInfo] { inventory?.keys ?? [] }
  var ownKeys: [KeyInfo] { keys.filter { !$0.isPublicContact } }
  var contactKeys: [KeyInfo] { keys.filter { $0.isPublicContact } }
  var visible: [KeyInfo] {
    let base = showingContacts ? contactKeys : ownKeys.filter { filter == nil || filter == $0.provider }
    guard !search.isEmpty else { return base }
    return base.filter { k in
      let haystack = [k.name, k.algorithm, k.fingerprint, k.note ?? ""] + (k.hosts ?? [])
      return haystack.contains { $0.localizedStandardContains(search) }
    }
  }
  var current: KeyInfo? {
    guard let selected else { return nil }
    return visible.first { $0.id == selected }
  }
  var newKey: String { tr("New Key", "新建密钥", "新增金鑰", "新規鍵", "새 키") }
  func algorithms(_ provider: KeyModel.Provider) -> [Algorithm] {
    inventory?.algorithms[provider.rawValue] ?? []
  }
  func run(status: String = "", _ operation: @escaping @MainActor () async throws -> Void) {
    guard !busy else { return }
    busy = true
    busyMessage = status
    notice = ""
    Task {
      defer {
        busy = false
        busyMessage = ""
      }
      do { try await operation() } catch { problem = error.localizedDescription }
    }
  }
  @ObservationIgnored private var silentRefreshTask: Task<Void, Never>?
  func update() async throws {
    do {
      let data = try await call(["ls", "--json"])
      var result = try JSONDecoder().decode(Inventory.self, from: data)
      let temporary = await hardware.active()
      for i in result.keys.indices
      where result.keys[i].provider == .enclave && temporary.contains(result.keys[i].fingerprint) {
        result.keys[i].level = "auto"
        result.keys[i].temporaryGrant = true
      }
      inventory = result
      expiryMonitor.update(from: result.keys)
    } catch {
      inventory = nil
      throw error
    }
  }
  func refresh() { run { try await self.update() } }
  func refreshSilently() {
    guard !busy else { return }
    silentRefreshTask?.cancel()
    silentRefreshTask = Task {
      do {
        let data = try await self.call(["ls", "--json"])
        guard !Task.isCancelled else { return }
        var result = try JSONDecoder().decode(Inventory.self, from: data)
        let temporary = await self.hardware.active()
        for i in result.keys.indices
        where result.keys[i].provider == .enclave
          && temporary.contains(result.keys[i].fingerprint)
        {
          result.keys[i].level = "auto"
          result.keys[i].temporaryGrant = true
        }
        guard !Task.isCancelled, !self.busy else { return }
        self.inventory = result
        self.expiryMonitor.update(from: result.keys)
      } catch {
        // Silent background sync must never interrupt active UI or wipe displayed keys.
      }
    }
  }
  private func reloadAfterChange() async throws {
    do { try await update() } catch {
      let text = tr(
        "Operation completed. Refresh the library before retrying.",
        "操作已完成，但刷新失败。请先刷新密钥库，避免重复操作。", "操作已完成，請先重新整理金鑰庫。",
        "操作は完了しました。再試行の前に更新してください。", "작업이 완료되었습니다. 다시 시도하기 전에 새로 고치세요.")
      throw RequestError(text + "\n" + error.localizedDescription)
    }
  }
  func focusOwnKey(provider: KeyModel.Provider, id: String? = nil) {
    showingContacts = false
    filter = provider
    search = ""
    if let id { selected = id }
  }
  func create(_ arguments: [String]) {
    guard !busy else { return }
    let rotating = draft?.rotating
    draft = nil
    run {
      let reply = try await self.call(arguments)
      let id = String(decoding: reply, as: UTF8.self).trimmingCharacters(in: .newlines)
      try await self.reloadAfterChange()
      guard let added = self.keys.first(where: { $0.id == id }) else {
        self.inventory = nil
        throw RequestError(
          tr(
            "Key created. Refresh to locate it before retrying.",
            "已生成密钥，但列表未显示。请先刷新，避免重复生成。", "已產生金鑰，請重新整理。", "鍵を作成しました。更新してください。",
            "키가 생성되었습니다. 새로 고치세요."))
      }
      self.focusOwnKey(provider: added.provider, id: added.id)
      if let rotating,
        let old = self.keys.first(where: {
          $0.id == rotating.id && $0.fingerprint == rotating.fingerprint
        })
      {
        self.rotation = RotationPlan(
          old: old, selected: old.acceptsReplacement(added) ? added.id : "")
      }
      self.notice = tr("Key created", "密钥已生成", "已產生金鑰", "鍵を作成しました", "키 생성 완료")
    }
  }
  func lockHardware() {
    run {
      await self.hardware.closeAll()
      try await self.update()
    }
  }
  func useHardware(_ key: KeyInfo, command: [String], notice: String? = nil) {
    run {
      do { try await self.hardware.perform(key, command: command) } catch {
        try? await self.update()
        throw error
      }
      self.notice = notice ?? tr("Verified", "验证成功", "驗證成功", "検証済み", "확인됨")
    }
  }
  func confirmAction(_ action: KeyAction, args: [String]) {
    if action.key.provider == .enclave && action.kind != .delete {
      run {
        try await self.hardware.start(action.key, mode: args[4], challenge: args[5])
        try await self.reloadAfterChange()
      }
    } else {
      perform(args)
    }
  }
  func check(_ key: KeyInfo) {
    if key.provider == .enclave && key.level == "auto" {
      useHardware(key, command: ["check"])
    } else {
      perform(["enclave", "check", key.id])
    }
  }
  func importSSH(name: String, path: String, passphrase: String?) {
    guard let passphrase, !passphrase.isEmpty else {
      perform(["ssh", "import", name, path])
      return
    }
    run {
      _ = try await Backend.send(
        ["ssh", "import", name, path, "--passphrase-stdin"], password: passphrase)
      try await self.reloadAfterChange()
      self.focusOwnKey(provider: .ssh, id: "ssh:" + name)
      self.notice = tr("Completed", "操作成功", "操作成功", "完了しました", "완료됨")
    }
  }
  func importGPG(path: String, passphrase: String?) {
    guard let passphrase, !passphrase.isEmpty else {
      perform(["gpg", "import", path])
      return
    }
    run {
      _ = try await Backend.send(
        ["gpg", "import", path, "--passphrase-stdin"], password: passphrase)
      try await self.reloadAfterChange()
      self.focusOwnKey(provider: .gpg)
      self.notice = tr("Completed", "操作成功", "操作成功", "完了しました", "완료됨")
    }
  }
  func lockAll() {
    run {
      _ = try? await self.call(["lock", "all"])
      await self.hardware.closeAll()
      try await self.reloadAfterChange()
      self.notice = tr(
        "All temporary approvals ended", "已撤销全部临时授权", "已撤銷全部暫時授權",
        "一時承認をすべて終了しました", "모든 임시 승인이 종료됨")
    }
  }
  func perform(_ args: [String]) {
    run {
      do { _ = try await self.call(args) } catch {
        if args.first == "_delete" || args.first == "_certificate" { try? await self.update() }
        throw error
      }
      try await self.reloadAfterChange()
      if args.starts(with: ["ssh", "import"]), args.count >= 3 {
        self.focusOwnKey(provider: .ssh, id: "ssh:" + args[2])
      } else if args.starts(with: ["gpg", "import"]) {
        self.focusOwnKey(provider: .gpg)
      }
      if args.first == "_certificate" && args[1] != "export" {
        self.notice = tr(
          "Certificate updated. Export the public key to share it.", "证书已更新，请导出公钥并分发。",
          "憑證已更新，請匯出公鑰並分發。", "公開鍵を更新しました。共有してください。", "인증서 갱신 완료. 공개 키를 공유하세요.")
        return
      }
      self.notice = tr("Completed", "操作成功", "操作成功", "完了しました", "완료됨")
    }
  }
  func copy(_ value: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(value, forType: .string)
    notice = tr("Copied", "已复制", "已複製", "コピーしました", "복사됨")
  }
  func copyPublic(_ key: KeyInfo) {
    run {
      let data = try await self.call(["pub", key.id])
      guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
        throw RequestError("Public key is not text")
      }
      self.copy(text.trimmingCharacters(in: .newlines))
    }
  }
  func copyGitConfig(_ key: KeyInfo) {
    guard GitConfig.canConfigureSigning(key) else { return }
    if key.provider == .gpg {
      if let commands = GitConfig.commands(for: key) {
        copy(commands)
      }
      return
    }
    run {
      let data = try await self.call(["pub", key.id])
      guard let text = String(data: data, encoding: .utf8),
        let commands = GitConfig.commands(for: key, publicKey: text)
      else {
        throw RequestError("Public key is not text")
      }
      self.copy(commands)
    }
  }
  static var krlTitle: String {
    tr(
      "Export SSH Revocation List…", "导出 SSH 吊销列表…", "匯出 SSH 撤銷清單…", "SSH 失効リストを書き出す…",
      "SSH 폐기 목록 내보내기…")
  }
  func exportKRL(_ key: KeyInfo) {
    let panel = NSSavePanel()
    panel.title = Self.krlTitle
    panel.message =
      key.fingerprint + "\n"
      + tr(
        "Only this public key is included. Choose a new file name. The server must deploy the KRL. Local access stays unchanged.",
        "只包含选中的公钥，请选择新的文件名。需由服务器管理员部署 KRL 才会生效，本机策略不变。", "只含此公鑰，請選擇新檔名。伺服器須部署 KRL 才會生效，本機政策不變。",
        "この公開鍵のみ。新しいファイル名を選択してください。サーバーに適用する必要があります。", "선택한 공개 키만 포함됩니다. 새 파일 이름을 선택하세요. 서버에 배포해야 적용됩니다.")
    panel.nameFieldStringValue = key.name + ".krl"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    perform(["_krl", key.id, key.fingerprint, url.path])
  }

  func exportKey(_ key: KeyInfo) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue =
      key.provider == .gpg
      ? String((key.parent ?? key.fingerprint).suffix(16)) + ".asc" : key.name + ".pub"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    run {
      let args = key.provider == .enclave ? ["pub", key.id, "--raw"] : ["pub", key.id]
      let data = try await self.call(args)
      try data.write(to: url, options: .atomic)
      self.notice = tr("Public key saved", "公钥已保存", "已儲存公開金鑰", "公開鍵を保存しました", "공개 키 저장됨")
    }
  }
  func signFile(with key: KeyInfo) {
    let open = NSOpenPanel()
    open.message = tr("Choose the file to sign", "选择要签署的原文件", "選取要簽署的原始檔案", "署名するファイルを選択", "서명할 파일 선택")
    open.canChooseDirectories = false
    open.resolvesAliases = false
    guard open.runModal() == .OK, let source = open.url else { return }
    let save = NSSavePanel()
    save.message = tr("Save detached signature", "保存独立签名文件", "儲存分離式簽章檔", "分離署名を保存", "분리된 서명 저장")
    save.nameFieldStringValue = source.lastPathComponent + (key.provider == .gpg ? ".asc" : ".sig")
    guard save.runModal() == .OK, let dest = save.url else { return }

    switch key.provider {
    case .gpg:
      perform(["gpg", "sign-file", key.id, source.path, "-o", dest.path])
    case .ssh:
      perform(["ssh", "sign", key.id, source.path, "-o", dest.path])
    case .enclave:
      if key.level == "auto" {
        useHardware(
          key, command: ["sign", source.path, dest.path],
          notice: tr("File signed", "文件签名完成", "檔案簽署完成", "ファイルに署名しました", "파일 서명 완료"))
      } else {
        perform(["enclave", "sign", key.id, source.path, dest.path])
      }
    }
  }

  func verifyFile(with key: KeyInfo) {
    let open = NSOpenPanel()
    open.message = tr("Choose the original file", "选择原文件", "選擇原始檔案", "元のファイルを選択", "원본 파일 선택")
    open.canChooseDirectories = false
    open.resolvesAliases = false
    guard open.runModal() == .OK, let source = open.url else { return }
    let sigPanel = NSOpenPanel()
    sigPanel.message = tr("Choose the detached signature file (.asc / .sig)", "选择独立签名文件（.asc / .sig）", "選取分離式簽章檔（.asc / .sig）", "分離署名ファイルを選択（.asc / .sig）", "분리된 서명 파일 선택(.asc / .sig)")
    sigPanel.canChooseDirectories = false
    sigPanel.resolvesAliases = false
    guard sigPanel.runModal() == .OK, let sig = sigPanel.url else { return }

    run {
      let args: [String]
      switch key.provider {
      case .gpg: args = ["gpg", "verify-file", source.path, sig.path]
      case .ssh: args = ["ssh", "verify", key.id, source.path, sig.path]
      case .enclave: args = ["enclave", "verify", key.id, source.path, sig.path]
      }
      let out = try await self.call(args)
      let msg = String(decoding: out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
      self.verificationResult =
        msg.isEmpty
        ? tr(
          "Signature is valid.", "验签通过，签名有效。", "驗證成功，簽章有效。",
          "署名の検証に成功しました。", "서명이 유효하게 확인되었습니다.")
        : msg
    }
  }

  func gpgEncryptFile(recipients: [String], source: String, destination: String, armor: Bool) {
    var args = ["gpg", "encrypt-file"]
    for r in recipients { args += ["-r", r] }
    args += [source, "-o", destination]
    if !armor { args.append("--binary") }
    run {
      _ = try await self.call(args)
      self.notice = tr("File encrypted", "文件加密完成", "檔案加密完成", "ファイルを暗号化しました", "파일 암호화 완료")
    }
  }

  func gpgDecryptFile() {
    let open = NSOpenPanel()
    open.message = tr("Choose the encrypted OpenPGP file (.asc / .gpg)", "选择加密的 OpenPGP 文件（.asc / .gpg）", "選取加密的 OpenPGP 檔案（.asc / .gpg）", "暗号化された OpenPGP ファイルを選択", "암호화된 OpenPGP 파일 선택")
    open.canChooseDirectories = false
    open.resolvesAliases = false
    guard open.runModal() == .OK, let source = open.url else { return }
    let save = NSSavePanel()
    save.message = tr("Save decrypted file", "保存解密后的文件", "儲存解密後的檔案", "復号したファイルを保存", "복호화된 파일 저장")
    var suggested = source.lastPathComponent
    for ext in [".asc", ".gpg", ".pgp"] where suggested.lowercased().hasSuffix(ext) {
      suggested.removeLast(ext.count)
      break
    }
    save.nameFieldStringValue = suggested.isEmpty ? "decrypted" : suggested
    guard save.runModal() == .OK, let dest = save.url else { return }
    run {
      _ = try await self.call(["gpg", "decrypt-file", source.path, dest.path])
      self.notice = tr("File decrypted", "文件解密完成", "檔案解密完成", "ファイルを復号しました", "파일 복호화 완료")
    }
  }

  func importGPGContact(path: String) {
    run {
      let data = try await self.call(["gpg", "import-contact", path])
      try await self.reloadAfterChange()
      self.showingContacts = true
      self.filter = nil
      self.search = ""
      let firstID = String(decoding: data, as: UTF8.self)
        .split(separator: "\n").first.map(String.init)
      if let firstID { self.selected = firstID }
      self.notice = tr("Contact public key imported", "联系人公钥已导入", "聯絡人公鑰已匯入", "連絡先の公開鍵を読み込みました", "연락처 공개 키 가져옴")
    }
  }

  func removeContact(_ key: KeyInfo) {
    let rootFpr = key.parent ?? key.fingerprint
    run {
      _ = try await self.call(["gpg", "remove-contact", rootFpr])
      try await self.reloadAfterChange()
      self.notice = tr("Contact removed", "联系人公钥已移除", "聯絡人公鑰已移除", "連絡先を削除しました", "연락처 제거됨")
    }
  }

  func importFidoResidentKeys(prefix: String) {
    struct ImportedResident: Decodable {
      let name: String
      let algorithm: String
      let fingerprint: String
    }

    run(
      status: tr(
        "Touch your FIDO2 security key…", "请轻触 FIDO2 硬件安全密钥…", "請輕觸 FIDO2 硬體安全金鑰…",
        "FIDO2 セキュリティキーにタッチしてください…", "FIDO2 보안 키를 터치하세요…")
    ) {
      let clean = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
      let args = clean.isEmpty ? ["ssh", "fido-import"] : ["ssh", "fido-import", "--prefix", clean]
      let out = try await self.call(args)
      let imported = try JSONDecoder().decode([ImportedResident].self, from: out)
      try await self.reloadAfterChange()
      if let first = imported.first {
        self.focusOwnKey(provider: .ssh, id: "named:" + first.name)
        let count = imported.count
        self.notice = tr(
          count == 1 ? "Imported 1 FIDO2 resident key" : "Imported \(count) FIDO2 resident keys",
          "已导入 \(count) 把 FIDO2 常驻密钥",
          "已匯入 \(count) 把 FIDO2 常駐金鑰",
          "\(count) 件の FIDO2 常駐鍵を読み込みました",
          "FIDO2 상주 키 \(count)개를 가져왔습니다")
      } else {
        self.focusOwnKey(provider: .ssh)
        self.notice = tr(
          "All resident FIDO2 keys on this device are already imported",
          "设备上的常驻 FIDO2 密钥均已导入",
          "裝置上的常駐 FIDO2 金鑰均已匯入",
          "このデバイスの常駐 FIDO2 鍵はすべて読み込み済みです",
          "이 기기의 상주 FIDO2 키는 모두 이미 가져왔습니다")
      }
    }
  }

  func saveMetadata(_ metadata: KeyMetadata, for key: KeyInfo) {
    run {
      let encoded = try JSONEncoder().encode(metadata).base64EncodedString()
      _ = try await self.call(["meta", key.id, "--set-json", encoded])
      try await self.reloadAfterChange()
      self.notice = tr("Notes saved", "备注已保存", "備註已儲存", "メモを保存しました", "메모 저장됨")
    }
  }

  func attachSSHCertificate(for key: KeyInfo) {
    let open = NSOpenPanel()
    open.message = tr("Choose an OpenSSH certificate (-cert.pub)", "选择 OpenSSH 证书文件（-cert.pub）", "選取 OpenSSH 憑證檔案（-cert.pub）", "OpenSSH 証明書（-cert.pub）を選択", "OpenSSH 인증서(-cert.pub) 선택")
    open.showsHiddenFiles = true
    open.canChooseDirectories = false
    open.resolvesAliases = false
    guard open.runModal() == .OK, let url = open.url else { return }
    perform(["ssh", "cert", key.id, "set", url.path])
  }

  func removeSSHCertificate(for key: KeyInfo) {
    perform(["ssh", "cert", key.id, "rm"])
  }

  func copyAuthorizedKeys(_ key: KeyInfo) {
    run {
      let data = try await self.call(["pub", key.id])
      guard let text = String(data: data, encoding: .utf8),
        let line = ConfigSnippets.authorizedKeysLine(publicKey: text)
      else { throw RequestError("Public key is not text") }
      self.copy(line)
    }
  }

  func copySSHConfigSnippet(_ key: KeyInfo) {
    let vaultRel = ManagerBuild.production ? "~/" + ManagerBuild.mainDirectory : "~/Library/Application Support/SecureKeyAgent Preview"
    if let snippet = ConfigSnippets.sshConfigSnippet(for: key, vaultRelative: vaultRel) {
      copy(snippet)
    }
  }
}

// Use the property wrapper on Command Line Tools SDKs without SwiftUIMacros.
typealias ViewState<Value> = SwiftUI.State<Value>

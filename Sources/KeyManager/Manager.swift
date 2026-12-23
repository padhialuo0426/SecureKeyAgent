// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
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
func policyName(_ level: String) -> String {
  switch level {
  case "session": "L1 · " + tr("Terminal session", "终端会话", "終端機工作階段", "端末セッション", "터미널 세션")
  case "always": "L2 · " + tr("Ask every time", "每次验证", "每次驗證", "毎回確認", "항상 확인")
  case "deny": "L3 · " + tr("Blocked", "禁止使用", "禁止使用", "使用禁止", "사용 차단")
  default: "L0 · " + tr("Unattended", "无人值守", "無人值守", "無人利用", "무인 사용")
  }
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
    case .ssh: .blue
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
      ? bundle.appendingPathComponent("Contents/Helpers/secure-key-agent")
      : bundle.appendingPathComponent("secure-key-agent")
  }
  static func call(_ args: [String]) async throws -> Data {
    try await Task.detached(priority: .userInitiated) {
      let url = tool
      guard url.resolvingSymlinksInPath().path == url.path,
        url.path != NSHomeDirectory() + "/.local/bin/secure-key-agent"
      else { throw RequestError("Invalid preview helper") }
      let process = Process()
      let output = Pipe()
      let errors = Pipe()
      process.executableURL = url
      process.arguments = args
      process.standardInput = FileHandle.nullDevice
      process.standardOutput = output
      process.standardError = errors
      process.environment = ["PATH": "/usr/bin:/bin:/opt/homebrew/bin", "HOME": NSHomeDirectory()]
      try process.run()
      let log = Task.detached { errors.fileHandleForReading.readDataToEndOfFile() }
      let result = output.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      let diagnostic = await log.value
      guard process.terminationReason == .exit, process.terminationStatus == 0 else {
        throw RequestError(String(decoding: diagnostic.suffix(1400), as: UTF8.self))
      }
      return result
    }.value
  }
}

struct Draft: Identifiable {
  let id = UUID()
  var provider: KeyModel.Provider
  var parent: KeyInfo?
}
@MainActor @Observable final class Library {
  var inventory: Inventory?
  var selected: String?
  var filter: KeyModel.Provider?
  var search = ""
  var draft: Draft?
  var busy = false
  var problem: String?
  var notice = ""
  var keys: [KeyInfo] { inventory?.keys ?? [] }
  var visible: [KeyInfo] {
    keys.filter { k in
      (filter == nil || filter == k.provider)
        && (search.isEmpty
          || [k.name, k.algorithm, k.fingerprint].contains {
            $0.localizedCaseInsensitiveContains(search)
          })
    }
  }
  var current: KeyInfo? { visible.first { $0.id == selected } ?? visible.first }
  var newKey: String { tr("New Key", "新建密钥", "新增金鑰", "新規鍵", "새 키") }
  func algorithms(_ provider: KeyModel.Provider) -> [Algorithm] {
    inventory?.algorithms[provider.rawValue] ?? []
  }
  func run(_ operation: @escaping @MainActor () async throws -> Void) {
    guard !busy else { return }
    busy = true
    notice = ""
    Task {
      defer { busy = false }
      do { try await operation() } catch { problem = error.localizedDescription }
    }
  }
  func update() async throws {
    let data = try await Backend.call(["keys", "list"])
    inventory = try JSONDecoder().decode(Inventory.self, from: data)
  }
  func refresh() { run { try await self.update() } }
  func create(_ arguments: [String]) {
    let old = Set(keys.map(\.id))
    draft = nil
    run {
      _ = try await Backend.call(["keys"] + arguments)
      try await self.update()
      self.search = ""
      if let added = self.keys.first(where: { !old.contains($0.id) }) {
        self.filter = added.provider
        self.selected = added.id
      }
      self.notice = tr("Key created", "密钥已生成", "已產生金鑰", "鍵を作成しました", "키 생성 완료")
    }
  }
  func perform(_ args: [String]) {
    run {
      _ = try await Backend.call(args)
      try await self.update()
      self.notice = tr("Completed", "操作成功", "操作成功", "完了しました", "완료됨")
    }
  }
  func copy(_ value: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(value, forType: .string)
    notice = tr("Copied", "已复制", "已複製", "コピーしました", "복사됨")
  }
  func exportKey(_ key: KeyInfo) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue =
      key.provider == .gpg
      ? String((key.parent ?? key.fingerprint).suffix(16)) + ".asc" : key.name + ".pub"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    run {
      let data = try await Backend.call(["keys", "public", key.id])
      try data.write(to: url, options: .withoutOverwriting)
      self.notice = tr("Public key saved", "公钥已保存", "已儲存公開金鑰", "公開鍵を保存しました", "공개 키 저장됨")
    }
  }
  func file(_ key: KeyInfo, sign: Bool) {
    let open = NSOpenPanel()
    open.message = tr("Choose the original file", "选择原文件", "選擇原始檔案", "元のファイルを選択", "원본 파일 선택")
    guard open.runModal() == .OK, let source = open.url else { return }
    let panel: NSSavePanel = sign ? NSSavePanel() : NSOpenPanel()
    panel.message = tr("Detached signature", "独立签名文件", "分離式簽章檔", "分離署名", "분리된 서명")
    if sign { panel.nameFieldStringValue = source.lastPathComponent + ".sig" }
    guard panel.runModal() == .OK, let url = panel.url else { return }
    perform(["keys", sign ? "sign" : "verify", key.name, source.path, url.path])
  }
}

// Use the property wrapper on Command Line Tools SDKs without SwiftUIMacros.
typealias ViewState<Value> = SwiftUI.State<Value>

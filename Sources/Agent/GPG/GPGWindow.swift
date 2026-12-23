// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

struct GPGOperation: Hashable {
  enum Purpose: String { case sign, decrypt }
  let purpose: Purpose
  let grips: [String]
}

// A frame is forwarded only after validation. No command pipelining, partial
// lines or speculative state changes. Authorization belongs to the one active
// command and is committed only on its matching final OK.
struct GPGRequest {
  enum Action: String {
    case generate = "GENKEY"
    case exportKey = "EXPORT_KEY"
    case importKey = "IMPORT_KEY"
    case change = "PASSWD"
    case delete = "DELETE_KEY"
    case sign = "PKSIGN"
    case decrypt = "PKDECRYPT"
    var reason: String {
      let text = PromptLanguage.current.text
      switch self {
      case .delete:
        return text(
          "delete a GPG private key", "删除 GPG 私钥", "刪除 GPG 私鑰", "GPG 秘密鍵を削除", "GPG 개인 키 삭제")
      case .generate:
        return text("create a GPG key", "生成 GPG 密钥", "產生 GPG 金鑰", "GPG 鍵を作成", "GPG 키 생성")
      case .exportKey:
        return text(
          "export a GPG private key", "导出 GPG 私钥", "匯出 GPG 私鑰", "GPG 秘密鍵を書き出す", "GPG 개인 키 내보내기")
      case .importKey:
        return text(
          "import a GPG private key", "导入 GPG 私钥", "匯入 GPG 私鑰", "GPG 秘密鍵を読み込む", "GPG 개인 키 가져오기")
      case .change:
        return text(
          "change GPG key protection", "更改 GPG 密钥保护", "變更 GPG 金鑰保護", "GPG 鍵の保護を変更", "GPG 키 보호 변경")
      case .sign: return text("sign with GPG", "使用 GPG 签名", "使用 GPG 簽署", "GPG で署名", "GPG 서명")
      case .decrypt: return text("decrypt with GPG", "使用 GPG 解密", "使用 GPG 解密", "GPG で復号", "GPG 복호화")
      }
    }
  }
  private enum Phase { case greeting, idle, active, inquiry, failed }
  private var phase: Phase = .greeting
  private var selected: [String] = []
  private var candidate: [String]?
  private(set) var operation: GPGOperation?
  private var active: Action?
  private(set) var managementGrips: [String] = []
  func level(_ rules: AccessPolicy) throws -> AccessLevel {
    guard let action = permittedAction else { throw Failure("Unclassified GPG operation") }
    let level: AccessLevel
    if let operation {
      level = rules.gpgLevel(operation.grips)
    } else if !managementGrips.isEmpty {
      level = rules.gpgLevel(managementGrips)
    } else if (action == .exportKey || action == .change)
      && rules.rules.contains(where: { $0.key.hasPrefix("gpg/") && $0.value.level == .deny })
    {
      level = .deny
    } else {
      level = rules.standard
    }
    try require(level != .deny, "Denied by GPG access policy")
    return level
  }
  var permittedAction: Action? { phase == .active ? active : nil }
  private mutating func reject() throws -> Never {
    phase = .failed
    active = nil
    operation = nil
    selected = []
    candidate = nil
    throw Failure("Invalid Assuan sequence")
  }
  private static func grip(_ s: Substring) -> String? {
    guard
      s.utf8.count == 40
        && s.utf8.allSatisfy({
          (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        })
    else { return nil }
    return s.uppercased()
  }
  mutating func command(_ bytes: Data) throws {
    if phase == .inquiry && bytes.starts(with: [68, 32]) { return }
    guard phase != .failed && !bytes.contains(0) && !bytes.contains(13) && !bytes.contains(10)
    else { try reject() }
    if bytes.isEmpty || bytes.first == 35 { return }
    if phase == .inquiry {
      if bytes == Data("D".utf8) { return }
      if bytes == Data("END".utf8) || bytes == Data("CAN".utf8) {
        if bytes.first == 67 {
          active = nil
          operation = nil
        }
        phase = .active
        return
      }
      try reject()
    }
    guard phase == .idle, let text = String(data: bytes, encoding: .utf8),
      let first = text.split(separator: " ", maxSplits: 1).first,
      !first.isEmpty, first.utf8.count <= 48, bytes.first != 32,
      first.utf8.allSatisfy({
        (65...90).contains($0) || (48...57).contains($0) || $0 == 95 || $0 == 45
      })
    else { try reject() }
    let verb = String(first)
    let words = text.split(separator: " ")
    phase = .active
    operation = nil
    candidate = nil
    active = Action(rawValue: verb)
    managementGrips = words.dropFirst().compactMap { Self.grip($0) }
    switch verb {
    case "SETKEY", "SIGKEY":
      let previous = selected
      selected = []
      guard let grip = Self.grip(words.last!) else { try reject() }
      if words.count == 2 {
        candidate = [grip]
      } else if words.count == 3 && words[1] == "--another" && previous.count == 1
        && previous[0] != grip
      {
        candidate = previous + [grip]
      } else {
        try reject()
      }
    case "SETHASH", "SETKEYDESC": break
    case "PKSIGN", "PKDECRYPT":
      guard !selected.isEmpty else { try reject() }
      operation = GPGOperation(purpose: verb == "PKSIGN" ? .sign : .decrypt, grips: selected)
      selected = []
    case "GET_PASSPHRASE", "PRESET_PASSPHRASE", "RELOADAGENT", "KILLAGENT":
      try reject()
    default: selected = []
    }
  }

  mutating func reply(_ line: Data) throws -> Bool? {
    if phase == .active && line.starts(with: [68, 32]) { return nil }
    guard phase != .failed && !line.contains(0) && !line.contains(13) && !line.contains(10) else {
      try reject()
    }
    if line.isEmpty || line.first == 35 { return nil }
    let ok = line == Data("OK".utf8) || line.starts(with: Data("OK ".utf8))
    if phase == .greeting {
      guard ok else { try reject() }
      phase = .idle
      return nil
    }
    guard phase == .active else { try reject() }
    if line.starts(with: Data("INQUIRE ".utf8)) {
      phase = .inquiry
      return nil
    }
    if line.starts(with: [83, 32]) || line == Data("D".utf8) {
      return nil
    }
    guard ok || line.starts(with: Data("ERR ".utf8)) else { try reject() }
    if ok, let candidate { selected = candidate }
    if !ok { selected = [] }
    candidate = nil
    active = nil
    operation = nil
    phase = .idle
    return ok
  }
}

struct AssuanLines {
  private var partial = Data()
  private var start: ContinuousClock.Instant?
  func check(at now: ContinuousClock.Instant = .now) throws {
    if let start { try require(now < start.advanced(by: .seconds(10)), "Assuan frame timeout") }
  }
  mutating func feed(_ bytes: UnsafeRawBufferPointer, handle: (Data) throws -> Void) throws {
    try check()
    for b in bytes {
      if start == nil { start = .now }
      if b == 10 {
        start = nil
        if partial.last == 13 { partial.removeLast() }
        defer {
          partial.resetBytes(in: 0..<partial.count)
          partial.removeAll(keepingCapacity: true)
        }
        try handle(partial)
      } else {
        try require(partial.count < 1000, "Invalid Assuan line")
        partial.append(b)
      }
    }
  }
}

struct GPGScope: Hashable {
  let terminal: TerminalSession
  let operation: GPGOperation
}

enum GPGSettings {
  static let file = vault.appendingPathComponent("gpg-timeout.json")
  static func current() -> SigningWindow? { try? PolicyStore.timing(ssh: false) }
  static func set(_ value: String?) throws {
    try PolicyStore.duration(value, ssh: false, gpg: true)
  }
  static func revoke() throws { try PolicyStore.revoke(ssh: false) }

}

// One lease is checked out by one transaction. Successful server replies alone
// return it to the pool. The original monotonic deadline is never advanced.
final class GPGApprovals: @unchecked Sendable {
  private let mutex = NSLock()
  private var available = [GPGScope: SigningAuthorization]()
  private var generation: SigningWindow?
  func sessionSummary() -> LiveSessions {
    prune()
    var result = LiveSessions()
    mutex.withLock {
      for (scope, approval) in available {
        if let item = approval.deadline.summary(scope.operation.purpose.rawValue) {
          result[scope.operation.grips.joined(separator: "+"), default: []].append(item)
        }
      }
    }
    return result
  }
  func prune() {
    mutex.lock()
    defer { mutex.unlock() }
    if available.isEmpty { return }
    let current = GPGSettings.current()
    if current != generation {
      available.removeAll()
      generation = current
    }
    available = available.filter { $0.key.terminal.alive && !$0.value.deadline.expired(at: .now) }
  }
  func take(_ scope: GPGScope) -> SigningAuthorization? {
    prune()
    mutex.lock()
    defer { mutex.unlock() }
    guard let window = GPGSettings.current(), scope.terminal.alive else { return nil }
    if generation != window {
      available.removeAll()
      generation = window
    }
    return available.removeValue(forKey: scope)
      ?? SigningAuthorization(window, pid: scope.terminal.sid, gpg: true)
  }
  func finish(_ scope: GPGScope, _ auth: SigningAuthorization, success: Bool) {
    mutex.lock()
    defer { mutex.unlock() }
    guard success, auth.deadline.end != nil, auth.window == generation,
      auth.window == GPGSettings.current(), scope.terminal.alive, !auth.deadline.expired(at: .now)
    else { return }
    if let other = available[scope], let previous = other.deadline.end, let end = auth.deadline.end,
      previous <= end
    {
      return
    }
    if available.count >= 32, let first = available.keys.first {
      available.removeValue(forKey: first)
    }
    available[scope] = auth
  }
}

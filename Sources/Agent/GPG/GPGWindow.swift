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
    case sign = "PKSIGN"
    case decrypt = "PKDECRYPT"
    var reason: String {
      let text = PromptLanguage.current.text
      switch self {
      case .sign: return text("sign with GPG", "使用 GPG 签名", "使用 GPG 簽署", "GPG で署名", "GPG 서명")
      case .decrypt: return text("decrypt with GPG", "使用 GPG 解密", "使用 GPG 解密", "GPG で復号", "GPG 복호화")
      }
    }
  }
  private static let allowedVerbs: Set<String> = [
    "RESET", "NOP", "BYE", "OPTION", "GETINFO", "AGENT_ID",
    "HAVEKEY", "KEYINFO", "SETKEY", "SIGKEY", "SETHASH", "SETKEYDESC",
    "PKSIGN", "PKDECRYPT", "SCD",
  ]
  private enum Phase { case greeting, idle, active, inquiry, failed }
  private var phase: Phase = .greeting
  private var selected: [String] = []
  private var candidate: [String]?
  private(set) var operation: GPGOperation?
  private var active: Action?
  func level(_ rules: AccessPolicy) throws -> AccessLevel {
    guard permittedAction != nil, let operation else {
      throw Failure("Unclassified GPG operation")
    }
    let level = rules.gpgLevel(operation.grips)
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
  /// Process one client Assuan line. Returns `true` ONLY when a new `.idle -> .active`
  /// command begins (never on `INQUIRE` data/`END`/`CAN` continuations or blank/comment lines).
  @discardableResult
  mutating func command(_ bytes: Data) throws -> Bool {
    if phase == .inquiry && bytes.starts(with: [68, 32]) { return false }
    guard phase != .failed && !bytes.contains(0) && !bytes.contains(13) && !bytes.contains(10)
    else { try reject() }
    if bytes.isEmpty || bytes.first == 35 {
      guard phase == .idle else { try reject() }
      return false
    }
    if phase == .inquiry {
      if bytes == Data("D".utf8) { return false }
      if bytes == Data("END".utf8) || bytes == Data("CAN".utf8) {
        if bytes.first == 67 {
          active = nil
          operation = nil
        }
        phase = .active
        return false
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
    guard Self.allowedVerbs.contains(verb) else { try reject() }
    let words = text.split(separator: " ")
    phase = .active
    operation = nil
    candidate = nil
    active = Action(rawValue: verb)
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
    case "SCD":
      // GnuPG probes `SCD SERIALNO` before key listing; refuse all other smartcard commands.
      guard words.count == 2 && words[1] == "SERIALNO" else { try reject() }
      selected = []
    case "PKSIGN", "PKDECRYPT":
      guard !selected.isEmpty else { try reject() }
      operation = GPGOperation(purpose: verb == "PKSIGN" ? .sign : .decrypt, grips: selected)
      selected = []
    default: selected = []
    }
    return true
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

// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

struct GPGOperation: Hashable {
  enum Purpose: String { case sign, decrypt }
  let purpose: Purpose
  let grips: [String]
}

// Parse only the control fields needed for authorization. Never infer a purpose
// from SETKEYDESC, PINENTRY_USER_DATA, ttyname, or a client-provided PID.
struct GPGRequest {
  private var selected: [String] = []
  private var candidate: [String]?
  private var waiting = false
  private var inquiry = false
  private var safe = true
  private(set) var operation: GPGOperation?
  private(set) var passwordRequest = false

  mutating func command(_ bytes: Data) {
    if bytes.first == 35 || bytes.isEmpty { return }
    if inquiry && (bytes.starts(with: [68, 32]) || bytes == Data("D".utf8)) { return }
    let verb = String(decoding: bytes.prefix(32).prefix(while: { $0 != 32 }), as: UTF8.self)
      .uppercased()
    if inquiry && ["END", "CAN"].contains(verb) {
      inquiry = false
      return
    }
    if waiting { safe = false }
    waiting = true
    operation = nil
    candidate = nil
    passwordRequest = verb == "GET_PASSPHRASE"
    guard safe else { return }
    switch verb {
    case "SETKEY", "SIGKEY":
      let old = selected
      selected = []
      guard bytes.count < 100 else { return }
      let words = String(decoding: bytes, as: UTF8.self).split(separator: " ").map(String.init)
      guard let grip = words.last, grip.utf8.count == 40,
        grip.utf8.allSatisfy({
          (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        })
      else { return }
      if words.count == 2 { candidate = [grip.uppercased()] }
      if words.count == 3 && words[1] == "--another" && old.count == 1 {
        candidate = old + [grip.uppercased()]
      }
    case "SETHASH", "SETKEYDESC": break
    case "PKSIGN", "PKDECRYPT":
      defer { selected = [] }
      guard !selected.isEmpty else { return }
      operation = GPGOperation(purpose: verb == "PKSIGN" ? .sign : .decrypt, grips: selected)
    default: selected = []
    }
  }
  // Return true/false only for a final reply.
  mutating func reply(_ line: Data) -> Bool? {
    if line.starts(with: Data("INQUIRE ".utf8)) {
      inquiry = true
      return nil
    }
    let ok = line == Data("OK".utf8) || line.starts(with: Data("OK ".utf8))
    guard ok || line.starts(with: Data("ERR ".utf8)) else { return nil }
    if ok, let candidate { selected = candidate }
    if !ok { selected = [] }
    candidate = nil
    operation = nil
    waiting = false
    inquiry = false
    passwordRequest = false
    return ok
  }
}

struct GPGScope: Hashable {
  let terminal: TerminalSession
  let operation: GPGOperation
}

enum GPGSettings {
  static let file = vault.appendingPathComponent("gpg-timeout.json")
  static func current() -> SigningWindow? {
    guard (try? regular(file)) != nil, let bytes = try? Data(contentsOf: file),
      let setting = try? JSONDecoder().decode(SigningWindow.self, from: bytes),
      SigningWindow.choices.contains(setting.minutes)
    else { return nil }
    return setting
  }
  static func set(_ value: String?) throws {
    if let value {
      guard let minutes = Int(value), String(minutes) == value else {
        throw Failure("Invalid minutes")
      }
      let setting = try SigningWindow(minutes: minutes)
      try secureDirectory(vault)
      try JSONEncoder().encode(setting).write(to: file, options: .atomic)
    }
    if let setting = current() {
      out("GPG: \(setting.minutes) min per terminal, key and operation, fixed window")
    } else {
      out("GPG: approval for each operation")
    }
  }
  static func revoke() throws {
    if let current = current() { try set(String(current.minutes)) }
    out("Previous GPG approvals revoked")
  }
}

// One lease is checked out by one transaction. Successful server replies alone
// return it to the pool. The original monotonic deadline is never advanced.
final class GPGApprovals: @unchecked Sendable {
  private let mutex = NSLock()
  private var available = [GPGScope: SigningAuthorization]()
  private var generation: SigningWindow?
  func prune() {
    mutex.lock()
    defer { mutex.unlock() }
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
    guard let window = generation, scope.terminal.alive else { return nil }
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

// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import LocalAuthentication

// The revision also makes "ssh lock" and changing back to the same value revoke old grants.
struct SigningWindow: Codable, Equatable {
  static let choices = [1, 2, 5, 10, 30]
  static let file = vault.appendingPathComponent("ssh-timeout.json")
  let minutes: Int
  let revision: UUID
  var stamp: PolicyStamp?
  enum CodingKeys: String, CodingKey { case minutes, revision }

  init(minutes: Int) throws {
    try require(Self.choices.contains(minutes), "Choose 1, 2, 5, 10 or 30 minutes")
    self.minutes = minutes
    self.revision = UUID()
  }
  static func current(at location: URL = file) -> Self? {
    guard let (bytes, stamp) = try? PolicyFile.read(location),
      var setting = try? JSONDecoder().decode(Self.self, from: bytes),
      choices.contains(setting.minutes)
    else { return nil }
    setting.stamp = stamp
    return setting
  }
  static func configure(_ value: String?) throws {
    if let value {
      try require(choices.map(String.init).contains(value), "Choose 1, 2, 5, 10 or 30 minutes")
      let window = try SigningWindow(minutes: Int(value)!)
      try secureDirectory(vault)
      try PolicyFile.write(window, to: file)
    }
    if let window = current() {
      out("SSH signing: \(window.minutes) min per terminal session and key, fixed window")
    } else {
      out("SSH signing: approval for each request")
    }
  }
  static func revoke() throws {
    if let window = current() { try configure(String(window.minutes)) }
    out("Previous SSH signing approvals revoked")
  }
}

struct ApprovalDeadline {
  private(set) var end: ContinuousClock.Instant?
  mutating func approved(at now: ContinuousClock.Instant, minutes: Int) {
    if end == nil { end = now.advanced(by: .seconds(minutes * 60)) }
  }
  func expired(at now: ContinuousClock.Instant) -> Bool { end.map { now >= $0 } ?? false }
}

// An authorization context is bound to a terminal and key, plus the operation for GPG.
final class SigningAuthorization {
  let context = LAContext()
  var deadline = ApprovalDeadline()
  let window: SigningWindow
  let pid: pid_t
  let gpg: Bool
  init(_ window: SigningWindow, pid: pid_t, gpg: Bool = false) {
    self.gpg = gpg
    self.window = window
    self.pid = pid
    context.touchIDAuthenticationAllowableReuseDuration = 0
  }
  deinit { context.invalidate() }
  func check() throws {
    try require(
      !deadline.expired(at: .now)
        && (gpg ? GPGSettings.current() : SigningWindow.current()) == window,
      "Approval expired or revoked")
  }
  func approved() throws {
    try check()
    deadline.approved(at: .now, minutes: window.minutes)
  }
}

// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import LocalAuthentication

// The revision also makes "ssh lock" and changing back to the same value revoke old grants.
struct SigningWindow: Codable, Equatable {
  static let choices = [1, 2, 5, 10, 30]
  static let file = vault.appendingPathComponent("ssh-timeout.json")
  var minutes: Int
  var revision: UUID
  var stamp: PolicyStamp?
  enum CodingKeys: String, CodingKey { case minutes, revision }

  init(minutes: Int) throws {
    try require(Self.choices.contains(minutes), "Choose 1, 2, 5, 10 or 30 minutes")
    self.minutes = minutes
    self.revision = UUID()
  }
  static func current(at location: URL) -> Self? {
    guard let (bytes, stamp) = try? PolicyFile.read(location),
      var setting = try? JSONDecoder().decode(Self.self, from: bytes),
      choices.contains(setting.minutes)
    else { return nil }
    setting.stamp = stamp
    return setting
  }
  static func current() -> Self? { try? PolicyStore.timing(ssh: true) }
  static func configure(_ value: String?) throws {
    try PolicyStore.duration(value, ssh: true, gpg: false)
  }
  static func revoke() throws { try PolicyStore.revoke(ssh: true) }

}

#if canImport(KeyModel)
  import KeyModel
#endif

typealias LiveSessions = [String: [AccessSession]]

struct ApprovalDeadline {
  // Convert only for presentation. Authorization still uses the original monotonic deadline.
  func summary(_ purpose: String, at now: ContinuousClock.Instant = .now, wall: Date = .now)
    -> AccessSession?
  {
    guard let end, end > now else { return nil }
    let d = now.duration(to: end).components
    return AccessSession(
      purpose: purpose,
      expires: wall.addingTimeInterval(Double(d.seconds) + Double(d.attoseconds) / 1e18))
  }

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
  let temporary: Bool
  private let gate = NSLock()
  func withExclusiveUse<T>(_ body: () throws -> T) rethrows -> T { try gate.withLock(body) }
  init(_ window: SigningWindow, pid: pid_t, gpg: Bool = false, temporary: Bool = false) {
    self.temporary = temporary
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
    if !temporary { deadline.approved(at: .now, minutes: window.minutes) }
  }
}

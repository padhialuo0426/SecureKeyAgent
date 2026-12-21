import Darwin
import Foundation
import LocalAuthentication

// The revision also makes "ssh lock" and changing back to the same value revoke old grants.
struct SigningWindow: Codable, Equatable {
  static let choices = [1, 2, 5, 10, 30]
  static let file = vault.appendingPathComponent("ssh-timeout.json")
  let minutes: Int
  let revision: UUID

  init(minutes: Int) throws {
    try require(Self.choices.contains(minutes), "Choose 1, 2, 5, 10 or 30 minutes")
    self.minutes = minutes
    self.revision = UUID()
  }
  static func current() -> Self? {
    guard (try? regular(file)) != nil, let data = try? Data(contentsOf: file),
      let window = try? JSONDecoder().decode(Self.self, from: data),
      choices.contains(window.minutes)
    else { return nil }
    return window
  }
  static func configure(_ value: String?) throws {
    if let value {
      try require(choices.map(String.init).contains(value), "Choose 1, 2, 5, 10 or 30 minutes")
      let window = try SigningWindow(minutes: Int(value)!)
      try secureDirectory(vault)
      try JSONEncoder().encode(window).write(to: file, options: .atomic)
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

struct SigningScope: Hashable {
  let session: TerminalSession
  let key: Data
}

final class SigningPeer {
  let pid: pid_t
  let terminal: TerminalSession?
  private let queue: Int32
  init?(_ client: AgentSocket) {
    var audit = audit_token_t()
    var size = socklen_t(MemoryLayout.size(ofValue: audit))
    guard getsockopt(client.fd, SOL_LOCAL, LOCAL_PEERTOKEN, &audit, &size) == 0,
      size == MemoryLayout.size(ofValue: audit), audit_token_to_euid(audit) == geteuid(),
      audit_token_to_pidversion(audit) != 0
    else { return nil }
    let id = audit_token_to_pid(audit)
    guard id > 1 else { return nil }
    let q = kqueue()
    guard q >= 0 else { return nil }
    var event = kevent(
      ident: UInt(id), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ENABLE),
      fflags: NOTE_EXIT | UInt32(NOTE_EXEC), data: 0, udata: nil)
    guard fcntl(q, F_SETFD, FD_CLOEXEC) == 0, kevent(q, &event, 1, nil, 0, nil) == 0 else {
      close(q)
      return nil
    }
    pid = id
    terminal = TerminalSession.identify(id)
    queue = q
  }
  private var invalidated = false
  var alive: Bool {
    if invalidated { return false }
    var event = kevent()
    var timeout = timespec()
    if kevent(queue, nil, 0, &event, 1, &timeout) != 0 { invalidated = true }
    return !invalidated
  }
  var session: TerminalSession? {
    guard let terminal, alive, TerminalSession.identify(pid) == terminal, alive else { return nil }
    return terminal
  }
  deinit { close(queue) }
}

struct ApprovalDeadline {
  private(set) var end: ContinuousClock.Instant?
  mutating func approved(at now: ContinuousClock.Instant, minutes: Int) {
    if end == nil { end = now.advanced(by: .seconds(minutes * 60)) }
  }
  func expired(at now: ContinuousClock.Instant) -> Bool { end.map { now >= $0 } ?? false }
}

// Only a worker bound to one key and one terminal session owns the LAContext.
// Re-run hardware decapsulation, memory wiping and OpenSSH teardown on every request.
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

final class SigningWorker {
  let channel: AgentSocket
  let process: ForegroundChild
  let session: TerminalSession?
  let window: SigningWindow?
  var deadline = ApprovalDeadline()
  init(_ id: SSHIdentity, session: TerminalSession? = nil, window: SigningWindow? = nil) throws {
    self.session = session
    self.window = window
    var fds = [Int32](repeating: 0, count: 2)
    try require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0, "Worker channel unavailable")
    channel = try AgentSocket(fds[0])
    let child = FileHandle(fileDescriptor: fds[1], closeOnDealloc: true)
    var args = ["ssh", "_sign", id.name]
    if let session, let window { args += [String(session.sid), window.revision.uuidString] }
    process = try ForegroundChild(executable.path, args, env: childEnv, input: child.fileDescriptor)
    try child.close()
  }
  func sign(_ request: Data) throws -> Data {
    try channel.sendPacket(request)
    var answer = try channel.packet(timeout: 180)
    if let window, answer == Data([254]) {
      deadline.approved(at: .now, minutes: window.minutes)
      answer = try channel.packet(timeout: 180)
    }
    if window == nil { try process.wait(5) }
    if answer == Data([255]) && window != nil { return answer }
    try require(answer.first == 14, "Signature denied")

    return answer
  }
}

final class SigningPool {
  private var workers = [SigningScope: SigningWorker]()
  private var current: SigningWindow?
  private var masters = [SigningScope: Set<String>]()
  private var pending = [SigningScope: Set<String>]()
  private func drop(_ scope: SigningScope) {
    workers.removeValue(forKey: scope)
    for path in masters.removeValue(forKey: scope) ?? [] { ConnectionSharing.stopListening(path) }
  }
  func prune() {
    let setting = SigningWindow.current()
    if current != setting {
      for scope in Array(workers.keys) { drop(scope) }
      pending.removeAll()
      current = setting
    }
    for (scope, worker) in workers where !scope.session.alive || worker.deadline.expired(at: .now) {
      drop(scope)
    }
    pending = pending.filter { $0.key.session.alive }
  }
  func mux(_ request: Data, keys: [SSHIdentity], peer: SigningPeer?) throws -> Data {
    prune()
    let fields = String(decoding: request.dropFirst(ConnectionSharing.prefix.count), as: UTF8.self)
      .split(separator: " ")
    guard fields.count == 2, let session = peer?.session, current != nil,
      let key = keys.first(where: { $0.name == fields[0] })
    else { return Data([5]) }
    let scope = SigningScope(session: session, key: key.blob)
    let path = try ConnectionSharing.path(String(fields[1]), session: session)
    if ConnectionSharing.isSocket(path) {
      if workers[scope] != nil && masters[scope]?.contains(path) == true { return Data([6]) }
      ConnectionSharing.stopListening(path)
      guard !ConnectionSharing.isSocket(path) else { return Data([5]) }
    }
    guard pending.count < 64 && (pending[scope]?.count ?? 0) < 16 else { return Data([5]) }
    pending[scope, default: []].insert(path)
    return Data([6])
  }
  func sign(_ id: SSHIdentity, _ request: Data, peer: SigningPeer?) throws -> Data {
    prune()
    guard let session = peer?.session, let window = current else {
      return try SigningWorker(id).sign(request)
    }
    let scope = SigningScope(session: session, key: id.blob)
    if workers[scope] == nil {
      if workers.count >= 16, let first = workers.keys.first { drop(first) }
      workers[scope] = try SigningWorker(id, session: session, window: window)
    }
    guard let worker = workers[scope] else { throw Failure("Worker unavailable") }
    do {
      let result = try worker.sign(request)
      if result == Data([255]) {
        drop(scope)
        return try sign(id, request, peer: peer)
      }
      if let paths = pending.removeValue(forKey: scope) {
        masters[scope, default: []].formUnion(paths)
      }
      return result
    } catch {
      drop(scope)
      throw error
    }
  }
}

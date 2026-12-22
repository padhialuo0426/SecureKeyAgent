// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

struct SigningScope: Hashable {
  let session: TerminalSession
  let key: Data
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

// Never repeat a denied operation. Only an explicit pre-signing expiry marker
// permits a second attempt, and it must use a fresh worker.
enum SigningRetry {
  static func run(_ perform: (Int) throws -> Data) throws -> Data {
    for attempt in 0..<2 {
      let answer = try perform(attempt)
      if answer == Data([255]) { continue }
      try require(answer.first == 14, "Signing failed")
      return answer
    }
    throw Failure("Fresh signing authorization expired")
  }
}

// A checked-out worker is not reachable by any other request. No IPC, user
// interaction or process teardown is performed under the pool lock.
final class SigningPool: @unchecked Sendable {
  private let mutex = NSLock()
  private var workers = [SigningScope: SigningWorker]()
  private var busy = Set<SigningScope>()
  private var current: SigningWindow?
  func prune() {
    let setting = SigningWindow.current()
    var retired = [SigningWorker]()
    mutex.lock()
    if current != setting {
      retired = Array(workers.values)
      workers.removeAll()
      current = setting
    }
    for (scope, worker) in workers where !scope.session.alive || worker.deadline.expired(at: .now) {
      retired.append(worker)
      workers.removeValue(forKey: scope)
    }
    mutex.unlock()
    if !retired.isEmpty {
      let group = RetiredWorkers(retired)
      DispatchQueue.global(qos: .utility).async { group.releaseAll() }
    }
  }
  private final class RetiredWorkers: @unchecked Sendable {
    var inactive: [SigningWorker]
    init(_ workers: [SigningWorker]) { inactive = workers }
    func releaseAll() { inactive.removeAll() }
  }
  func sign(_ id: SSHIdentity, _ request: Data, peer: SigningPeer?) throws -> Data {
    prune()
    guard let session = peer?.session, let window = SigningWindow.current() else {
      return try SigningWorker(id).sign(request)
    }
    let scope = SigningScope(session: session, key: id.blob)
    var prior = try mutex.withLock {
      try require(current == window && busy.insert(scope).inserted, "Signing scope busy or changed")
      return workers.removeValue(forKey: scope)
    }
    defer { _ = mutex.withLock { busy.remove(scope) } }
    return try SigningRetry.run { attempt in
      try require(
        peer?.session == session && SigningWindow.current() == window, "Approval scope changed")
      let worker: SigningWorker
      if attempt == 0, let prior, !prior.deadline.expired(at: .now) {
        worker = prior
      } else {
        worker = try SigningWorker(id, session: session, window: window)
      }
      prior = nil
      let answer = try worker.sign(request)
      if answer == Data([255]) { return answer }
      try require(
        peer?.session == session && SigningWindow.current() == window
          && !worker.deadline.expired(at: .now), "Approval no longer valid")
      try mutex.withLock {
        try require(current == window, "Approval revoked")
        if workers.count < 16 { workers[scope] = worker }
      }
      return answer
    }
  }
}

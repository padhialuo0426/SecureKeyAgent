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

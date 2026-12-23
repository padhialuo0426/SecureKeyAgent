// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

// A dedicated --server agent handles each local Assuan connection. Native
// GnuPG does the signing/decryption. Never log or persist protocol traffic.
private final class GPGConnection: @unchecked Sendable {
  let client: AgentSocket
  let grants: TemporaryGrants
  let approvals: GPGApprovals
  let peer: SigningPeer?
  var state = GPGRequest()
  private var auditing: GPGOperation?
  private func completeAudit(_ ok: Bool) {
    guard let op = auditing else { return }
    auditing = nil
    ActivityLog.record(
      op.purpose == .sign ? .gpgSign : .gpgDecrypt, success: ok,
      key: op.grips.joined(separator: "+"))
  }
  var pending: (GPGScope, SigningAuthorization)?
  init(_ client: AgentSocket, _ approvals: GPGApprovals, grants: TemporaryGrants) {
    self.grants = grants
    self.client = client
    self.approvals = approvals
    if let p = SigningPeer(client), p.isCurrent, (try? GPGTools.clientMatches(p)) == true {
      peer = p
    } else {
      peer = nil
    }
  }
  func finish(_ ok: Bool) {
    if let (scope, auth) = pending {
      approvals.finish(scope, auth, success: ok && scope.terminal == peer?.session)
      pending = nil
    }
  }
  func prompt(_ output: Int32, _ validate: () throws -> Void) throws {
    guard let authorizedAction = state.permittedAction else {
      throw Failure("Unclassified GPG operation")
    }
    try require(authorizedAction != .delete, "Deletion cannot request key material")
    guard let peer, peer.isCurrent else {
      throw Failure("Untrusted GPG client")
    }
    let rules = try PolicyStore.load()
    let level = try state.level(rules)
    if let operation = state.operation, operation.purpose == .sign {
      let selected = Set(operation.grips)
      try require(
        !GPGKey.list().contains { $0.revoked && !selected.isDisjoint(with: $0.grips) },
        "Revoked signing key")
    }
    func checkCaller() throws {
      try validate()
      try PolicyStore.check(rules)
      try require(peer.isCurrent, "GPG caller changed")
    }
    let grips = state.operation?.grips ?? state.managementGrips
    let keySummary = grips.map { String($0.prefix(10)) }.joined(separator: "+")
    let promptBase =
      keySummary.isEmpty ? authorizedAction.reason : "\(authorizedAction.reason) · \(keySummary)"
    if let operation = state.operation {
      if level == .auto {
        let matches = rules.rules.filter {
          $0.key.hasPrefix("gpg/") && $0.value.level == .auto && $0.value.grips == operation.grips
        }
        guard matches.count == 1, let (name, rule) = matches.first,
          let stored = rule.signingEnvelope
        else { throw Failure("GPG grant does not uniquely identify this operation") }
        let current = try GPGKey.resolve(String(name.dropFirst(4)))
        try require(current.grips == operation.grips, "GPG identity changed")
        let key = try ProtectedIdentity.gpg(current)
        let raw = try Automation.restore(stored, binding: key.binding)
        let secret = HKDF<SHA256>.deriveKey(
          inputKeyMaterial: raw, info: Data("TouchBridge/1/GPG".utf8), outputByteCount: 32)
        try Passphrase.gpg.emitJob(secret, to: output, beforeWrite: checkCaller)
        return
      }
      let target = operation.grips.joined(separator: "+")
      if try grants.withGrant(
        target,
        { approval -> Bool in
          try Passphrase.gpg.emit(
            to: output, approval: approval, reason: promptBase,
            beforeWrite: checkCaller)
          return true
        }) == true
      {
        return
      }
    }
    guard level == .session, let operation = state.operation, let session = peer.session else {
      try Passphrase.gpg.emit(to: output, reason: promptBase, beforeWrite: checkCaller)
      return
    }
    let scope = GPGScope(terminal: session, operation: operation)
    if pending?.0 != scope {
      finish(false)
      if let auth = approvals.take(scope) { pending = (scope, auth) }
    }
    let duration = pending.map { " · \($0.1.window.minutes) min" } ?? ""
    let reason = "\(promptBase) · SID \(session.sid)\(duration)"
    do {
      try Passphrase.gpg.emit(to: output, approval: pending?.1, reason: reason) {
        try checkCaller()
        try require(self.peer?.session == session, "GPG peer changed")
      }
    } catch {
      finish(false)
      throw error
    }
  }

  // Process complete Assuan lines before forwarding. Buffer only a bounded
  // partial line; binary data packets are forwarded byte for byte.
  func relay(_ fd: Int32, to dest: Int32, partial: inout AssuanLines, request: Bool) throws -> Bool
  {
    var block = [UInt8](repeating: 0, count: 4096)
    defer { block.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    let n = read(fd, &block, block.count)
    if n < 0 && (errno == EINTR || errno == EAGAIN) { return true }
    if n <= 0 { return false }
    try block.withUnsafeBytes { raw in
      try partial.feed(UnsafeRawBufferPointer(rebasing: raw.prefix(n))) { line in
        var result: Bool?
        if request {
          try state.command(line)
          if let operation = state.operation { auditing = operation }
          if state.permittedAction != nil { _ = try state.level(PolicyStore.load()) }
        } else {
          result = try state.reply(line)
        }
        try BoundedIO.writeLine(line, to: dest)
        if let result {
          completeAudit(result)
          finish(result)
        }
      }
    }
    return true
  }

  func serve() throws {
    let input = Pipe()
    let output = Pipe()
    let p = Process()
    p.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg-agent"))
    p.arguments = [
      "--no-options", "--homedir", gpgHome.path, "--pinentry-program", try helper("pinentry").path,
      "--default-cache-ttl", "0", "--max-cache-ttl", "0", "--ignore-cache-for-signing",
      "--no-allow-external-cache", "--no-allow-loopback-pinentry", "--server",
    ]
    p.environment = childEnv
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    defer {
      completeAudit(false)
      finish(false)
      try? input.fileHandleForWriting.close()
      try? output.fileHandleForReading.close()
      if p.isRunning { stop(p) }
    }
    try GPGTools.verifyAgent(p)
    let callback = try AgentSocket()
    let path = GPGPinentry.path(p.processIdentifier)
    try callback.attach(path, listening: true)
    defer { unlink(path) }
    try require(Darwin.listen(callback.fd, 2) == 0, "Pinentry listener failed")
    let backend = output.fileHandleForReading.fileDescriptor
    try BoundedIO.nonblocking(input.fileHandleForWriting.fileDescriptor)
    try BoundedIO.nonblocking(client.fd)
    var events = [client.fd, backend, callback.fd].map {
      pollfd(fd: $0, events: Int16(POLLIN), revents: 0)
    }
    if shutdownReadFD >= 0 {
      events.append(pollfd(fd: shutdownReadFD, events: Int16(POLLIN), revents: 0))
    }
    var up = AssuanLines()
    var down = AssuanLines()
    var activity = ContinuousClock.now
    while stopping == 0 {
      try up.check()
      try down.check()
      if ContinuousClock.now >= activity.advanced(by: .seconds(30)) { return }
      let count = poll(&events, nfds_t(events.count), 250)
      if count < 0 && errno == EINTR { continue }
      if count < 0 { return }
      if stopping != 0 { return }
      if count == 0 { continue }
      defer { activity = .now }
      if events[1].revents != 0 {
        if try !relay(backend, to: client.fd, partial: &down, request: false) { return }
      }
      if events[0].revents != 0 {
        if try !relay(
          client.fd, to: input.fileHandleForWriting.fileDescriptor, partial: &up, request: true)
        {
          return
        }
      }
      if events[2].revents != 0 {
        try GPGTools.verifyAgent(p)
        do {
          try GPGPinentry.respond(
            listener: callback, backend: p,
            confirm: { [self] in
              guard state.permittedAction == .delete, peer?.isCurrent == true,
                !state.managementGrips.isEmpty
              else {
                throw Failure("Unclassified GPG confirmation")
              }
              try PolicyConsent.authenticate(
                GPGRequest.Action.delete.reason + " · "
                  + state.managementGrips.joined(separator: "+"))
            }, operation: prompt)
        } catch {
          finish(false)
          warn("GPG authorization denied")
        }
      }
    }
  }
}

enum GPGProxy {
  static let path = gpgHome.appendingPathComponent("S.gpg-agent").path
  static func serve(waitLock: Double = 0) throws {
    try GPGAgent.initialize()
    try lock("gpg-listener", wait: waitLock) { try listen() }
  }
  private static func listen() throws {
    handleShutdown()
    let listener = try AgentSocket()
    try AgentSocket.clearStale(path)
    try listener.attach(path, listening: true)
    try require(Darwin.listen(listener.fd, 16) == 0, "Cannot listen on GPG socket")
    defer { unlink(path) }
    let grants = TemporaryGrants(gpg: true)
    let pool = GPGApprovals()
    let control = try grants.listen(sessions: { [weak pool] in pool?.sessionSummary() ?? [:] })
    defer {
      withExtendedLifetime(control) {}
      unlink(TemporaryGrants.path(true))
    }
    let slots = DispatchSemaphore(value: 16)
    out("GPG agent: " + path)
    while stopping == 0 {
      grants.prune()
      pool.prune()
      if try !listener.readable() { continue }
      guard let client = try? listener.acceptClient(), slots.wait(timeout: .now()) == .success
      else { continue }
      let connection = GPGConnection(client, pool, grants: grants)
      DispatchQueue.global(qos: .userInitiated).async {
        defer { slots.signal() }
        do { try connection.serve() } catch { warn("GPG connection closed") }
      }
    }
  }
}

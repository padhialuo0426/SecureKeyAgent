// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// A dedicated --server agent handles each local Assuan connection. Native
// GnuPG does the signing/decryption. Never log or persist protocol traffic.
private final class GPGConnection: @unchecked Sendable {
  let client: AgentSocket
  let approvals: GPGApprovals
  let peer: SigningPeer?
  var state = GPGRequest()
  var pending: (GPGScope, SigningAuthorization)?
  init(_ client: AgentSocket, _ approvals: GPGApprovals) {
    self.client = client
    self.approvals = approvals
    if let p = SigningPeer(client), let actual = try? processPath(p.pid),
      actual == URL(fileURLWithPath: binaryDir + "gpg").resolvingSymlinksInPath().path
    {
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
  func prompt(_ output: Int32) throws {
    // GET_PASSPHRASE returns its result to the client; never use the protected
    // keyring passphrase for generic password requests.
    try require(!state.passwordRequest, "Generic passphrase requests are not supported")
    guard let operation = state.operation, let session = peer?.session else {
      try Passphrase.gpg.emit(to: output)
      return
    }
    let scope = GPGScope(terminal: session, operation: operation)
    if pending?.0 != scope {
      finish(false)
      if let auth = approvals.take(scope) { pending = (scope, auth) }
    }
    let text = PromptLanguage.current.text
    let action =
      operation.purpose == .sign
      ? text("sign with GPG", "使用 GPG 签名", "使用 GPG 簽署", "GPG で署名", "GPG 서명")
      : text("decrypt with GPG", "使用 GPG 解密", "使用 GPG 解密", "GPG で復号", "GPG 복호화")
    let key = operation.grips.map { String($0.prefix(10)) }.joined(separator: "+")
    let duration = pending.map { " · \($0.1.window.minutes) min" } ?? ""
    let reason = "\(action) · \(key) · SID \(session.sid)\(duration)"
    do { try Passphrase.gpg.emit(to: output, approval: pending?.1, reason: reason) } catch {
      finish(false)
      throw error
    }
  }

  // Process complete Assuan lines before forwarding. Buffer only a bounded
  // partial line; binary data packets are forwarded byte for byte.
  func relay(_ fd: Int32, to dest: Int32, partial: inout Data, request: Bool) throws -> Bool {
    var block = [UInt8](repeating: 0, count: 8192)
    defer { block.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    let n = read(fd, &block, block.count)
    if n < 0 && errno == EINTR { return true }
    if n <= 0 { return false }
    for b in block.prefix(n) {
      if b == 10 {
        if partial.last == 13 { partial.removeLast() }
        if request { state.command(partial) } else if let ok = state.reply(partial) { finish(ok) }
        partial.resetBytes(in: 0..<partial.count)
        partial.removeAll(keepingCapacity: true)
      } else {
        try require(partial.count < 16384, "Oversized Assuan line")
        partial.append(b)
      }
    }
    try block.withUnsafeBytes { raw in
      var offset = 0
      while offset < n {
        let sent = write(dest, raw.baseAddress!.advanced(by: offset), n - offset)
        if sent < 0 && errno == EINTR { continue }
        try require(sent > 0, "GPG connection closed")
        offset += sent
      }
    }
    return true
  }

  func serve() throws {
    let input = Pipe()
    let output = Pipe()
    let p = Process()
    p.executableURL = URL(fileURLWithPath: binaryDir + "gpg-agent")
    p.arguments = ["--homedir", gpgHome.path, "--server"]
    p.environment = childEnv
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    defer {
      finish(false)
      try? input.fileHandleForWriting.close()
      try? output.fileHandleForReading.close()
      if p.isRunning { stop(p) }
    }
    let callback = try AgentSocket()
    let path = GPGPinentry.path(p.processIdentifier)
    try callback.attach(path, listening: true)
    defer { unlink(path) }
    try require(Darwin.listen(callback.fd, 2) == 0, "Pinentry listener failed")
    let backend = output.fileHandleForReading.fileDescriptor
    var events = [client.fd, backend, callback.fd].map {
      pollfd(fd: $0, events: Int16(POLLIN), revents: 0)
    }
    var up = Data()
    var down = Data()
    while stopping == 0 {
      let count = poll(&events, 3, 30000)
      if count < 0 && errno == EINTR { continue }
      if count <= 0 { return }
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
        do { try GPGPinentry.respond(listener: callback, backend: p, operation: prompt) } catch {
          finish(false)
          warn("GPG authorization denied: " + String(describing: error))
        }
      }
    }
  }
}

enum GPGProxy {
  static let path = gpgHome.appendingPathComponent("S.gpg-agent").path
  static func serve(activated: Bool) throws {
    try GPGAgent.initialize()
    handleShutdown()
    let listener: AgentSocket
    if activated {
      let ptr = UnsafeMutablePointer<UnsafeMutablePointer<Int32>>.allocate(capacity: 1)
      defer { ptr.deallocate() }
      var n = 0
      try require(launch_activate_socket("GPG", ptr, &n) == 0, "LaunchAgent socket unavailable")
      defer { free(ptr.pointee) }
      try require(n == 1, "Expected one GPG socket")
      listener = try AgentSocket(ptr.pointee.pointee)
    } else {
      listener = try AgentSocket()
      try listener.attach(path, listening: true)
      try require(Darwin.listen(listener.fd, 16) == 0, "Cannot listen on GPG socket")
    }
    defer { if !activated { unlink(path) } }
    let pool = GPGApprovals()
    let slots = DispatchSemaphore(value: 16)
    out("GPG agent: " + path)
    while stopping == 0 {
      pool.prune()
      if try !listener.readable() { continue }
      guard let client = try? listener.acceptClient(), slots.wait(timeout: .now()) == .success
      else { continue }
      let connection = GPGConnection(client, pool)
      DispatchQueue.global(qos: .userInitiated).async {
        defer { slots.signal() }
        do { try connection.serve() } catch { warn("GPG connection closed") }
      }
    }
  }
}

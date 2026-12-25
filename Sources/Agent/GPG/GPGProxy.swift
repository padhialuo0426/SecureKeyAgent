// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

// A dedicated --server agent handles each local Assuan connection inside an isolated
// 0700 scratch homedir. Keychain-sealed GPG private keys are staged for only the
// single active PKSIGN/PKDECRYPT transaction (still encrypted under a unique per-key
// 256-bit passphrase) and zero-wiped + fsync'd the instant the transaction finishes.
private final class GPGConnection: @unchecked Sendable {
  let client: AgentSocket
  let grants: TemporaryGrants
  let approvals: GPGApprovals
  let peer: SigningPeer?
  var state = GPGRequest()
  private var auditing: GPGOperation?
  private var sessionHome: URL?
  private var stagedFiles: [URL] = []
  private var stagedPassphrase: LockedBox?
  private var stagedRules: AccessPolicy?

  private func completeAudit(_ ok: Bool) {
    guard let op = auditing else { return }
    auditing = nil
    ActivityLog.record(
      op.purpose == .sign ? .gpgSign : .gpgDecrypt, success: ok,
      key: op.grips.joined(separator: "+"))
  }

  private func clearStagedKeys() {
    for url in stagedFiles {
      SecureScratch.wipeFile(url, remove: true)
    }
    stagedFiles.removeAll()
    stagedPassphrase?.wipe()
    stagedPassphrase = nil
    stagedRules = nil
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

  private static func allKnownGrips() -> Set<String> {
    GPGKeychain.allGrips()
  }

  private static func hexToBytes(_ hex: String) -> Data? {
    guard hex.count == 40 else { return nil }
    var out = Data(capacity: 20)
    var idx = hex.startIndex
    while idx < hex.endIndex {
      let next = hex.index(idx, offsetBy: 2)
      guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
      out.append(byte)
      idx = next
    }
    return out
  }

  private static func assuanEscape(_ data: Data) -> Data {
    var out = Data()
    out.reserveCapacity(data.count + 16)
    for b in data {
      switch b {
      case 0x00: out.append(contentsOf: "%00".utf8)
      case 0x0A: out.append(contentsOf: "%0A".utf8)
      case 0x0D: out.append(contentsOf: "%0D".utf8)
      case 0x25: out.append(contentsOf: "%25".utf8)
      default: out.append(b)
      }
    }
    return out
  }

  private func sendClientLine(_ text: String) throws {
    try BoundedIO.writeLine(Data(text.utf8), to: client.fd)
  }

  /// Answer metadata-only `HAVEKEY` and `KEYINFO` queries directly from the Keychain
  /// index, and short-circuit `SCD SERIALNO` without forwarding to `gpg-agent`.
  private func handleMetadataCommand(_ line: Data) throws -> Bool {
    guard let text = String(data: line, encoding: .utf8) else { return false }
    let words = text.split(separator: " ")
    guard let verb = words.first else { return false }
    if verb == "SCD" {
      let err = "ERR 100696144 Operation not supported by device <SCD>"
      try sendClientLine(err)
      _ = try state.reply(Data(err.utf8))
      return true
    }
    if verb == "HAVEKEY" {
      let known = Self.allKnownGrips()
      if words.count >= 2 && words[1].hasPrefix("--list") {
        let sorted = known.sorted()
        var chunk = Data()
        for grip in sorted {
          guard let raw = Self.hexToBytes(grip) else { continue }
          let escaped = Self.assuanEscape(raw)
          if chunk.count + escaped.count > 850 {
            try BoundedIO.writeLine(Data("D ".utf8) + chunk, to: client.fd)
            chunk.removeAll(keepingCapacity: true)
          }
          chunk.append(escaped)
        }
        if !chunk.isEmpty {
          try BoundedIO.writeLine(Data("D ".utf8) + chunk, to: client.fd)
        }
        try sendClientLine("OK")
        _ = try state.reply(Data("OK".utf8))
        return true
      }
      let requested = words.dropFirst().map { String($0).uppercased() }.filter {
        $0.count == 40 && $0.allSatisfy(\.isHexDigit)
      }
      if requested.contains(where: { known.contains($0) }) {
        try sendClientLine("OK")
        _ = try state.reply(Data("OK".utf8))
      } else {
        let err = "ERR 67108881 No secret key <GPG Agent>"
        try sendClientLine(err)
        _ = try state.reply(Data(err.utf8))
      }
      return true
    }
    if verb == "KEYINFO" {
      let args = words.dropFirst().map(String.init)
      if args.contains("--ssh-list") || args.contains("--with-ssh") {
        try sendClientLine("OK")
        _ = try state.reply(Data("OK".utf8))
        return true
      }
      let useData = args.contains("--data")
      let listAll = args.contains("--list")
      let known = Self.allKnownGrips()
      let prefix = useData ? "D " : "S KEYINFO "
      if listAll {
        for grip in known.sorted() {
          try sendClientLine("\(prefix)\(grip) D - - - P - - -")
        }
        try sendClientLine("OK")
        _ = try state.reply(Data("OK".utf8))
        return true
      }
      let grips = args.filter { !$0.hasPrefix("-") && $0.count == 40 && $0.allSatisfy(\.isHexDigit) }
        .map { $0.uppercased() }
      if !grips.isEmpty {
        var matched = false
        for grip in grips where known.contains(grip) {
          matched = true
          try sendClientLine("\(prefix)\(grip) D - - - P - - -")
        }
        if matched {
          try sendClientLine("OK")
          _ = try state.reply(Data("OK".utf8))
        } else {
          let err = "ERR 67108881 Not found <GPG Agent>"
          try sendClientLine(err)
          _ = try state.reply(Data(err.utf8))
        }
        return true
      }
    }
    return false
  }

  /// Stage only the single target key (1–2 encrypted `.key` files) into the isolated
  /// scratch homedir immediately before forwarding a private operation to `gpg-agent`.
  private func stageKeysForActiveAction() throws {
    clearStagedKeys()
    guard let authorizedAction = state.permittedAction, let operation = state.operation else {
      return
    }
    guard let peer, peer.isCurrent else { throw Failure("Untrusted GPG client") }
    let rules = try PolicyStore.load()
    let level = try state.level(rules)
    if operation.purpose == .sign {
      let selected = Set(operation.grips)
      try require(
        !GPGKey.list().contains { $0.revoked && !selected.isDisjoint(with: $0.grips) },
        "Revoked signing key")
    }
    let grips = operation.grips
    guard !grips.isEmpty, let home = sessionHome else { return }
    let privateDir = home.appendingPathComponent("private-keys-v1.d", isDirectory: true)
    try secureDirectory(privateDir)

    guard let sealed = GPGKeychain.find(grips: grips) else {
      throw Failure("GPG private key not found in Apple Keychain")
    }
    let keySummary = grips.map { String($0.prefix(10)) }.joined(separator: "+")
    let promptBase =
      keySummary.isEmpty ? authorizedAction.reason : "\(authorizedAction.reason) · \(keySummary)"
    func writePayload(_ payload: GPGKeyPayload) throws {
      for (grip, bytes) in payload.keyFiles {
        let dest = privateDir.appendingPathComponent(grip + ".key")
        try SecureScratch.writeExclusive(bytes, to: dest)
        stagedFiles.append(dest)
      }
      stagedPassphrase = try payload.passphrase.withUnsafeBytes { try LockedBox(copying: $0) }
      stagedRules = rules
    }

    if level == .auto {
      let matches = rules.rules.filter {
        $0.key.hasPrefix("gpg/") && $0.value.level == .auto && $0.value.grips == operation.grips
      }
      try require(matches.count == 1, "GPG grant does not uniquely identify this operation")
      try sealed.withOpenedPayload(
        reason: promptBase, rules: rules, allowAuto: true, writePayload)
      return
    }
    let target = operation.grips.joined(separator: "+")
    if try grants.withGrant(
      target,
      { approval -> Bool in
        try sealed.withOpenedPayload(
          reason: promptBase, approval: approval, rules: rules, allowAuto: false, writePayload)
        return true
      }) == true
    {
      return
    }
    if level == .session, let session = peer.session {
      let scope = GPGScope(terminal: session, operation: operation)
      if pending?.0 != scope {
        finish(false)
        if let auth = approvals.take(scope) { pending = (scope, auth) }
      }
      let duration = pending.map { " · \($0.1.window.minutes) min" } ?? ""
      let reason = "\(promptBase) · SID \(session.sid)\(duration)"
      do {
        try sealed.withOpenedPayload(
          reason: reason, approval: pending?.1, rules: rules, allowAuto: false
        ) { payload in
          try require(self.peer?.session == session, "GPG peer changed")
          try writePayload(payload)
        }
      } catch {
        finish(false)
        throw error
      }
      return
    }
    try sealed.withOpenedPayload(reason: promptBase, rules: rules, allowAuto: false, writePayload)
  }

  func prompt(_ output: Int32, _ validate: () throws -> Void) throws {
    guard state.permittedAction != nil else {
      throw Failure("Unclassified GPG operation")
    }
    guard let peer, peer.isCurrent else {
      throw Failure("Untrusted GPG client")
    }
    guard let pass = stagedPassphrase, let rules = stagedRules else {
      throw Failure("No staged GPG key authorization")
    }
    stagedPassphrase = nil
    defer { pass.wipe() }
    try GPGKeychain.emitPassphrase(pass, to: output) {
      try validate()
      try PolicyStore.check(rules)
      try require(peer.isCurrent, "GPG caller changed")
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
          let startedCommand = try state.command(line)
          if startedCommand, try handleMetadataCommand(line) {
            return
          }
          if startedCommand {
            if let operation = state.operation { auditing = operation }
            if state.permittedAction != nil {
              do {
                try stageKeysForActiveAction()
              } catch {
                clearStagedKeys()
                completeAudit(false)
                let err = "ERR 67108963 Operation cancelled <GPG Agent>"
                try sendClientLine(err)
                _ = try state.reply(Data(err.utf8))
                return
              }
            }
          }
        } else {
          result = try state.reply(line)
        }
        try BoundedIO.writeLine(line, to: dest)
        if let result {
          clearStagedKeys()
          completeAudit(result)
          finish(result)
        }
      }
    }
    return true
  }

  func serve() throws {
    guard let peer, peer.isCurrent else {
      throw Failure("Untrusted GPG client")
    }
    let scratch = try SecureScratch(prefix: "gp", in: SecureScratch.gpgParent)
    sessionHome = scratch.url
    defer {
      clearStagedKeys()
      scratch.destroy()
      sessionHome = nil
    }
    try secureDirectory(scratch.url.appendingPathComponent("private-keys-v1.d", isDirectory: true))

    let input = Pipe()
    let output = Pipe()
    let p = Process()
    p.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg-agent"))
    p.arguments = [
      "--no-options", "--homedir", scratch.url.path, "--pinentry-program",
      try helper("pinentry").path,
      "--disable-scdaemon",
      "--default-cache-ttl", "0", "--max-cache-ttl", "0", "--ignore-cache-for-signing",
      "--no-allow-external-cache", "--no-allow-loopback-pinentry", "--server",
    ]
    var env = childEnv
    env["GNUPGHOME"] = scratch.url.path
    p.environment = env
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    defer {
      clearStagedKeys()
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
            confirm: {
              throw Failure("Unclassified GPG confirmation")
            }, operation: prompt)
        } catch {
          clearStagedKeys()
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
    try lock("gpg-listener", wait: waitLock) {
      SecureScratch.sweepStale()
      try listen()
    }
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

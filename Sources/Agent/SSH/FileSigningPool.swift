// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

/// One file identity per listener. Retain only owner authentication contexts,
/// scoped by the actual controlling terminal, never a loaded key or its passphrase.
final class FileSigningPool: @unchecked Sendable {
  let grants: TemporaryGrants
  private let id: SSHIdentity
  private let local: Bool
  private let mutex = NSLock()
  private var sessions = [TerminalSession: SigningAuthorization]()

  init(id: SSHIdentity, local: Bool, grants: TemporaryGrants = TemporaryGrants(gpg: false)) {
    self.id = id
    self.local = local
    self.grants = grants
  }
  func sessionSummary() -> LiveSessions {
    prune()
    let entries = mutex.withLock { sessions.values.compactMap { $0.deadline.summary("sign") } }
    return [local ? "local/identity" : id.namedTarget: entries]
  }
  func prune() {
    grants.prune()
    guard !mutex.withLock({ sessions.isEmpty }) else { return }
    let window = SigningWindow.current()
    mutex.withLock {
      sessions = sessions.filter {
        $0.key.alive && $0.value.window == window && !$0.value.deadline.expired(at: .now)
      }
    }
  }

  static func serve(_ id: SSHIdentity, local: Bool, path: String) throws {
    let pool = FileSigningPool(id: id, local: local)
    let control =
      path == authSocket
      ? try pool.grants.listen(
        file: id, local: local, sessions: { [weak pool] in pool?.sessionSummary() ?? [:] }) : nil
    defer {
      if let control {
        withExtendedLifetime(control) {}
        unlink(TemporaryGrants.path(false))
      }
    }
    try SSHAgent.listen(path: path, prune: pool.prune) { request, peer in
      try SSHFrame.route(request, keys: [id]) { key, packet in
        try ActivityLog.track(.sshSign, key: key.fingerprint) { try pool.sign(packet, peer: peer) }
      }
    }
  }

  func sign(_ packet: Data, peer: SigningPeer?) throws -> Data {
    let rules = try PolicyStore.load()
    let key = try ProtectedIdentity.ssh(id, local: local)
    try rules.permit(key.target)
    let level = rules.effective(key.target)
    func perform(_ authorization: SigningAuthorization?, session: TerminalSession? = nil) throws
      -> Data
    {
      func check() throws {
        try PolicyStore.check(rules)
        if let session { try require(peer?.session == session, "Terminal changed") }
        try authorization?.check()
        let actual = try local ? SSHAgent.localIdentity() : NamedSSH.read(id.name)
        try require(actual == id, "Identity changed")
      }
      try check()
      let file =
        try local ? identity : NamedSSH.directory(id.name).appendingPathComponent("identity")
      try SSHAgent.encrypted(file)
      let reply: Data = try SSHImport.withFile(file, requireOpenSSH: false) { bytes in
        try PrivateAgent.withKey(
          bytes, wipeAfterWrite: true, local: true, named: local ? nil : id.name,
          approve: { [self] fd, validate in
            try check()
            let raw: SymmetricKey
            if level == .auto {
              guard let wrapped = rules.rules[key.target]?.signingEnvelope else {
                throw Failure("Missing grant")
              }
              raw = try Automation.restore(wrapped, binding: key.binding)
            } else {
              raw = try key.owner.unlockFile(
                reason: TouchIDPrompt.ssh(id.name, id.fingerprint).reason(),
                binding: key.domain, approval: authorization)
            }
            let info = local ? Data("TouchBridge/1/SSH".utf8) : key.domain
            let value = HKDF<SHA256>.deriveKey(
              inputKeyMaterial: raw, info: info, outputByteCount: 32)
            try Passphrase.ssh.emitJob(value, to: fd) {
              try validate()
              try check()
            }
          }
        ) { socket in
          try check()
          try socket.sendPacket(packet)
          let response = try socket.packet()
          try require(response.first == 14, "Signing refused")
          return response
        }
      }
      try check()
      return reply
    }
    if let result = try grants.withGrant(key.target, { try perform($0) }) { return result }
    guard level == .session, let session = peer?.session, let window = SigningWindow.current()
    else {
      return try perform(nil)
    }
    try require(window.revision == rules.revision, "Policy changed")
    let auth =
      mutex.withLock { sessions.removeValue(forKey: session) }
      .flatMap { $0.window == window && !$0.deadline.expired(at: .now) ? $0 : nil }
      ?? SigningAuthorization(window, pid: session.sid)
    let reply = try perform(auth, session: session)
    if let end = auth.deadline.end {
      mutex.withLock {
        if let previous = sessions[session]?.deadline.end, previous <= end { return }
        if sessions.count < 16 { sessions[session] = auth }
      }
    }
    return reply
  }
}

// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

/// One named file identity per pool. Retain only owner authentication contexts,
/// scoped by the actual controlling terminal, never a loaded key or its passphrase.
final class FileSigningPool: @unchecked Sendable {
  let grants: TemporaryGrants
  private let id: SSHIdentity
  private let mutex = NSLock()
  private var sessions = [TerminalSession: SigningAuthorization]()

  init(id: SSHIdentity, grants: TemporaryGrants = TemporaryGrants(gpg: false)) {
    self.id = id
    self.grants = grants
  }
  func sessionSummary() -> LiveSessions {
    prune()
    let entries = mutex.withLock { sessions.values.compactMap { $0.deadline.summary("sign") } }
    return [id.namedTarget: entries]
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

  func sign(_ packet: Data, peer: SigningPeer?) throws -> Data {
    let rules = try PolicyStore.load()
    let key = try ProtectedIdentity.namedSSH(id)
    try rules.permit(key.target)
    let level = rules.effective(key.target)
    func perform(_ authorization: SigningAuthorization?, session: TerminalSession? = nil) throws
      -> Data
    {
      func check() throws {
        try PolicyStore.check(rules)
        if let session { try require(peer?.session == session, "Terminal changed") }
        try authorization?.check()
        let actual = try NamedSSH.read(id.name)
        try require(actual == id, "Identity changed")
      }
      try check()
      let file = try NamedSSH.directory(id.name).appendingPathComponent("identity")
      try SSHAgent.encrypted(file)
      let reply: Data = try SSHImport.withFile(file, requireOpenSSH: false) { bytes in
        try PrivateAgent.withKey(
          bytes, wipeAfterWrite: true, named: id.name,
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
            let value = HKDF<SHA256>.deriveKey(
              inputKeyMaterial: raw, info: key.domain, outputByteCount: 32)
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

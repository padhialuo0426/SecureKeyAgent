// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

/// Serves all SSH-capable identities dynamically (Keychain-sealed SSH keys,
/// legacy/FIDO named SSH keys, and Apple Secure Enclave P-256 hardware keys).
/// Re-reads the vault catalog on every request so adding, importing, or removing
/// keys takes effect immediately without restarting SSH.
final class UnifiedSSHAgent: @unchecked Sendable {
  enum Entry {
    case keychain(SSHIdentity)
    case keychainCert(SSHIdentity, SSHIdentity)
    case named(SSHIdentity)
    case namedCert(SSHIdentity, SSHIdentity)
    case enclave(EnclaveKey, SSHIdentity)

    var identity: SSHIdentity {
      switch self {
      case .keychain(let id), .named(let id), .enclave(_, let id): id
      case .keychainCert(_, let cert), .namedCert(_, let cert): cert
      }
    }
  }

  private let pool = SigningPool()
  private let mutex = NSLock()
  private var filePools = [String: FileSigningPool]()

  func snapshot() -> [Entry] {
    var entries: [Entry] = []
    var seen = Set<Data>()

    func append(_ entry: Entry) {
      guard entries.count < 64, seen.insert(entry.identity.blob).inserted else { return }
      entries.append(entry)
    }

    if let names = try? SSHKeychain.names() {
      for name in names {
        if let id = try? SSHKeychain.read(name).identity {
          append(.keychain(id))
          if let cert = SSHCertificateStore.agentIdentity(for: id) {
            append(.keychainCert(id, cert))
          }
        }
      }
    }
    if let names = try? KeyManagerCLI.entries(NamedSSH.root) {
      for name in names {
        if let id = try? NamedSSH.read(name) {
          append(.named(id))
          if let cert = SSHCertificateStore.agentIdentity(for: id) {
            append(.namedCert(id, cert))
          }
        }
      }
    }
    for (item, id) in EnclaveSSH.allKeys() {
      append(.enclave(item, id))
    }
    return entries
  }

  private func filePool(for id: SSHIdentity) -> FileSigningPool {
    let key = "named:" + id.name + ":" + id.fingerprint
    return mutex.withLock {
      if let existing = filePools[key] { return existing }
      let created = FileSigningPool(id: id, grants: pool.grants)
      filePools[key] = created
      return created
    }
  }

  private func prune() {
    pool.prune()
    let activeKeys: Set<String> = Set(
      snapshot().compactMap { entry in
        switch entry {
        case .named(let id): "named:" + id.name + ":" + id.fingerprint
        default: nil
        }
      })
    let pools: [FileSigningPool] = mutex.withLock {
      filePools = filePools.filter { activeKeys.contains($0.key) }
      return Array(filePools.values)
    }
    for fp in pools { fp.prune() }
  }

  func sessionSummary() -> LiveSessions {
    var combined = pool.sessionSummary()
    let pools = mutex.withLock { Array(filePools.values) }
    for fp in pools {
      for (target, items) in fp.sessionSummary() where !items.isEmpty {
        combined[target, default: []].append(contentsOf: items)
      }
    }
    return combined
  }

  /// Rewrite a certificate `SIGN_REQUEST` packet so the underlying private-key pool
  /// signs the identical payload and flags using the base key's blob.
  private static func rewriteSignPacket(_ packet: Data, from certBlob: Data, to baseBlob: Data)
    -> Data
  {
    let oldPrefix = Data([13]) + SSHFrame.field(certBlob)
    guard packet.starts(with: oldPrefix) else { return packet }
    return Data([13]) + SSHFrame.field(baseBlob) + packet.dropFirst(oldPrefix.count)
  }

  private func sign(_ entry: Entry, packet: Data, peer: SigningPeer?) throws -> Data {
    switch entry {
    case .keychain(let id):
      return try ActivityLog.track(.sshSign, key: id.fingerprint) {
        try pool.sign(id, packet, peer: peer)
      }
    case .keychainCert(let id, let cert):
      let rewritten = Self.rewriteSignPacket(packet, from: cert.blob, to: id.blob)
      return try ActivityLog.track(.sshSign, key: id.fingerprint) {
        try pool.sign(id, rewritten, peer: peer)
      }
    case .named(let id):
      return try ActivityLog.track(.sshSign, key: id.fingerprint) {
        try filePool(for: id).sign(packet, peer: peer)
      }
    case .namedCert(let id, let cert):
      let rewritten = Self.rewriteSignPacket(packet, from: cert.blob, to: id.blob)
      return try ActivityLog.track(.sshSign, key: id.fingerprint) {
        try filePool(for: id).sign(rewritten, peer: peer)
      }
    case .enclave(let item, let id):
      return try ActivityLog.track(.sshSign, key: KeyManagerCLI.fingerprint(item.publicBytes)) {
        try EnclaveSSH.sign(item, identity: id, packet: packet)
      }
    }
  }

  static func serve(waitLock: Double = 0) throws {
    try secureDirectory(vault)
    try lock("ssh-daemon", wait: waitLock) {
      SecureScratch.sweepStale()
      let agent = UnifiedSSHAgent()
      let control = try agent.pool.grants.listenDynamic(
        entries: { [weak agent] in agent?.snapshot() ?? [] },
        sessions: { [weak agent] in agent?.sessionSummary() ?? [:] }
      )
      defer {
        withExtendedLifetime(control) {}
        unlink(TemporaryGrants.path(false))
      }
      try SSHAgent.listen(prune: agent.prune) { request, peer in
        let entries = agent.snapshot()
        let identities = entries.map(\.identity)
        return try SSHFrame.route(request, keys: identities) { matched, packet in
          guard let entry = entries.first(where: { $0.identity.blob == matched.blob }) else {
            return Data([5])
          }
          return try agent.sign(entry, packet: packet, peer: peer)
        }
      }
    }
  }
}

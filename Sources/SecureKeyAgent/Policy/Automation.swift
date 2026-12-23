// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

extension SSHIdentity {
  var target: String { "ssh/" + fingerprint }
}

enum Automation {
  static func create() throws -> (Envelope, SymmetricKey) {
    guard
      let acl = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        [.privateKeyUsage], nil)
    else { throw Failure("Device-bound storage unavailable") }
    let k = try WrappingKey(accessControl: acl)
    let pair = try k.publicKey.encapsulate()
    let env = Envelope(key: k.dataRepresentation, ct: pair.encapsulated)
    try require(raw(env) == pair.sharedSecret, "Automation key check failed")
    return (env, pair.sharedSecret)
  }
  static func raw(_ env: Envelope) throws -> SymmetricKey {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    defer { ctx.invalidate() }
    return try WrappingKey(dataRepresentation: env.key, authenticationContext: ctx).decapsulate(
      env.ct)
  }
  static func binding(_ r: SSHRecord) -> Data {
    Data("SecureKeyAgent/auto/ssh/v1".utf8) + r.identity.binding
      + Data(SHA256.hash(data: r.ciphertext))
  }
  // Only the signing capability is added. Export still uses the owner-protected record.
  static func persistent(_ record: SSHRecord) throws -> Envelope {
    let id = record.identity
    try PolicyConsent.warning(id.name + " " + id.fingerprint, persistent: true)
    let secret = try record.wrapped.unlock(
      reason: prompt(id.name + " " + id.fingerprint, persistent: true), binding: id.binding)
    let (initial, wrapping) = try create()
    var envelope = initial
    envelope.sealedSecret = try secret.withUnsafeBytes { raw in
      try LockedMemory.withBytes(count: raw.count) { buffer in
        buffer.copyMemory(from: raw)
        return try LockedMemory.seal(buffer, using: wrapping, binding: binding(record))
      }
    }
    try require(restore(envelope, record) == secret, "Automation verification failed")
    return envelope
  }
  static func restore(_ env: Envelope, _ record: SSHRecord) throws -> SymmetricKey {
    guard let sealed = env.sealedSecret else { throw Failure("Missing auto capability") }
    return try Envelope.recover(sealed, with: raw(env), binding: binding(record))
  }
  static func prompt(_ target: String, persistent: Bool) -> String {
    let t = PromptLanguage.current.text
    let operation =
      persistent
      ? t(
        "allow unattended signing across restarts", "允许跨重启免验证签名", "允許跨重啟免驗證簽署", "再起動後も無人署名を許可",
        "재시작 후에도 무인 서명 허용")
      : t(
        "allow unattended use until lock or restart", "允许免验证使用，直至锁定或重启", "允許免驗證使用，直至鎖定或重啟",
        "ロックまたは再起動まで無人利用を許可", "잠금 또는 재시작까지 무인 사용 허용")
    return "⚠ L0 AUTO · " + operation + " · " + target
  }
}

// Temporary auto is a live, previously approved LAContext owned by this broker.
// No reusable capability is written to the policy record, inherited by child processes,
// or sent over the management socket. The system may invalidate it early.
final class TemporaryGrants: @unchecked Sendable {
  let gpg: Bool
  private let mutex = NSLock()
  private var grants = [String: SigningAuthorization]()
  init(gpg: Bool) { self.gpg = gpg }
  static func path(_ gpg: Bool) -> String {
    vault.appendingPathComponent(gpg ? "gctl.sock" : "sctl.sock").path
  }
  private var window: SigningWindow? { gpg ? GPGSettings.current() : SigningWindow.current() }
  func prune() {
    mutex.withLock {
      if grants.isEmpty { return }
      let now = window
      grants = grants.filter { $0.value.window == now }
    }
  }
  func withGrant<T>(_ key: String, _ use: (SigningAuthorization) throws -> T) throws -> T? {
    prune()
    let grant = mutex.withLock { grants[key] }
    guard let grant else { return nil }
    do {
      return try grant.withExclusiveUse {
        try grant.check()
        let value = try use(grant)
        try grant.check()
        return value
      }
    } catch {
      mutex.withLock { if grants[key] === grant { grants[key] = nil } }
      throw error
    }
  }
  static func grantRequest(_ name: String) -> String { "grant " + name }
  static func requestedKey(_ command: String) throws -> String {
    guard command.hasPrefix("grant "), command.count <= 70 else {
      throw Failure("Invalid grant command")
    }
    return String(command.dropFirst(6))
  }
  static func request(_ gpg: Bool, _ command: String) throws -> String {
    let socket = try AgentSocket()
    try socket.attach(path(gpg), listening: false)
    try require(PeerIdentity(socket.fd).matchesCurrentBuild(), "Unexpected policy server")
    try socket.sendPacket(Data(command.utf8))
    let answer = try socket.packet(timeout: 180)
    guard answer.first == 6 else { throw Failure("Automatic approval refused") }
    return String(decoding: answer.dropFirst(), as: UTF8.self)
  }
  func listen(allowed: [SSHIdentity] = []) throws -> AgentSocket {
    let path = Self.path(gpg)
    var st = stat()
    if lstat(path, &st) == 0 {
      try require(
        st.st_uid == getuid() && st.st_mode & S_IFMT == S_IFSOCK && unlink(path) == 0,
        "Unsafe control socket")
    }
    let socket = try AgentSocket()
    try socket.attach(path, listening: true)
    try require(Darwin.listen(socket.fd, 4) == 0, "Cannot listen for policy updates")
    let slots = DispatchSemaphore(value: 2)
    DispatchQueue.global(qos: .utility).async { [weak self] in
      while stopping == 0, self != nil {
        guard (try? socket.readable()) == true, let c = try? socket.acceptClient(),
          slots.wait(timeout: .now()) == .success
        else { continue }
        guard let server = self else {
          slots.signal()
          return
        }
        DispatchQueue.global().async {
          defer { slots.signal() }
          do { try server.handle(c, allowed: allowed) } catch { try? c.sendPacket(Data([5])) }
        }
      }
    }
    return socket
  }
  private func handle(_ c: AgentSocket, allowed: [SSHIdentity]) throws {
    guard let peer = SigningPeer(c), peer.isCurrent, try peer.identity.matchesCurrentBuild() else {
      throw Failure("Unexpected policy caller")
    }
    let request = String(decoding: try c.packet(timeout: 3), as: UTF8.self)
    if request == "list" {
      prune()
      let names = mutex.withLock { grants.keys.sorted().joined(separator: "\n") }
      try c.sendPacket(Data([6]) + Data(names.utf8))
      return
    }
    let requested = try Self.requestedKey(request)
    let rules = try PolicyStore.load()
    guard let session = peer.session, let window else {
      throw Failure("Use an interactive local terminal")
    }
    let grant = SigningAuthorization(window, pid: session.sid, gpg: gpg, temporary: true)
    let label: String
    let key: String
    let envelope: Envelope
    let binding: Data
    if gpg {
      let item = try GPGKey.resolve(requested)
      try rules.requireUsable(item.target, grips: item.grips)
      key = item.grips.joined(separator: "+")
      label = "GPG " + item.fingerprint
      try regular(Passphrase.gpg.file)
      envelope = try JSONDecoder().decode(
        Envelope.self, from: Data(contentsOf: Passphrase.gpg.file))
      binding = Passphrase.gpg.binding
    } else {
      let item = try SSHKeychain.read(requested)
      try rules.permit(item.identity.target)
      try require(rules.effective(item.identity.target) != .auto, "Persistent grant already active")
      try require(allowed.contains(item.identity), "Identity not served")
      label = item.identity.name + " " + item.identity.fingerprint
      key = item.identity.target
      envelope = item.wrapped
      binding = item.identity.binding
    }
    _ = try envelope.unlock(
      reason: Automation.prompt(label, persistent: false), binding: binding, approval: grant)
    grant.context.interactionNotAllowed = true
    try grant.check()
    try require(peer.session == session, "Session changed")
    mutex.withLock { grants[key] = grant }
    do { try c.sendPacket(Data([6]) + Data(key.utf8)) } catch {
      mutex.withLock { if grants[key] === grant { grants[key] = nil } }
      throw error
    }
  }
}

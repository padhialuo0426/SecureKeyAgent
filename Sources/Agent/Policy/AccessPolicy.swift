// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

enum AccessLevel: String, Codable, CaseIterable {
  case auto, session, always, deny
  var rank: Int { Self.allCases.firstIndex(of: self)! }
  var label: String { "L\(rank) \(rawValue)" }
}

struct KeyRule: Codable, Equatable {
  let level: AccessLevel
  let label: String
  var grips: [String] = []
  var signingEnvelope: Envelope?
}

struct AccessPolicy: Codable, Equatable {
  var revision = UUID()
  var standard: AccessLevel = .session
  var rules = [String: KeyRule]()
  var sshMinutes = 10
  var gpgMinutes = 10

  func validate() throws {
    try require(
      standard != .auto && SigningWindow.choices.contains(sshMinutes)
        && SigningWindow.choices.contains(gpgMinutes), "Invalid policy defaults")
    for (target, rule) in rules {
      if rule.level == .auto {
        try require(
          ((target.hasPrefix("ssh/") || target.hasPrefix("named/")
            || (target.hasPrefix("gpg/") && !rule.grips.isEmpty))
            && rule.signingEnvelope?.sealedSecret != nil)
            || (target.hasPrefix("enclave/")
              && rule.signingEnvelope == nil && rule.label.hasPrefix("SHA256:")),
          "Invalid auto policy")
      } else {
        try require(rule.signingEnvelope == nil, "Unexpected signing envelope")
      }
    }
  }
  func effective(_ target: String) -> AccessLevel {
    let level = rules[target]?.level ?? standard
    if target.hasPrefix("named/") {
      // Existing file identities keep their per-use default until explicitly changed.
      return rules[target]?.level ?? (standard == .deny ? .deny : .always)
    }
    if target.hasPrefix("enclave/") && level == .session {
      return .always
    }
    return level
  }
  func gpgLevel(_ grips: [String]) -> AccessLevel {
    let matches = rules.filter {
      $0.key.hasPrefix("gpg/") && !Set($0.value.grips).isDisjoint(with: grips)
    }
    if matches.values.contains(where: { $0.level == .deny }) { return .deny }
    let exact = matches.values.filter { $0.grips == grips }
    if exact.isEmpty && !matches.isEmpty { return standard == .deny ? .deny : .always }
    return exact.map(\.level).max(by: { $0.rank < $1.rank }) ?? standard
  }
  func requireUsable(_ target: String, grips: [String]) throws {
    try require(
      (grips.isEmpty ? effective(target) : gpgLevel(grips)) != .deny,
      "Key disabled; explicitly re-enable before granting temporary access")
  }
  func requiresConfirmation(from old: Self) -> Bool {
    if standard.rank < old.standard.rank || sshMinutes > old.sshMinutes
      || gpgMinutes > old.gpgMinutes
    {
      return true
    }
    return Set(old.rules.keys).union(rules.keys).contains {
      effective($0).rank < old.effective($0).rank
    }
  }
  mutating func retireCapability(_ target: String) {
    if rules[target]?.level == .auto { rules.removeValue(forKey: target) }
  }
  func permit(_ target: String) throws {
    try require(effective(target) != .deny, "Denied by access policy")
  }
  mutating func adjust(_ minutes: Int, ssh: Bool, gpg: Bool) throws {
    try require(SigningWindow.choices.contains(minutes), "Choose 1, 2, 5, 10 or 30 minutes")
    if ssh { sshMinutes = minutes }
    if gpg { gpgMinutes = minutes }
  }
}

// Hardware-authenticated access policy (policy-v2).
// Policy JSON is signed by a Secure Enclave ML-DSA-87 key requiring user presence
// (`policy-signer-v2`). The disk marker (`policy-v2`) pins the SHA-256 fingerprint of
// the signer's public key so deleting or replacing the Keychain item fails closed.
struct SignedPolicy: Codable, Equatable {
  let version: Int
  let payload: Data
  let publicKey: Data
  let signature: Data
}

private struct PolicySignerRecord: Codable {
  let handle: Data
  let publicKey: Data
}

enum PolicyStore {
  static let marker = vault.appendingPathComponent("policy-v2")
  static let signingContext = Data("SecureKeyAgent/policy/v2".utf8)
  #if INTEGRATION_FIXTURE
    static let fixturePolicyFile = vault.appendingPathComponent(".fixture-policy-v2")
    static let fixtureSignerFile = vault.appendingPathComponent(".fixture-policy-signer")
  #endif
  static var query: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: SSHKeychain.service + ".policy",
      kSecAttrAccount as String: "access-v2", kSecAttrSynchronizable as String: false,
    ]
  }
  private static var signerQuery: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: SSHKeychain.service + ".policy",
      kSecAttrAccount as String: "policy-signer-v2", kSecAttrSynchronizable as String: false,
    ]
  }

  private static func keyFingerprint(_ publicKey: Data) -> String {
    SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
  }

  private static func readMarkerHash() throws -> String {
    let raw = try PolicyFile.read(marker, maximum: 256).0
    let text = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    try require(
      text.count == 64 && text.allSatisfy(\.isHexDigit),
      "Invalid policy-v2 marker; refusing private operations")
    return text.lowercased()
  }

  private static func writeMarkerHash(_ hash: String) throws {
    let fd = open(marker.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try require(fd >= 0, "Cannot create policy-v2 marker")
    defer { close(fd) }
    let bytes = Data((hash + "\n").utf8)
    let ok = bytes.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { return false }
      var written = 0
      while written < raw.count {
        let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { return false }
        written += n
      }
      return fsync(fd) == 0
    }
    if !ok {
      unlink(marker.path)
      throw Failure("Cannot write policy-v2 marker")
    }
  }

  static func verify(_ signed: SignedPolicy, expectedKeyHash: String) throws -> AccessPolicy {
    try require(signed.version == 2, "Unsupported policy version")
    try require(
      keyFingerprint(signed.publicKey) == expectedKeyHash,
      "Policy signature key mismatch; refusing private operations")
    let valid = try MLDSA87.PublicKey(rawRepresentation: signed.publicKey).isValidSignature(
      signed.signature, for: signed.payload, context: signingContext)
    try require(valid, "Invalid policy signature; refusing private operations")
    let result = try JSONDecoder().decode(AccessPolicy.self, from: signed.payload)
    try result.validate()
    return result
  }

  static func load() throws -> AccessPolicy {
    let data: Data
    #if INTEGRATION_FIXTURE
      guard fm.fileExists(atPath: fixturePolicyFile.path) else {
        try require(
          !fm.fileExists(atPath: marker.path),
          "Missing Keychain policy; refusing private operations")
        return initial()
      }
      data = try PolicyFile.read(fixturePolicyFile, maximum: 1 << 20).0
    #else
      var args = query
      args[kSecReturnData as String] = true
      var item: CFTypeRef?
      let rc = SecItemCopyMatching(args as CFDictionary, &item)
      if rc == errSecItemNotFound {
        try require(
          !fm.fileExists(atPath: marker.path),
          "Missing Keychain policy; refusing private operations")
        return initial()
      }
      try SSHKeychain.check(rc)
      guard let found = item as? Data else { throw Failure("Unreadable policy") }
      data = found
    #endif
    try require(
      fm.fileExists(atPath: marker.path),
      "Missing policy-v2 marker; refusing private operations")
    let expectedHash = try readMarkerHash()
    let signed = try JSONDecoder().decode(SignedPolicy.self, from: data)
    return try verify(signed, expectedKeyHash: expectedHash)
  }

  static func initial() -> AccessPolicy {
    var result = AccessPolicy()
    result.revision = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    result.sshMinutes = SigningWindow.current(at: SigningWindow.file)?.minutes ?? 10
    result.gpgMinutes = SigningWindow.current(at: GPGSettings.file)?.minutes ?? 10
    return result
  }

  private static func loadOrCreateSigner() throws -> PolicySignerRecord {
    let markerExists = fm.fileExists(atPath: marker.path)
    #if INTEGRATION_FIXTURE
      if fm.fileExists(atPath: fixtureSignerFile.path) {
        let bytes = try PolicyFile.read(fixtureSignerFile, maximum: 65536).0
        let record = try JSONDecoder().decode(PolicySignerRecord.self, from: bytes)
        if markerExists {
          try require(
            keyFingerprint(record.publicKey) == (try readMarkerHash()),
            "Policy signer mismatch; refusing policy update")
        }
        return record
      }
      try require(!markerExists, "Missing policy signing key; refusing policy update")
      let key = try MLDSA87.PrivateKey()
      let record = PolicySignerRecord(
        handle: key.seedRepresentation, publicKey: key.publicKey.rawRepresentation)
      try JSONEncoder().encode(record).write(to: fixtureSignerFile, options: .atomic)
      return record
    #else
      var args = signerQuery
      args[kSecReturnData as String] = true
      var item: CFTypeRef?
      let rc = SecItemCopyMatching(args as CFDictionary, &item)
      if rc == errSecSuccess, let bytes = item as? Data {
        let record = try JSONDecoder().decode(PolicySignerRecord.self, from: bytes)
        if markerExists {
          try require(
            keyFingerprint(record.publicKey) == (try readMarkerHash()),
            "Policy signer mismatch; refusing policy update")
        }
        return record
      }
      try require(
        rc == errSecItemNotFound && !markerExists,
        "Missing policy signing key; refusing policy update")
      let key = try SigningKey(accessControl: policy())
      let record = PolicySignerRecord(
        handle: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation)
      var add = signerQuery
      add[kSecValueData as String] = try JSONEncoder().encode(record)
      add[kSecAttrLabel as String] = "SecureKeyAgent · Policy signing key (v2)"
      add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      try SSHKeychain.check(SecItemAdd(add as CFDictionary, nil))
      return record
    #endif
  }

  static func save(
    _ policy: AccessPolicy, reason: String = "update access policy",
    authContext: LAContext? = nil
  ) throws {
    try policy.validate()
    let payload = try JSONEncoder().encode(policy)
    let signer = try loadOrCreateSigner()
    let signature: Data
    #if INTEGRATION_FIXTURE
      let pubKey = try MLDSA87.PublicKey(rawRepresentation: signer.publicKey)
      signature = try MLDSA87.PrivateKey(
        seedRepresentation: signer.handle, publicKey: pubKey
      ).signature(for: payload, context: signingContext)
    #else
      if let authContext {
        signature = try SigningKey(
          dataRepresentation: signer.handle, authenticationContext: authContext
        ).signature(for: payload, context: signingContext)
      } else {
        signature = try authorize(reason) { ctx in
          try SigningKey(dataRepresentation: signer.handle, authenticationContext: ctx).signature(
            for: payload, context: signingContext)
        }
      }
    #endif
    let signed = SignedPolicy(
      version: 2, payload: payload, publicKey: signer.publicKey, signature: signature)
    let expectedHash = keyFingerprint(signer.publicKey)
    _ = try verify(signed, expectedKeyHash: expectedHash)
    let bytes = try JSONEncoder().encode(signed)
    #if INTEGRATION_FIXTURE
      try bytes.write(to: fixturePolicyFile, options: .atomic)
    #else
      var item = query
      item[kSecValueData as String] = bytes
      item[kSecAttrLabel as String] = "SecureKeyAgent · Access policy (v2)"
      item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      let rc = SecItemAdd(item as CFDictionary, nil)
      if rc == errSecDuplicateItem {
        try SSHKeychain.check(
          SecItemUpdate(query as CFDictionary, [kSecValueData as String: bytes] as CFDictionary))
      } else {
        try SSHKeychain.check(rc)
      }
    #endif
    if !fm.fileExists(atPath: marker.path) {
      try writeMarkerHash(expectedHash)
    } else {
      try require(try readMarkerHash() == expectedHash, "Policy marker changed unexpectedly")
    }
    try require(load() == policy, "Policy read-back mismatch")
    VaultNotifier.post()
  }

  static func change(
    _ label: String, verifiedByKey: Bool = false, authContext: LAContext? = nil,
    _ edit: (inout AccessPolicy) throws -> Void
  ) throws {
    try secureDirectory(vault)
    try lock("access-policy") {
      let old = try load()
      var next = old
      try edit(&next)
      try next.validate()
      guard next != old else { return }
      let relaxing = next.requiresConfirmation(from: old)
      #if INTEGRATION_FIXTURE
        if relaxing && !verifiedByKey {
          try PolicyConsent.approve(label)
        }
      #endif
      try require(load() == old, "Policy changed while approving")
      next.revision = UUID()
      let t = PromptLanguage.current.text
      let reason =
        relaxing
        ? t("reduce protection for ", "降低保护等级：", "降低保護等級：", "保護レベルを下げる：", "보호 수준 낮추기: ")
          + label
        : t("update access policy: ", "更新访问策略：", "更新存取策略：", "アクセスポリシーを更新：", "접근 정책 업데이트: ")
          + label
      try save(next, reason: reason, authContext: authContext)
    }
  }
  static func check(_ original: AccessPolicy) throws {
    try require(load().revision == original.revision, "Policy changed during operation")
  }
  static func duration(_ value: String?, ssh: Bool, gpg: Bool) throws {
    if let value {
      guard let minutes = Int(value), String(minutes) == value else {
        throw Failure("Invalid minutes")
      }
      try change("L1 · " + value + " min") { try $0.adjust(minutes, ssh: ssh, gpg: gpg) }
      if ssh { try PolicyFile.write(SigningWindow(minutes: minutes), to: SigningWindow.file) }
      if gpg { try PolicyFile.write(SigningWindow(minutes: minutes), to: GPGSettings.file) }
    }
    let snapshot = try load()
    if ssh { out("SSH: \(snapshot.sshMinutes) min (L1)") }
    if gpg { out("GPG: \(snapshot.gpgMinutes) min (L1)") }
  }
  static func revoke(ssh: Bool) throws {
    let snapshot = try load()
    try PolicyFile.write(
      SigningWindow(minutes: ssh ? snapshot.sshMinutes : snapshot.gpgMinutes),
      to: ssh ? SigningWindow.file : GPGSettings.file)
    VaultNotifier.post()
    let t = PromptLanguage.current.text
    out(
      ssh
        ? t(
          "SSH temporary approvals revoked. Persistent auto stays active.",
          "已撤销 SSH 临时授权。持久 auto 仍生效。", "已撤銷 SSH 暫時授權。持久 auto 仍有效。",
          "SSH の一時承認を取り消しました。永続 auto は有効です。", "SSH 임시 승인을 취소했습니다. 영구 auto는 유지됩니다.")
        : t("GPG approvals revoked", "已撤销 GPG 授权", "已撤銷 GPG 授權", "GPG の承認を取り消しました", "GPG 승인 취소됨"))
  }
  static func timing(ssh: Bool) throws -> SigningWindow {
    let snapshot = try load()
    let field = ssh ? SigningWindow.file : GPGSettings.file
    let previous = SigningWindow.current(at: field)
    if previous == nil && fm.fileExists(atPath: field.path) {
      throw Failure("Invalid authorization window file")
    }
    var window = try previous ?? SigningWindow(minutes: 10)
    window.minutes = ssh ? snapshot.sshMinutes : snapshot.gpgMinutes
    window.revision = snapshot.revision
    return window
  }
}

enum PolicyConsent {
  static func approve(_ label: String) throws {
    try authenticate(
      PromptLanguage.current.text(
        "reduce protection for ", "降低保护等级：", "降低保護等級：", "保護レベルを下げる：", "보호 수준 낮추기: ") + label)
  }
  static func authenticate(_ reason: String) throws {
    #if INTEGRATION_FIXTURE
      try require(
        fm.fileExists(atPath: vault.appendingPathComponent("fixture-approved").path),
        "Fixture denied")
    #else
      if TerminalAuth.isInteractiveTTY {
        try TerminalAuth.verifyOwnerPassword(reason: reason)
        return
      }
      let key = try WrappingKey(accessControl: policy())
      let pair = try key.publicKey.encapsulate()
      let result = try authorize(reason) {
        try WrappingKey(dataRepresentation: key.dataRepresentation, authenticationContext: $0)
          .decapsulate(pair.encapsulated)
      }
      try require(result == pair.sharedSecret, "Policy authorization failed")
    #endif
  }
  static func warning(_ target: String, persistent: Bool, desktop: DesktopGrant? = nil) throws {
    if let desktop {
      try require(
        desktop.persistent == persistent && target.contains(desktop.fingerprint),
        "Key or duration changed")
      try DesktopGrant.verifyParent(of: getpid())
      return
    }
    let language = PromptLanguage.current
    warn(TerminalStyle.l0WarningBox(target: target, persistent: persistent, language: language))
    let word = persistent ? "PERSISTENT" : "TEMPORARY"
    let expected = "AUTO " + word
    let phrase = persistent
      ? TerminalStyle.boldRed(expected, color: TerminalStyle.stderrColor)
      : TerminalStyle.boldYellow(expected, color: TerminalStyle.stderrColor)
    warn(
      language.text(
        "Type \(phrase) to continue (Ctrl-C to cancel): ",
        "请输入 \(phrase) 确认继续（Ctrl-C 取消）：",
        "請輸入 \(phrase) 確認繼續（Ctrl-C 取消）：",
        "続行するには \(phrase) と入力してください（Ctrl-C で中止）：",
        "계속하려면 \(phrase) 입력(Ctrl-C로 취소): "))
    guard isatty(0) == 1 && isatty(2) == 1, readLine() == expected else {
      throw Failure("Canceled")
    }
  }
}

// SPDX-License-Identifier: Apache-2.0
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
          ((target.hasPrefix("ssh/") || target.hasPrefix("named/") || target == "local/identity"
            || (target.hasPrefix("gpg/") && !rule.grips.isEmpty))
            && rule.signingEnvelope?.sealedSecret != nil)
            || ((target.hasPrefix("enclave/") || target == "native/signing")
              && rule.signingEnvelope == nil && rule.label.hasPrefix("SHA256:"))
            || (target.hasPrefix("job/") && rule.signingEnvelope == nil), "Invalid auto policy")
      } else {
        try require(rule.signingEnvelope == nil, "Unexpected signing envelope")
      }
    }
  }
  func effective(_ target: String) -> AccessLevel {
    if target.hasPrefix("job/") { return rules[target]?.level ?? .deny }
    let level = rules[target]?.level ?? standard
    if target.hasPrefix("named/") || target == "local/identity" {
      // Existing file identities keep their per-use default until explicitly changed.
      return rules[target]?.level ?? (standard == .deny ? .deny : .always)
    }
    if (target == "native/signing" || target.hasPrefix("enclave/")) && level == .session {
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

// A single Keychain item makes policy and any persistent capability change atomically.
// The marker prevents silently falling back to defaults if a saved item disappears.
enum PolicyStore {
  static let marker = vault.appendingPathComponent("policy-v1")
  static var query: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: SSHKeychain.service + ".policy",
      kSecAttrAccount as String: "access-v1", kSecAttrSynchronizable as String: false,
    ]
  }
  static func load() throws -> AccessPolicy {
    #if INTEGRATION_FIXTURE
      guard fm.fileExists(atPath: marker.path) else { return initial() }
      // Fixture policy includes full device-bound envelopes normally held in Keychain.
      let data = try PolicyFile.read(marker, maximum: 1 << 20).0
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
      guard let data = item as? Data else { throw Failure("Unreadable policy") }
    #endif
    let result = try JSONDecoder().decode(AccessPolicy.self, from: data)
    try result.validate()
    return result
  }
  static func initial() -> AccessPolicy {
    var result = AccessPolicy()
    result.revision = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    result.sshMinutes = SigningWindow.current(at: SigningWindow.file)?.minutes ?? 10
    result.gpgMinutes = SigningWindow.current(at: GPGSettings.file)?.minutes ?? 10
    return result
  }
  static func save(_ policy: AccessPolicy) throws {
    try policy.validate()
    let bytes = try JSONEncoder().encode(policy)
    #if INTEGRATION_FIXTURE
      try bytes.write(to: marker, options: .atomic)
    #else
      var item = query
      item[kSecValueData as String] = bytes
      item[kSecAttrLabel as String] = "SecureKeyAgent · Access policy"
      let rc = SecItemAdd(item as CFDictionary, nil)
      if rc == errSecDuplicateItem {
        try SSHKeychain.check(
          SecItemUpdate(query as CFDictionary, [kSecValueData as String: bytes] as CFDictionary))
      } else {
        try SSHKeychain.check(rc)
      }
      if !fm.fileExists(atPath: marker.path) {
        try Data("1".utf8).write(to: marker, options: .withoutOverwriting)
      }
    #endif
    try require(load() == policy, "Policy read-back mismatch")
  }

  static func change(
    _ label: String, verifiedByKey: Bool = false, _ edit: (inout AccessPolicy) throws -> Void
  ) throws {
    try secureDirectory(vault)
    try lock("access-policy") {
      let old = try load()
      var next = old
      try edit(&next)
      try next.validate()
      guard next != old else { return }
      if next.requiresConfirmation(from: old) && !verifiedByKey {
        try PolicyConsent.approve(label)
      }
      try require(load() == old, "Policy changed while approving")
      next.revision = UUID()
      try save(next)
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
    warn("\n⚠️  L0 AUTO · " + target)
    warn(
      language.text(
        "Any local process with socket access may use this key without further approval.",
        "能访问套接字的本机进程将无需确认即可使用该密钥。", "能存取通訊端的本機程序將無須確認即可使用此金鑰。",
        "ソケットにアクセスできるプロセスは確認なしで鍵を使用できます。", "소켓에 접근할 수 있는 프로세스는 승인 없이 이 키를 사용할 수 있습니다."))
    let word = persistent ? "PERSISTENT" : "TEMPORARY"
    warn(
      persistent
        ? language.text(
          "Persists across restarts. Lock does not disable this rule.", "跨重启有效，lock 不会停用此规则。",
          "重新啟動後仍有效，lock 不會停用此規則。", "再起動後も有効。lock では停止しません。", "재시작 후에도 유지됩니다. lock으로 해제되지 않습니다.")
        : language.text(
          "Ends on lock or agent restart.", "手动锁定或重启代理后失效。", "手動鎖定或重啟代理後失效。", "ロックまたは再起動で終了。",
          "잠금 또는 재시작 시 종료됩니다."))
    let expected = "AUTO " + word
    warn(language.text("Type ", "请输入 ", "請輸入 ", "入力してください：", "입력: ") + expected)
    guard isatty(0) == 1 && isatty(2) == 1, readLine() == expected else {
      throw Failure("Canceled")
    }
  }
}

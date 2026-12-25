// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import Security

/// Inner encrypted payload sealed inside a `GPGRecord`.
/// `keyFiles` holds the 1–2 raw `.key` files for this primary key or subkey
/// (protected under `passphrase`, a unique per-key 256-bit random hex secret).
struct GPGKeyPayload: Codable, Equatable {
  var keyFiles: [String: Data]
  var passphrase: Data

  mutating func wipe() {
    passphrase.withUnsafeMutableBytes { LockedMemory.wipe($0) }
    for key in Array(keyFiles.keys) {
      keyFiles[key]?.withUnsafeMutableBytes { LockedMemory.wipe($0) }
    }
  }
}

/// Per-key / per-subkey OpenPGP private record stored in Apple Keychain.
/// Outer layer uses Secure Enclave ML-KEM-1024 + AES-256-GCM bound to the fingerprint and grips,
/// eliminating GnuPG's on-disk AES-128-OCB protection, unencrypted hybrid Kyber fragments, and
/// shared vault-wide GPG passphrases.
struct GPGRecord: Codable, Equatable {
  let fingerprint: String
  let grips: [String]
  let wrapped: Envelope
  let ciphertext: Data

  static func accountKey(for grips: [String]) -> String {
    grips.map { $0.uppercased() }.joined(separator: "+")
  }

  var account: String { Self.accountKey(for: grips) }
  var target: String { "gpg/" + fingerprint.uppercased() }

  var binding: Data {
    Data("SecureKeyAgent/GPG/v1\0".utf8)
      + SSHFrame.field(Data(fingerprint.uppercased().utf8))
      + SSHFrame.field(Data(account.utf8))
  }

  func validate() throws {
    try require(
      [40, 64].contains(fingerprint.count) && fingerprint.allSatisfy(\.isHexDigit)
        && (1...2).contains(grips.count)
        && grips.allSatisfy { $0.count == 40 && $0.allSatisfy(\.isHexDigit) }
        && Set(grips.map { $0.uppercased() }).count == grips.count
        && !ciphertext.isEmpty && (!wrapped.ct.isEmpty || wrapped.sealedSecret != nil),
      "Invalid sealed GPG Keychain record")
  }

  static func validatePayload(_ payload: GPGKeyPayload, grips: [String]) throws {
    let normalizedGrips = grips.map { $0.uppercased() }
    try require(
      payload.passphrase.count == 64
        && payload.passphrase.allSatisfy {
          ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) || ($0 >= 65 && $0 <= 70)
        },
      "Invalid GPG key passphrase length")
    try require(
      Set(payload.keyFiles.keys) == Set(normalizedGrips),
      "GPG payload grips mismatch")
    func contains(_ data: Data, _ token: String) -> Bool {
      data.range(of: Data(token.utf8)) != nil
    }
    let parts = normalizedGrips.compactMap { payload.keyFiles[$0] }
    try require(parts.count == normalizedGrips.count, "Missing GPG key component")
    for part in parts {
      try require(
        !part.isEmpty && part.count <= 65536 && !contains(part, "shadowed-private-key"),
        "Unsupported or incomplete GPG private key")
    }
    try require(contains(parts[0], "protected-private-key"), "Expected protected GPG private key")
    if parts.count == 2 {
      let ok =
        contains(parts[1], "protected-private-key")
        || (contains(parts[0], "(ecc ")
          && (contains(parts[1], "(private-key (kyber768 ")
            || contains(parts[1], "(private-key (kyber1024 ")))
      try require(ok, "Unsupported GPG hybrid key component")
    }
  }

  static func seal(
    _ payload: GPGKeyPayload, fingerprint: String, grips: [String]
  ) throws -> GPGRecord {
    let fp = fingerprint.uppercased()
    let normGrips = grips.map { $0.uppercased() }
    try validatePayload(payload, grips: normGrips)
    let account = accountKey(for: normGrips)
    let binding =
      Data("SecureKeyAgent/GPG/v1\0".utf8)
      + SSHFrame.field(Data(fp.utf8))
      + SSHFrame.field(Data(account.utf8))
    var encoded = try JSONEncoder().encode(payload)
    defer { encoded.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    return try LockedMemory.withBytes(count: encoded.count) { buf in
      encoded.copyBytes(to: buf)
      #if INTEGRATION_FIXTURE
        let env = try Envelope.fileProtection()
        let secret = SymmetricKey(data: env.ct)
        let ct = try LockedMemory.seal(buf, using: secret, binding: binding)
        let record = GPGRecord(fingerprint: fp, grips: normGrips, wrapped: env, ciphertext: ct)
        try record.validate()
        return record
      #else
        let key = try WrappingKey(accessControl: policy())
        let pair = try key.publicKey.encapsulate()
        let ct = try LockedMemory.seal(buf, using: pair.sharedSecret, binding: binding)
        let record = GPGRecord(
          fingerprint: fp, grips: normGrips,
          wrapped: Envelope(key: key.dataRepresentation, ct: pair.encapsulated, deviceOwner: true),
          ciphertext: ct)
        try record.validate()
        return record
      #endif
    }
  }

  func withOpenedPayload<T>(
    reason: String,
    approval: SigningAuthorization? = nil,
    rules: AccessPolicy,
    allowAuto: Bool = false,
    _ use: (GPGKeyPayload) throws -> T
  ) throws -> T {
    try validate()
    try require(rules.gpgLevel(grips) != .deny, "Denied by GPG access policy")
    let secret: SymmetricKey
    if allowAuto,
      let rule = rules.rules.first(where: {
        $0.key.hasPrefix("gpg/") && $0.value.level == .auto && $0.value.grips == grips
      })?.value,
      let auto = rule.signingEnvelope
    {
      secret = try Automation.restore(auto, self)
    } else {
      if let approval, !approval.temporary {
        try require(
          rules.gpgLevel(grips) == .session && approval.window.revision == rules.revision,
          "Authorization no longer shared")
      }
      secret = try wrapped.unlockFile(reason: reason, binding: binding, approval: approval)
    }
    try PolicyStore.check(rules)
    return try LockedMemory.withOpened(ciphertext, using: secret, binding: binding) { raw in
      let data = Data(bytesNoCopy: raw.baseAddress!, count: raw.count, deallocator: .none)
      var payload = try JSONDecoder().decode(GPGKeyPayload.self, from: data)
      defer { payload.wipe() }
      try Self.validatePayload(payload, grips: grips)
      return try use(payload)
    }
  }
}

enum GPGKeychain {
  static let service =
    "SecureKeyAgent.GPG.v1."
    + SHA256.hash(data: Data(vault.path.utf8)).prefix(16).map { String(format: "%02x", $0) }
    .joined()

  #if INTEGRATION_FIXTURE
    static var fixtureDir: URL {
      vault.appendingPathComponent(".fixture-gpg-keychain", isDirectory: true)
    }
    private static func fixtureFile(_ account: String) throws -> URL {
      try validateAccount(account)
      return fixtureDir.appendingPathComponent(account + ".json")
    }
  #endif

  static func validateAccount(_ account: String) throws {
    let parts = account.split(separator: "+")
    try require(
      (1...2).contains(parts.count)
        && parts.allSatisfy { $0.count == 40 && $0.allSatisfy(\.isHexDigit) },
      "Invalid GPG Keychain account")
  }

  static func query(_ account: String? = nil) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrSynchronizable as String: false,
    ]
    if let account { q[kSecAttrAccount as String] = account }
    return q
  }

  static func accounts() throws -> [String] {
    #if INTEGRATION_FIXTURE
      guard fm.fileExists(atPath: fixtureDir.path) else { return [] }
      try secureDirectory(fixtureDir)
      return try fm.contentsOfDirectory(atPath: fixtureDir.path).compactMap { file -> String? in
        guard file.hasSuffix(".json") else { return nil }
        let account = String(file.dropLast(5))
        try validateAccount(account)
        return account
      }.sorted()
    #else
      var q = query()
      q[kSecReturnAttributes as String] = true
      q[kSecMatchLimit as String] = kSecMatchLimitAll
      var items: CFTypeRef?
      let rc = SecItemCopyMatching(q as CFDictionary, &items)
      if rc == errSecItemNotFound { return [] }
      try SSHKeychain.check(rc)
      guard let rows = items as? [[String: Any]] else { throw Failure("Invalid Keychain result") }
      return try rows.map { row in
        guard let account = row[kSecAttrAccount as String] as? String else {
          throw Failure("Missing GPG Keychain account")
        }
        try validateAccount(account)
        return account
      }.sorted()
    #endif
  }

  static func read(account: String) throws -> GPGRecord {
    try validateAccount(account)
    #if INTEGRATION_FIXTURE
      let url = try fixtureFile(account)
      try regular(url)
      let data = try Data(contentsOf: url)
    #else
      var q = query(account)
      q[kSecReturnData as String] = true
      var item: CFTypeRef?
      try SSHKeychain.check(SecItemCopyMatching(q as CFDictionary, &item))
      guard let data = item as? Data else { throw Failure("Missing sealed GPG record") }
    #endif
    let record = try JSONDecoder().decode(GPGRecord.self, from: data)
    try record.validate()
    try require(record.account == account, "Mismatched GPG Keychain record")
    return record
  }

  static func find(grips: [String]) -> GPGRecord? {
    let account = GPGRecord.accountKey(for: grips)
    if let exact = try? read(account: account) { return exact }
    let wanted = Set(grips.map { $0.uppercased() })
    guard !wanted.isEmpty, let all = try? accounts() else { return nil }
    for acct in all {
      let parts = Set(acct.split(separator: "+").map(String.init))
      if parts == wanted || (wanted.count == 1 && parts.contains(wanted.first!)) {
        return try? read(account: acct)
      }
    }
    return nil
  }

  static func allRecords() throws -> [GPGRecord] {
    try accounts().map { try read(account: $0) }
  }

  static func allGrips() -> Set<String> {
    guard let accts = try? accounts() else { return [] }
    var set = Set<String>()
    for acct in accts {
      for part in acct.split(separator: "+") {
        set.insert(String(part).uppercased())
      }
    }
    return set
  }

  static func hasPrivateMaterial(for grips: [String]) -> Bool {
    guard !grips.isEmpty else { return false }
    return find(grips: grips) != nil
  }

  static func insert(_ record: GPGRecord) throws {
    try record.validate()
    try require(!record.wrapped.ct.isEmpty, "Cannot store portable GPG record directly")
    let account = record.account
    let data = try JSONEncoder().encode(record)
    #if INTEGRATION_FIXTURE
      try secureDirectory(fixtureDir)
      let url = try fixtureFile(account)
      try data.write(to: url, options: .withoutOverwriting)
      do {
        let stored = try read(account: account)
        try require(stored == record, "GPG Keychain read-back failed")
      } catch {
        try? fm.removeItem(at: url)
        throw error
      }
    #else
      var q = query(account)
      q[kSecAttrLabel as String] = "SecureKeyAgent GPG · " + String(record.fingerprint.suffix(16))
      q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      q[kSecValueData as String] = data
      try SSHKeychain.check(SecItemAdd(q as CFDictionary, nil))
      do {
        let stored = try read(account: account)
        try require(stored == record, "GPG Keychain read-back failed")
      } catch {
        _ = SecItemDelete(query(account) as CFDictionary)
        throw error
      }
    #endif
  }

  static func remove(grips: [String]) throws {
    guard let record = find(grips: grips) else { return }
    let account = record.account
    #if INTEGRATION_FIXTURE
      try fm.removeItem(at: try fixtureFile(account))
    #else
      let rc = SecItemDelete(query(account) as CFDictionary)
      if rc != errSecItemNotFound { try SSHKeychain.check(rc) }
    #endif
    try require(find(grips: grips) == nil, "GPG Keychain entry still present")
  }

  static func deleteRaw(account: String) {
    #if INTEGRATION_FIXTURE
      if let url = try? fixtureFile(account) { try? fm.removeItem(at: url) }
    #else
      _ = SecItemDelete(query(account) as CFDictionary)
    #endif
  }

  /// Generate a fresh 256-bit random passphrase encoded as 64 lowercase hex bytes.
  static func randomPassphrase() throws -> Data {
    try LockedMemory.withBytes(count: 32) { raw in
      let rc = SecRandomCopyBytes(kSecRandomDefault, 32, raw.baseAddress!)
      try require(rc == errSecSuccess, "Cannot generate GPG key passphrase")
      let hex = Array("0123456789abcdef".utf8)
      var out = Data(count: 64)
      out.withUnsafeMutableBytes { dst in
        for i in 0..<32 {
          dst[2 * i] = hex[Int(raw[i] >> 4)]
          dst[2 * i + 1] = hex[Int(raw[i] & 15)]
        }
      }
      return out
    }
  }

  /// Emit a 64-byte hex passphrase directly from an mlock'd `LockedBox` as an Assuan
  /// `D <pass>\n` frame over an anonymous pipe, wiping the locked output buffer immediately.
  static func emitPassphrase(
    _ passBox: LockedBox, to destination: Int32, beforeWrite: () throws -> Void
  ) throws {
    var s = stat()
    try require(
      fstat(destination, &s) == 0 && [S_IFIFO, S_IFSOCK].contains(s.st_mode & S_IFMT),
      "Expected a private pipe")
    try passBox.withUnsafeBytes { raw in
      try require(raw.count == 64, "Invalid GPG passphrase")
      try LockedMemory.withBytes(count: 67) { bytes in
        bytes[0] = 68  // 'D'
        bytes[1] = 32  // ' '
        for i in 0..<64 { bytes[2 + i] = raw[i] }
        bytes[66] = 10  // '\n'
        try beforeWrite()
        try BoundedIO.send(
          UnsafeRawBufferPointer(bytes), to: destination, until: .now.advanced(by: .seconds(3)))
      }
    }
  }
}

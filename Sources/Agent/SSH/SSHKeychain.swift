// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct SSHIdentity: Codable, Equatable {
  let name: String
  let algorithm: String
  let blob: Data
  static let algorithms: Set<String> = [
    "ssh-mldsa44-ed25519", "ssh-ed25519", "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa",
  ]
  static func validateName(_ name: String) throws {
    try require(
      (1...48).contains(name.utf8.count)
        && name.utf8.allSatisfy {
          (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        } && !name.hasPrefix("-"),
      "Use 1–48 lowercase letters, digits, hyphens or underscores for the name")
  }
  static func isValidAlgorithm(_ value: String) -> Bool {
    guard (3...64).contains(value.utf8.count), !value.hasPrefix("sk-"), !value.hasPrefix("-") else {
      return false
    }
    return value.utf8.allSatisfy {
      ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 45 || $0 == 46 || $0 == 64
        || $0 == 95
    }
  }
  func validate() throws {
    try Self.validateName(name)
    let prefix = SSHFrame.field(Data(algorithm.utf8))
    try require(
      Self.isValidAlgorithm(algorithm) && blob.count > prefix.count && blob.count <= 8192
        && blob.starts(with: prefix), "Invalid or unsupported SSH public key")
  }
  var fingerprint: String {
    "SHA256:"
      + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
  }
  var line: String { "\(algorithm) \(blob.base64EncodedString()) \(name)" }
  var binding: Data {
    Data("SecureKeyAgent/SSH/v1\0".utf8) + SSHFrame.field(Data(name.utf8)) + SSHFrame.field(blob)
  }
}

// The keychain holds ciphertext, not a plaintext password or an exported SEP secret.
struct SSHRecord: Codable, Equatable {
  let identity: SSHIdentity
  let wrapped: Envelope
  let ciphertext: Data
  static func seal(_ data: UnsafeMutableRawBufferPointer, as id: SSHIdentity) throws -> SSHRecord {
    try id.validate()
    #if INTEGRATION_FIXTURE
      let env = try Envelope.fileProtection()
      let sharedSecret = SymmetricKey(data: env.ct)
      let bytes = try LockedMemory.seal(data, using: sharedSecret, binding: id.binding)
      return SSHRecord(identity: id, wrapped: env, ciphertext: bytes)
    #else
      let key = try WrappingKey(accessControl: policy())
      let pair = try key.publicKey.encapsulate()
      let bytes = try LockedMemory.seal(data, using: pair.sharedSecret, binding: id.binding)
      return SSHRecord(
        identity: id,
        wrapped: Envelope(key: key.dataRepresentation, ct: pair.encapsulated, deviceOwner: true),
        ciphertext: bytes)
    #endif
  }
  enum Purpose {
    case sign(SigningAuthorization?)
    case export(String)
  }
  func withOpenedKey<T>(for purpose: Purpose, _ use: (UnsafeMutableRawBufferPointer) throws -> T)
    throws -> T
  {
    try identity.validate()
    let reason: String
    switch purpose {
    case .sign(let approval):
      let base = TouchIDPrompt.ssh(identity.name, identity.fingerprint).reason()
      if let approval {
        let mins = approval.window.minutes
        let duration = PromptLanguage.current.text(
          "\(mins) min", "\(mins) 分钟", "\(mins) 分鐘", "\(mins) 分", "\(mins)분")
        reason = base + " · SID \(approval.pid) · " + duration
      } else {
        reason = base
      }

    case .export(let path):
      reason = TouchIDPrompt.export(identity.name, identity.fingerprint, path).reason()
    }
    let approval: SigningAuthorization?
    if case .sign(let session) = purpose { approval = session } else { approval = nil }
    let rules = try PolicyStore.load()
    try rules.permit(identity.target)
    let secret: SymmetricKey
    if case .sign = purpose, let auto = rules.rules[identity.target]?.signingEnvelope {
      secret = try Automation.restore(auto, self)
    } else {
      if let approval, !approval.temporary {
        try require(
          rules.effective(identity.target) == .session
            && approval.window.revision == rules.revision, "Authorization no longer shared")
      }
      secret = try wrapped.unlockFile(reason: reason, binding: identity.binding, approval: approval)
    }
    try PolicyStore.check(rules)
    return try LockedMemory.withOpened(ciphertext, using: secret, binding: identity.binding, use)
  }
}

enum SSHKeychain {
  // Portable test installations never share a service with the installed command.
  static let service =
    "SecureKeyAgent.SSH.v1."
    + SHA256.hash(data: Data(vault.path.utf8)).prefix(16).map { String(format: "%02x", $0) }
    .joined()
  static func query(_ name: String? = nil) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
      kSecAttrSynchronizable as String: false,
    ]
    if let name { q[kSecAttrAccount as String] = name }
    return q
  }
  static func check(_ status: OSStatus) throws {
    if status != errSecSuccess {
      let why = SecCopyErrorMessageString(status, nil) as String? ?? "unknown error"
      throw Failure("Keychain \(status): \(why)")
    }
  }
  #if INTEGRATION_FIXTURE
    private static var fixtureDir: URL { vault.appendingPathComponent(".fixture-keychain", isDirectory: true) }
    private static func fixtureFile(_ name: String) throws -> URL {
      try SSHIdentity.validateName(name)
      return fixtureDir.appendingPathComponent(name + ".json")
    }
  #endif
  static func names() throws -> [String] {
    #if INTEGRATION_FIXTURE
      guard fm.fileExists(atPath: fixtureDir.path) else { return [] }
      try secureDirectory(fixtureDir)
      return try fm.contentsOfDirectory(atPath: fixtureDir.path).compactMap { file -> String? in
        guard file.hasSuffix(".json") else { return nil }
        let name = String(file.dropLast(5))
        try SSHIdentity.validateName(name)
        return name
      }.sorted()
    #else
      var q = query()
      q[kSecReturnAttributes as String] = true
      q[kSecMatchLimit as String] = kSecMatchLimitAll
      var items: CFTypeRef?
      let rc = SecItemCopyMatching(q as CFDictionary, &items)
      if rc == errSecItemNotFound { return [] }
      try check(rc)
      guard let rows = items as? [[String: Any]] else { throw Failure("Invalid Keychain result") }
      return try rows.map { row in
        guard let name = row[kSecAttrAccount as String] as? String else {
          throw Failure("Missing account")
        }
        try SSHIdentity.validateName(name)
        return name
      }.sorted()
    #endif
  }
  static func read(_ name: String) throws -> SSHRecord {
    try SSHIdentity.validateName(name)
    #if INTEGRATION_FIXTURE
      let url = try fixtureFile(name)
      try regular(url)
      let data = try Data(contentsOf: url)
    #else
      var q = query(name)
      q[kSecReturnData as String] = true
      var item: CFTypeRef?
      try check(SecItemCopyMatching(q as CFDictionary, &item))
      guard let data = item as? Data else { throw Failure("Missing sealed record") }
    #endif
    let record = try JSONDecoder().decode(SSHRecord.self, from: data)
    try record.identity.validate()
    try require(record.identity.name == name, "Mismatched Keychain record")
    return record
  }
  static func insert(_ record: SSHRecord) throws {
    let name = record.identity.name
    let data = try JSONEncoder().encode(record)
    #if INTEGRATION_FIXTURE
      try secureDirectory(fixtureDir)
      let url = try fixtureFile(name)
      try data.write(to: url, options: .withoutOverwriting)
      do {
        let stored = try read(name)
        try require(
          stored.identity == record.identity && stored.ciphertext == record.ciphertext
            && stored.wrapped.key == record.wrapped.key && stored.wrapped.ct == record.wrapped.ct,
          "Keychain read-back failed")
      } catch {
        try? fm.removeItem(at: url)
        throw error
      }
    #else
      var q = query(name)
      q[kSecAttrLabel as String] = "SecureKeyAgent SSH · " + name
      q[kSecValueData as String] = data
      try check(SecItemAdd(q as CFDictionary, nil))
      do {
        let stored = try read(name)
        try require(
          stored.identity == record.identity && stored.ciphertext == record.ciphertext
            && stored.wrapped.key == record.wrapped.key && stored.wrapped.ct == record.wrapped.ct,
          "Keychain read-back failed")
      } catch {
        try check(SecItemDelete(query(name) as CFDictionary))
        throw error
      }
    #endif
  }
  static func remove(
    _ name: String, confirm fingerprint: String, authContext: LAContext? = nil
  ) throws {
    let id = try read(name).identity
    try require(id.fingerprint == fingerprint, "Fingerprint mismatch; nothing removed")
    // Retire unattended access before removing the ciphertext. A later import
    // of the same public key must never inherit a persistent capability.
    try PolicyStore.change(
      "remove automatic signing " + name, verifiedByKey: authContext != nil, authContext: authContext
    ) { rules in
      rules.retireCapability(id.target)
    }
    #if INTEGRATION_FIXTURE
      try fm.removeItem(at: try fixtureFile(name))
    #else
      try check(SecItemDelete(query(name) as CFDictionary))
    #endif
    guard try !names().contains(name) else { throw Failure("Item still present") }
    out("Removed Keychain copy: " + name)
  }
}

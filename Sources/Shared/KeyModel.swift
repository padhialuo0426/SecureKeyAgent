// SPDX-License-Identifier: Apache-2.0
import Foundation

public enum Provider: String, Codable, CaseIterable, Identifiable, Sendable {
  case ssh, gpg, enclave
  public var id: String { rawValue }
  public var title: String {
    switch self {
    case .ssh: "OpenSSH"
    case .gpg: "GnuPG"
    case .enclave: "Secure Enclave"
    }
  }
}
public struct Algorithm: Codable, Identifiable, Hashable, Sendable {
  public enum CompatibilityTier: String, Sendable {
    case standardV4
    case gnupg25PQ
    case rfc9580
  }
  public let id: String
  public let title: String
  public let roles: [String]
  public let sizes: [Int]
  public let external: Bool
  public let pq: Bool
  public var ietf: Bool { id.hasPrefix("ietf") || id.hasPrefix("mlk") }
  public var gpgCompatibility: CompatibilityTier {
    if ietf { return .rfc9580 }
    if pq { return .gnupg25PQ }
    return .standardV4
  }
  public init(
    _ id: String, _ title: String, _ roles: [String], sizes: [Int] = [],
    external: Bool = false, pq: Bool = false
  ) {
    self.id = id
    self.title = title
    self.roles = roles
    self.sizes = sizes
    self.external = external
    self.pq = pq
  }
}

public struct KeyMetadata: Codable, Equatable, Hashable, Sendable {
  public var note: String
  public var hosts: [String]
  public init(note: String = "", hosts: [String] = []) {
    self.note = note
    self.hosts = hosts
  }
  public var isEmpty: Bool {
    note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && hosts.isEmpty
  }
}

public struct SSHCertInfo: Codable, Equatable, Hashable, Sendable {
  public let keyID: String
  public let certType: String
  public let caFingerprint: String
  public let principals: [String]
  public let validAfter: Int
  public let validBefore: Int
  public let serial: String
  public init(
    keyID: String, certType: String, caFingerprint: String, principals: [String],
    validAfter: Int, validBefore: Int, serial: String
  ) {
    self.keyID = keyID
    self.certType = certType
    self.caFingerprint = caFingerprint
    self.principals = principals
    self.validAfter = validAfter
    self.validBefore = validBefore
    self.serial = serial
  }
  public func isExpired(at now: Date = .now) -> Bool {
    validBefore > 0 && Double(validBefore) <= now.timeIntervalSince1970
  }
}
public struct KeyInfo: Codable, Identifiable, Sendable {
  public let id: String
  public let provider: Provider
  public let name: String
  public let algorithm: String
  public let fingerprint: String
  public let roles: [String]
  public let parent: String?
  public let formatID: String?
  public var ietfPrimary: Bool { provider == .gpg && parent == nil && formatID == "ietf27" }
  public let expires: Int?
  public let protection: String
  public var level: String
  public var revoked: Bool?
  public var revocationCertificate: Bool?
  public var isRevoked: Bool { revoked == true }
  public var hasPrivateMaterial: Bool?
  public var keychainSealed: Bool?
  public var activityTag: String?
  public var sessions: [AccessSession]?
  public var temporaryGrant: Bool?
  public var temporaryAvailable: Bool?
  public var note: String?
  public var hosts: [String]?
  public var sshCertificate: SSHCertInfo?
  public var isContact: Bool?
  public var isPublicContact: Bool { isContact == true }
  public var canSignFiles: Bool {
    guard !isRevoked, level != "deny", hasPrivateMaterial != false, !isPublicContact else {
      return false
    }
    if protection == "enclave" && roles.contains("sign") { return true }
    if provider == .gpg && roles.contains("sign") { return true }
    if provider == .ssh && roles.contains("sign") { return true }
    return false
  }
  public var canEncryptFiles: Bool {
    guard provider == .gpg, !isRevoked else { return false }
    return roles.contains("encr")
  }
  public var canDecryptFiles: Bool {
    guard provider == .gpg, !isRevoked, level != "deny", hasPrivateMaterial != false,
      !isPublicContact
    else { return false }
    return roles.contains("encr")
  }
  public var supportsSession: Bool {
    ["ssh", "named", "gpg"].contains(protection)
  }
  public var hardwareBound: Bool { provider == .enclave || algorithm.contains("FIDO") }
  public var supportsEnclaveSSH: Bool {
    provider == .enclave && protection == "enclave" && roles.contains("sign")
      && algorithm.hasPrefix("P-256")
  }
  public var portableSoftware: Bool {
    !hardwareBound && ["ssh", "named", "gpg"].contains(protection)
  }
  public var canExportPrivate: Bool {
    !hardwareBound && hasPrivateMaterial != false && level != "deny"
      && ["ssh", "named", "gpg"].contains(protection)
  }
  public enum PrivateExportFormat: String, CaseIterable, Identifiable, Sendable {
    case openssh, pem, pkcs8
    public var id: String { rawValue }
    public var fileExtension: String { self == .openssh ? "" : "pem" }
  }
  public var canExportPlaintext: Bool { canExportPrivate && provider == .ssh }
  public func exportArguments(
    plain: Bool, confirmation: String, path: String, format: PrivateExportFormat = .openssh
  ) -> [String]? {
    guard canExportPrivate, !path.isEmpty else { return nil }
    if plain {
      guard canExportPlaintext, confirmation == "EXPORT PLAINTEXT" else { return nil }
      var args = ["_export", "plaintext", id, fingerprint, path, confirmation]
      if format != .openssh { args.append(format.rawValue) }
      return args
    }
    return nil
  }
  public let policyGroup: String?
  public let policyName: String?
  public init(
    _ id: String, _ provider: Provider, _ name: String, _ algorithm: String, _ fingerprint: String,
    _ roles: [String], _ protection: String, _ level: String, parent: String? = nil,
    expires: Int? = nil, policyGroup: String? = nil, policyName: String? = nil,
    formatID: String? = nil
  ) {
    self.id = id
    self.provider = provider
    self.name = name
    self.algorithm = algorithm
    self.fingerprint = fingerprint
    self.roles = roles
    self.parent = parent
    self.expires = expires
    self.protection = protection
    self.level = level
    self.policyGroup = policyGroup
    self.policyName = policyName
    self.formatID = formatID
  }
}
public struct AccessSession: Codable, Sendable, Equatable, Hashable {
  public let purpose: String
  public let expires: Date
  public init(purpose: String, expires: Date) {
    self.purpose = purpose
    self.expires = expires
  }
}

public struct BackupReport: Codable, Sendable {
  public var portable: Bool?
  public let privateKeys: [String]
  public let publicOnly: [String]
  public let deviceBound: [String]
  public init(privateKeys: [String], publicOnly: [String], deviceBound: [String]) {
    self.privateKeys = privateKeys.sorted()
    self.publicOnly = publicOnly.sorted()
    self.deviceBound = deviceBound.sorted()
  }
}
public struct Inventory: Codable, Sendable {
  public var keys: [KeyInfo]
  public let algorithms: [String: [Algorithm]]
  public let warnings: [String]
  public let sshMinutes: Int
  public let gpgMinutes: Int
  public let defaultLevel: String
  public init(
    keys: [KeyInfo], algorithms: [String: [Algorithm]], warnings: [String], sshMinutes: Int,
    gpgMinutes: Int, defaultLevel: String
  ) {
    self.keys = keys
    self.algorithms = algorithms
    self.warnings = warnings
    self.sshMinutes = sshMinutes
    self.gpgMinutes = gpgMinutes
    self.defaultLevel = defaultLevel
  }
}
public enum Catalog {
  public static let ssh: [Algorithm] = [
    Algorithm("mldsa44-ed25519", "ML-DSA-44 + Ed25519", ["sign", "auth"], pq: true),
    Algorithm("ed25519", "Ed25519", ["sign", "auth"]),
    Algorithm("ecdsa", "ECDSA", ["sign", "auth"], sizes: [521, 384, 256]),
    Algorithm("rsa", "RSA", ["sign", "auth"], sizes: [4096, 3072, 2048, 8192]),
    Algorithm("ed25519-sk", "Ed25519 · FIDO", ["sign", "auth"], external: true),
    Algorithm("ecdsa-sk", "ECDSA P-256 · FIDO", ["sign", "auth"], external: true),
  ]
  public static let enclave: [Algorithm] = [
    Algorithm("mldsa87", "ML-DSA-87", ["sign"], pq: true),
    Algorithm("mldsa65", "ML-DSA-65", ["sign"], pq: true),
    Algorithm("mlkem1024", "ML-KEM-1024", ["kem"], pq: true),
    Algorithm("mlkem768", "ML-KEM-768", ["kem"], pq: true),
    Algorithm("p256-sign", "P-256 · ECDSA", ["sign"]),
    Algorithm("p256-agree", "P-256 · ECDH", ["agree"]),
  ]
  public static let curves = [
    ("cv25519", "X25519", "cv25519"), ("cv448", "X448", "cv448"),
    ("brainpoolP512r1", "Brainpool P-512", "bp512"),
    ("brainpoolP384r1", "Brainpool P-384", "bp384"),
    ("brainpoolP256r1", "Brainpool P-256", "bp256"),
    ("nistp521", "NIST P-521", "nistp521"), ("nistp384", "NIST P-384", "nistp384"),
    ("nistp256", "NIST P-256", "nistp256"), ("secp256k1", "secp256k1", "secp256k1"),
  ]
  public static let gpg: [Algorithm] = {
    let sign = ["cert", "sign", "auth"]
    var results = [Algorithm("ed25519", "Ed25519", sign), Algorithm("ed448", "Ed448", sign)]
    for (id, name, _) in curves {
      results.append(Algorithm(id, name, id.hasPrefix("cv") ? ["encr"] : sign + ["encr"]))
    }
    results.append(Algorithm("rsa", "RSA", sign + ["encr"], sizes: [4096, 3072, 2048]))
    for bits in [1024, 768] {
      for (_, name, suffix) in curves {
        results.append(
          Algorithm("ky\(bits)_\(suffix)", "ML-KEM-\(bits) + " + name, ["encr"], pq: true))
      }
    }
    results += [
      Algorithm("ietf27", "Ed25519 · RFC 9580", sign),
      Algorithm("ietf25", "X25519 · RFC 9580", ["encr"]),
      Algorithm("mlk768", "ML-KEM-768 + X25519 · RFC 9980", ["encr"], pq: true),
      Algorithm("mlk768_np384", "ML-KEM-768 + P-384 · RFC 9980", ["encr"], pq: true),
      Algorithm("mlk768_bp384", "ML-KEM-768 + Brainpool P-384 · RFC 9980", ["encr"], pq: true),
    ]
    return results
  }()
}

// Language selection affects only our reason, never system buttons or the authorization policy.
public enum ManagerLanguage: CaseIterable, Sendable {
  case en, simplified, traditional, ja, ko

  public static let preferenceKey = "appLanguage"

  public static var current: Self {
    current(
      override: UserDefaults.standard.string(forKey: preferenceKey),
      preferred: Locale.preferredLanguages)
  }

  public static func current(override: String?, preferred: [String]) -> Self {
    if let override, !override.isEmpty, override != "system" {
      return resolve([override])
    }
    return resolve(preferred)
  }

  public static func resolve(_ choices: [String]) -> Self {
    for code in choices {
      let language = Locale.Language(identifier: code)
      switch language.languageCode?.identifier {
      case "en": return .en
      case "ja": return .ja
      case "ko": return .ko
      case "zh":
        if let script = language.script?.identifier {
          return script == "Hant" ? .traditional : .simplified
        }
        return ["TW", "HK", "MO"].contains(language.region?.identifier ?? "")
          ? .traditional : .simplified
      default: continue
      }
    }
    return .en
  }

  public func text(_ en: String, _ cn: String, _ tw: String, _ ja: String, _ ko: String) -> String {
    switch self {
    case .en: return en
    case .simplified: return cn
    case .traditional: return tw
    case .ja: return ja
    case .ko: return ko
    }
  }
}

/// Chosen at build time. Neither preferences nor command-line arguments may select a vault.
public enum ManagerBuild {
  #if SECURE_KEY_MANAGER && !INTEGRATION_FIXTURE
    public static let production = true
  #else
    public static let production = false
  #endif
  public static let identifier =
    production ? "local.SecureKeyAgent.manager" : "local.SecureKeyAgent.preview"
  public static let helper = "skamgr"
  public static let version = "1.6.0"
  public static let build = "22"
  public static let vaultChangedNotification = identifier + ".vaultDidChange"
  public static let mainDirectory = ".local/share/secure-key-agent"
  public static let previewDirectory = "Library/Application Support/SecureKeyAgent Preview"

  public static func directory(home: URL, binary: URL) -> URL {
    #if !INTEGRATION_FIXTURE
      if binary.path.hasSuffix(".app/Contents/Helpers/" + helper) {
        return home.appendingPathComponent(production ? mainDirectory : previewDirectory)
      }
    #endif
    return binary.deletingLastPathComponent().appendingPathComponent("vault")
  }
}

public enum BackgroundAgent: String, CaseIterable, Identifiable, Sendable {
  case ssh, gpg
  public var id: String { rawValue }
  public var label: String { "local.SecureKeyAgent.manager." + rawValue }
  public var socket: String { self == .ssh ? "agent.sock" : "gpg/S.gpg-agent" }
}

public enum CertificateOperation: String, Sendable {
  case revoke, expire, export
  public static let expirationChoices = ["1m", "3m", "6m", "1y", "2y", "5y", "0"]
  public static let reasonCodes = ["0", "1", "2", "3"]
  public func challenge(_ fingerprint: String) -> String {
    switch self {
    case .revoke: "REVOKE " + fingerprint.suffix(8)
    case .expire: ""
    case .export: "EXPORT " + fingerprint.suffix(8)
    }
  }
  public func available(for key: KeyInfo, in family: [KeyInfo]) -> Bool {
    guard key.provider == .gpg, !key.isRevoked, key.level != "deny",
      let primary = family.first(where: {
        $0.provider == .gpg && $0.parent == nil && $0.fingerprint == (key.parent ?? key.fingerprint)
      }),
      primary.level != "deny", !primary.isRevoked
    else { return false }
    if self == .export { return key.parent == nil && primary.revocationCertificate == true }
    return primary.hasPrivateMaterial == true
  }
}

public struct SecurityHealth: Codable, Sendable, Equatable {
  public let signatureMode: String
  public let signerSummary: String
  public let hardenedRuntime: Bool
  public let sipEnabled: Bool?
  public let fileVaultEnabled: Bool?
  public let keychainSSHCount: Int
  public let legacyDiskSSHCount: Int
  public let keychainGPGCount: Int
  public let enclaveCount: Int

  public var hasLegacyDiskKeys: Bool { legacyDiskSSHCount > 0 }

  public init(
    signatureMode: String, signerSummary: String, hardenedRuntime: Bool,
    sipEnabled: Bool?, fileVaultEnabled: Bool?,
    keychainSSHCount: Int, legacyDiskSSHCount: Int,
    keychainGPGCount: Int, enclaveCount: Int
  ) {
    self.signatureMode = signatureMode
    self.signerSummary = signerSummary
    self.hardenedRuntime = hardenedRuntime
    self.sipEnabled = sipEnabled
    self.fileVaultEnabled = fileVaultEnabled
    self.keychainSSHCount = keychainSSHCount
    self.legacyDiskSSHCount = legacyDiskSSHCount
    self.keychainGPGCount = keychainGPGCount
    self.enclaveCount = enclaveCount
  }
}

public struct ActivityEntry: Codable, Identifiable, Sendable {
  public enum Action: String, Codable, CaseIterable, Sendable {
    case sshSign, gpgSign, gpgDecrypt, deviceSign
    case gpgEncrypt, sshFileSign, sshCert, metadata, contactImport, fidoImport
    case create, verify, importKey, publicExport, privateExport, delete, policy, lock
    case revoke, expiry, revocationExport, backup, restore, inspect, portableBackup
    case rotateCheck, retire
  }
  public let id: UUID
  public let time: Date
  public let action: Action
  public let success: Bool
  public let keyTag: String?
  public init(action: Action, success: Bool, keyTag: String? = nil) {
    id = UUID()
    time = .now
    self.action = action
    self.success = success
    self.keyTag = keyTag
  }
}

extension KeyInfo {
  public var canRotate: Bool {
    level != "deny" && !isRevoked && hasPrivateMaterial != false
  }
  public func acceptsReplacement(_ next: KeyInfo, now: Date = .now) -> Bool {
    guard canRotate, next.canRotate, next.id != id, next.fingerprint != fingerprint,
      next.provider == provider, next.parent == parent,
      Set(roles).isSubset(of: next.roles)
    else { return false }
    if let end = next.expires, end > 0, Double(end) <= now.timeIntervalSince1970 { return false }
    if provider == .enclave { return next.protection == "enclave" }
    return true
  }
}

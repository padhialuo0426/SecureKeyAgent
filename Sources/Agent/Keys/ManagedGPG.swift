// SPDX-License-Identifier: Apache-2.0
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum ManagedGPG {
  /// Enforce 256-bit post-quantum symmetric protection and SHA-512 digests across
  /// all GnuPG operations (generation, export, certification, and symmetric envelopes).
  static let strongCryptoArgs = [
    "--s2k-mode", "3",
    "--s2k-cipher-algo", "AES256",
    "--s2k-digest-algo", "SHA512",
    "--cipher-algo", "AES256",
    "--digest-algo", "SHA512",
    "--cert-digest-algo", "SHA512",
  ]
  static let supportsIETF: Bool = {
    guard let options = try? publicData(["--dump-options"], detect: false) else { return false }
    return String(decoding: options, as: UTF8.self).split(separator: "\n").contains("--allow-9980")
  }()
  static var algorithms: [Algorithm] { Catalog.gpg.filter { !$0.ietf || supportsIETF } }
  static func publicData(_ arguments: [String], detect: Bool = true, home: URL = gpgHome) throws
    -> Data
  {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: try GPGTools.path("gpg"))
    process.environment = childEnv
    process.arguments =
      [
        "--no-options", "--no-autostart", "--no-auto-check-trustdb", "--homedir", home.path,
        "--batch", "--no-tty",
      ] + (detect && supportsIETF ? ["--allow-9980"] : []) + arguments
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = pipe
    try process.run()
    let result = try pipe.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    try require(process.terminationStatus == 0, "Cannot read public GnuPG metadata")
    return result
  }
  static func parse(_ bytes: Data, rules: AccessPolicy) -> [KeyInfo] {
    let keys = GPGKey.keys(bytes)
    var entries = [KeyInfo]()
    var root: String?
    var uid = ""
    var current: String?
    var algo = ""
    var roles = [String]()
    var expires: Int?
    var sub = false
    var primaryRevoked = false
    var revoked = false
    func append() {
      guard let fp = current, let owner = root else { return }
      let grips = keys.first { $0.fingerprint == fp }?.grips ?? []
      let policy = rules.gpgLevel(grips)
      let title = Catalog.gpg.first { $0.id == algo }?.title ?? algo
      entries.append(
        KeyInfo(
          "gpg:" + fp, .gpg, uid.isEmpty ? String(fp.suffix(16)) : uid, title, fp, roles, "gpg",
          policy.rawValue, parent: sub ? owner : nil, expires: expires,
          policyGroup: grips.isEmpty ? nil : "gpg", policyName: fp, formatID: algo))
      entries[entries.count - 1].revoked = revoked
    }
    for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
      let c = line.split(separator: ":", omittingEmptySubsequences: false)
      guard c.count >= 10 else { continue }
      switch c[0] {
      case "pub", "sub":
        append()
        current = nil
        sub = c[0] == "sub"
        if !sub {
          root = nil
          uid = ""
        }
        if !sub { primaryRevoked = c[1] == "r" }
        revoked = primaryRevoked || c[1] == "r"
        let capabilities = c.count > 11 ? String(c[11]) : ""
        roles = [("c", "cert"), ("s", "sign"), ("e", "encr"), ("a", "auth")].compactMap {
          capabilities.contains($0.0) ? $0.1 : nil
        }
        algo = c.count > 16 ? String(c[16]) : ""
        let formats = [
          "25": "ietf25", "27": "ietf27", "35": "mlk768", "37": "mlk768_np384",
          "39": "mlk768_bp384",
        ]
        if let name = formats[String(c[3])] { algo = name }
        if algo.isEmpty {
          let family =
            ["1": "RSA", "2": "RSA", "3": "RSA", "17": "DSA", "16": "ElGamal"][String(c[3])]
            ?? "OpenPGP"
          algo = family + " " + c[2]
        }
        expires = Int(c[6])
      case "fpr":
        if current == nil {
          current = String(c[9])
          if !sub { root = current }
        }
      case "uid":
        if uid.isEmpty { uid = String(c[9]).replacingOccurrences(of: "\\x3a", with: ":") }
      default: break
      }
    }
    append()
    return entries
  }
  static func list(_ rules: AccessPolicy) throws -> [KeyInfo] {
    guard fm.fileExists(atPath: gpgHome.appendingPathComponent("pubring.kbx").path) else {
      return []
    }
    let data = try publicData([
      "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys", "--list-keys",
    ])
    let metadata = GPGKey.keys(data)
    return parse(data, rules: rules).map { value in
      var entry = value
      if entry.parent == nil {
        entry.revocationCertificate = fm.fileExists(
          atPath: gpgHome.appendingPathComponent("openpgp-revocs.d/" + entry.fingerprint + ".rev")
            .path)
      }
      let grips = metadata.first { $0.fingerprint == entry.fingerprint }?.grips ?? []
      if !grips.isEmpty { entry.activityTag = ActivityLog.tag(grips.joined(separator: "+")) }
      entry.hasPrivateMaterial =
        !grips.isEmpty
        && grips.allSatisfy {
          fm.fileExists(
            atPath: gpgHome.appendingPathComponent("private-keys-v1.d/" + $0 + ".key").path)
        }
      return entry
    }
  }
  static func generate(
    _ value: String, algorithm: String, bits: Int, role: String, expiry: String, sub: Bool
  ) throws -> String {
    guard let spec = algorithms.first(where: { $0.id == algorithm }) else {
      throw Failure("Unknown GPG algorithm")
    }
    try KeyManagerCLI.validateBits(spec, bits)
    let uses = role.split(separator: ",").map(String.init)
    try require(
      !uses.isEmpty && Set(uses).count == uses.count && uses.allSatisfy { spec.roles.contains($0) }
        && uses.contains("cert") != sub && uses.joined(separator: ",") == role,
      "Invalid usage for this GPG algorithm")
    try require(
      !uses.contains("encr") || uses.count == 1 || algorithm == "rsa",
      "An elliptic curve key cannot combine signing and encryption")
    try require(
      expiry == "0" || expiry.wholeMatch(of: /[1-9][0-9]{0,3}[dwmy]/) != nil,
      "Use 0, Nd, Nw, Nm or Ny")
    try require(
      !value.hasPrefix("-") && !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        && value.utf8.count <= 255
        && !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
      "Invalid GPG identity")
    if sub {
      guard
        let primary = try list(PolicyStore.load()).first(where: {
          $0.parent == nil && $0.fingerprint == value.uppercased()
        })
      else { throw Failure("Choose a primary fingerprint") }
      try require(
        primary.level != "deny" && !primary.isRevoked, "Primary key is disabled or revoked")
      try require(
        primary.ietfPrimary == spec.ietf, "Choose a subkey matching the primary key format")
    } else {
      try GPGAgent.initialize()
    }
    let kind = algorithm + (bits == 0 ? "" : String(bits))
    var args = ["--batch", "--no-tty"] + strongCryptoArgs + [
      "--personal-cipher-preferences", "AES256",
      "--personal-digest-preferences", "SHA512",
    ]
    if spec.ietf { args.append("--allow-9980") }
    args += [sub ? "--quick-add-key" : "--quick-gen-key", value, kind, role, expiry]
    let before = Set(try list(PolicyStore.load()).map(\.id))
    try GPGAgent.execute(args)
    let fresh = try list(PolicyStore.load()).filter {
      !before.contains($0.id) && $0.parent == (sub ? value.uppercased() : nil)
    }
    try require(
      fresh.count == 1 && fresh[0].policyGroup == "gpg" && Set(uses).isSubset(of: fresh[0].roles),
      "GnuPG did not return a usable new key. Inspect the keyring before retrying.")
    return fresh[0].id
  }
}

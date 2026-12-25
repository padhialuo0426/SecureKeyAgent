// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum CertificateManagement {
  struct Request {
    let operation: CertificateOperation
    let fingerprint: String
    let primary: String
    let value: String
    let children: [String]
    init(_ args: [String]) throws {
      guard args.count >= 5, let operation = CertificateOperation(rawValue: args[0]),
        args[1].wholeMatch(of: /[0-9A-F]{40}([0-9A-F]{24})?/) != nil,
        args[2].wholeMatch(of: /[0-9A-F]{40}([0-9A-F]{24})?/) != nil,
        args[4] == operation.challenge(args[1])
      else { throw Failure("Check the fingerprint and confirmation") }
      self.operation = operation
      fingerprint = args[1]
      primary = args[2]
      value = args[3]
      children = Array(args.dropFirst(5))
      switch operation {
      case .expire:
        try require(
          CertificateOperation.expirationChoices.contains(value), "Unsupported expiration")
      case .revoke:
        try require(CertificateOperation.reasonCodes.contains(value), "Unknown revocation reason")
      case .export:
        try require(primary == fingerprint && !value.isEmpty, "Choose a primary certificate")
      }
    }

    func validate(_ keys: [KeyInfo]) throws {
      guard let key = keys.first(where: { $0.provider == .gpg && $0.fingerprint == fingerprint }),
        (key.parent ?? key.fingerprint) == primary, operation.available(for: key, in: keys),
        keys.filter({ $0.parent == primary }).map(\.fingerprint).sorted() == children
      else {
        throw Failure(
          "Certificate unavailable or changed. Refresh and review the full fingerprint.")
      }
    }

    func verify(_ keys: [KeyInfo], original: [KeyInfo]) throws {
      let family = keys.filter { $0.fingerprint == primary || $0.parent == primary }
      guard family.map(\.fingerprint).sorted() == ([primary] + children).sorted() else {
        throw Failure("Unexpected certificate or subkeys")
      }
      for entry in family {
        guard
          let old = original.first(where: {
            $0.fingerprint == entry.fingerprint && $0.parent == entry.parent
          })
        else { throw Failure("Unexpected key") }
        let target = entry.fingerprint == fingerprint
        let revoked = old.isRevoked || (operation != .expire && (target || primary == fingerprint))
        try require(entry.isRevoked == revoked, "Unexpected revocation status")
        if operation == .expire && target {
          if value == "0" {
            try require((entry.expires ?? 0) == 0, "Expiration not removed")
          } else {
            let days = ["1m": 30, "3m": 90, "6m": 180, "1y": 365, "2y": 730, "5y": 1825][value]!
            let expected = Int(Date.now.timeIntervalSince1970) + days * 86400
            try require(abs((entry.expires ?? 0) - expected) <= 3600, "Expiration not applied")
          }
        } else if operation == .expire {
          try require(old.expires == entry.expires, "An unrelated expiration changed")
        }
      }
    }
  }

  static func main(_ args: [String]) throws {
    let request = try Request(args)
    #if !INTEGRATION_FIXTURE
      try DesktopGrant.verifyParent(of: getpid())
    #endif
    let rules = try PolicyStore.load()
    let original = try ManagedGPG.list(rules)
    try request.validate(original)
    let reason: String
    let t = PromptLanguage.current.text
    switch request.operation {
    case .revoke:
      reason = t(
        "Permanently revoke OpenPGP key", "永久吊销 OpenPGP 密钥", "永久撤銷 OpenPGP 金鑰", "OpenPGP 鍵を失効",
        "OpenPGP 키 폐기")
    case .expire:
      reason = t("Change OpenPGP expiry", "更改 OpenPGP 有效期", "變更 OpenPGP 有效期", "有効期限を変更", "만료일 변경")
    case .export:
      reason = t("Export revocation certificate", "导出吊销证书", "匯出撤銷憑證", "失効証明書を書き出す", "폐기 인증서 내보내기")
    }
    let initial = try certificate(request.primary)
    try PolicyConsent.authenticate(reason + " · " + request.fingerprint + " · " + request.value)
    func check() throws {
      try PolicyStore.check(rules)
      try request.validate(ManagedGPG.list(rules))
      try require(certificate(request.primary) == initial, "Refresh the changed certificate")
    }
    let dir = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot prepare public key workspace")
    defer { try? fm.removeItem(at: dir) }
    let source = dir.appendingPathComponent("source.asc")
    try initial.write(to: source, options: .withoutOverwriting)
    _ = try ManagedGPG.publicData(["--import", source.path], home: dir)
    let list = [
      "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys", "--list-keys",
    ]
    func verify() throws {
      let snapshot = try ManagedGPG.publicData(list, home: dir)
      try request.verify(ManagedGPG.parse(snapshot, rules: rules), original: original)
    }
    if request.operation == .export {
      let path = URL(fileURLWithPath: request.value).standardizedFileURL
      let parent = path.deletingLastPathComponent().resolvingSymlinksInPath().path
      let root = vault.resolvingSymlinksInPath().path
      try require(
        parent != root && !parent.hasPrefix(root + "/"), "Save outside the active library")
      let stored = gpgHome.appendingPathComponent("openpgp-revocs.d/" + request.primary + ".rev")
      let data = try PolicyFile.read(stored, maximum: 1024 * 1024).0
      guard let start = data.range(of: Data(":-----BEGIN PGP PUBLIC KEY BLOCK-----".utf8)),
        let end = data.range(of: Data("-----END PGP PUBLIC KEY BLOCK-----".utf8)),
        start.upperBound < end.lowerBound
      else { throw Failure("No protected revocation certificate") }
      let packet = Data(data[(start.lowerBound + 1)..<end.upperBound]) + Data([10])
      let proof = dir.appendingPathComponent("proof.asc")
      try packet.write(to: proof, options: .withoutOverwriting)
      _ = try ManagedGPG.publicData(["--import", proof.path], home: dir)
      try verify()
      try check()
      try SSHExport.withDestination(path.path) { _, write in try packet.withUnsafeBytes(write) }
      return
    }
    try GPGAgent.withBroker(check: check) {
      try edit(request, in: dir)
      try verify()
      let updated = try ManagedGPG.publicData(["--armor", "--export", request.primary], home: dir)
      try require(!updated.isEmpty && updated != initial, "No certificate changes")
      let result = dir.appendingPathComponent("updated.asc")
      try updated.write(to: result, options: .withoutOverwriting)
      try check()
      _ = try ManagedGPG.publicData(["--import", result.path])
      try request.verify(ManagedGPG.list(rules), original: original)
      if request.operation == .revoke { try GPGSettings.revoke() }
    }
  }

  private static func certificate(_ fp: String) throws -> Data {
    try ManagedGPG.publicData(["--armor", "--export", fp])
  }

  // Edit only an isolated public keybox. The managed broker retains all
  // private operations. No caller-supplied GnuPG command or prompt response.
  private static func edit(_ request: Request, in dir: URL) throws {
    var args = [
      "--no-options", "--no-autostart", "--homedir", gpgHome.path, "--batch", "--no-tty",
      "--no-auto-check-trustdb", "--no-default-keyring", "--keyring",
      dir.appendingPathComponent("pubring.kbx").path,
      "--trustdb-name", dir.appendingPathComponent("trustdb.gpg").path,
    ] + ManagedGPG.strongCryptoArgs
    if ManagedGPG.supportsIETF { args.append("--allow-9980") }
    if request.operation == .expire {
      args += ["--quick-set-expire", request.primary, request.value]
      if request.fingerprint != request.primary { args.append(request.fingerprint) }
      try run(GPGTools.path("gpg"), args, limit: 240)
      return
    }
    try require(request.operation == .revoke, "Unknown key operation")
    var commands = [String]()
    if request.fingerprint != request.primary { commands.append("key " + request.fingerprint) }
    commands += ["revkey", "y", request.value, "", "y", "save"]
    let instructions = dir.appendingPathComponent("revoke")
    try Data((commands.joined(separator: "\n") + "\n").utf8).write(
      to: instructions, options: .withoutOverwriting)
    try run(
      GPGTools.path("gpg"),
      args + ["--command-file", instructions.path, "--edit-key", request.primary], limit: 240)
  }
}

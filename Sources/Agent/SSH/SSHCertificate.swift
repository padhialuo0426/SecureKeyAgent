// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Manages OpenSSH user certificates (`-cert.pub`) paired with local SSH keys.
/// Certificates are public signed metadata stored under `vault/ssh-certs/<name>-cert.pub`
/// (`0600`) and automatically served by `UnifiedSSHAgent` alongside the underlying key.
enum SSHCertificateStore {
  static let folder = vault.appendingPathComponent("ssh-certs", isDirectory: true)
  static let supportedAlgorithms: Set<String> = [
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
  ]

  static func url(for name: String) throws -> URL {
    try SSHIdentity.validateName(name)
    return folder.appendingPathComponent(name + "-cert.pub")
  }

  static func parseInspection(_ output: String) throws -> (info: SSHCertInfo, publicKeyFP: String) {
    var certType = ""
    var typeCount = 0
    var publicKeyFP = ""
    var caFP = ""
    var keyID = ""
    var serial = "0"
    var validAfter = 0
    var validBefore = 0
    var principals = [String]()
    var inPrincipals = false

    // ssh-keygen is invoked with TZ=UTC so ISO timestamps have no DST ambiguity.
    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    df.timeZone = TimeZone(secondsFromGMT: 0)
    df.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
    func parseTimestamp(_ raw: String) -> Int? {
      df.date(from: raw.trimmingCharacters(in: .whitespaces)).map { Int($0.timeIntervalSince1970) }
    }

    for rawLine in output.split(separator: "\n", omittingEmptySubsequences: false) {
      let line = String(rawLine)
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if inPrincipals {
        if line.hasPrefix("                ") && !trimmed.isEmpty && !trimmed.contains(":") {
          principals.append(trimmed)
          continue
        }
        inPrincipals = false
      }
      if trimmed.hasPrefix("Type:") {
        typeCount += 1
        try require(typeCount == 1, "Multiple certificates in file are not allowed")
        certType = String(trimmed.dropFirst(5)).trimmingCharacters(in: .whitespaces)
      } else if trimmed.hasPrefix("Public key:") {
        let rest = String(trimmed.dropFirst(11)).trimmingCharacters(in: .whitespaces)
        if let token = rest.split(whereSeparator: \.isWhitespace).first(where: {
          $0.hasPrefix("SHA256:")
        }) {
          publicKeyFP = String(token)
        }
      } else if trimmed.hasPrefix("Signing CA:") {
        let rest = String(trimmed.dropFirst(11)).trimmingCharacters(in: .whitespaces)
        if let token = rest.split(whereSeparator: \.isWhitespace).first(where: {
          $0.hasPrefix("SHA256:")
        }) {
          caFP = String(token)
        }
      } else if trimmed.hasPrefix("Key ID:") {
        keyID = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespaces)
          .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
      } else if trimmed.hasPrefix("Serial:") {
        serial = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespaces)
      } else if trimmed.hasPrefix("Valid:") {
        let rest = String(trimmed.dropFirst(6)).trimmingCharacters(in: .whitespaces)
        if rest == "forever" {
          validAfter = 0
          validBefore = 0
        } else if rest.hasPrefix("from ") {
          let parts = rest.dropFirst(5).components(separatedBy: " to ")
          try require(parts.count == 2, "Unrecognized certificate validity period")
          guard let start = parseTimestamp(parts[0]) else {
            throw Failure("Unrecognized certificate validity start")
          }
          validAfter = start
          let endStr = parts[1].trimmingCharacters(in: .whitespaces)
          if endStr == "forever" {
            validBefore = 0
          } else if let end = parseTimestamp(endStr) {
            validBefore = end
          } else {
            throw Failure("Unrecognized certificate validity end")
          }
        } else if rest.hasPrefix("before ") {
          guard let end = parseTimestamp(String(rest.dropFirst(7))) else {
            throw Failure("Unrecognized certificate validity end")
          }
          validAfter = 0
          validBefore = end
        } else if rest.hasPrefix("after ") {
          guard let start = parseTimestamp(String(rest.dropFirst(6))) else {
            throw Failure("Unrecognized certificate validity start")
          }
          validAfter = start
          validBefore = 0
        } else {
          throw Failure("Unrecognized certificate validity period")
        }
      } else if trimmed == "Principals:" {
        inPrincipals = true
      }
    }
    try require(
      typeCount == 1 && certType.hasSuffix("user certificate") && !publicKeyFP.isEmpty,
      "Expected a valid OpenSSH user certificate")
    let info = SSHCertInfo(
      keyID: keyID, certType: certType, caFingerprint: caFP, principals: principals,
      validAfter: validAfter, validBefore: validBefore, serial: serial)
    return (info, publicKeyFP)
  }

  static func inspectFile(_ path: URL, scratchParent: URL = vault) throws -> (
    algorithm: String, blob: Data, line: String, info: SSHCertInfo, publicKeyFP: String
  ) {
    let raw = try readBoundedFile(path, limit: 32768)
    let text = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    try require(
      !text.isEmpty && !text.contains("\n") && !text.contains("\r"),
      "Certificate file must contain a single certificate line")
    let cols = text.split(whereSeparator: \.isWhitespace)
    guard cols.count >= 2 else { throw Failure("Invalid OpenSSH certificate line") }
    let algo = String(cols[0])
    try require(supportedAlgorithms.contains(algo), "Unsupported SSH certificate type: \(algo)")
    guard let blob = Data(base64Encoded: String(cols[1])),
      blob.starts(with: SSHFrame.field(Data(algo.utf8)))
    else { throw Failure("Malformed OpenSSH certificate blob") }
    let canonicalLine = "\(algo) \(cols[1])"

    let parsed = try SecureScratch.withDirectory(prefix: "cert", in: scratchParent) {
      scratch -> (SSHCertInfo, String) in
      let certFile = scratch.appendingPathComponent("check-cert.pub")
      try SecureScratch.writeExclusive(Data((canonicalLine + "\n").utf8), to: certFile)
      let p = Process()
      let outPipe = Pipe()
      p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
      p.arguments = ["-L", "-f", certFile.path]
      p.environment = ["PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC"]
      p.standardInput = FileHandle.nullDevice
      p.standardOutput = outPipe
      p.standardError = FileHandle.nullDevice
      try p.run()
      let data = outPipe.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      try require(p.terminationStatus == 0, "Invalid OpenSSH certificate")
      return try parseInspection(String(decoding: data, as: UTF8.self))
    }
    return (algo, blob, canonicalLine, parsed.0, parsed.1)
  }

  static func info(for name: String, expectedFingerprint: String) -> SSHCertInfo? {
    guard let path = try? url(for: name), fm.fileExists(atPath: path.path) else { return nil }
    guard (try? secureDirectory(folder)) != nil, (try? regular(path)) != nil else { return nil }
    guard let inspected = try? inspectFile(path), inspected.publicKeyFP == expectedFingerprint else {
      return nil
    }
    return inspected.info
  }

  static func agentIdentity(for base: SSHIdentity) -> SSHIdentity? {
    guard let path = try? url(for: base.name), fm.fileExists(atPath: path.path) else { return nil }
    guard (try? secureDirectory(folder)) != nil, (try? regular(path)) != nil else { return nil }
    guard let inspected = try? inspectFile(path),
      inspected.publicKeyFP == base.fingerprint,
      !inspected.info.isExpired()
    else { return nil }
    return SSHIdentity(name: base.name + "-cert", algorithm: inspected.algorithm, blob: inspected.blob)
  }

  static func attach(sourcePath: String, to key: KeyInfo) throws -> SSHCertInfo {
    try require(key.provider == .ssh, "SSH certificates apply only to OpenSSH keys")
    let source = URL(fileURLWithPath: sourcePath)
    let inspected = try inspectFile(source)
    try require(
      inspected.publicKeyFP == key.fingerprint,
      "Certificate public key (\(inspected.publicKeyFP)) does not match \(key.name) (\(key.fingerprint))")
    try secureDirectory(vault)
    try secureDirectory(folder)
    let dest = try url(for: key.name)
    let staging = folder.appendingPathComponent(".cert-" + UUID().uuidString)
    try SecureScratch.writeExclusive(Data((inspected.line + "\n").utf8), to: staging)
    defer { unlink(staging.path) }
    try require(rename(staging.path, dest.path) == 0, "Cannot save SSH certificate")
    VaultNotifier.post()
    return inspected.info
  }

  static func remove(name: String) {
    guard let path = try? url(for: name), fm.fileExists(atPath: path.path) else { return }
    unlink(path.path)
    VaultNotifier.post()
  }

  static func main(_ args: [String]) throws {
    guard let selector = args.first else {
      throw UsageError(
        "Missing SSH key identifier",
        hint: "Usage: skamgr ssh cert <key> [set <cert-path> | rm | show]",
        topic: "ssh")
    }
    let inv = try KeyManagerCLI.inventory(live: false)
    let key = try KeySelector.resolve(selector, in: inv.keys)
    try require(key.provider == .ssh, "Select an OpenSSH key")
    let action = args.dropFirst().first ?? "show"
    switch action {
    case "show":
      guard let cert = info(for: key.name, expectedFingerprint: key.fingerprint) else {
        out("No SSH certificate attached to \(key.name).")
        return
      }
      if isatty(STDOUT_FILENO) == 0 {
        try KeyManagerCLI.printJSON(cert)
      } else {
        out("Key ID:     \(cert.keyID)")
        out("Type:       \(cert.certType)")
        out("CA:         \(cert.caFingerprint)")
        out("Principals: \(cert.principals.isEmpty ? "(any)" : cert.principals.joined(separator: ", "))")
        out("Serial:     \(cert.serial)")
        let expires =
          cert.validBefore > 0
          ? ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: Double(cert.validBefore)))
          : "forever"
        out("Valid to:   \(expires)")
      }
    case "set":
      guard args.count == 3 else {
        throw UsageError("Usage: skamgr ssh cert <key> set <cert-path>", topic: "ssh")
      }
      let cert = try attach(sourcePath: args[2], to: key)
      out("Attached SSH certificate '\(cert.keyID)' to \(key.name).")
    case "rm", "remove":
      guard args.count == 2 else {
        throw UsageError("Usage: skamgr ssh cert <key> rm", topic: "ssh")
      }
      remove(name: key.name)
      out("Removed SSH certificate from \(key.name).")
    default:
      throw UsageError("Unknown cert subcommand '\(action)'", topic: "ssh")
    }
  }
}

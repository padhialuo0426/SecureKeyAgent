// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

/// Generic PEM and OpenSSH private key utilities.
/// Avoids hardcoding specific PEM algorithm labels (RSA, EC, PKCS#8, OpenSSH, etc.)
/// and delegates parsing/conversion to macOS OpenSSH, with RFC 8410 Ed25519 PKCS#8
/// interop via CryptoKit where LibreSSL lacks native Ed25519 PKCS#8 support.
enum PEMKey {
  private static let ed25519PKCS8Prefix: [UInt8] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ]
  private static let ed25519OID: [UInt8] = [0x06, 0x03, 0x2b, 0x65, 0x70]

  static func headerLabel(_ bytes: UnsafeRawBufferPointer) -> String? {
    guard !bytes.isEmpty else { return nil }
    var firstLineEnd = bytes.count
    for i in 0..<min(bytes.count, 128) where bytes[i] == 0x0a {
      firstLineEnd = i
      break
    }
    if firstLineEnd > 0 && bytes[firstLineEnd - 1] == 0x0d { firstLineEnd -= 1 }
    guard firstLineEnd > 24 else { return nil }
    let line = String(decoding: bytes.prefix(firstLineEnd), as: UTF8.self)
    guard line.hasPrefix("-----BEGIN "), line.hasSuffix(" PRIVATE KEY-----") else { return nil }
    let inner = String(line.dropFirst("-----BEGIN ".count).dropLast("-----".count))
    guard inner.utf8.allSatisfy({
      ($0 >= 65 && $0 <= 90) || ($0 >= 48 && $0 <= 57) || $0 == 32 || $0 == 45
    }) else { return nil }
    let trailer = Data("-----END \(inner)-----".utf8)
    let raw = Data(bytes)
    guard raw.range(of: trailer) != nil else { return nil }
    return inner
  }

  static func isPrivateKeyPEM(_ bytes: UnsafeRawBufferPointer) -> Bool {
    headerLabel(bytes) != nil
  }

  static func isOpenSSH(_ bytes: UnsafeRawBufferPointer) -> Bool {
    headerLabel(bytes) == "OPENSSH PRIVATE KEY"
  }

  static func isPlaintext(_ bytes: UnsafeRawBufferPointer) -> Bool {
    guard let label = headerLabel(bytes) else { return false }
    if label == "OPENSSH PRIVATE KEY" {
      guard let body = pemBody(bytes, maxDecodedBytes: 64) else { return false }
      let none = SSHFrame.field(Data("none".utf8))
      return body.starts(with: Data("openssh-key-v1\0".utf8) + none + none)
    }
    if label.contains("ENCRYPTED") { return false }
    let head = String(decoding: bytes.prefix(min(bytes.count, 512)), as: UTF8.self)
    if head.contains("ENCRYPTED") || head.contains("DEK-Info:") { return false }
    return true
  }

  private static func pemBody(_ bytes: UnsafeRawBufferPointer, maxDecodedBytes: Int? = nil) -> Data?
  {
    guard let label = headerLabel(bytes) else { return nil }
    let beginMarker = "-----BEGIN \(label)-----"
    let endMarker = "-----END \(label)-----"
    let text = String(decoding: bytes, as: UTF8.self)
    var collecting = false
    var base64 = ""
    base64.reserveCapacity(min(bytes.count, maxDecodedBytes.map { ($0 * 4) / 3 + 16 } ?? bytes.count))
    for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
      let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
      if !collecting {
        if line == beginMarker { collecting = true }
        continue
      }
      if line == endMarker { break }
      if line.isEmpty || line.contains(":") { continue }
      base64.append(line)
      if let maxDecodedBytes, (base64.count / 4) * 3 >= maxDecodedBytes { break }
    }
    guard !base64.isEmpty else { return nil }
    let trimmed =
      if let maxDecodedBytes {
        String(base64.prefix(((maxDecodedBytes + 2) / 3) * 4))
      } else {
        base64
      }
    return Data(base64Encoded: trimmed)
  }

  private static func wrapPEM(label: String, body: Data) -> Data {
    let b64 = body.base64EncodedString()
    var lines = ["-----BEGIN \(label)-----"]
    var index = b64.startIndex
    while index < b64.endIndex {
      let next = b64.index(index, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
      lines.append(String(b64[index..<next]))
      index = next
    }
    lines.append("-----END \(label)-----")
    return Data((lines.joined(separator: "\n") + "\n").utf8)
  }

  /// Encode an Ed25519 32-byte seed into a canonical unencrypted OpenSSH v1 private key.
  static func encodeEd25519OpenSSH(seed: Data, comment: String = "") -> Data? {
    guard seed.count == 32,
      let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    else { return nil }
    let pub = key.publicKey.rawRepresentation
    let alg = Data("ssh-ed25519".utf8)
    let pubBlob = SSHFrame.field(alg) + SSHFrame.field(pub)

    var check = Data(count: 4)
    guard check.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) })
      == errSecSuccess
    else { return nil }

    var priv = Data()
    defer { priv.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    priv.append(check)
    priv.append(check)
    priv.append(SSHFrame.field(alg))
    priv.append(SSHFrame.field(pub))
    var secret64 = Data()
    defer { secret64.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    secret64.append(seed)
    secret64.append(pub)
    priv.append(SSHFrame.field(secret64))
    priv.append(SSHFrame.field(Data(comment.utf8)))
    var pad: UInt8 = 1
    while priv.count % 8 != 0 {
      priv.append(pad)
      pad &+= 1
    }

    var blob = Data("openssh-key-v1\0".utf8)
    defer { blob.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    let none = SSHFrame.field(Data("none".utf8))
    blob.append(none)  // ciphername
    blob.append(none)  // kdfname
    blob.append(SSHFrame.field(Data()))  // kdfoptions
    blob.append(contentsOf: [0, 0, 0, 1])  // nkeys = 1
    blob.append(SSHFrame.field(pubBlob))
    blob.append(SSHFrame.field(priv))
    return wrapPEM(label: "OPENSSH PRIVATE KEY", body: blob)
  }

  /// Convert an unencrypted RFC 8410 Ed25519 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`)
  /// into a canonical unencrypted OpenSSH v1 `ssh-ed25519` private key.
  static func ed25519PKCS8ToOpenSSH(_ bytes: UnsafeRawBufferPointer) -> Data? {
    guard headerLabel(bytes) == "PRIVATE KEY", var der = pemBody(bytes) else { return nil }
    defer { der.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    guard var seed = extractEd25519SeedFromPKCS8(der) else { return nil }
    defer { seed.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    return encodeEd25519OpenSSH(seed: seed)
  }

  /// Convert an unencrypted OpenSSH v1 `ssh-ed25519` private key into RFC 8410 PKCS#8 PEM.
  static func openSSHToEd25519PKCS8(_ bytes: UnsafeRawBufferPointer) -> Data? {
    guard isOpenSSH(bytes), var blob = pemBody(bytes) else { return nil }
    defer { blob.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    let magic = Data("openssh-key-v1\0".utf8)
    guard blob.starts(with: magic) else { return nil }
    var cursor = magic.count
    func readField() -> Data? {
      guard cursor + 4 <= blob.count else { return nil }
      let len =
        (Int(blob[cursor]) << 24) | (Int(blob[cursor + 1]) << 16) | (Int(blob[cursor + 2]) << 8)
        | Int(blob[cursor + 3])
      cursor += 4
      guard len >= 0, cursor + len <= blob.count else { return nil }
      let slice = Data(blob[cursor..<(cursor + len)])
      cursor += len
      return slice
    }
    guard readField() == Data("none".utf8), readField() == Data("none".utf8),
      readField() != nil, cursor + 4 <= blob.count
    else { return nil }
    let nkeys =
      (Int(blob[cursor]) << 24) | (Int(blob[cursor + 1]) << 16) | (Int(blob[cursor + 2]) << 8)
      | Int(blob[cursor + 3])
    cursor += 4
    guard nkeys == 1, let _ = readField(), var priv = readField() else { return nil }
    defer { priv.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    guard priv.count >= 8, priv[0..<4] == priv[4..<8] else { return nil }
    var p = 8
    func readPrivField() -> Data? {
      guard p + 4 <= priv.count else { return nil }
      let len =
        (Int(priv[p]) << 24) | (Int(priv[p + 1]) << 16) | (Int(priv[p + 2]) << 8) | Int(priv[p + 3])
      p += 4
      guard len >= 0, p + len <= priv.count else { return nil }
      let slice = Data(priv[p..<(p + len)])
      p += len
      return slice
    }
    guard readPrivField() == Data("ssh-ed25519".utf8), let pub = readPrivField(),
      var secret64 = readPrivField(), pub.count == 32, secret64.count == 64
    else { return nil }
    defer { secret64.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    var seed = Data(secret64.prefix(32))
    defer { seed.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
      key.publicKey.rawRepresentation == pub
    else { return nil }
    var der = Data(ed25519PKCS8Prefix)
    defer { der.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
    der.append(seed)
    return wrapPEM(label: "PRIVATE KEY", body: der)
  }

  private static func extractEd25519SeedFromPKCS8(_ der: Data) -> Data? {
    // Fast path: standard RFC 8410 v1 (48 bytes exact)
    if der.count == ed25519PKCS8Prefix.count + 32, der.starts(with: ed25519PKCS8Prefix) {
      return Data(der.suffix(32))
    }
    // General RFC 8410 v1/v2 PKCS#8 parser (handles optional publicKey [1] trailing field)
    guard der.count >= 48, der[0] == 0x30 else { return nil }
    var idx = 1
    guard let seqLen = readDERLength(der, &idx), idx + seqLen == der.count else { return nil }
    // version INTEGER (0 or 1)
    guard idx + 3 <= der.count, der[idx] == 0x02, der[idx + 1] == 0x01,
      der[idx + 2] == 0x00 || der[idx + 2] == 0x01
    else { return nil }
    idx += 3
    // AlgorithmIdentifier SEQUENCE { OID 1.3.101.112 }
    guard idx + 2 <= der.count, der[idx] == 0x30 else { return nil }
    idx += 1
    guard let algLen = readDERLength(der, &idx), algLen == ed25519OID.count,
      idx + algLen <= der.count, Array(der[idx..<(idx + algLen)]) == ed25519OID
    else { return nil }
    idx += algLen
    // privateKey OCTET STRING wrapping OCTET STRING (32 bytes)
    guard idx + 4 <= der.count, der[idx] == 0x04 else { return nil }
    idx += 1
    guard let outerLen = readDERLength(der, &idx), outerLen == 34, idx + 34 <= der.count,
      der[idx] == 0x04, der[idx + 1] == 0x20
    else { return nil }
    return Data(der[(idx + 2)..<(idx + 34)])
  }

  private static func readDERLength(_ data: Data, _ idx: inout Int) -> Int? {
    guard idx < data.count else { return nil }
    let first = Int(data[idx])
    idx += 1
    if first < 0x80 { return first }
    let count = first & 0x7f
    guard count == 1 || count == 2, idx + count <= data.count else { return nil }
    var value = 0
    for _ in 0..<count {
      value = (value << 8) | Int(data[idx])
      idx += 1
    }
    return value
  }

  /// Convert private key bytes via `/usr/bin/ssh-keygen -p` inside a private `0700` vault scratch
  /// directory. Passphrases (when provided) travel strictly over a verified Unix socket callback
  /// (`SSH_ASKPASS`), never on command-line arguments.
  static func convertWithKeygen(
    _ material: UnsafeRawBufferPointer, to format: String, passphrase: UnsafeRawBufferPointer? = nil
  ) throws -> Data {
    try secureDirectory(vault)
    let scratch = vault.appendingPathComponent(".pem-" + UUID().uuidString, isDirectory: true)
    try require(mkdir(scratch.path, 0o700) == 0, "Cannot prepare key conversion workspace")
    let file = scratch.appendingPathComponent("key")
    defer {
      wipeFile(file)
      try? fm.removeItem(at: scratch)
    }
    try writePrivateFile(material, to: file)

    var args = ["-q", "-p"]
    switch format {
    case "openssh": args.append("-o")
    case "pem": args += ["-m", "PEM"]
    case "pkcs8": args += ["-m", "PKCS8"]
    default: throw Failure("Unsupported private key format")
    }

    if let passphrase {
      args += ["-N", "", "-f", file.path]
      var env = childEnv
      env["SKA_IMPORT_PASSPHRASE"] = "1"
      env["SSH_ASKPASS"] = try helper("named-askpass").path
      env["SSH_ASKPASS_REQUIRE"] = "force"
      let nullFD = open("/dev/null", O_RDONLY | O_CLOEXEC)
      try require(nullFD >= 0, "Cannot open /dev/null")
      defer { close(nullFD) }
      let child = try ForegroundChild("/usr/bin/ssh-keygen", args, env: env, input: nullFD)
      let callbackPath = GPGPinentry.path(child.pid)
      let callback = try PrivateAgent.listener(callbackPath)
      defer { unlink(callbackPath) }
      try BoundedIO.wait(callback.fd, event: Int16(POLLIN), until: .now.advanced(by: .seconds(10)))
      try GPGPinentry.respond(
        listener: callback, child: child.pid,
        verifyChild: {
          try require(
            (try? processPath(child.pid)) == "/usr/bin/ssh-keygen", "Key converter changed")
        }
      ) { fd, validate in
        try validate()
        try BoundedIO.send(passphrase, to: fd, until: .now.advanced(by: .seconds(3)))
        let nl: [UInt8] = [10]
        try nl.withUnsafeBytes {
          try BoundedIO.send($0, to: fd, until: .now.advanced(by: .seconds(3)))
        }
      }
      try child.wait(15)
    } else {
      args += ["-P", "", "-N", "", "-f", file.path]
      try run("/usr/bin/ssh-keygen", args, env: childEnv, limit: 30, quiet: true)
    }
    return try readBoundedFile(file, limit: 65536)
  }

  private static func writePrivateFile(_ bytes: UnsafeRawBufferPointer, to url: URL) throws {
    let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
    try require(fd >= 0, "Cannot create temporary key file")
    defer { close(fd) }
    var offset = 0
    while offset < bytes.count {
      let n = write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
      if n < 0 && errno == EINTR { continue }
      try require(n > 0, "Cannot write temporary key file")
      offset += n
    }
  }

  static func wipeFile(_ url: URL) {
    let fd = open(url.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var s = stat()
    if fstat(fd, &s) == 0, s.st_size > 0, s.st_size <= 65536 {
      let zeros = [UInt8](repeating: 0, count: Int(s.st_size))
      zeros.withUnsafeBytes { buf in
        _ = pwrite(fd, buf.baseAddress!, buf.count, 0)
      }
      _ = fsync(fd)
    }
  }
}

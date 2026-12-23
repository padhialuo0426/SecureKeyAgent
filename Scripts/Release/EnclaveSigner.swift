// SPDX-License-Identifier: Apache-2.0
// macOS release tooling only. The shipped apps use the public key and OpenSSH.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

struct SignerError: Error, CustomStringConvertible {
  let description: String
  init(_ description: String) { self.description = description }
}

// OpenSSH PROTOCOL.sshsig and RFC 5656. CryptoKit performs all ECDSA operations.
enum UpdateSignature {
  static let namespace = "securekeyagent-update-v1"
  static let algorithm = "ecdsa-sha2-nistp256"
  static let magic = Data("SSHSIG".utf8)
  static func number(_ n: Int) -> Data {
    withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) }
  }
  static func field(_ bytes: Data) -> Data { number(bytes.count) + bytes }
  static func string(_ value: String) -> Data { field(Data(value.utf8)) }
  static func integer(_ bytes: Data) -> Data {
    let digits = bytes.drop(while: { $0 == 0 })
    return field((digits.first ?? 0) >= 128 ? Data([0]) + digits : Data(digits))
  }
  static func publicBlob(_ key: P256.Signing.PublicKey) -> Data {
    string(algorithm) + string("nistp256") + field(key.x963Representation)
  }
  static func sign(
    _ bytes: Data, publicKey: P256.Signing.PublicKey,
    using sign: (Data) throws -> P256.Signing.ECDSASignature
  ) throws -> Data {
    let header = string(namespace) + string("") + string("sha512")
    let payload = magic + header + field(Data(SHA512.hash(data: bytes)))
    let signature = try sign(payload)
    guard publicKey.isValidSignature(signature, for: payload) else {
      throw SignerError("Local signature verification failed.")
    }
    let raw = signature.rawRepresentation
    let pair = integer(raw.prefix(32)) + integer(raw.suffix(32))
    let blob =
      magic + number(1) + field(publicBlob(publicKey)) + header
      + field(string(algorithm) + field(pair))
    let base64 = blob.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
    return Data(
      ("-----BEGIN SSH SIGNATURE-----\n" + base64 + "\n-----END SSH SIGNATURE-----\n").utf8)
  }
}

enum ReleaseKey {
  typealias Key = SecureEnclave.P256.Signing.PrivateKey
  static let directory = URL.homeDirectory.appendingPathComponent(
    "Library/Application Support/SecureKeyAgent Release", isDirectory: true)
  static let handle = directory.appendingPathComponent("update-p256.se")
  static let pub = directory.appendingPathComponent("update-p256.pub")

  static func validate(_ url: URL, kind: mode_t) throws {
    var s = stat()
    guard lstat(url.path, &s) == 0, s.st_uid == getuid(), s.st_mode & S_IFMT == kind,
      s.st_mode & 0o077 == 0,
      kind == S_IFDIR || s.st_nlink == 1
    else {
      throw SignerError("Missing or unsafe release identity. Check ownership and permissions.")
    }
  }
  static func publicText(_ key: Key) -> Data {
    let id = UpdateSignature.publicBlob(key.publicKey).base64EncodedString()
    return Data((UpdateSignature.algorithm + " " + id + " SecureKeyAgent-Updates\n").utf8)
  }

  static func create() throws {
    guard SecureEnclave.isAvailable else { throw SignerError("Secure Enclave required.") }
    if mkdir(directory.path, 0o700) != 0 && errno != EEXIST {
      throw SignerError("Cannot create the release key directory.")
    }
    try validate(directory, kind: S_IFDIR)
    guard !FileManager.default.fileExists(atPath: handle.path),
      !FileManager.default.fileExists(atPath: pub.path)
    else { throw SignerError("Release identity already exists. Refusing to overwrite it.") }
    guard
      let protection = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil)
    else {
      throw SignerError("Cannot enforce user presence.")
    }
    let key = try Key(accessControl: protection)
    try key.dataRepresentation.write(to: handle, options: .withoutOverwriting)
    try validate(handle, kind: S_IFREG)
    let loaded = try Key(dataRepresentation: Data(contentsOf: handle))
    guard publicText(key) == publicText(loaded) else {
      throw SignerError("Public key read-back failed.")
    }
    try publicText(loaded).write(to: pub, options: .withoutOverwriting)
    print(pub.path)
  }

  static func sign(manifest: URL, signers: URL) throws {
    try validate(directory, kind: S_IFDIR)
    try validate(handle, kind: S_IFREG)
    let data = try Data(contentsOf: manifest)
    let fields = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
    guard fields.count == 6, fields[0] == "padhialuo0426/SecureKeyAgent",
      fields[1].wholeMatch(of: /v[0-9]+\.[0-9]+\.[0-9]+/) != nil,
      fields[2] == "SecureKeyAgent-" + fields[1].dropFirst() + "-macOS-arm64.dmg",
      let size = Int(fields[3]), (1...512 * 1024 * 1024).contains(size), fields[3] == String(size),
      fields[4].wholeMatch(of: /[0-9a-f]{64}/) != nil, fields[5].isEmpty,
      data == Data(fields.joined(separator: "\n").utf8)
    else { throw SignerError("Invalid software release manifest.") }
    let context = LAContext()
    defer { context.invalidate() }
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedReason = "Sign SecureKeyAgent update " + fields[1] + " · SHA-256 " + fields[4]
    let key = try Key(dataRepresentation: Data(contentsOf: handle), authenticationContext: context)
    let expected =
      "securekeyagent-release namespaces=\"" + UpdateSignature.namespace + "\" "
      + UpdateSignature.algorithm + " "
      + UpdateSignature.publicBlob(key.publicKey).base64EncodedString()
    guard
      try String(contentsOf: signers, encoding: .utf8).components(separatedBy: "\n").contains(
        expected)
    else {
      throw SignerError("The enrolled update key does not match this Mac.")
    }
    let result = try UpdateSignature.sign(data, publicKey: key.publicKey) {
      try key.signature(for: $0)
    }
    try result.write(to: manifest.appendingPathExtension("sig"), options: .withoutOverwriting)
  }
}

umask(0o077)
do {
  let args = Array(CommandLine.arguments.dropFirst())
  if args == ["create"] {
    try ReleaseKey.create()
  } else if args.count == 3 && args[0] == "sign" {
    try ReleaseKey.sign(
      manifest: URL(fileURLWithPath: args[1]), signers: URL(fileURLWithPath: args[2]))
  } else {
    throw SignerError("Usage: EnclaveSigner create | sign manifest allowed_signers")
  }
} catch {
  FileHandle.standardError.write(Data(("Update signer: " + String(describing: error) + "\n").utf8))
  exit(1)
}

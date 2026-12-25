import CryptoKit
// SPDX-License-Identifier: Apache-2.0
import Foundation
import LocalAuthentication

#if canImport(KeyModel)
  import KeyModel
#endif

// Only a device-bound representation and public bytes are persisted.
struct EnclaveKey: Codable {
  static let folder = vault.appendingPathComponent("enclave", isDirectory: true)
  static let signingContext = Data("SecureKeyAgent/file/v1".utf8)
  let name: String
  let algorithm: String
  let handle: Data
  let publicBytes: Data

  static func url(_ name: String) throws -> URL {
    try SSHIdentity.validateName(name)
    return folder.appendingPathComponent(name + ".json")
  }
  static func create(_ name: String, algorithm: String) throws {
    try secureDirectory(vault)
    try secureDirectory(folder)
    let dest = try url(name)
    try require(!fm.fileExists(atPath: dest.path), "Name already in use")
    let control = try policy()
    let handle: Data
    let pub: Data
    switch algorithm {
    case "mldsa87":
      let k = try SecureEnclave.MLDSA87.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.rawRepresentation
    case "mldsa65":
      let k = try SecureEnclave.MLDSA65.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.rawRepresentation
    case "mlkem1024":
      let k = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.rawRepresentation
    case "mlkem768":
      let k = try SecureEnclave.MLKEM768.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.rawRepresentation
    case "p256-sign":
      let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.x963Representation
    case "p256-agree":
      let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: control)
      handle = k.dataRepresentation
      pub = k.publicKey.x963Representation
    default: throw Failure("Unknown Secure Enclave algorithm")
    }
    let entry = Self(name: name, algorithm: algorithm, handle: handle, publicBytes: pub)
    try entry.checkUnattended()
    try JSONEncoder().encode(entry).write(to: dest, options: .withoutOverwriting)
  }
  static func read(_ name: String) throws -> Self {
    let file = try url(name)
    try regular(file)
    let item = try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
    try require(
      item.name == name && Catalog.enclave.contains { $0.id == item.algorithm },
      "Invalid hardware key")
    return item
  }
  var target: String { "enclave/" + KeyManagerCLI.fingerprint(publicBytes) }
  func sign(_ data: Data, ctx: LAContext) throws -> Data {
    switch algorithm {
    case "mldsa87":
      return try SecureEnclave.MLDSA87.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx
      ).signature(for: data, context: Self.signingContext)
    case "mldsa65":
      return try SecureEnclave.MLDSA65.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx
      ).signature(for: data, context: Self.signingContext)
    case "p256-sign":
      return try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx
      ).signature(for: data).derRepresentation
    default: throw Failure("Key is not a signing key")
    }
  }
  func verify(_ signature: Data, message: Data) throws {
    let ok: Bool
    switch algorithm {
    case "mldsa87":
      ok = try MLDSA87.PublicKey(rawRepresentation: publicBytes).isValidSignature(
        signature, for: message, context: Self.signingContext)
    case "mldsa65":
      ok = try MLDSA65.PublicKey(rawRepresentation: publicBytes).isValidSignature(
        signature, for: message, context: Self.signingContext)
    case "p256-sign":
      ok = try P256.Signing.PublicKey(x963Representation: publicBytes).isValidSignature(
        P256.Signing.ECDSASignature(derRepresentation: signature), for: message)
    default: throw Failure("Key is not a signing key")
    }
    try require(ok, "Invalid signature")
  }
  func check(ctx: LAContext) throws {
    switch algorithm {
    case "mlkem768":
      let test = try MLKEM768.PublicKey(rawRepresentation: publicBytes).encapsulate()
      let key = try SecureEnclave.MLKEM768.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx)
      try require(key.decapsulate(test.encapsulated) == test.sharedSecret, "ML-KEM mismatch")
    case "mlkem1024":
      let test = try MLKEM1024.PublicKey(rawRepresentation: publicBytes).encapsulate()
      let key = try SecureEnclave.MLKEM1024.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx)
      try require(key.decapsulate(test.encapsulated) == test.sharedSecret, "ML-KEM mismatch")
    case "p256-agree":
      let peer = P256.KeyAgreement.PrivateKey()
      let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: handle, authenticationContext: ctx)
      let expected = try peer.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: publicBytes))
      try require(
        key.sharedSecretFromKeyAgreement(with: peer.publicKey) == expected, "ECDH mismatch")
    default:
      let sample = Data(UUID().uuidString.utf8)
      try verify(sign(sample, ctx: ctx), message: sample)
    }
  }
  func checkUnattended() throws { try requireInteraction { try check(ctx: $0) } }
  func approved<T>(file: Data? = nil, _ body: (LAContext) throws -> T) throws -> T {
    let rules = try PolicyStore.load()
    try rules.permit(target)
    let text = PromptLanguage.current.text
    var reason =
      text("verify hardware key", "验证硬件密钥", "驗證硬體金鑰", "ハードウェア鍵を確認", "하드웨어 키 확인") + " · " + name
      + " · " + algorithm
    if let file {
      reason =
        text("sign a file", "签署文件", "簽署檔案", "ファイルに署名", "파일 서명") + " · " + name + " · " + algorithm
        + " · " + String(file.count) + " B · " + KeyManagerCLI.fingerprint(file)
    }
    let result = try authorize(reason, body)
    try PolicyStore.check(rules)
    return result
  }
}

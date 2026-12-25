// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import LocalAuthentication
import Security

typealias SigningKey = SecureEnclave.MLDSA87.PrivateKey
typealias WrappingKey = SecureEnclave.MLKEM1024.PrivateKey
func policy() throws -> SecAccessControl {
  guard SecureEnclave.isAvailable,
    let acl = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      [.privateKeyUsage, .userPresence], nil)
  else { throw Failure("Secure Enclave unavailable") }
  return acl
}
func authorize<T>(_ reason: String, _ operation: (LAContext) throws -> T) throws -> T {
  TerminalStyle.notifyHardwareApprovalIfInteractive()
  let ctx = LAContext()
  defer { ctx.invalidate() }
  // The system supplies the caller name and “is trying to” prefix.
  ctx.localizedReason = reason
  ctx.touchIDAuthenticationAllowableReuseDuration = 0
  try require(
    ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil),
    "macOS owner authentication unavailable")
  return try operation(ctx)
}
func requireInteraction(_ operation: (LAContext) throws -> Void) throws {
  let ctx = LAContext()
  defer { ctx.invalidate() }
  ctx.interactionNotAllowed = true
  do { try operation(ctx) } catch let e as NSError
    where e.domain == LAError.errorDomain && e.code == LAError.notInteractive.rawValue
  { return }
  throw Failure("Unexpected access without authorization")
}
func check(_ interactive: Bool) throws {
  let signer = try SigningKey(accessControl: policy())
  let kem = try WrappingKey(accessControl: policy())
  let sample = try kem.publicKey.encapsulate()
  let message = Data(UUID().uuidString.utf8)
  try requireInteraction {
    _ = try SigningKey(dataRepresentation: signer.dataRepresentation, authenticationContext: $0)
      .signature(for: message)
  }
  try requireInteraction {
    _ = try WrappingKey(dataRepresentation: kem.dataRepresentation, authenticationContext: $0)
      .decapsulate(sample.encapsulated)
  }
  out("PASS · ML-DSA-87 and ML-KEM-1024 require interaction")
  if interactive {
    let sig = try authorize(TouchIDPrompt.signTest.reason()) {
      try SigningKey(dataRepresentation: signer.dataRepresentation, authenticationContext: $0)
        .signature(for: message)
    }
    try require(
      signer.publicKey.isValidSignature(sig, for: message)
        && !signer.publicKey.isValidSignature(sig, for: message + Data([0])),
      "Signature check failed")
    out("PASS · ML-DSA-87")
    let result = try authorize(TouchIDPrompt.kemTest.reason()) {
      try WrappingKey(dataRepresentation: kem.dataRepresentation, authenticationContext: $0)
        .decapsulate(sample.encapsulated)
    }
    try require(result == sample.sharedSecret, "KEM mismatch")
    out("PASS · ML-KEM-1024")
  }
}

enum SecureEnclaveSigner {
  static let handle = vault.appendingPathComponent("signing.se")
  static let publicKey = vault.appendingPathComponent("signing.pub")
  static func generate() throws {
    try secureDirectory(vault)
    try lock("native") {
      try require(
        !fm.fileExists(atPath: handle.path) && !fm.fileExists(atPath: publicKey.path),
        "Signing identity already exists")
      let key = try SigningKey(accessControl: policy())
      try key.dataRepresentation.write(to: handle, options: .withoutOverwriting)
      do {
        try key.publicKey.rawRepresentation.write(to: publicKey, options: .withoutOverwriting)
      } catch {
        try? fm.removeItem(at: handle)
        throw error
      }
      out(publicKey.path)
    }
  }
  // Sign the original bytes with pure ML-DSA and a dedicated application context.
  static let context = Data("SecureKeyAgent/file/v1".utf8)
  static func valid(_ key: MLDSA87.PublicKey, _ data: Data, _ sig: Data) -> Bool {
    key.isValidSignature(sig, for: data, context: context)
  }
  static func sign(_ input: URL, _ output: URL) throws {
    try secureDirectory(vault)
    let access = try PolicyStore.load()
    try access.permit("native/signing")
    try regular(handle)
    let data = try readBoundedFile(input)
    let pub = try MLDSA87.PublicKey(rawRepresentation: Data(contentsOf: publicKey))
    let tag = SHA256.hash(data: data).prefix(8).map { String(format: "%02x", $0) }.joined()
    try SSHExport.withDestination(output.path) { _, write in
      let signature = try authorize(TouchIDPrompt.file(data.count, tag).reason()) {
        let key = try SigningKey(
          dataRepresentation: Data(contentsOf: handle), authenticationContext: $0)
        try require(key.publicKey.rawRepresentation == pub.rawRepresentation, "Public key mismatch")
        return try key.signature(for: data, context: context)
      }
      try require(valid(pub, data, signature), "Signature self-check failed")
      try PolicyStore.check(access)
      try signature.withUnsafeBytes(write)
    }
  }
  static func verify(_ pub: URL, _ input: URL, _ signature: URL) throws {
    let key = try MLDSA87.PublicKey(rawRepresentation: readBoundedFile(pub, limit: 65536))
    try require(
      valid(key, try readBoundedFile(input), try readBoundedFile(signature, limit: 65536)),
      "Invalid signature")
    out("Verified · ML-DSA-87")
  }
}

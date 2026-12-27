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

private final class SharedAuthEvalBox: @unchecked Sendable {
  var ok = false
  var error: Error?
}

/// Evaluate macOS owner authentication once for a single compound transaction (e.g.
/// unlocking a key AND hardware-signing `policy-v2`), then immediately invalidate
/// the context on return so no authorization persists beyond the transaction.
func withSharedAuth<T>(_ reason: String, _ operation: (LAContext?) throws -> T) throws -> T {
  #if INTEGRATION_FIXTURE
    try require(
      fm.fileExists(atPath: vault.appendingPathComponent("fixture-approved").path),
      "Fixture denied")
    return try operation(nil)
  #else
    TerminalStyle.notifyHardwareApprovalIfInteractive()
    let ctx = LAContext()
    defer { ctx.invalidate() }
    ctx.localizedReason = reason
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    try require(
      ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil),
      "macOS owner authentication unavailable")
    let box = SharedAuthEvalBox()
    let sem = DispatchSemaphore(value: 0)
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, err in
      box.ok = success
      box.error = err
      sem.signal()
    }
    sem.wait()
    if let err = box.error { throw err }
    try require(box.ok, "Owner authentication failed")
    return try operation(ctx)
  #endif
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

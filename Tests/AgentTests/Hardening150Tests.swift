// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func gpgRecordPayloadValidationAndHybridSupport() throws {
  let pass = try GPGKeychain.randomPassphrase()
  #expect(pass.count == 64)
  let g1 = String(repeating: "A", count: 40)
  let g2 = String(repeating: "B", count: 40)
  let eccKey = Data("(protected-private-key (ecc (curve brainpoolP512r1)))".utf8)
  let kyberKey = Data("(private-key (kyber1024 (s #00#)))".utf8)

  // Valid single-grip protected key
  try GPGRecord.validatePayload(
    GPGKeyPayload(keyFiles: [g1: eccKey], passphrase: pass), grips: [g1])

  // Valid 2-grip hybrid ECC + Kyber1024 key
  try GPGRecord.validatePayload(
    GPGKeyPayload(keyFiles: [g1: eccKey, g2: kyberKey], passphrase: pass), grips: [g1, g2])

  // Reject unprotected primary key, short passphrase, or mismatched grips
  #expect(throws: Failure.self) {
    try GPGRecord.validatePayload(
      GPGKeyPayload(keyFiles: [g1: Data("(private-key (ecc ))".utf8)], passphrase: pass),
      grips: [g1])
  }
  #expect(throws: Failure.self) {
    try GPGRecord.validatePayload(
      GPGKeyPayload(keyFiles: [g1: eccKey], passphrase: Data("short".utf8)), grips: [g1])
  }
  #expect(throws: Failure.self) {
    try GPGRecord.validatePayload(
      GPGKeyPayload(keyFiles: [g1: eccKey], passphrase: pass), grips: [g2])
  }

  // Verify AAD binding separates different fingerprints / grips
  let r1 = GPGRecord(
    fingerprint: String(repeating: "1", count: 40), grips: [g1],
    wrapped: Envelope(key: Data([1]), ct: Data([2]), deviceOwner: true),
    ciphertext: Data([3, 4, 5]))
  let r2 = GPGRecord(
    fingerprint: String(repeating: "2", count: 40), grips: [g1],
    wrapped: r1.wrapped, ciphertext: r1.ciphertext)
  try r1.validate()
  #expect(r1.binding != r2.binding)
  #expect(Automation.binding(r1) != Automation.binding(r2))
}

@Test func secureScratchZeroWipesFilesAndIgnoresSymlinks() throws {
  let root = URL.temporaryDirectory.appendingPathComponent("ska-scratch-test-" + UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
  defer { try? FileManager.default.removeItem(at: root) }

  // Target outside scratch pointed to by a symlink must NEVER be wiped.
  let outside = root.appendingPathComponent("outside.txt")
  let sentinel = Data("keep-me-intact".utf8)
  try sentinel.write(to: outside)

  let innerFile: URL = try SecureScratch.withDirectory(prefix: "mig", in: root) { dir in
    let secret = dir.appendingPathComponent("secret.key")
    try Data(repeating: 0xAB, count: 256).write(to: secret)
    try FileManager.default.createSymbolicLink(
      at: dir.appendingPathComponent("link"), withDestinationURL: outside)
    // Verify in-place wipeFile zeros content before removal
    SecureScratch.wipeFile(secret, remove: false)
    let afterWipe = try Data(contentsOf: secret)
    #expect(afterWipe == Data(repeating: 0, count: 256))
    return secret
  }

  #expect(!FileManager.default.fileExists(atPath: innerFile.path))
  #expect(try Data(contentsOf: outside) == sentinel)

  // Verify sweepStale removes old stale dirs and spares fresh dirs
  let stale = root.appendingPathComponent(".gp-stale123", isDirectory: true)
  let fresh = root.appendingPathComponent(".gp-fresh123", isDirectory: true)
  try FileManager.default.createDirectory(at: stale, withIntermediateDirectories: true)
  try FileManager.default.createDirectory(at: fresh, withIntermediateDirectories: true)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stale.path)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fresh.path)
  try Data("old".utf8).write(to: stale.appendingPathComponent("a.key"))
  try FileManager.default.setAttributes(
    [.modificationDate: Date().addingTimeInterval(-3600)], ofItemAtPath: stale.path)
  SecureScratch.sweepStale(in: root, olderThan: 600)
  #expect(!FileManager.default.fileExists(atPath: stale.path))
  #expect(FileManager.default.fileExists(atPath: fresh.path))
}

@Test func helpCompletionAndHealthAuditSupport150Features() throws {
  #expect(!Help.render("gpg").contains("skamgr gpg migrate"))
  #expect(Help.render("ssh").contains("skamgr ssh migrate"))
  #expect(Help.render("doctor").contains("--json"))
  #expect(!Completion.options(["gpg"]).contains("migrate"))
  #expect(Completion.options(["ssh"]).contains("migrate"))
  #expect(Completion.options(["doctor"]).contains("--json"))

  let health = try ProcessSecurity.collectHealth()
  #expect(["ad-hoc", "certificate"].contains(health.signatureMode))
  #expect(!health.signerSummary.isEmpty)
}

@Test func lockedBoxCopiesAndWipesOutsideSwiftCoW() throws {
  let secret = Data("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".utf8)
  let box = try secret.withUnsafeBytes { try LockedBox(copying: $0) }
  let copied = try box.withUnsafeBytes { Data($0) }
  #expect(copied == secret)
  box.wipe()
  #expect(throws: Failure.self) {
    _ = try box.withUnsafeBytes { Data($0) }
  }
}

@Test func signedPolicyV2DetectsTamperingAndSignerSwap() throws {
  var policy = AccessPolicy()
  policy.standard = .deny
  policy.sshMinutes = 5
  let payload = try JSONEncoder().encode(policy)
  let signer = try MLDSA87.PrivateKey()
  let pub = signer.publicKey.rawRepresentation
  let sig = try signer.signature(for: payload, context: PolicyStore.signingContext)
  let expectedHash = SHA256.hash(data: pub).map { String(format: "%02x", $0) }.joined()

  let valid = SignedPolicy(version: 2, payload: payload, publicKey: pub, signature: sig)
  #expect(try PolicyStore.verify(valid, expectedKeyHash: expectedHash) == policy)

  // Tampered payload must be rejected.
  var forged = policy
  forged.standard = .session
  let forgedPayload = try JSONEncoder().encode(forged)
  let tampered = SignedPolicy(version: 2, payload: forgedPayload, publicKey: pub, signature: sig)
  #expect(throws: Failure.self) { _ = try PolicyStore.verify(tampered, expectedKeyHash: expectedHash) }

  // Swapped signer key must be rejected against pinned marker hash.
  let attacker = try MLDSA87.PrivateKey()
  let attackerSig = try attacker.signature(for: forgedPayload, context: PolicyStore.signingContext)
  let swapped = SignedPolicy(
    version: 2, payload: forgedPayload, publicKey: attacker.publicKey.rawRepresentation,
    signature: attackerSig)
  #expect(throws: Failure.self) { _ = try PolicyStore.verify(swapped, expectedKeyHash: expectedHash) }

  // Wrong version must be rejected.
  let wrongVersion = SignedPolicy(version: 1, payload: payload, publicKey: pub, signature: sig)
  #expect(throws: Failure.self) {
    _ = try PolicyStore.verify(wrongVersion, expectedKeyHash: expectedHash)
  }
}

@Test func secureScratchHandlesReadOnlyWipeLivePIDAndExclusiveWrite() throws {
  let root = URL.temporaryDirectory.appendingPathComponent("ska-audit-test-" + UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
  defer { try? FileManager.default.removeItem(at: root) }

  // Exclusive write creates 0600 file and refuses overwrite.
  let secretFile = root.appendingPathComponent("secret.key")
  try SecureScratch.writeExclusive(Data(repeating: 0xCD, count: 128), to: secretFile)
  #expect(throws: Failure.self) {
    try SecureScratch.writeExclusive(Data("overwrite".utf8), to: secretFile)
  }

  // Read-only (0400) file must still be zero-overwritten by wipeFile.
  try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: secretFile.path)
  SecureScratch.wipeFile(secretFile, remove: false)
  #expect(try Data(contentsOf: secretFile) == Data(repeating: 0, count: 128))
  SecureScratch.wipeFile(secretFile, remove: true)
  #expect(!FileManager.default.fileExists(atPath: secretFile.path))

  // sweepStale spares directories tagged with an alive PID even if mtime is old,
  // and cleans up directories tagged with a dead PID.
  let aliveDir = root.appendingPathComponent(".gp-\(getpid())-alive001", isDirectory: true)
  let deadDir = root.appendingPathComponent(".gp-999998-dead0001", isDirectory: true)
  try FileManager.default.createDirectory(at: aliveDir, withIntermediateDirectories: true)
  try FileManager.default.createDirectory(at: deadDir, withIntermediateDirectories: true)
  try FileManager.default.setAttributes(
    [.posixPermissions: 0o700, .modificationDate: Date().addingTimeInterval(-3600)],
    ofItemAtPath: aliveDir.path)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: deadDir.path)
  SecureScratch.sweepStale(in: root, olderThan: 600)
  #expect(FileManager.default.fileExists(atPath: aliveDir.path))
  #expect(!FileManager.default.fileExists(atPath: deadDir.path))
}

@Test func backupInspectionRejectsOrphanGPGRecords() throws {
  let g1 = String(repeating: "A", count: 40)
  let fp = String(repeating: "1", count: 40)
  let orphan = GPGRecord(
    fingerprint: fp, grips: [g1],
    wrapped: Envelope(key: Data([1]), ct: Data([2]), deviceOwner: true),
    ciphertext: Data([3, 4, 5]))
  let contents = LibraryArchive.Contents(
    records: [], files: [:], fingerprints: [fp], gpgRecords: [orphan])
  #expect(throws: Failure.self) {
    _ = try LibraryArchive.report(contents, gpg: nil)
  }
}

// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func activityExcludesFreeTextAndRollsOver() throws {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: dir) }
  let item = ActivityEntry(
    action: .privateExport, success: false, keyTag: ActivityLog.tag("my-private-name"))
  try ActivityLog.append(item, in: dir)
  let path = dir.appendingPathComponent("events.jsonl")
  let line = try Data(contentsOf: path)
  #expect(line.range(of: Data("my-private-name".utf8)) == nil)
  #expect(ActivityLog.action(["keys", "list"]) == nil)
  #expect(ActivityLog.action(["_backup", "restore", "secret path"]) == .restore)
  let many = (ActivityLog.limit / line.count)
  let block = Data((0..<many).flatMap { _ in [UInt8](line) })
  try block.write(to: path)
  try ActivityLog.append(item, in: dir)
  let result = try ActivityLog.read(in: dir)
  #expect(result.count == many + 1)
  #expect(result.first?.success == false)
  #expect(try Data(contentsOf: path).count <= ActivityLog.limit)
  let untouched = dir.appendingPathComponent("unrelated")
  try FileManager.default.moveItem(at: path, to: untouched)
  try FileManager.default.createSymbolicLink(at: path, withDestinationURL: untouched)
  #expect(throws: Failure.self) { try ActivityLog.append(item, in: dir) }
  #expect(try Data(contentsOf: untouched).count == line.count)
}

@Test func transferUsesIndependentWrappingAndBinding() throws {
  let password = Data("testing-only recovery password".utf8)
  let saltA = Data(repeating: 3, count: 16)
  let saltB = Data(repeating: 4, count: 16)
  let first = try BackupArchive.derive(password, salt: saltA)
  let second = try BackupArchive.derive(password, salt: saltB)
  // Cross-checked with the OpenSSL Argon2id implementation using the
  // synthetic password and 16-byte 0x03 salt above, t=1, m=2097152, p=4.
  let expected = "56317faa5cfbaa0c986c4e538c46e2c5c2bbfcdb971f7c621e0dd2c7040353aa"
  #expect(first.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() } == expected)
  #expect(first != second)
  #expect(throws: Failure.self) { try BackupArchive.derive(Data(), salt: saltA) }
  let secret = SymmetricKey(size: .bits256)
  let domain = Data("synthetic SSH record".utf8)
  let sealed = try BackupArchive.seal(secret, using: first, binding: domain)
  #expect(try Envelope.recover(sealed, with: first, binding: domain) == secret)
  #expect(throws: (any Error).self) { try Envelope.recover(sealed, with: second, binding: domain) }
  #expect(throws: (any Error).self) {
    try Envelope.recover(sealed, with: first, binding: Data("other".utf8))
  }
  #expect(throws: Failure.self) {
    try BackupArchive.decode(Data("invalid".utf8), password: password)
  }
}

@Test func rotationPinsBothIdentitiesAndRequiresSeparateRetirement() throws {
  let old = KeyInfo("ssh:a", .ssh, "a", "RSA", "FP00000001", ["sign"], "ssh", "session")
  var next = KeyInfo(
    "named:b", .ssh, "b", "Ed25519", "FP00000002", ["sign", "auth"], "named", "always")
  let args = ["retire", old.id, old.fingerprint, next.id, next.fingerprint, "RETIRE 00000001"]
  _ = try KeyRotation.select(args, from: [old, next])
  var wrong = args
  wrong[4] = "changed"
  #expect(throws: Failure.self) { try KeyRotation.select(wrong, from: [old, next]) }
  wrong = args
  wrong[5] = ""
  #expect(throws: Failure.self) { try KeyRotation.select(wrong, from: [old, next]) }
  next.level = "deny"
  #expect(throws: Failure.self) { try KeyRotation.select(args, from: [old, next]) }
}

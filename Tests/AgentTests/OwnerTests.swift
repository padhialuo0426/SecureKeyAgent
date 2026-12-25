// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func oldAndNewEnvelopeFormats() throws {
  let legacy = try JSONDecoder().decode(
    Envelope.self, from: Data(#"{"key":"AQ==","ct":"Ag=="}"#.utf8))
  #expect(legacy.deviceOwner == nil && legacy.sealedSecret == nil)
  let wrappingKey = SymmetricKey(size: .bits256)
  let secret = SymmetricKey(size: .bits256)
  let binding = Data("SecureKeyAgent/GPG/v1/test".utf8)
  let sealed = try secret.withUnsafeBytes { raw in
    try LockedMemory.withBytes(count: raw.count) { bytes in
      bytes.copyMemory(from: raw)
      return try LockedMemory.seal(bytes, using: wrappingKey, binding: binding)
    }
  }
  let updated = Envelope(key: Data([1]), ct: Data([2]), deviceOwner: true, sealedSecret: sealed)
  let box = try JSONDecoder().decode(Envelope.self, from: JSONEncoder().encode(updated))
  #expect(box == updated)
  let restored = try Envelope.recover(sealed, with: wrappingKey, binding: binding)
  #expect(restored == secret)
  #expect(throws: (any Error).self) {
    try Envelope.recover(sealed, with: wrappingKey, binding: Passphrase.ssh.binding)
  }
}

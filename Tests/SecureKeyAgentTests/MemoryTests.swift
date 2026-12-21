// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func lockedMemoryLimitsAndZeroing() throws {
  for invalid in [-1, 0, LockedMemory.maximum + 1] {
    #expect(throws: Failure.self) { try LockedMemory.withBytes(count: invalid) { _ in } }
  }
  try LockedMemory.withBytes(count: LockedMemory.maximum) { bytes in
    #expect(Int(bitPattern: bytes.baseAddress!) % Int(getpagesize()) == 0)
    bytes.initializeMemory(as: UInt8.self, repeating: 0xa5)
    LockedMemory.wipe(bytes)
    #expect(bytes.allSatisfy { $0 == 0 })
  }
}

@Test func authenticatedMemoryInteroperability() throws {
  let key = SymmetricKey(size: .bits256)
  let aad = Data("test key metadata".utf8)
  for count in [1, 65, 3999, 16385, 65536] {
    let plain = Data(repeating: 0xca, count: count)
    let new = try LockedMemory.withBytes(count: count) { bytes in
      _ = plain.copyBytes(to: bytes)
      return try LockedMemory.seal(bytes, using: key, binding: aad)
    }
    let decoded = try AES.GCM.open(
      AES.GCM.SealedBox(combined: new), using: key, authenticating: aad)
    #expect(decoded == plain)
    let original = try #require(AES.GCM.seal(plain, using: key, authenticating: aad).combined)
    for encrypted in [original, new] {
      try LockedMemory.withOpened(encrypted, using: key, binding: aad) { bytes in
        #expect(bytes.elementsEqual(plain))
      }
      var changed = encrypted
      changed[changed.count - 1] ^= 1
      var delivered = false
      #expect(throws: (any Error).self) {
        try LockedMemory.withOpened(changed, using: key, binding: aad) { _ in delivered = true }
      }
      #expect(throws: (any Error).self) {
        try LockedMemory.withOpened(encrypted, using: key, binding: Data()) { _ in delivered = true
        }
      }
      #expect(!delivered)
    }
  }
}

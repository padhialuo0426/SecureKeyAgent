// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

/// Page-aligned, mlock'd secret buffer stored outside Swift's Copy-on-Write heap.
/// Safe to hold across an active transaction and wipe deterministically via `wipe()` / `deinit`.
final class LockedBox: @unchecked Sendable {
  private var address: UnsafeMutableRawPointer?
  private var mappedSize = 0
  private var byteCount = 0

  init(copying source: UnsafeRawBufferPointer) throws {
    try require((1...LockedMemory.maximum).contains(source.count), "Invalid sensitive buffer size")
    let page = Int(getpagesize())
    let size = ((source.count + page - 1) / page) * page
    guard let ptr = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
      ptr != MAP_FAILED
    else { throw Failure("Cannot allocate private memory") }
    guard mlock(ptr, size) == 0 else {
      munmap(ptr, size)
      throw Failure("Cannot lock sensitive memory (errno \(errno)); operation stopped")
    }
    if let base = source.baseAddress {
      ptr.copyMemory(from: base, byteCount: source.count)
    }
    address = ptr
    mappedSize = size
    byteCount = source.count
  }

  deinit {
    wipe()
  }

  func withUnsafeBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) throws -> T {
    guard let address, byteCount > 0 else { throw Failure("Secret buffer already wiped") }
    return try body(UnsafeRawBufferPointer(start: address, count: byteCount))
  }

  func wipe() {
    guard let ptr = address else { return }
    LockedMemory.wipe(UnsafeMutableRawBufferPointer(start: ptr, count: mappedSize))
    munlock(ptr, mappedSize)
    munmap(ptr, mappedSize)
    address = nil
    mappedSize = 0
    byteCount = 0
  }
}

/// Private page-aligned mappings avoid locking and unlocking other heap allocations.
/// Callers must not retain the borrowed pointer beyond the closure.
enum LockedMemory {
  static let maximum = 65536

  static func wipe(_ bytes: UnsafeMutableRawBufferPointer) {
    if let address = bytes.baseAddress {
      precondition(memset_s(address, bytes.count, 0, bytes.count) == 0)
    }
  }

  static func withBytes<T>(count: Int, _ body: (UnsafeMutableRawBufferPointer) throws -> T) throws
    -> T
  {
    try require((1...maximum).contains(count), "Invalid sensitive buffer size")
    let page = Int(getpagesize())
    let size = ((count + page - 1) / page) * page
    guard let address = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
      address != MAP_FAILED
    else { throw Failure("Cannot allocate private memory") }
    defer { munmap(address, size) }
    guard mlock(address, size) == 0 else {
      throw Failure("Cannot lock sensitive memory (errno \(errno)); operation stopped")
    }
    defer {
      wipe(UnsafeMutableRawBufferPointer(start: address, count: size))
      munlock(address, size)
    }
    return try body(UnsafeMutableRawBufferPointer(start: address, count: count))
  }

  // Keep the original AES-GCM combined format (nonce, ciphertext, tag) and AAD.
  static func seal(_ bytes: UnsafeMutableRawBufferPointer, using key: SymmetricKey, binding: Data)
    throws -> Data
  {
    #if compiler(>=6.4)
      if #available(macOS 27, *) {
        let nonce = AES.GCM.Nonce()
        var tag = Data(count: 16)
        try tag.withUnsafeMutableBytes { (storage: UnsafeMutableRawBufferPointer) in
          var output = OutputRawSpan(buffer: storage, initializedCount: 0)
          var message = MutableRawSpan(_unsafeBytes: bytes)
          try AES.GCM.seal(
            inPlace: &message, using: key, nonce: nonce, authenticating: binding.bytes, tag: &output
          )
          try require(output.byteCount == 16, "Missing GCM tag")
        }
        return Data(nonce) + Data(bytes) + tag
      }
    #endif
    let box = try AES.GCM.seal(UnsafeRawBufferPointer(bytes), using: key, authenticating: binding)
    guard let result = box.combined else { throw Failure("Missing sealed data") }
    return result
  }

  static func withOpened<T>(
    _ combined: Data, using key: SymmetricKey, binding: Data,
    _ body: (UnsafeMutableRawBufferPointer) throws -> T
  ) throws -> T {
    try require(combined.count > 28 && combined.count <= maximum + 28, "Invalid sealed key size")
    let box = try AES.GCM.SealedBox(combined: combined)
    return try withBytes(count: combined.count - 28) { bytes in
      #if compiler(>=6.4)
        if #available(macOS 27, *) {
          let tag = box.tag
          _ = box.ciphertext.copyBytes(to: bytes)
          var message = MutableRawSpan(_unsafeBytes: bytes)
          try AES.GCM.open(
            inPlace: &message, using: key, nonce: box.nonce,
            authenticating: binding.bytes, tag: tag.bytes)
          return try body(bytes)
        }
      #endif
      // Older CryptoKit only returns Data. Clear the temporary before invoking the caller.
      do {
        var plain = try AES.GCM.open(box, using: key, authenticating: binding)
        defer { plain.withUnsafeMutableBytes { wipe($0) } }
        _ = plain.copyBytes(to: bytes)
      }
      return try body(bytes)
    }
  }
}

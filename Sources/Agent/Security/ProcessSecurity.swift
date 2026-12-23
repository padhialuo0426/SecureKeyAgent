// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Security

struct ProcessSecurity {
  let hash: Data
  let hardened: Bool
  let adHoc: Bool

  static func inspect(pid: pid_t? = nil, audit: Data? = nil) throws -> ProcessSecurity {
    let flags = SecCSFlags(rawValue: 0)
    var guest: SecCode?
    if let pid {
      var attrs: [String: Any] = [kSecGuestAttributePid as String: NSNumber(value: pid)]
      if let audit { attrs = [kSecGuestAttributeAudit as String: audit] }
      try require(
        SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, flags, &guest) == errSecSuccess,
        "Cannot identify caller")
    } else {
      try require(
        SecCodeCopySelf(flags, &guest) == errSecSuccess, "Cannot identify running program")
    }
    var image: SecStaticCode?
    var details: CFDictionary?
    guard let guest, SecCodeCheckValidity(guest, flags, nil) == errSecSuccess,
      SecCodeCopyStaticCode(guest, flags, &image) == errSecSuccess, let image,
      SecCodeCopySigningInformation(image, flags, &details) == errSecSuccess,
      let values = details as? [String: Any],
      let hash = values[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty,
      let options = values[kSecCodeInfoFlags as String] as? NSNumber
    else {
      throw Failure("Invalid code signature")
    }
    // SecCode.h CodeDirectory flags: kSecCodeSignatureRuntime, kSecCodeSignatureAdhoc.
    return ProcessSecurity(
      hash: hash, hardened: options.uint32Value & 0x10000 != 0,
      adHoc: options.uint32Value & 0x2 != 0)
  }

  static func validateParent() throws {
    let parent = getppid()
    try require(
      parent > 1
        && URL(fileURLWithPath: try parentPath()).resolvingSymlinksInPath().path == executable.path,
      "Invalid worker caller")
    let caller = try inspect(pid: parent)
    let worker = try inspect()
    try require(
      caller.hash == worker.hash && getppid() == parent,
      "Worker and agent signatures differ. Restart the agent.")
  }

  static func report() throws {
    let code = try inspect()
    var limit = rlimit()
    try require(
      getrlimit(RLIMIT_CORE, &limit) == 0 && limit.rlim_cur == 0 && limit.rlim_max == 0,
      "Core dumps enabled")
    try LockedMemory.withBytes(count: LockedMemory.maximum) { bytes in
      bytes.initializeMemory(as: UInt8.self, repeating: 0xa5)
      LockedMemory.wipe(bytes)
      try require(bytes.allSatisfy { $0 == 0 }, "Buffer wipe failed")
    }
    try run(executable.path, ["_verify-parent"], limit: 5)
    out("Worker parent signature: matched")
    out("Code signature: valid (\(code.adHoc ? "ad hoc" : "certificate"))")
    out("Hardened Runtime: \(code.hardened ? "enabled" : "disabled")")
    out("Core dumps: disabled")
    out("mlock + memset_s: verified (64 KiB)")
    #if compiler(>=6.4)
      if #available(macOS 27, *) {
        out("SSH AES-GCM: in place")
        return
      }
    #endif
    out("SSH AES-GCM: temporary CryptoKit Data")
  }
}

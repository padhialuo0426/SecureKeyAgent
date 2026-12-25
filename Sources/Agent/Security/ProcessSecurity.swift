// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Security

#if canImport(KeyModel)
  import KeyModel
#endif

struct ProcessSecurity {
  let hash: Data
  let hardened: Bool
  let adHoc: Bool
  let signerSummary: String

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
      SecCodeCopySigningInformation(image, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
        == errSecSuccess,
      let values = details as? [String: Any],
      let hash = values[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty,
      let options = values[kSecCodeInfoFlags as String] as? NSNumber
    else {
      throw Failure("Invalid code signature")
    }
    // SecCode.h CodeDirectory flags: kSecCodeSignatureRuntime, kSecCodeSignatureAdhoc.
    let isAdHoc = options.uint32Value & 0x2 != 0
    let summary: String
    if isAdHoc {
      summary = "Ad-hoc"
    } else if let certs = values[kSecCodeInfoCertificates as String] as? [SecCertificate],
      let leaf = certs.first
    {
      let cn = (SecCertificateCopySubjectSummary(leaf) as String?) ?? "Certificate"
      if let team = values[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty {
        summary = "\(cn) (\(team))"
      } else {
        summary = cn
      }
    } else {
      summary = "Certificate"
    }
    return ProcessSecurity(
      hash: hash, hardened: options.uint32Value & 0x10000 != 0,
      adHoc: isAdHoc, signerSummary: summary)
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

  private static func probeCommandOutput(_ path: String, _ args: [String]) -> String? {
    guard fm.isExecutableFile(atPath: path) else { return nil }
    let p = Process()
    let outPipe = Pipe()
    let errPipe = Pipe()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    p.environment = ["PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"]
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = outPipe
    p.standardError = errPipe
    do {
      try p.run()
      let data = outPipe.fileHandleForReading.readDataToEndOfFile()
      _ = errPipe.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      return String(decoding: data, as: UTF8.self)
    } catch {
      return nil
    }
  }

  static func collectHealth() throws -> SecurityHealth {
    let code = try inspect()
    let sipText = probeCommandOutput("/usr/bin/csrutil", ["status"])
    let sipEnabled: Bool? =
      sipText.map { $0.localizedCaseInsensitiveContains("enabled") && !$0.localizedCaseInsensitiveContains("disabled") }
    let fvText = probeCommandOutput("/usr/bin/fdesetup", ["status"])
    let fileVaultEnabled: Bool? =
      fvText.map { $0.localizedCaseInsensitiveContains("FileVault is On") }

    let keychainSSH = (try? SSHKeychain.names().count) ?? 0
    let legacySSH = ((try? KeyManagerCLI.entries(NamedSSH.root)) ?? []).filter { name in
      guard let id = try? NamedSSH.read(name) else { return false }
      return !id.algorithm.hasPrefix("sk-")
    }.count

    let gpgKeys = (try? GPGKey.list()) ?? []
    let keychainGPG = gpgKeys.filter {
      !$0.grips.isEmpty && GPGKeychain.find(grips: $0.grips) != nil
    }.count
    let enclaveCount = ((try? KeyManagerCLI.entries(EnclaveKey.folder, extension: ".json")) ?? []).count

    return SecurityHealth(
      signatureMode: code.adHoc ? "ad-hoc" : "certificate",
      signerSummary: code.signerSummary,
      hardenedRuntime: code.hardened,
      sipEnabled: sipEnabled,
      fileVaultEnabled: fileVaultEnabled,
      keychainSSHCount: keychainSSH,
      legacyDiskSSHCount: legacySSH,
      keychainGPGCount: keychainGPG,
      enclaveCount: enclaveCount
    )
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
    out("Code signature: valid (\(code.adHoc ? "ad hoc" : "certificate: " + code.signerSummary))")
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

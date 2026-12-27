// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

// Helpers are short-lived invocations of the same executable via a private symlink.
@_silgen_name("proc_pidpath") private func pidPath(
  _ pid: Int32, _ buf: UnsafeMutableRawPointer, _ size: UInt32
) -> Int32
func parentPath() throws -> String { try processPath(getppid()) }
func processPath(_ pid: pid_t) throws -> String {
  var buf = [CChar](repeating: 0, count: 4096)
  try require(pidPath(pid, &buf, 4096) > 0, "Parent unavailable")
  return String(
    decoding: buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
}
struct Envelope: Codable, Equatable {
  let key: Data
  let ct: Data
  var deviceOwner: Bool? = nil
  var sealedSecret: Data? = nil
  static func fileProtection() throws -> Self {
    #if INTEGRATION_FIXTURE
      return Envelope(key: Data(), ct: Data(repeating: 7, count: 32), deviceOwner: true)
    #else
      let key = try WrappingKey(accessControl: policy())
      let pair = try key.publicKey.encapsulate()
      return Envelope(key: key.dataRepresentation, ct: pair.encapsulated, deviceOwner: true)
    #endif
  }
  func unlockFile(
    reason: String, binding: Data, approval: SigningAuthorization? = nil,
    context: LAContext? = nil
  ) throws -> SymmetricKey {
    #if INTEGRATION_FIXTURE
      try require(
        key.isEmpty
          && fm.fileExists(atPath: vault.appendingPathComponent("fixture-approved").path),
        "Fixture denied")
      let fixtureKey = SymmetricKey(data: ct)
      if let sealedSecret {
        return try Envelope.recover(sealedSecret, with: fixtureKey, binding: binding)
      }
      return fixtureKey
    #else
      return try unlock(
        reason: reason,
        binding: binding, approval: approval, context: context)
    #endif
  }
}
enum Passphrase: String {
  case ssh = "SSH"
  func emitJob(
    _ key: SymmetricKey, to fd: Int32 = STDOUT_FILENO, beforeWrite: () throws -> Void = {}
  ) throws {
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && [S_IFIFO, S_IFSOCK].contains(s.st_mode & S_IFMT),
      "Expected a private pipe")
    let hex = Array("0123456789abcdef".utf8)
    try LockedMemory.withBytes(count: 65) { bytes in
      try require(bytes.baseAddress != nil, "Buffer unavailable")
      key.withUnsafeBytes { raw in
        for i in 0..<32 {
          bytes[2 * i] = hex[Int(raw[i] >> 4)]
          bytes[2 * i + 1] = hex[Int(raw[i] & 15)]
        }
      }
      bytes[64] = 10
      try beforeWrite()
      try BoundedIO.send(
        UnsafeRawBufferPointer(bytes), to: fd, until: .now.advanced(by: .seconds(3)))
    }
  }
}
func pinentry() throws {
  let agent = URL(fileURLWithPath: try GPGTools.path("gpg-agent"))
  try require(
    URL(fileURLWithPath: parentPath()).resolvingSymlinksInPath().path == agent.path,
    "Untrusted caller")
  out("OK SecureKeyAgent")
  while let line = readLine() {
    let cmd = line.split(separator: " ").first ?? ""
    switch cmd {
    case "GETPIN", "CONFIRM":
      do {
        try GPGPinentry.request(confirmation: cmd == "CONFIRM")
        out("OK")
      } catch { out("ERR 83886179 Canceled") }
      return
    case "BYE":
      out("OK")
      return
    case "GETINFO" where line == "GETINFO pid":
      out("D \(getpid())")
      out("OK")
    case "OPTION", "RESET", "SETDESC", "SETPROMPT", "SETTITLE", "SETOK", "SETCANCEL", "SETERROR",
      "SETKEYINFO", "SETREPEAT", "SETREPEATERROR", "SETQUALITYBAR", "SETQUALITYBAR_TT", "SETGENPIN",
      "SETGENPIN_TT":
      out("OK")
    default: out("ERR 67109139 Unknown command")
    }
  }
}

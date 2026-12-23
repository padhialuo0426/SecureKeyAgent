// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Darwin
import Foundation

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
  func unlockFile(reason: String, binding: Data, approval: SigningAuthorization? = nil) throws
    -> SymmetricKey
  {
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
        binding: binding, approval: approval)
    #endif
  }
}
enum Passphrase: String {
  case ssh = "SSH"
  case gpg = "GPG"
  var file: URL { vault.appendingPathComponent(rawValue + ".json") }
  func initialize() throws {
    if fm.fileExists(atPath: file.path) {
      try regular(file)
      return
    }
    let box = try Envelope.fileProtection()
    try JSONEncoder().encode(box).write(to: file, options: .withoutOverwriting)
  }
  private func secret(approval: SigningAuthorization?, reason: String?) throws -> SymmetricKey {
    try regular(file)
    let box = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: file))
    let raw = try box.unlockFile(
      reason: reason ?? (self == .ssh ? TouchIDPrompt.legacySSH : .gpg).reason(), binding: binding,
      approval: approval)
    // The v1 domain is part of the original key format. Renaming it changes the passphrase.
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: raw, info: Data("TouchBridge/1/\(rawValue)".utf8), outputByteCount: 32)
  }
  func emit(
    to destination: Int32 = STDOUT_FILENO, approval: SigningAuthorization? = nil,
    reason: String? = nil, beforeWrite: () throws -> Void = {}
  ) throws {
    try emitBytes(approval: approval, destination: destination, beforeWrite: beforeWrite) {
      try secret(approval: approval, reason: reason)
    }
  }
  func emitJob(
    _ key: SymmetricKey, to fd: Int32 = STDOUT_FILENO, beforeWrite: () throws -> Void = {}
  ) throws {
    try emitBytes(approval: nil, destination: fd, beforeWrite: beforeWrite) { key }
  }
  private func emitBytes(
    approval: SigningAuthorization?, destination: Int32, beforeWrite: () throws -> Void,
    derive: () throws -> SymmetricKey
  ) throws {
    var s = stat()
    try require(
      fstat(destination, &s) == 0 && [S_IFIFO, S_IFSOCK].contains(s.st_mode & S_IFMT),
      "Expected a private pipe")
    let hex = Array("0123456789abcdef".utf8)
    let offset = self == .gpg ? 2 : 0
    try LockedMemory.withBytes(count: 65 + offset) { bytes in
      let key = try derive()
      try require(bytes.baseAddress != nil, "Buffer unavailable")
      if offset == 2 {
        bytes[0] = 68
        bytes[1] = 32
      }
      key.withUnsafeBytes { raw in
        for i in 0..<32 {
          bytes[offset + 2 * i] = hex[Int(raw[i] >> 4)]
          bytes[offset + 2 * i + 1] = hex[Int(raw[i] & 15)]
        }
      }
      bytes[offset + 64] = 10
      try beforeWrite()
      try approval?.check()
      try BoundedIO.send(
        UnsafeRawBufferPointer(bytes), to: destination, until: .now.advanced(by: .seconds(3)))
    }
  }
}
func askpass() throws {
  let parent = getppid()
  let path = try parentPath()
  guard ["/usr/bin/ssh-add", "/usr/bin/ssh-keygen"].contains(path),
    let grand = TerminalSession.info(parent)?.kp_eproc.e_ppid,
    try ProcessSecurity.inspect(pid: grand).hash == ProcessSecurity.inspect().hash,
    TerminalSession.info(parent)?.kp_eproc.e_ppid == grand, getppid() == parent
  else { throw Failure("Untrusted caller") }
  if path == "/usr/bin/ssh-add",
    ProcessInfo.processInfo.environment["SKA_FILE_APPROVAL"] == "1"
  {
    return try GPGPinentry.request()
  }
  if path == "/usr/bin/ssh-keygen",
    ProcessInfo.processInfo.environment["SKA_IMPORT_PASSPHRASE"] == "1"
  {
    return try GPGPinentry.request(waitForSocket: true)
  }
  let state = try PolicyStore.load()
  try state.permit("local/identity")
  let reason: String?
  if path == "/usr/bin/ssh-keygen",
    let destination = ProcessInfo.processInfo.environment["SKA_EXPORT_DESTINATION"]
  {
    try require(
      !destination.isEmpty
        && !destination.unicodeScalars.contains(where: {
          CharacterSet.controlCharacters.contains($0)
        }), "Invalid export destination")
    reason = TouchIDPrompt.export(
      "identity", try SSHAgent.localIdentity().fingerprint, destination
    ).reason()
  } else {
    reason = nil
  }
  try Passphrase.ssh.emit(reason: reason, beforeWrite: { try PolicyStore.check(state) })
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

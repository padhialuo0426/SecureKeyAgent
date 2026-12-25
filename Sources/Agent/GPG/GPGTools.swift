// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Security

#if canImport(KeyModel)
  import KeyModel
#endif

enum GPGTools {
  // Resolve and verify once per process, then require the same signed image
  // on subsequent requests. Homebrew updates require restarting the broker.
  struct Image: Equatable, Sendable {
    let path: String
    let hash: Data
  }
  private static let originalClient = try? image("gpg")
  // Production builds trust only the bundled GnuPG binary so an unhardened
  // Homebrew binary cannot be injected via DYLD_INSERT_LIBRARIES.
  private static let externalClient: Image? =
    ManagerBuild.production ? nil : (try? image("gpg", from: nil))
  private static let originalAgent = try? image("gpg-agent")
  static func validateArguments(_ args: [String]) throws {
    let managed = [
      "homedir", "options", "agent-program", "pinentry-mode", "passphrase",
      "passphrase-file", "passphrase-fd", "passphrase-repeat", "exec-path",
      "autostart", "command-fd", "command-file", "override-session-key", "status-file",
    ]
    for arg in args.prefix(while: { $0 != "--" }) where arg.hasPrefix("--") {
      let key = arg.dropFirst(2).prefix(while: { $0 != "=" })
      try require(
        !key.isEmpty && !managed.contains(where: { $0.hasPrefix(key) }),
        "GPG option conflicts with the managed keyring")
    }
  }
  static func path(_ name: String) throws -> String {
    let checked = try image(name)
    try require(
      checked == (name == "gpg" ? originalClient : originalAgent),
      "GnuPG executable changed; restart required")
    return checked.path
  }
  static func clientMatches(_ peer: SigningPeer) throws -> Bool {
    let actual = try URL(fileURLWithPath: processPath(peer.pid)).resolvingSymlinksInPath().path
    let code = try peer.identity.verifiedCode()
    let selfCode = try ProcessSecurity.inspect()
    if !selfCode.adHoc && !code.hardened {
      return false
    }
    let trusted = [originalClient, externalClient].compactMap { $0 }.contains {
      $0.path == actual && $0.hash == code.hash
    }
    return trusted && peer.alive
  }
  static func verifyAgent(_ backend: Process) throws {
    let selfCode = try ProcessSecurity.inspect()
    let agentCode = try ProcessSecurity.inspect(pid: backend.processIdentifier)
    try require(
      backend.isRunning
        && agentCode.hash == originalAgent?.hash
        && (selfCode.adHoc || agentCode.hardened)
        && backend.isRunning, "GnuPG agent identity changed")
  }
  private static func image(_ name: String, from bundle: URL? = bundledTools) throws -> Image {
    try require(["gpg", "gpg-agent"].contains(name), "Unexpected GnuPG program")
    let url = (bundle?.appendingPathComponent(name) ?? URL(fileURLWithPath: binaryDir + name))
      .resolvingSymlinksInPath()
    let bin = url.deletingLastPathComponent()
    if let bundle {
      try require(
        url.path == bundle.appendingPathComponent(name).path, "Unexpected bundled GnuPG path")
    } else {
      try require(
        url.lastPathComponent == name && bin.lastPathComponent == "bin"
          && bin.deletingLastPathComponent().deletingLastPathComponent().path
            == "/opt/homebrew/Cellar/gnupg",
        "GnuPG must resolve to its Homebrew installation")
    }
    var entry = stat()
    for file in [url, bin, bin.deletingLastPathComponent()] {
      try require(
        lstat(file.path, &entry) == 0 && [0, geteuid()].contains(entry.st_uid)
          && entry.st_mode & 0o022 == 0, "Unsafe permissions in GnuPG installation")
    }
    var exe: SecStaticCode?
    let flags = SecCSFlags(rawValue: 0)
    guard SecStaticCodeCreateWithPath(url as CFURL, flags, &exe) == errSecSuccess,
      let exe, SecStaticCodeCheckValidity(exe, flags, nil) == errSecSuccess
    else { throw Failure("Invalid GnuPG signature") }
    var details: CFDictionary?
    guard SecCodeCopySigningInformation(exe, flags, &details) == errSecSuccess,
      let values = details as? [String: Any],
      let hash = values[kSecCodeInfoUnique as String] as? Data,
      !hash.isEmpty
    else { throw Failure("Cannot verify GnuPG image") }
    return Image(path: url.path, hash: hash)
  }
}

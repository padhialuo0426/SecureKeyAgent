// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum PrivateExport {
  static func main(_ args: [String]) throws {
    guard args.count == 5, args[0] == "plaintext",
      let key = try KeyManagerCLI.inventory().keys.first(where: {
        $0.id == args[1] && $0.fingerprint == args[2]
      }),
      key.canExportPrivate,
      key.exportArguments(
        plain: args[0] == "plaintext", confirmation: args.count == 5 ? args[4] : "", path: args[3])
        == ["_export"] + args
    else { throw Failure("Private export not available or confirmation mismatch") }
    #if !INTEGRATION_FIXTURE
      try DesktopGrant.verifyParent(of: getpid())
    #endif
    let path = URL(fileURLWithPath: args[3]).standardizedFileURL
    let folder = path.deletingLastPathComponent().resolvingSymlinksInPath()
    try require(
      folder.path != vault.resolvingSymlinksInPath().path
        && !folder.path.hasPrefix(vault.resolvingSymlinksInPath().path + "/"),
      "Save outside the active library")
    try SSHExport.withDestination(path.path) { destination, write in
      let rules = try PolicyStore.load()
      func save(_ bytes: UnsafeMutableRawBufferPointer) throws {
        try PolicyStore.check(rules)
        try require(
          isPlain(UnsafeRawBufferPointer(bytes)),
          "This OpenSSH file has its own passphrase. Choose encrypted database instead.")
        try write(UnsafeRawBufferPointer(bytes))
      }
      if key.protection == "ssh" {
        let record = try SSHKeychain.read(key.name)
        try require(record.identity.fingerprint == key.fingerprint, "Identity changed")
        try record.withOpenedKey(for: .export(destination), save)
        return
      }
      let local = key.protection == "local"
      let id = try local ? SSHAgent.localIdentity() : NamedSSH.read(key.name)
      try require(
        id.fingerprint == key.fingerprint && !id.algorithm.hasPrefix("sk-"),
        "Hardware identity or key changed")
      try rules.permit(local ? "local/identity" : id.namedTarget)
      let original =
        try local ? identity : NamedSSH.directory(key.name).appendingPathComponent("identity")
      try SSHAgent.encrypted(original)
      // Decrypt a temporary copy inside the private 0700 vault before writing the
      // destination through SSHExport.withDestination (0600 + cleared ACLs + O_EXCL).
      try secureDirectory(vault)
      let scratch = vault.appendingPathComponent(".export-" + UUID().uuidString, isDirectory: true)
      try require(mkdir(scratch.path, 0o700) == 0, "Cannot prepare export location")
      defer { try? fm.removeItem(at: scratch) }
      let copy = scratch.appendingPathComponent("identity")
      try fm.copyItem(at: original, to: copy)
      try regular(copy)
      var env = childEnv
      env["SKA_EXPORT_DESTINATION"] = destination
      if !local {
        env["SKA_NAMED"] = key.name
        env["SSH_ASKPASS"] = try helper("named-askpass").path
      }
      try run(
        "/usr/bin/ssh-keygen", ["-q", "-p", "-N", "", "-f", copy.path], env: env, limit: 180,
        quiet: true)
      let current = try local ? SSHAgent.localIdentity() : NamedSSH.read(key.name)
      try require(current == id, "Key changed during approval")
      try SSHImport.withFile(copy, save)
    }
  }
  private static func isPlain(_ bytes: UnsafeRawBufferPointer) -> Bool {
    let header = "-----BEGIN OPENSSH PRIVATE KEY-----\n".utf8.count
    guard bytes.count >= header + 44,
      let prefix = Data(base64Encoded: Data(bytes.dropFirst(header).prefix(44)))
    else { return false }
    let none = SSHFrame.field(Data("none".utf8))
    return prefix.starts(with: Data("openssh-key-v1\0".utf8) + none + none)
  }
}

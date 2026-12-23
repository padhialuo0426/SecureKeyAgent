// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum SSHRevocation {
  // A KRL is public metadata. It takes effect only where an administrator installs it.
  static func export(_ id: String, fingerprint: String, path: String) throws {
    guard
      let key = try KeyManagerCLI.inventory().keys.first(where: {
        $0.provider == .ssh && $0.id == id && $0.fingerprint == fingerprint
      })
    else { throw Failure("SSH identity changed") }
    let fields = String(decoding: try KeyManagerCLI.exported(key), as: UTF8.self).split(
      whereSeparator: \.isWhitespace)
    guard fields.count >= 2, let blob = Data(base64Encoded: String(fields[1])),
      blob.starts(with: SSHFrame.field(Data(fields[0].utf8))),
      KeyManagerCLI.fingerprint(blob) == fingerprint
    else { throw Failure("SSH public key changed") }
    let folder = URL(fileURLWithPath: path).standardizedFileURL.deletingLastPathComponent()
      .resolvingSymlinksInPath().path
    let root = vault.resolvingSymlinksInPath().path
    try require(
      folder != root && !folder.hasPrefix(root + "/"), "Choose a location outside the key library")
    let dir = URL.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot prepare KRL")
    defer { try? fm.removeItem(at: dir) }
    let pub = dir.appendingPathComponent("identity.pub")
    let krl = dir.appendingPathComponent("revoked.krl")
    try Data((fields.prefix(2).joined(separator: " ") + "\n").utf8).write(
      to: pub, options: .withoutOverwriting)
    try run("/usr/bin/ssh-keygen", ["-q", "-k", "-f", krl.path, pub.path])
    try run("/usr/bin/ssh-keygen", ["-Q", "-l", "-f", krl.path], quiet: true)
    let bytes = try Data(contentsOf: krl)
    try SSHExport.withDestination(path) { _, write in try bytes.withUnsafeBytes(write) }
  }
}

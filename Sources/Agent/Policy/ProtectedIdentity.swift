// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation

/// The stored grant is bound to the exact protected record and operation selector.
/// Management, export and pair checks always use the original owner authorization.
struct ProtectedIdentity {
  let target: String
  let owner: Envelope
  let domain: Data
  let binding: Data

  init(target: String, file: URL, domain: Data, grips: [String] = []) throws {
    try regular(file)
    let data = try Data(contentsOf: file)
    self.target = target
    self.domain = domain
    owner = try JSONDecoder().decode(Envelope.self, from: data)
    binding =
      Data(("SecureKeyAgent/auto/v1/" + target + "/" + grips.joined(separator: "+")).utf8)
      + Data(SHA256.hash(data: data))
  }
  static func ssh(_ id: SSHIdentity, local: Bool) throws -> Self {
    if local {
      return try Self(
        target: "local/identity", file: Passphrase.ssh.file, domain: Passphrase.ssh.binding)
    }
    return try Self(
      target: "named/" + id.fingerprint,
      file: NamedSSH.directory(id.name).appendingPathComponent("envelope"),
      domain: Data(("SecureKeyAgent/named/v1/" + id.name).utf8))
  }
  static func gpg(_ key: GPGKey) throws -> Self {
    try Self(
      target: key.target, file: Passphrase.gpg.file, domain: Passphrase.gpg.binding,
      grips: key.grips)
  }

  func authorizeUse(label: String, temporary: SigningAuthorization? = nil) throws -> SymmetricKey {
    try owner.unlockFile(
      reason: Automation.prompt(label, persistent: temporary == nil), binding: domain,
      approval: temporary)
  }
}

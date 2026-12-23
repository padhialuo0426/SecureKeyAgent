// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import LocalAuthentication
import Security

extension Envelope {
  // Old items have no policy marker. The Secure Enclave key's ACL is authoritative.
  var description: String { deviceOwner == true ? "device owner" : "original Touch ID" }

  func unlock(reason: String, binding: Data, approval: SigningAuthorization? = nil) throws
    -> SymmetricKey
  {
    func decapsulate(_ ctx: LAContext) throws -> SymmetricKey {
      try WrappingKey(dataRepresentation: key, authenticationContext: ctx).decapsulate(ct)
    }
    let secret: SymmetricKey
    if let approval {
      try approval.check()
      approval.context.localizedReason = reason
      secret = try decapsulate(approval.context)
      try approval.approved()
    } else {
      secret = try authorize(reason, decapsulate)
    }
    guard let sealedSecret else { return secret }
    return try Self.recover(sealedSecret, with: secret, binding: binding)
  }

  static func recover(_ data: Data, with key: SymmetricKey, binding: Data) throws -> SymmetricKey {
    try LockedMemory.withOpened(data, using: key, binding: binding) { bytes in
      try require(bytes.count == 32, "Invalid wrapping secret")
      return SymmetricKey(data: UnsafeRawBufferPointer(bytes))
    }
  }

}

extension Passphrase {
  var binding: Data { Data("SecureKeyAgent/owner/v1/\(rawValue)".utf8) }
}
enum OwnerAuthentication {
  static func status() throws {
    let ctx = LAContext()
    for (name, option) in [
      ("Owner authentication", LAPolicy.deviceOwnerAuthentication),
      ("Touch ID", .deviceOwnerAuthenticationWithBiometrics),
      ("Apple Watch", .deviceOwnerAuthenticationWithCompanion),
    ] {
      out(name + ": " + (ctx.canEvaluatePolicy(option, error: nil) ? "available" : "unavailable"))
    }
    ctx.invalidate()
    for name in try SSHKeychain.names() {
      let id = try SSHKeychain.read(name)
      out("SSH \(name): \(id.wrapped.description)")
    }
    for pass in [Passphrase.ssh, .gpg] where fm.fileExists(atPath: pass.file.path) {
      try regular(pass.file)
      let box = try JSONDecoder().decode(Envelope.self, from: Data(contentsOf: pass.file))
      out("Local \(pass.rawValue): \(box.description)")
    }
  }
}

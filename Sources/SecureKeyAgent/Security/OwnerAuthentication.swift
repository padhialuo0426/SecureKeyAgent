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

  func upgraded(label: String, binding: Data) throws -> Envelope {
    try require(deviceOwner == nil && sealedSecret == nil, "No upgrade needed")
    let original = try unlock(reason: TouchIDPrompt.upgrade(label).reason(), binding: binding)
    let replacement = try WrappingKey(accessControl: policy())
    let pair = try replacement.publicKey.encapsulate()
    let sealed = try original.withUnsafeBytes { raw in
      try LockedMemory.withBytes(count: raw.count) { buffer in
        buffer.copyMemory(from: raw)
        return try LockedMemory.seal(buffer, using: pair.sharedSecret, binding: binding)
      }
    }
    let next = Envelope(
      key: replacement.dataRepresentation, ct: pair.encapsulated, deviceOwner: true,
      sealedSecret: sealed)
    // Verify the serialized representation before replacing the only persistent record.
    let check = try JSONDecoder().decode(Envelope.self, from: JSONEncoder().encode(next))
    try requireInteraction { ctx in
      _ = try WrappingKey(dataRepresentation: check.key, authenticationContext: ctx).decapsulate(
        check.ct)
    }
    let recovered = try check.unlock(
      reason: TouchIDPrompt.confirmUpgrade(label).reason(), binding: binding)
    try require(recovered == original, "New protection did not recover the original key")
    return check
  }
}

extension Passphrase {
  var binding: Data { Data("SecureKeyAgent/owner/v1/\(rawValue)".utf8) }
  func upgrade() throws {
    try lock(rawValue.lowercased()) {
      let rules = try PolicyStore.load()
      if self == .ssh {
        try rules.permit("local/identity")
      } else {
        try require(
          rules.standard != .deny
            && !rules.rules.contains { $0.key.hasPrefix("gpg/") && $0.value.level == .deny },
          "Disabled GPG identities")
      }
      try regular(file)
      let previous = try Data(contentsOf: file)
      let old = try JSONDecoder().decode(Envelope.self, from: previous)
      let upgraded = try old.upgraded(label: rawValue, binding: binding)
      let next = try JSONEncoder().encode(upgraded)
      try require(Data(contentsOf: file) == previous, "Record changed; retry")
      try PolicyStore.check(rules)
      try next.write(to: file, options: .atomic)
      do {
        try require(Data(contentsOf: file) == next, "Read-back failed")
      } catch {
        try previous.write(to: file, options: .atomic)
        throw error
      }
      out("Verified and updated \(rawValue) protection")
    }
  }
}

extension SSHKeychain {
  static func upgrade(_ name: String) throws {
    try lock("ssh") {
      let old = try read(name)
      let rules = try PolicyStore.load()
      try rules.permit(old.identity.target)
      let upgraded = try old.wrapped.upgraded(label: "SSH " + name, binding: old.identity.binding)
      let next = SSHRecord(identity: old.identity, wrapped: upgraded, ciphertext: old.ciphertext)
      try require(read(name) == old, "Record changed; retry")
      func replace(_ r: SSHRecord) throws {
        let attrs = [kSecValueData as String: try JSONEncoder().encode(r)]
        try check(SecItemUpdate(query(name) as CFDictionary, attrs as CFDictionary))
      }
      try PolicyStore.check(rules)
      try replace(next)
      do {
        try require(read(name) == next, "Keychain read-back failed")
      } catch {
        try replace(old)
        throw error
      }
      out("Verified and updated SSH \(name) \(old.identity.fingerprint)")
    }
  }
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

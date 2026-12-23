// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation

/// Exposes Apple Secure Enclave P-256 signing keys directly over the OpenSSH
/// ssh-agent protocol (`ecdsa-sha2-nistp256`). Private key material stays inside
/// the Secure Enclave silicon and never enters main CPU memory.
enum EnclaveSSH {
  static let algorithm = "ecdsa-sha2-nistp256"
  static let curve = "nistp256"

  static func isEligible(_ item: EnclaveKey) -> Bool {
    item.algorithm == "p256-sign" && item.publicBytes.count == 65 && item.publicBytes.first == 0x04
  }

  static func identity(for item: EnclaveKey) throws -> SSHIdentity {
    try require(isEligible(item), "Only Secure Enclave P-256 signing keys support SSH")
    let blob =
      SSHFrame.field(Data(algorithm.utf8))
      + SSHFrame.field(Data(curve.utf8))
      + SSHFrame.field(item.publicBytes)
    let id = SSHIdentity(name: item.name, algorithm: algorithm, blob: blob)
    try id.validate()
    return id
  }

  static func publicLine(for item: EnclaveKey) throws -> String {
    try identity(for: item).line
  }

  /// Encodes an unsigned big-endian integer as an SSH RFC 4251 mpint.
  static func mpint(_ raw: Data) -> Data {
    let trimmed = raw.drop(while: { $0 == 0 })
    guard let first = trimmed.first else { return Data() }
    if first & 0x80 != 0 {
      return Data([0]) + trimmed
    }
    return Data(trimmed)
  }

  /// Encodes a 64-byte raw ECDSA P-256 signature (`r || s`) into an
  /// SSH_AGENT_SIGN_RESPONSE (type 14) packet.
  static func encodeSignResponse(rawSignature: Data) throws -> Data {
    try require(rawSignature.count == 64, "Invalid P-256 signature length")
    let r = mpint(Data(rawSignature.prefix(32)))
    let s = mpint(Data(rawSignature.dropFirst(32)))
    let sigBlob = SSHFrame.field(r) + SSHFrame.field(s)
    let envelope = SSHFrame.field(Data(algorithm.utf8)) + SSHFrame.field(sigBlob)
    return Data([14]) + SSHFrame.field(envelope)
  }

  /// Parses an SSH_AGENTC_SIGN_REQUEST (type 13) packet and extracts the
  /// requested key blob and payload to sign.
  static func parseSignRequest(_ packet: Data) throws -> (blob: Data, message: Data) {
    try require(packet.first == 13 && packet.count >= 13, "Invalid SSH sign request")
    let keyLen = SSHFrame.length(packet.dropFirst())
    try require(keyLen > 0 && keyLen <= 8192 && packet.count >= 5 + keyLen + 8, "Invalid key blob")
    let blob = Data(packet.dropFirst(5).prefix(keyLen))
    let tail = packet.dropFirst(5 + keyLen)
    let msgLen = SSHFrame.length(tail)
    try require(msgLen == tail.count - 8, "Invalid sign payload length")
    let flags = SSHFrame.length(tail.suffix(4))
    try require(flags == 0, "Unexpected SSH sign flags for ECDSA")
    let message = Data(tail.dropFirst(4).prefix(msgLen))
    return (blob, message)
  }

  /// Signs an SSH_AGENTC_SIGN_REQUEST directly inside the Secure Enclave.
  static func sign(_ item: EnclaveKey, identity: SSHIdentity, packet: Data) throws -> Data {
    let rules = try PolicyStore.load()
    try rules.permit(item.target)
    let current = try EnclaveKey.read(item.name)
    try require(current.publicBytes == item.publicBytes && current.handle == item.handle, "Hardware key changed")
    let (blob, message) = try parseSignRequest(packet)
    try require(blob == identity.blob, "SSH key mismatch")

    let reason = TouchIDPrompt.ssh(item.name, identity.fingerprint).reason()
    let rawSig: Data = try authorize(reason) { ctx in
      let key = try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: current.handle, authenticationContext: ctx)
      let signature = try key.signature(for: message)
      let pub = try P256.Signing.PublicKey(x963Representation: current.publicBytes)
      try require(pub.isValidSignature(signature, for: message), "Hardware signature self-check failed")
      return signature.rawRepresentation
    }
    try PolicyStore.check(rules)
    return try encodeSignResponse(rawSignature: rawSig)
  }

  /// Lists all eligible Secure Enclave P-256 signing keys in the vault.
  static func allKeys() -> [(EnclaveKey, SSHIdentity)] {
    guard let names = try? KeyManagerCLI.entries(EnclaveKey.folder, extension: ".json") else {
      return []
    }
    var result: [(EnclaveKey, SSHIdentity)] = []
    for name in names {
      guard let item = try? EnclaveKey.read(name), isEligible(item),
        let id = try? identity(for: item)
      else { continue }
      result.append((item, id))
    }
    return result
  }
}

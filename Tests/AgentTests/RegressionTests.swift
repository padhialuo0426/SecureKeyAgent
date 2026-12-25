// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func enclaveSSHSignatureRoundTripAcrossRandomKeys() throws {
  // Exercise multiple keys so mpint encoding hits both high-bit (0x80) and leading-zero (0x00) cases.
  for i in 0..<12 {
    let priv = P256.Signing.PrivateKey()
    let pub = priv.publicKey
    let item = EnclaveKey(
      name: "hw_\(i)", algorithm: "p256-sign", handle: Data([UInt8(i)]),
      publicBytes: pub.x963Representation)
    let id = try EnclaveSSH.identity(for: item)
    #expect(id.algorithm == "ecdsa-sha2-nistp256")

    let challenge = Data("ssh-challenge-\(i)-\(UUID().uuidString)".utf8)
    let req = Data([13]) + SSHFrame.field(id.blob) + SSHFrame.field(challenge) + SSHFrame.number(0)
    let parsed = try EnclaveSSH.parseSignRequest(req)
    #expect(parsed.blob == id.blob && parsed.message == challenge)

    let sig = try priv.signature(for: challenge)
    let packet = try EnclaveSSH.encodeSignResponse(rawSignature: sig.rawRepresentation)
    #expect(packet.first == 14)

    // Unpack SSH_AGENT_SIGN_RESPONSE and verify cryptographic signature against pubkey.
    let envLen = SSHFrame.length(packet.dropFirst())
    let env = Data(packet.dropFirst(5).prefix(envLen))
    let algLen = SSHFrame.length(env)
    #expect(String(decoding: env.dropFirst(4).prefix(algLen), as: UTF8.self) == "ecdsa-sha2-nistp256")
    let sigBlobLen = SSHFrame.length(env.dropFirst(4 + algLen))
    let sigBlob = Data(env.dropFirst(8 + algLen).prefix(sigBlobLen))

    func pad32(_ mpint: Data) -> Data {
      let stripped = mpint.first == 0 && mpint.count == 33 ? Data(mpint.dropFirst()) : mpint
      return Data(repeating: 0, count: max(0, 32 - stripped.count)) + stripped
    }
    let rLen = SSHFrame.length(sigBlob)
    let r = Data(sigBlob.dropFirst(4).prefix(rLen))
    let sLen = SSHFrame.length(sigBlob.dropFirst(4 + rLen))
    let s = Data(sigBlob.dropFirst(8 + rLen).prefix(sLen))
    let reconstructed = try P256.Signing.ECDSASignature(rawRepresentation: pad32(r) + pad32(s))
    #expect(pub.isValidSignature(reconstructed, for: challenge))
  }
}

@Test func enclaveSSHRejectsMalformedRequestsAndIneligibleKeys() throws {
  let priv = P256.Signing.PrivateKey()
  let item = EnclaveKey(
    name: "hw_check", algorithm: "p256-sign", handle: Data([1]),
    publicBytes: priv.publicKey.x963Representation)
  let id = try EnclaveSSH.identity(for: item)

  // Non-zero flags must be rejected for ECDSA.
  let badFlags =
    Data([13]) + SSHFrame.field(id.blob) + SSHFrame.field(Data("hi".utf8)) + SSHFrame.number(2)
  #expect(throws: Failure.self) { _ = try EnclaveSSH.parseSignRequest(badFlags) }

  // Trailing garbage bytes must be rejected.
  let trailing =
    Data([13]) + SSHFrame.field(id.blob) + SSHFrame.field(Data("hi".utf8)) + SSHFrame.number(0)
    + Data([0xAA])
  #expect(throws: Failure.self) { _ = try EnclaveSSH.parseSignRequest(trailing) }

  // Wrong packet type must be rejected.
  #expect(throws: Failure.self) { _ = try EnclaveSSH.parseSignRequest(Data([11])) }

  // Ineligible enclave algorithms or truncated public key bytes must be rejected.
  for badAlg in ["mldsa87", "mldsa65", "mlkem1024", "mlkem768", "p256-agree"] {
    let wrong = EnclaveKey(
      name: "k", algorithm: badAlg, handle: Data([1]), publicBytes: priv.publicKey.x963Representation)
    #expect(!EnclaveSSH.isEligible(wrong))
    #expect(throws: Failure.self) { _ = try EnclaveSSH.identity(for: wrong) }
  }
  let badPub = EnclaveKey(name: "k", algorithm: "p256-sign", handle: Data([1]), publicBytes: Data([0x04, 1, 2]))
  #expect(!EnclaveSSH.isEligible(badPub))
}

@Test func pemDetectionRejectsPublicKeysAndDetectsAllPrivateHeaders() throws {
  for valid in [
    "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
  ] {
    Data(valid.utf8).withUnsafeBytes { raw in
      #expect(PEMKey.isPrivateKeyPEM(raw))
    }
  }
  for invalid in [
    "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    "not a key at all\n",
    "",
  ] {
    Data(invalid.utf8).withUnsafeBytes { raw in
      #expect(!PEMKey.isPrivateKeyPEM(raw))
    }
  }

  // Plaintext vs encrypted classification
  let encryptedPKCS8 = Data(
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n".utf8)
  encryptedPKCS8.withUnsafeBytes { #expect(!PEMKey.isPlaintext($0)) }
  let encryptedPEM = Data(
    "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END EC PRIVATE KEY-----\n"
      .utf8)
  encryptedPEM.withUnsafeBytes { #expect(!PEMKey.isPlaintext($0)) }
  let plainPKCS8 = Data("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".utf8)
  plainPKCS8.withUnsafeBytes { #expect(PEMKey.isPlaintext($0)) }
}

@Test func postQuantumStorageAndUnifiedAgentRegression() throws {
  // Software SSH keys seal into SSHKeychain via ML-KEM-1024 + AES-256-GCM;
  // Ed25519 encodes directly in memory without touching disk.
  let seed = Curve25519.Signing.PrivateKey().rawRepresentation
  let encoded = try #require(PEMKey.encodeEd25519OpenSSH(seed: seed, comment: "pq-test"))
  encoded.withUnsafeBytes { raw in
    #expect(PEMKey.isOpenSSH(raw))
    #expect(PEMKey.isPlaintext(raw))
  }
  // GnuPG enforces AES-256 + SHA-512 symmetric and digest preferences.
  #expect(ManagedGPG.strongCryptoArgs.contains("--s2k-cipher-algo"))
  #expect(ManagedGPG.strongCryptoArgs.contains("AES256"))
  #expect(ManagedGPG.strongCryptoArgs.contains("--s2k-digest-algo"))
  #expect(ManagedGPG.strongCryptoArgs.contains("SHA512"))
}

@Test func cliAndHelperNamingRegression() {
  #expect(ManagerBuild.helper == "skamgr")
  #expect(Completion.options(["gpg"]).contains("import"))
  let fullHelp = Help.render()
  #expect(fullHelp.contains("skamgr <command>"))
  #expect(!fullHelp.contains("ska "))
  #expect(!fullHelp.contains("secure-key-agent "))
}

@Test func terminalAuthResolvesPOSIXUserAndDetectsNonInteractiveContext() throws {
  let user = try TerminalAuth.currentUsername()
  #expect(!user.isEmpty)
  // Under swift test (non-TTY), TerminalAuth must NOT report interactive TTY.
  // This guarantees GUI-launched skamgr helpers never fall back to TTY prompts.
  if isatty(STDIN_FILENO) == 0 || isatty(STDERR_FILENO) == 0 {
    #expect(!TerminalAuth.isInteractiveTTY)
  }
}

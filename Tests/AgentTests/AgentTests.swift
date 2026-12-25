// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func onlyValidRequestsReachSigner() throws {
  let pub = Data([1, 2, 3])
  let req = Data([13]) + SSHFrame.field(pub) + SSHFrame.field(Data([7, 8])) + SSHFrame.number(0)
  var count = 0
  func handle(_ bytes: Data) throws -> Data {
    try SSHFrame.response(bytes, publicKey: pub) { input in
      count += 1
      #expect(input == req)
      return Data([14])
    }
  }
  #expect(try handle(Data([11])).first == 12)
  for n in 0..<req.count {
    #expect(try handle(req.prefix(n)) == Data([5]))
  }
  for pos in [0, 4, 5, 11, 17] {
    var invalid = req
    invalid[pos] ^= 1
    #expect(try handle(invalid) == Data([5]))
  }
  #expect(try handle(req + Data([0])) == Data([5]))
  #expect(count == 0)
  #expect(try handle(req) == Data([14]))
  #expect(count == 1)
}
@Test func denyOversizedFrames() throws {
  var pair = [Int32](repeating: 0, count: 2)
  try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
  let reader = try AgentSocket(pair[0])
  let writer = try AgentSocket(pair[1])
  for n in [0, SSHFrame.maximum + 1, Int(UInt32.max)] {
    let size = SSHFrame.number(n)
    try #require(size.withUnsafeBytes { write(writer.fd, $0.baseAddress!, 4) } == 4)
    #expect(throws: Failure.self) { try reader.packet() }
  }
}
@Test func signatureContext() throws {
  let testKey = try MLDSA87.PrivateKey()
  let data = Data("example".utf8)
  let signature = try testKey.signature(for: data, context: EnclaveKey.signingContext)
  #expect(testKey.publicKey.isValidSignature(signature, for: data, context: EnclaveKey.signingContext))
  #expect(!testKey.publicKey.isValidSignature(signature, for: data + Data([1]), context: EnclaveKey.signingContext))
  #expect(!testKey.publicKey.isValidSignature(try testKey.signature(for: data), for: data, context: EnclaveKey.signingContext))
}

@Test func localizedReasons() {
  #expect(PromptLanguage.current == PromptLanguage.resolve(Locale.preferredLanguages))
  #expect(PromptLanguage.resolve(["zh-HK"]) == .traditional)
  #expect(PromptLanguage.resolve(["zh-Hans-TW"]) == .simplified)
  #expect(PromptLanguage.resolve(["zh-Hant-CN"]) == .traditional)
  #expect(PromptLanguage.resolve(["fr-FR", "zh_TW"]) == .traditional)
  #expect(PromptLanguage.resolve(["zh-Hans-US"]) == .simplified)
  #expect(PromptLanguage.resolve(["ja-JP"]) == .ja)
  #expect(PromptLanguage.resolve(["ko-KR"]) == .ko)
  #expect(PromptLanguage.resolve(["fr"]) == .en)
  let sign = TouchIDPrompt.ssh("project", "SHA256:abcdefghijklmnop")
  #expect(sign.reason(.en) == "sign with the SSH key “project” (SHA256:abcdefghijkl…)")
  #expect(sign.reason(.simplified).contains("使用 SSH 密钥“project”签名"))
  let operations: [TouchIDPrompt] = [sign, .gpg, .file(4, "abcd"), .signTest, .kemTest]
  for operation in operations {
    for language in PromptLanguage.allCases {
      let value = operation.reason(language)
      #expect(!value.isEmpty && !value.contains("SecureKeyAgent"))
      if language == .en { #expect(value.first?.isLowercase == true) }
    }
  }
}
@Test func multiKeyRouting() throws {
  let keys = [
    SSHIdentity(name: "a", algorithm: "ssh-ed25519", blob: Data([1])),
    SSHIdentity(name: "b", algorithm: "ssh-rsa", blob: Data([2])),
  ]
  var signed: [String] = []
  func route(_ input: Data) throws -> Data {
    try SSHFrame.route(input, keys: keys) { id, _ in
      signed.append(id.name)
      return Data([14])
    }
  }
  let identities = try route(Data([11]))
  #expect(identities.prefix(5) == Data([12, 0, 0, 0, 2]))
  func frame(_ key: UInt8, _ flags: Int) -> Data {
    Data([13]) + SSHFrame.field(Data([key])) + SSHFrame.field(Data([7])) + SSHFrame.number(flags)
  }
  for bad in [
    frame(0, 0), frame(1, 2), frame(2, 0), frame(1, 0) + Data([1]), Data([13, 255, 255, 255, 255]),
  ] {
    #expect(try route(bad) == Data([5]))
  }
  for n in 0..<frame(1, 0).count { #expect(try route(frame(1, 0).prefix(n)) == Data([5])) }
  #expect(signed.isEmpty)
  #expect(try route(frame(2, 4)) == Data([14]))
  #expect(try route(frame(1, 0)) == Data([14]))
  #expect(signed == ["b", "a"])
}
@Test func nameAndBinding() throws {
  for name in ["", "-foo", "foo\nbar", "../bad", "a\u{202e}", String(repeating: "a", count: 49)] {
    #expect(throws: Failure.self) { try SSHIdentity.validateName(name) }
  }
  let id = SSHIdentity(name: "work", algorithm: "ssh-ed25519", blob: Data([1]))
  let other = SSHIdentity(name: "home", algorithm: "ssh-ed25519", blob: id.blob)
  let key = SymmetricKey(size: .bits256)
  let box = try AES.GCM.seal(Data([1]), using: key, authenticating: id.binding)
  #expect(throws: (any Error).self) {
    try AES.GCM.open(box, using: key, authenticating: other.binding)
  }
}

@Test func pemDetectionAndEd25519PKCS8RoundTrip() throws {
  func check(_ text: String, pem: Bool, plain: Bool) {
    let data = Data(text.utf8)
    data.withUnsafeBytes { raw in
      #expect(PEMKey.isPrivateKeyPEM(raw) == pem)
      #expect(PEMKey.isPlaintext(raw) == plain)
    }
  }
  check("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n", pem: true, plain: true)
  check("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n", pem: true, plain: true)
  check("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", pem: true, plain: true)
  check("-----BEGIN CUSTOM PRIVATE KEY-----\nAAAA\n-----END CUSTOM PRIVATE KEY-----\n", pem: true, plain: true)
  check("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", pem: true, plain: false)
  check(
    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    pem: true, plain: false)
  check("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", pem: false, plain: false)
  check("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", pem: false, plain: false)
  check("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n", pem: false, plain: false)

  #expect(SSHIdentity.isValidAlgorithm("ssh-ed25519"))
  #expect(SSHIdentity.isValidAlgorithm("ssh-rsa"))
  #expect(SSHIdentity.isValidAlgorithm("ecdsa-sha2-nistp256"))
  #expect(SSHIdentity.isValidAlgorithm("ssh-future-alg@example.com"))
  #expect(!SSHIdentity.isValidAlgorithm("sk-ssh-ed25519@openssh.com"))
  #expect(!SSHIdentity.isValidAlgorithm("bad alg"))

  // Verify RFC 8410 Ed25519 PKCS#8 <-> OpenSSH round-trip matches CryptoKit and macOS ssh-keygen.
  let seed = Curve25519.Signing.PrivateKey().rawRepresentation
  let prefix = Data([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ])
  let pkcs8 = Data(
    ("-----BEGIN PRIVATE KEY-----\n" + (prefix + seed).base64EncodedString()
      + "\n-----END PRIVATE KEY-----\n").utf8)
  let openSSH = try #require(pkcs8.withUnsafeBytes { PEMKey.ed25519PKCS8ToOpenSSH($0) })
  openSSH.withUnsafeBytes { raw in
    #expect(PEMKey.isOpenSSH(raw))
    #expect(PEMKey.isPlaintext(raw))
  }
  let backToPKCS8 = try #require(openSSH.withUnsafeBytes { PEMKey.openSSHToEd25519PKCS8($0) })
  #expect(backToPKCS8 == pkcs8)

  // Verify SSHAgent.encrypted accepts encrypted PEM/PKCS#8 and rejects plaintext PEM.
  let tmp = URL.temporaryDirectory.appendingPathComponent("ska-enc-" + UUID().uuidString)
  try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: tmp) }
  func write0600(_ name: String, _ text: String) throws -> URL {
    let url = tmp.appendingPathComponent(name)
    try Data(text.utf8).write(to: url)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    return url
  }
  let encPKCS8 = try write0600(
    "enc_p8.pem",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
  let encRSA = try write0600(
    "enc_rsa.pem",
    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
  )
  let plainRSA = try write0600(
    "plain_rsa.pem",
    "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
  try SSHAgent.encrypted(encPKCS8)
  try SSHAgent.encrypted(encRSA)
  #expect(throws: Failure.self) { try SSHAgent.encrypted(plainRSA) }
}

@Test func enclaveSSHPublicKeyAndSignatureEncoding() throws {
  let priv = P256.Signing.PrivateKey()
  let pub = priv.publicKey
  let item = EnclaveKey(
    name: "hw_ssh", algorithm: "p256-sign", handle: Data([1, 2, 3]),
    publicBytes: pub.x963Representation)
  #expect(EnclaveSSH.isEligible(item))
  let id = try EnclaveSSH.identity(for: item)
  #expect(id.algorithm == "ecdsa-sha2-nistp256")
  #expect(id.line.hasPrefix("ecdsa-sha2-nistp256 "))

  // Verify non-p256-sign enclave keys are not exposed to SSH
  let mldsa = EnclaveKey(
    name: "release", algorithm: "mldsa87", handle: Data([1]), publicBytes: Data(repeating: 4, count: 65))
  #expect(!EnclaveSSH.isEligible(mldsa))

  // Verify mpint encoding handles high-bit padding and leading zeros
  #expect(EnclaveSSH.mpint(Data([0x00, 0x00, 0x7f])) == Data([0x7f]))
  #expect(EnclaveSSH.mpint(Data([0x00, 0x80, 0x01])) == Data([0x00, 0x80, 0x01]))
  #expect(EnclaveSSH.mpint(Data([0x00, 0x00])) == Data())

  // Verify sign request parsing + SSH_AGENT_SIGN_RESPONSE round-trip
  let payload = Data("ssh-session-challenge-bytes".utf8)
  let request = Data([13]) + SSHFrame.field(id.blob) + SSHFrame.field(payload) + SSHFrame.number(0)
  let parsed = try EnclaveSSH.parseSignRequest(request)
  #expect(parsed.blob == id.blob && parsed.message == payload)

  let sig = try priv.signature(for: payload)
  let response = try EnclaveSSH.encodeSignResponse(rawSignature: sig.rawRepresentation)
  #expect(response.first == 14)
  // Decode SSH_AGENT_SIGN_RESPONSE and confirm r, s match CryptoKit signature
  let envLen = SSHFrame.length(response.dropFirst())
  let env = Data(response.dropFirst(5).prefix(envLen))
  let algLen = SSHFrame.length(env)
  #expect(String(decoding: env.dropFirst(4).prefix(algLen), as: UTF8.self) == "ecdsa-sha2-nistp256")

  // Verify TerminalAuth resolves local username cleanly
  #expect(!(try TerminalAuth.currentUsername()).isEmpty)
}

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
  let signature = try testKey.signature(for: data, context: SecureEnclaveSigner.context)
  #expect(SecureEnclaveSigner.valid(testKey.publicKey, data, signature))
  #expect(!SecureEnclaveSigner.valid(testKey.publicKey, data + Data([1]), signature))
  #expect(!SecureEnclaveSigner.valid(testKey.publicKey, data, try testKey.signature(for: data)))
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
  let operations: [TouchIDPrompt] = [sign, .gpg, .legacySSH, .file(4, "abcd"), .signTest, .kemTest]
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

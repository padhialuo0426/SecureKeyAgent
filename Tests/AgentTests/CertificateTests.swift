// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

private let primary = String(repeating: "A", count: 40)
private let child = String(repeating: "B", count: 40)
private func item(_ id: String, parent: String? = nil) -> KeyInfo {
  var key = KeyInfo(
    "gpg:" + id, .gpg, "demo", "OpenPGP", id, ["cert"], "gpg", "session", parent: parent)
  key.hasPrivateMaterial = true
  return key
}

@Test func revocationBindsScopeAndConfirmation() throws {
  let family = [item(primary), item(child, parent: primary)]
  let args = ["revoke", child, primary, "2", "REVOKE BBBBBBBB", child]
  let request = try CertificateManagement.Request(args)
  try request.validate(family)
  #expect(throws: Failure.self) {
    try request.validate(family + [item(String(repeating: "C", count: 40), parent: primary)])
  }
  var changed = family
  changed[1].revoked = true
  try request.verify(changed, original: family)
  #expect(throws: Failure.self) { try request.validate(changed) }
  changed[0].revoked = true
  #expect(throws: Failure.self) { try request.verify(changed, original: family) }
  for (index, bad) in [(1, "--help"), (2, primary + "\n"), (3, "3\nsave"), (4, "REVOKE AAAAAAAA")] {
    var input = args
    input[index] = bad
    #expect(throws: Failure.self) { try CertificateManagement.Request(input) }
  }
  #expect(throws: Failure.self) { try GPGTools.validateArguments(["--command-file", "commands"]) }
}

@Test func revocationFollowsPrimaryButNotSibling() throws {
  let text = """
    pub:r:255:22:123:1:0:::::cs:
    fpr:::::::::\(primary):
    grp:::::::::\(primary):
    sub:u:255:18:456:1:0:::::e:
    fpr:::::::::\(child):
    grp:::::::::\(child):
    """
  let bytes = Data(text.utf8)
  #expect(GPGKey.keys(bytes).map(\.revoked) == [true, true])
  #expect(ManagedGPG.parse(bytes, rules: AccessPolicy()).map(\.isRevoked) == [true, true])
  let subOnly = Data(
    text.replacingOccurrences(of: "pub:r", with: "pub:u").replacingOccurrences(
      of: "sub:u", with: "sub:r"
    ).utf8)
  #expect(GPGKey.keys(subOnly).map(\.revoked) == [false, true])
  #expect(ManagedGPG.parse(subOnly, rules: AccessPolicy()).map(\.isRevoked) == [false, true])
}

@Test func certificateActionsRequireUsablePrimary() {
  let sub = item(child, parent: primary)
  var owner = item(primary)
  owner.hasPrivateMaterial = false
  #expect(!CertificateOperation.expire.available(for: sub, in: [owner, sub]))
  #expect(!CertificateOperation.export.available(for: sub, in: [owner, sub]))
  owner.revocationCertificate = true
  #expect(CertificateOperation.export.available(for: owner, in: [owner, sub]))
  owner.level = "deny"
  #expect(!CertificateOperation.export.available(for: owner, in: [owner, sub]))
  #expect(!CertificateOperation.revoke.available(for: sub, in: [owner, sub]))
}

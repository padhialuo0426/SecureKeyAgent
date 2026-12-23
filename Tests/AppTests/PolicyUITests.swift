// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

private func demo(_ group: String, _ identity: String, parent: String? = nil) -> KeyInfo {
  let provider: Provider = group == "gpg" ? .gpg : group == "enclave" ? .enclave : .ssh
  return KeyInfo(
    group + ":" + identity, provider, "demo", "RSA", identity, ["sign"], group, "always",
    parent: parent, policyGroup: group, policyName: group == "gpg" ? identity : "demo")
}

@Test func confirmationBindsLifetimeAndIdentity() {
  for group in ["named", "local", "ssh", "gpg"] {
    var key = demo(group, "fingerprint42")
    #expect(key.supportsSession)
    #expect(KeyAction(.temporary, key: key, keys: [key]).blocked != nil)
    key.temporaryAvailable = true
    var action = KeyAction(.temporary, key: key, keys: [key])
    #expect(action.arguments("") == nil)
    #expect(action.arguments("AUTO PERSISTENT") == nil)
    #expect(
      action.arguments("AUTO TEMPORARY") == [
        "_grant", group, key.policyName!, key.fingerprint, "temporary", "AUTO TEMPORARY",
      ])
    action.kind = .persistent
    #expect(action.arguments("AUTO TEMPORARY") == nil)
    #expect(
      action.arguments("AUTO PERSISTENT") == [
        "_grant", group, key.policyName!, key.fingerprint, "persistent", "AUTO PERSISTENT",
      ])
    key.level = "deny"
    #expect(KeyAction(.persistent, key: key, keys: [key]).arguments("AUTO PERSISTENT") == nil)
  }
  let hardware = demo("enclave", "hardware")
  #expect(!hardware.supportsSession)
  #expect(
    KeyAction(.persistent, key: hardware, keys: [hardware]).arguments("AUTO PERSISTENT") != nil)
  #expect(KeyAction(.temporary, key: hardware, keys: [hardware]).severity == .caution)
  #expect(KeyAction(.persistent, key: hardware, keys: [hardware]).severity == .caution)
  let ssh = demo("named", "fingerprint42")
  #expect(KeyAction(.temporary, key: ssh, keys: [ssh]).severity == .caution)
  #expect(KeyAction(.persistent, key: ssh, keys: [ssh]).severity == .danger)
  #expect(KeyAction(.delete, key: ssh, keys: [ssh]).severity == .danger)
  #expect(
    KeyAction(.temporary, key: ssh, keys: [ssh]).confirmTitle
      != KeyAction(.persistent, key: ssh, keys: [ssh]).confirmTitle)
}

@Test func deletionShowsOnlyAffectedSubkeys() {
  let primary = demo("gpg", "primary01234567")
  let sub = demo("gpg", "subkey-12345678", parent: primary.fingerprint)
  let all = [primary, sub, demo("gpg", "other")]
  let action = KeyAction(.delete, key: primary, keys: all)
  #expect(action.children == [sub.fingerprint])
  #expect(action.arguments("12345678") == nil)
  #expect(
    action.arguments("01234567") == ["_delete", primary.id, primary.fingerprint, sub.fingerprint])
  let child = KeyAction(.delete, key: sub, keys: all)
  #expect(child.arguments("12345678") == ["_delete", sub.id, sub.fingerprint])
}

@MainActor @Test func repositoryLinkUsesPublicProject() {
  #expect(AboutView.repository.absoluteString == "https://github.com/padhialuo0426/SecureKeyAgent")
}

@Test func privateExportRequiresSoftwareIdentityAndExplicitPlaintextConsent() {
  let rsa = demo("named", "SHA256:sample")
  #expect(rsa.canExportPlaintext)
  #expect(rsa.exportArguments(plain: true, confirmation: "EXPORT", path: "out") == nil)
  #expect(
    rsa.exportArguments(plain: true, confirmation: "EXPORT PLAINTEXT", path: "out") == [
      "_export", "plaintext", rsa.id, rsa.fingerprint, "out", "EXPORT PLAINTEXT",
    ])
  #expect(
    rsa.exportArguments(
      plain: true, confirmation: "EXPORT PLAINTEXT", path: "out.pem", format: .pem) == [
        "_export", "plaintext", rsa.id, rsa.fingerprint, "out.pem", "EXPORT PLAINTEXT", "pem",
      ])
  #expect(
    rsa.exportArguments(
      plain: true, confirmation: "EXPORT PLAINTEXT", path: "out.pem", format: .pkcs8) == [
        "_export", "plaintext", rsa.id, rsa.fingerprint, "out.pem", "EXPORT PLAINTEXT", "pkcs8",
      ])
  let gpg = demo("gpg", "gpg-key")
  #expect(gpg.canExportPrivate && !gpg.canExportPlaintext)
  #expect(gpg.exportArguments(plain: false, confirmation: "", path: "out") == nil)
  let fido = KeyInfo(
    "named:fido", .ssh, "FIDO", "Ed25519 · FIDO", "fido", ["sign"], "named", "always")
  var blocked = rsa
  blocked.level = "deny"
  for item in [demo("enclave", "hardware"), fido, blocked] {
    #expect(!item.canExportPrivate)
    #expect(item.exportArguments(plain: false, confirmation: "", path: "out") == nil)
    #expect(item.exportArguments(plain: true, confirmation: "EXPORT PLAINTEXT", path: "out") == nil)
  }
}

@Test func reviewSeparatesDeletionFromCertificateRevocation() {
  let owner = demo("gpg", "12345678")
  let sub = demo("gpg", "87654321", parent: owner.fingerprint)
  let action = CertificateReview(.revoke, key: owner, keys: [sub, owner])
  #expect(action.arguments(value: "2", input: "12345678") == nil)
  #expect(
    action.arguments(value: "2", input: "REVOKE 12345678") == [
      "_certificate", "revoke", "12345678", "12345678", "2", "REVOKE 12345678", "87654321",
    ])
  let export = CertificateReview(.export, key: owner, keys: [owner, sub])
  #expect(export.arguments(value: "certificate.asc", input: "REVOKE 12345678") == nil)
}

@MainActor @Test func importSuggestedNameNormalizesPEMFilenames() {
  #expect(SSHImportView.suggestedName(for: URL(filePath: "/tmp/aws-prod.pem")) == "aws-prod")
  #expect(SSHImportView.suggestedName(for: URL(filePath: "/tmp/My_Server.key")) == "my_server")
  #expect(SSHImportView.suggestedName(for: URL(filePath: "/tmp/--Prod Key.v2.pem")) == "prod-key-v2")
}

@Test func enclaveSSHCapabilityAndLiveDeletionSupport() {
  let p256Sign = KeyInfo(
    "enclave:hw", .enclave, "hw", "P-256 · ECDSA", "SHA256:abc", ["sign"], "enclave", "always")
  let p256Agree = KeyInfo(
    "enclave:ag", .enclave, "ag", "P-256 · ECDH", "SHA256:def", ["agree"], "enclave", "always")
  let mldsa = KeyInfo(
    "enclave:pq", .enclave, "pq", "ML-DSA-87", "SHA256:ghi", ["sign"], "enclave", "always")
  #expect(p256Sign.supportsEnclaveSSH)
  #expect(!p256Agree.supportsEnclaveSSH)
  #expect(!mldsa.supportsEnclaveSSH)

  var activeSSH = KeyInfo(
    "ssh:prod", .ssh, "prod", "Ed25519", "SHA256:12345678", ["sign", "auth"], "ssh", "session")
  activeSSH.temporaryAvailable = true
  let deleteAction = KeyAction(.delete, key: activeSSH, keys: [activeSSH])
  #expect(deleteAction.blocked == nil)
}

// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

@Test func gitConfigForSSHAndEnclaveSigningKeys() throws {
  let sshKey = KeyInfo(
    "ssh:id_ed25519", .ssh, "id_ed25519", "Ed25519", "SHA256:abcdef123456",
    ["sign", "auth"], "ssh", "session", policyGroup: "ssh", policyName: "id_ed25519")
  #expect(GitConfig.canConfigureSigning(sshKey))

  let pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice's-mac\n"
  let commands = try #require(GitConfig.commands(for: sshKey, publicKey: pub))
  #expect(commands.contains("git config --global gpg.format ssh"))
  #expect(
    commands.contains(
      "git config --global user.signingkey 'key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice'\\''s-mac'"
    ))
  #expect(commands.contains("git config --global commit.gpgsign true"))

  let enclaveSSH = KeyInfo(
    "enclave:hw_p256", .enclave, "hw_p256", "P-256 · ECDSA", "SHA256:p256",
    ["sign"], "enclave", "always", policyGroup: "enclave", policyName: "hw_p256")
  #expect(GitConfig.canConfigureSigning(enclaveSSH))
  let enclaveCmds = try #require(
    GitConfig.commands(for: enclaveSSH, publicKey: "ecdsa-sha2-nistp256 AAAAE2VjZHNh enclave:hw_p256"))
  #expect(enclaveCmds.contains("git config --global gpg.format ssh"))
  #expect(enclaveCmds.contains("key::ecdsa-sha2-nistp256"))

  // Non-SSH enclave keys cannot be used for Git SSH signing.
  let mldsa = KeyInfo(
    "enclave:pq", .enclave, "pq", "ML-DSA-87", "SHA256:pq", ["sign"], "enclave", "always")
  #expect(!GitConfig.canConfigureSigning(mldsa))
  #expect(GitConfig.commands(for: mldsa, publicKey: "anything") == nil)
}

@Test func gitConfigForGPGSigningAndFilteringIneligibleKeys() throws {
  let fpr = String(repeating: "A", count: 40)
  let gpgSign = KeyInfo(
    "gpg:" + fpr, .gpg, "Alice <alice@example.com>", "Brainpool P-512", fpr,
    ["sign"], "gpg", "session", policyGroup: "gpg", policyName: fpr)
  #expect(GitConfig.canConfigureSigning(gpgSign))

  let gpgBin = URL(fileURLWithPath: "/Applications/Mac's Keys.app/Contents/Helpers/gpg")
  let cmds = try #require(GitConfig.commands(for: gpgSign, gpgProgram: gpgBin))
  #expect(cmds.contains("git config --global --unset gpg.format 2>/dev/null || true"))
  #expect(cmds.contains("git config --global gpg.program '/Applications/Mac'\\''s Keys.app/Contents/Helpers/gpg'"))
  #expect(cmds.contains("git config --global user.signingkey '\(fpr)'"))
  #expect(cmds.contains("git config --global commit.gpgsign true"))

  // Encryption-only, revoked, and public-only keys must not expose Git signing setup.
  let encOnly = KeyInfo(
    "gpg:" + fpr, .gpg, "Alice", "ML-KEM-1024", fpr, ["encr"], "gpg", "session")
  #expect(!GitConfig.canConfigureSigning(encOnly))

  var revoked = KeyInfo(
    "gpg:" + fpr, .gpg, "Alice", "Brainpool P-512", fpr, ["sign"], "gpg", "session")
  revoked.revoked = true
  #expect(!GitConfig.canConfigureSigning(revoked))

  var publicOnly = KeyInfo(
    "gpg:" + fpr, .gpg, "Alice", "Brainpool P-512", fpr, ["sign"], "gpg", "session")
  publicOnly.hasPrivateMaterial = false
  #expect(!GitConfig.canConfigureSigning(publicOnly))
}

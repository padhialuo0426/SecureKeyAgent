// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import SwiftUI
import Testing

@testable import KeyManager

@Test func configSnippetsGenerateAuthorizedKeysAndSSHConfig() throws {
  var keychainKey = KeyInfo(
    "ssh:prod", .ssh, "prod", "Ed25519", "SHA256:abcdef123456", ["sign", "auth"], "ssh", "session")
  keychainKey.hosts = ["prod-bastion"]
  keychainKey.sshCertificate = SSHCertInfo(
    keyID: "prod-user", certType: "user", caFingerprint: "SHA256:ca", principals: ["ops"],
    validAfter: 1_700_000_000, validBefore: 1_900_000_000, serial: "1")

  let line = try #require(ConfigSnippets.authorizedKeysLine(publicKey: "ssh-ed25519 AAAA prod\n"))
  #expect(line == "ssh-ed25519 AAAA prod")

  // Keychain SSH keys do not materialize ssh-public/<name>.pub on disk; never emit
  // non-existent IdentityFile + IdentitiesOnly yes.
  let snippet = try #require(ConfigSnippets.sshConfigSnippet(for: keychainKey))
  #expect(snippet.contains("Host prod-bastion"))
  #expect(snippet.contains("IdentityAgent ~/.local/share/secure-key-agent/agent.sock"))
  #expect(!snippet.contains("IdentityFile"))
  #expect(!snippet.contains("IdentitiesOnly yes"))
  #expect(snippet.contains("CertificateFile ~/.local/share/secure-key-agent/ssh-certs/prod-cert.pub"))

  // Named SSH keys DO have identity.pub on disk; emit IdentityFile + IdentitiesOnly yes,
  // and quote paths containing spaces.
  var namedKey = KeyInfo(
    "named:yubi", .ssh, "yubi", "Ed25519-SK", "SHA256:999888", ["sign", "auth"], "named", "session")
  namedKey.hosts = ["bastion.internal"]
  let spaced = try #require(
    ConfigSnippets.sshConfigSnippet(
      for: namedKey, vaultRelative: "~/Library/Application Support/SecureKeyAgent Preview"))
  #expect(
    spaced.contains(
      "IdentityAgent \"~/Library/Application Support/SecureKeyAgent Preview/agent.sock\""))
  #expect(
    spaced.contains(
      "IdentityFile \"~/Library/Application Support/SecureKeyAgent Preview/named-ssh/yubi/identity.pub\""
    ))
  #expect(spaced.contains("IdentitiesOnly yes"))
}

@Test func activityExportNeutralizesCSVFormulaInjection() throws {
  #expect(ActivityExport.csvCell("=CMD|' /C calc'!A0") == "\"'=CMD|' /C calc'!A0\"")
  #expect(ActivityExport.csvCell("+1+2") == "\"'+1+2\"")
  #expect(ActivityExport.csvCell("-formula") == "\"'-formula\"")
  #expect(ActivityExport.csvCell("@SUM(A1)") == "\"'@SUM(A1)\"")
  #expect(ActivityExport.csvCell(" =HYPERLINK(\"http://x\")") == "\"' =HYPERLINK(\"\"http://x\"\")\"")
  #expect(ActivityExport.csvCell("\n=1+1") == "\"' =1+1\"")
  #expect(ActivityExport.csvCell("\r\n@SUM(A1)") == "\"' @SUM(A1)\"")
  #expect(ActivityExport.csvCell("normal \"text\"") == "\"normal \"\"text\"\"\"")

  let entry = ActivityEntry(action: .sshFileSign, success: true, keyTag: "ABCDEF")
  let csv = String(decoding: ActivityExport.csv(entries: [entry]) { _ in "=bad" }, as: UTF8.self)
  #expect(csv.contains("timestamp,action,outcome,key"))
  #expect(csv.contains("\"'=bad\""))
  let json = try ActivityExport.json(entries: [entry])
  #expect(String(decoding: json, as: UTF8.self).contains("sshFileSign"))
}

@MainActor
@Test func gpgEncryptEligibilitySkipsExpiredAndFocusOwnKeyExitsContacts() {
  let now = Date(timeIntervalSince1970: 1_800_000_000)
  let primary = KeyInfo(
    "gpg:PRIM", .gpg, "Alice <alice@example.org>", "NIST P-521", "PRIM", ["cert", "sign"], "gpg",
    "session", expires: Int(now.timeIntervalSince1970) + 86400)
  let activeEnc = KeyInfo(
    "gpg:ENCOK", .gpg, "Alice <alice@example.org>", "RSA 4096", "ENCOK", ["encr"], "gpg",
    "session", parent: "PRIM", expires: Int(now.timeIntervalSince1970) + 86400)
  let expiredEnc = KeyInfo(
    "gpg:ENCOLD", .gpg, "Expired <old@example.org>", "RSA 4096", "ENCOLD", ["encr"], "gpg",
    "session", expires: Int(now.timeIntervalSince1970) - 60)

  let eligible = GPGEncryptSheet.eligibleRecipients(
    from: [primary, activeEnc, expiredEnc], now: now)
  #expect(eligible.map(\.fingerprint) == ["ENCOK"])
  #expect(GPGEncryptSheet.canEncrypt(for: primary, in: [primary, activeEnc, expiredEnc], now: now))
  #expect(!GPGEncryptSheet.canEncrypt(for: expiredEnc, in: [primary, activeEnc, expiredEnc], now: now))

  let store = Library()
  store.showingContacts = true
  store.search = "bob"
  store.focusOwnKey(provider: .ssh, id: "ssh:work")
  #expect(!store.showingContacts)
  #expect(store.filter == .ssh)
  #expect(store.search.isEmpty)
  #expect(store.selected == "ssh:work")
}

@MainActor
@Test func expiryMonitorDetectsGPGAndSSHCertificateExpiryAndSkipsContacts() {
  let now = Date(timeIntervalSince1970: 1_800_000_000)
  let expiredGPG = KeyInfo(
    "gpg:EXPIRED", .gpg, "Expired", "Ed25519", "AAAA", ["cert", "sign"], "gpg", "session",
    expires: Int(now.timeIntervalSince1970) - 3600)
  var urgentSSH = KeyInfo(
    "ssh:certed", .ssh, "certed", "Ed25519", "SHA256:1", ["sign", "auth"], "ssh", "session")
  urgentSSH.sshCertificate = SSHCertInfo(
    keyID: "k1", certType: "user", caFingerprint: "SHA256:ca", principals: ["root"],
    validAfter: Int(now.timeIntervalSince1970) - 86400,
    validBefore: Int(now.timeIntervalSince1970) + 3 * 86400, serial: "9")
  var contactGPG = KeyInfo(
    "gpg:CONTACT", .gpg, "Alice", "Ed25519", "BBBB", ["cert", "sign"], "gpg", "session",
    expires: Int(now.timeIntervalSince1970) + 2 * 86400)
  contactGPG.isContact = true

  let results = ExpiryMonitor.evaluate(
    keys: [expiredGPG, urgentSSH, contactGPG], leadDays: 30, now: now)
  #expect(results.count == 2)
  #expect(results[0].severity == .expired && results[0].key.id == "gpg:EXPIRED")
  #expect(results[1].severity == .urgent && results[1].kind == "SSH Certificate")
}

@MainActor
@Test func librarySeparatesContactsAndSearchesNotesAndHosts() {
  var ssh = KeyInfo(
    "ssh:work", .ssh, "work", "Ed25519", "SHA256:111", ["sign", "auth"], "ssh", "session")
  ssh.note = "Primary production deploy key"
  ssh.hosts = ["github.com", "eu-bastion"]
  var contact = KeyInfo(
    "gpg:CCCC", .gpg, "Bob <bob@example.org>", "RSA 4096", "CCCC", ["cert", "sign"], "gpg", "session")
  contact.isContact = true
  contact.hasPrivateMaterial = false

  let store = Library()
  store.inventory = Inventory(
    keys: [ssh, contact], algorithms: [:], warnings: [], sshMinutes: 10, gpgMinutes: 10,
    defaultLevel: "session")

  #expect(store.ownKeys.map(\.id) == ["ssh:work"])
  #expect(store.contactKeys.map(\.id) == ["gpg:CCCC"])
  #expect(store.visible.map(\.id) == ["ssh:work"])

  store.search = "eu-bastion"
  #expect(store.visible.map(\.id) == ["ssh:work"])
  store.search = "deploy"
  #expect(store.visible.map(\.id) == ["ssh:work"])
  store.search = ""

  store.showingContacts = true
  #expect(store.visible.map(\.id) == ["gpg:CCCC"])
}
